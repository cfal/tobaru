//! Listeners, TCP and UDP targets and their keepalive settings.

use std::net::SocketAddr;
use std::net::ToSocketAddrs;

use serde::Deserialize;

use super::keys;
use super::{
    HttpTcpActionConfig, IpMaskSelection, NetLocation, OneOrSome, ServerTlsConfig,
    TcpTargetLocation,
};

/// TCP keepalive configuration with custom values
#[derive(Debug, Clone, Copy)]
pub struct TcpKeepaliveConfig {
    pub idle_secs: u64,
    pub interval_secs: u64,
}

impl TcpKeepaliveConfig {
    /// Default config for server-side (client-facing) connections
    /// Uses longer timeouts since clients may be idle for longer periods
    pub fn default_server() -> Self {
        Self {
            idle_secs: 300,    // 5 minutes
            interval_secs: 60, // 60 seconds
        }
    }

    /// Default config for client-side (target-facing) connections
    /// Uses shorter timeouts for faster failure detection on upstream connections
    pub fn default_target() -> Self {
        Self {
            idle_secs: 120,    // 2 minutes
            interval_secs: 30, // 30 seconds
        }
    }
}

/// TCP keepalive option with three states:
/// - `UseDefaults` - use context-specific defaults (server or target)
/// - `Disabled` - explicitly disabled
/// - `Custom` - use provided values
///
/// Deserialization:
/// - `true` or not provided → `UseDefaults`
/// - `false` or `null` → `Disabled`
/// - `{ idle_secs: X, interval_secs: Y }` → `Custom`
#[derive(Debug, Clone, Copy, Default)]
pub enum TcpKeepaliveOption {
    #[default]
    UseDefaults,
    Disabled,
    Custom {
        idle_secs: u64,
        interval_secs: u64,
    },
}

impl TcpKeepaliveOption {
    fn resolve(&self, default: TcpKeepaliveConfig) -> Option<TcpKeepaliveConfig> {
        match self {
            TcpKeepaliveOption::UseDefaults => Some(default),
            TcpKeepaliveOption::Disabled => None,
            TcpKeepaliveOption::Custom {
                idle_secs,
                interval_secs,
            } => Some(TcpKeepaliveConfig {
                idle_secs: *idle_secs,
                interval_secs: *interval_secs,
            }),
        }
    }

    /// Resolves to a concrete config for server-side (client-facing) connections.
    pub fn resolve_for_server(&self) -> Option<TcpKeepaliveConfig> {
        self.resolve(TcpKeepaliveConfig::default_server())
    }

    /// Resolves to a concrete config for client-side (target-facing) connections.
    pub fn resolve_for_target(&self) -> Option<TcpKeepaliveConfig> {
        self.resolve(TcpKeepaliveConfig::default_target())
    }
}

impl<'de> Deserialize<'de> for TcpKeepaliveOption {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: serde::de::Deserializer<'de>,
    {
        struct TcpKeepaliveOptionVisitor;

        impl<'de> serde::de::Visitor<'de> for TcpKeepaliveOptionVisitor {
            type Value = TcpKeepaliveOption;

            fn expecting(&self, formatter: &mut std::fmt::Formatter) -> std::fmt::Result {
                formatter
                    .write_str("true, false, null, or an object with idle_secs and interval_secs")
            }

            fn visit_bool<E>(self, v: bool) -> Result<Self::Value, E>
            where
                E: serde::de::Error,
            {
                if v {
                    Ok(TcpKeepaliveOption::UseDefaults)
                } else {
                    Ok(TcpKeepaliveOption::Disabled)
                }
            }

            fn visit_unit<E>(self) -> Result<Self::Value, E>
            where
                E: serde::de::Error,
            {
                // null means disabled
                Ok(TcpKeepaliveOption::Disabled)
            }

            fn visit_none<E>(self) -> Result<Self::Value, E>
            where
                E: serde::de::Error,
            {
                Ok(TcpKeepaliveOption::Disabled)
            }

            fn visit_map<M>(self, mut map: M) -> Result<Self::Value, M::Error>
            where
                M: serde::de::MapAccess<'de>,
            {
                let mut idle_secs = None;
                let mut interval_secs = None;

                while let Some(key) = map.next_key::<String>()? {
                    match key.as_str() {
                        "idle_secs" => {
                            if idle_secs.is_some() {
                                return Err(serde::de::Error::duplicate_field("idle_secs"));
                            }
                            idle_secs = Some(map.next_value()?);
                        }
                        "interval_secs" => {
                            if interval_secs.is_some() {
                                return Err(serde::de::Error::duplicate_field("interval_secs"));
                            }
                            interval_secs = Some(map.next_value()?);
                        }
                        _ => {
                            let _: serde::de::IgnoredAny = map.next_value()?;
                        }
                    }
                }

                // Require both fields when using custom config
                let idle_secs =
                    idle_secs.ok_or_else(|| serde::de::Error::missing_field("idle_secs"))?;
                let interval_secs = interval_secs
                    .ok_or_else(|| serde::de::Error::missing_field("interval_secs"))?;

                Ok(TcpKeepaliveOption::Custom {
                    idle_secs,
                    interval_secs,
                })
            }
        }

        deserializer.deserialize_any(TcpKeepaliveOptionVisitor)
    }
}

#[derive(Debug, Clone, Deserialize)]
pub struct ServerConfig {
    #[serde(deserialize_with = "deserialize_socket_addr", alias = "bindAddress")]
    pub address: SocketAddr,
    #[serde(default, alias = "iptables")]
    pub use_iptables: bool,
    #[serde(flatten)]
    pub target_configs: TargetConfigs,
}

// serde can't seem to deserialize IPv6 addresses directly.
// see https://github.com/serde-rs/serde/issues/2227
fn deserialize_socket_addr<'de, D>(deserializer: D) -> Result<SocketAddr, D::Error>
where
    D: serde::de::Deserializer<'de>,
{
    let value = String::deserialize(deserializer)?;
    let mut iter = value.to_socket_addrs().map_err(|_| {
        serde::de::Error::invalid_value(
            serde::de::Unexpected::Other("invalid socket address"),
            &"valid socket address",
        )
    })?;

    let socket_addr = iter.next().ok_or_else(|| {
        serde::de::Error::invalid_value(
            serde::de::Unexpected::Other("unable to resolve socket address"),
            &"valid socket address",
        )
    })?;

    Ok(socket_addr)
}

#[derive(Debug, Clone, Deserialize)]
#[serde(tag = "transport", rename_all = "lowercase")]
pub enum TargetConfigs {
    Tcp {
        #[serde(default = "default_tcp_max_connections")]
        tcp_max_connections: Option<std::num::NonZeroUsize>,
        #[serde(default = "super::default_true")]
        tcp_nodelay: bool,
        #[serde(default)]
        tcp_keepalive: TcpKeepaliveOption,
        #[serde(alias = "target")]
        targets: Box<OneOrSome<TcpTargetConfig>>,
    },
    Udp {
        #[serde(default = "default_udp_max_associations")]
        udp_max_associations: Option<std::num::NonZeroUsize>,
        #[serde(default = "default_udp_queue_capacity")]
        udp_queue_capacity: std::num::NonZeroU16,
        #[serde(alias = "target")]
        targets: OneOrSome<UdpTargetConfig>,
    },
}

pub(super) fn default_udp_max_associations() -> Option<std::num::NonZeroUsize> {
    None
}

pub(super) fn default_tcp_max_connections() -> Option<std::num::NonZeroUsize> {
    None
}

pub(super) fn default_udp_queue_capacity() -> std::num::NonZeroU16 {
    std::num::NonZeroU16::new(1024).unwrap()
}

#[derive(Debug, Clone, Deserialize)]
pub struct TcpTargetConfig {
    pub allowlist: OneOrSome<IpMaskSelection>,
    #[serde(default, alias = "serverTls")]
    pub server_tls: Option<ServerTlsConfig>,
    #[serde(default = "super::default_true")]
    pub tcp_nodelay: bool,
    #[serde(default)]
    pub tcp_keepalive: TcpKeepaliveOption,

    #[serde(flatten)]
    pub action: TcpAction,
}

#[derive(Debug, Clone, Deserialize)]
pub struct RawTcpActionConfig {
    #[serde(alias = "location", alias = "addresses", alias = "address")]
    pub locations: OneOrSome<TcpTargetLocation>,
}

#[derive(Debug, Clone)]
pub enum TcpAction {
    Raw(RawTcpActionConfig),
    Http(Box<HttpTcpActionConfig>),
}

impl<'de> Deserialize<'de> for TcpAction {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: serde::de::Deserializer<'de>,
    {
        let map = serde_json::Map::deserialize(deserializer)?;
        let protocol = keys::protocol(&map)
            .ok_or_else(|| serde::de::Error::custom("protocol must be a string"))?;

        match protocol {
            "raw" => {
                let config = RawTcpActionConfig::deserialize(serde_json::Value::Object(map))
                    .map_err(serde::de::Error::custom)?;
                Ok(TcpAction::Raw(config))
            }
            "http" => {
                let config = HttpTcpActionConfig::deserialize(serde_json::Value::Object(map))
                    .map_err(serde::de::Error::custom)?;
                Ok(TcpAction::Http(Box::new(config)))
            }
            _ => Err(serde::de::Error::unknown_variant(
                protocol,
                &["raw", "http"],
            )),
        }
    }
}

#[derive(Debug, Clone, Deserialize)]
pub struct UdpTargetConfig {
    #[serde(alias = "address", alias = "locations", alias = "location")]
    pub addresses: OneOrSome<NetLocation>,
    pub allowlist: OneOrSome<IpMaskSelection>,
    pub association_timeout_secs: Option<u32>,
}
