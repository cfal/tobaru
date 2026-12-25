mod alpn_value;
mod deprecation;
mod http;
mod ip_mask;
mod keys;
mod list;
mod load;
mod location;
mod server;
mod shortcut;
mod sni_value;
mod tls;
pub mod tunnel;
mod validation;
#[cfg(test)]
mod yaml_tests;

use log::warn;
use serde::Deserialize;

pub use alpn_value::AlpnValue;
#[cfg(test)]
pub use http::HttpPathConfig;
pub use http::{
    Http2Config, HttpForwardConfig, HttpHeaderPatch, HttpPathAction, HttpProtocol, HttpProtocols,
    HttpServeDirectoryConfig, HttpServeMessageConfig, HttpTcpActionConfig, HttpTimeouts,
    HttpValueMatch,
};
pub use ip_mask::{IpMask, IpMaskSelection};
pub use list::{NoneOrOne, NoneOrSome, OneOrSome};
pub use load::load_runtime_config;
pub use location::{Location, NetLocation, TcpTargetLocation};
pub use server::{
    RawTcpActionConfig, ServerConfig, TargetConfigs, TcpAction, TcpKeepaliveConfig,
    TcpKeepaliveOption, TcpTargetConfig, UdpTargetConfig,
};
pub use shortcut::static_http_server;
pub use sni_value::SniValue;
use tls::ClientTlsConfig;
pub(crate) use tls::parse_fingerprints;
pub use tls::{ServerTlsConfig, process_fingerprints};

fn default_true() -> bool {
    true
}

#[derive(Debug, Clone)]
enum Config {
    ServerConfig(ServerConfig),
    IpMaskGroup(IpMaskGroupConfig),
    TunnelServer(tunnel::TunnelServerConfig),
    TunnelClient(tunnel::TunnelClientConfig),
}

#[derive(Debug, Clone, Deserialize)]
struct IpMaskGroupConfig {
    group: String,
    #[serde(alias = "ip_mask")]
    ip_masks: OneOrSome<IpMaskSelection>,
}

impl<'de> serde::de::Deserialize<'de> for Config {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: serde::de::Deserializer<'de>,
    {
        let mut map = serde_json::Map::deserialize(deserializer)?;

        if ["group", "tunnel_server", "tunnel_client"]
            .iter()
            .filter(|key| map.contains_key(**key))
            .count()
            > 1
        {
            return Err(serde::de::Error::custom("Conflicting configuration roles"));
        }
        let context = keys::context(&map);
        keys::check(&map, &context).map_err(serde::de::Error::custom)?;
        if map.contains_key("tunnel_server") {
            let config: tunnel::TunnelServerConfig =
                serde_json::from_value(serde_json::Value::Object(map))
                    .map_err(|error| serde::de::Error::custom(format!("{context}: {error}")))?;
            config
                .validate()
                .map_err(|error| serde::de::Error::custom(format!("{context}: {error}")))?;
            return Ok(Config::TunnelServer(config));
        }
        if map.contains_key("tunnel_client") {
            let config: tunnel::TunnelClientConfig =
                serde_json::from_value(serde_json::Value::Object(map))
                    .map_err(|error| serde::de::Error::custom(format!("{context}: {error}")))?;
            config
                .validate()
                .map_err(|error| serde::de::Error::custom(format!("{context}: {error}")))?;
            return Ok(Config::TunnelClient(config));
        }

        if map.contains_key("group") {
            let config = serde_json::from_value(serde_json::Value::Object(map))
                .map_err(|error| serde::de::Error::custom(format!("{context}: {error}")))?;
            Ok(Config::IpMaskGroup(config))
        } else {
            if !map.contains_key("transport") {
                map.insert(
                    "transport".to_string(),
                    serde_json::Value::String("tcp".to_string()),
                );
            }
            let deprecated = deprecation::deprecated_keys(&map);
            let config = serde_json::from_value(serde_json::Value::Object(map))
                .map_err(|error| serde::de::Error::custom(format!("{context}: {error}")))?;
            for (old, new) in deprecated {
                warn!(
                    "{old} is deprecated and has been renamed to {new}. This will be removed in future versions."
                );
            }
            Ok(Config::ServerConfig(config))
        }
    }
}

#[derive(Default)]
pub struct RuntimeConfig {
    pub servers: Vec<ServerConfig>,
    pub tunnel_servers: Vec<tunnel::TunnelServerConfig>,
    pub tunnel_clients: Vec<tunnel::TunnelClientConfig>,
}

impl RuntimeConfig {
    pub fn is_empty(&self) -> bool {
        self.servers.is_empty() && self.tunnel_servers.is_empty() && self.tunnel_clients.is_empty()
    }
}
