use std::path::PathBuf;

use serde::Deserialize;

use super::ClientTlsConfig;

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct NetLocation {
    pub address: String,
    pub port: u16,
}

impl std::str::FromStr for NetLocation {
    type Err = std::io::Error;

    fn from_str(value: &str) -> std::io::Result<Self> {
        let invalid = || {
            std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                format!("Invalid net address: {value}; expected host:port or [IPv6]:port"),
            )
        };
        let (host, port) = value.rsplit_once(':').ok_or_else(invalid)?;
        let address = if host.starts_with('[') && host.ends_with(']') {
            host[1..host.len() - 1]
                .parse::<std::net::Ipv6Addr>()
                .map_err(|_| invalid())?
                .to_string()
        } else {
            if host.is_empty()
                || host.contains([':', '[', ']'])
                || host.chars().any(char::is_whitespace)
            {
                return Err(invalid());
            }
            host.to_owned()
        };
        if port.is_empty() || !port.bytes().all(|byte| byte.is_ascii_digit()) {
            return Err(invalid());
        }
        let port = port.parse::<u16>().map_err(|_| invalid())?;
        Ok(Self { address, port })
    }
}

impl<'de> Deserialize<'de> for NetLocation {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: serde::de::Deserializer<'de>,
    {
        let value = String::deserialize(deserializer)?;

        value.parse().map_err(serde::de::Error::custom)
    }
}

impl std::fmt::Display for NetLocation {
    fn fmt(&self, f: &mut std::fmt::Formatter) -> std::fmt::Result {
        if self.address.contains(':') {
            write!(f, "[{}]:{}", self.address, self.port)
        } else {
            write!(f, "{}:{}", self.address, self.port)
        }
    }
}

#[derive(Debug, Clone, Eq, PartialEq, Hash, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Location {
    // We don't convert to SocketAddr here so that if it's a hostname,
    // it could be updated without restarting the process depending on
    // the system's DNS settings.
    Address(NetLocation),
    Path(PathBuf),
    Tunnel(Box<super::tunnel::TunnelReference>),
}

impl std::fmt::Display for Location {
    fn fmt(&self, f: &mut std::fmt::Formatter) -> std::fmt::Result {
        match self {
            Location::Address(net_location) => write!(f, "{}", net_location),
            Location::Path(p) => write!(f, "{}", p.display()),
            Location::Tunnel(t) => write!(f, "tunnel {}/{}/{}", t.server, t.peer, t.service),
        }
    }
}

#[derive(Debug, Clone, Deserialize)]
pub struct TcpTargetLocationConfig {
    #[serde(flatten)]
    pub location: Location,

    #[serde(default)]
    pub client_tls: ClientTlsConfig,
}

#[derive(Debug, Clone)]
pub enum TcpTargetLocation {
    OnlyAddress(NetLocation),
    OnlyPath(PathBuf),
    Config(TcpTargetLocationConfig),
}

impl<'de> Deserialize<'de> for TcpTargetLocation {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: serde::de::Deserializer<'de>,
    {
        struct TcpTargetLocationVisitor;

        impl<'de> serde::de::Visitor<'de> for TcpTargetLocationVisitor {
            type Value = TcpTargetLocation;

            fn expecting(&self, formatter: &mut std::fmt::Formatter) -> std::fmt::Result {
                formatter.write_str(
                    "a host:port or socket path string, or a mapping with address, path or tunnel",
                )
            }

            fn visit_str<E>(self, value: &str) -> Result<Self::Value, E>
            where
                E: serde::de::Error,
            {
                if value.contains(':') && !value.contains('/') {
                    return value
                        .parse::<NetLocation>()
                        .map(TcpTargetLocation::OnlyAddress)
                        .map_err(serde::de::Error::custom);
                }
                Ok(TcpTargetLocation::OnlyPath(PathBuf::from(value)))
            }

            fn visit_string<E>(self, value: String) -> Result<Self::Value, E>
            where
                E: serde::de::Error,
            {
                self.visit_str(&value)
            }

            fn visit_map<M>(self, map: M) -> Result<Self::Value, M::Error>
            where
                M: serde::de::MapAccess<'de>,
            {
                let config = TcpTargetLocationConfig::deserialize(
                    serde::de::value::MapAccessDeserializer::new(map),
                )?;
                Ok(TcpTargetLocation::Config(config))
            }
        }

        deserializer.deserialize_any(TcpTargetLocationVisitor)
    }
}

impl TcpTargetLocation {
    pub fn into_components(self) -> (Location, ClientTlsConfig) {
        match self {
            TcpTargetLocation::OnlyAddress(net_location) => {
                (Location::Address(net_location), ClientTlsConfig::default())
            }
            TcpTargetLocation::OnlyPath(path_buf) => {
                (Location::Path(path_buf), ClientTlsConfig::default())
            }
            TcpTargetLocation::Config(TcpTargetLocationConfig {
                location,
                client_tls,
            }) => (location, client_tls),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn locations_support_hostnames_and_both_ip_families() {
        for (wire, host, port) in [
            ("backend.test:443", "backend.test", 443),
            ("127.0.0.1:0", "127.0.0.1", 0),
            ("[::1]:8080", "::1", 8080),
            ("[2001:db8::1]:65535", "2001:db8::1", 65535),
        ] {
            let location: NetLocation = serde_json::from_value(serde_json::json!(wire)).unwrap();
            assert_eq!(location.address, host);
            assert_eq!(location.port, port);
            assert_eq!(
                location.to_string().parse::<NetLocation>().unwrap(),
                location
            );
        }
    }

    #[test]
    fn malformed_locations_return_config_errors() {
        for wire in [
            "backend",
            "backend:abc",
            "backend:99999",
            "backend:",
            ":80",
            "backend:+80",
            "::1:80",
            "[bad]:80",
            "[::1:80",
            "backend:80:90",
        ] {
            assert_eq!(
                wire.parse::<NetLocation>().unwrap_err().kind(),
                std::io::ErrorKind::InvalidInput,
                "{wire}"
            );
            let error = serde_json::from_value::<NetLocation>(serde_json::json!(wire)).unwrap_err();
            assert!(error.to_string().contains("Invalid net address"), "{error}");
        }
    }
}
