//! Builds the listener of a URL shortcut and the listener of the static server.

use std::collections::HashMap;
use std::net::SocketAddr;
use std::path::PathBuf;

use log::warn;
use percent_encoding::percent_decode_str;
use url::Url;

use super::location::TcpTargetLocationConfig;
use super::server::{
    default_tcp_max_connections, default_udp_max_associations, default_udp_queue_capacity,
};
use super::{
    ClientTlsConfig, HttpPathAction, HttpProtocols, HttpServeDirectoryConfig, HttpTcpActionConfig,
    HttpTimeouts, IpMask, IpMaskSelection, Location, OneOrSome, RawTcpActionConfig, ServerConfig,
    TargetConfigs, TcpAction, TcpKeepaliveOption, TcpTargetConfig, TcpTargetLocation,
    UdpTargetConfig,
};

pub async fn static_http_server(
    address: SocketAddr,
    directory: String,
    cache_secs: u64,
) -> std::io::Result<ServerConfig> {
    let root = tokio::fs::canonicalize(&directory).await.map_err(|error| {
        std::io::Error::new(
            error.kind(),
            format!("Cannot serve directory {directory:?}: {error}"),
        )
    })?;
    if !tokio::fs::metadata(&root).await?.is_dir() {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            format!("HTTP serving root is not a directory: {directory:?}"),
        ));
    }
    log::info!("Serving directory: {}", root.display());
    if !address.ip().to_canonical().is_loopback() {
        warn!(
            "Static server on {address} allows all source addresses with built-in firewall rules disabled; readable files, including dotfiles, are exposed without authentication or TLS"
        );
    }
    let default_http_action = HttpPathAction::ServeDirectory(HttpServeDirectoryConfig {
        path: directory,
        not_found_content: Some("Not Found".into()),
        response_headers: HashMap::from([(
            "Cache-Control".into(),
            format!("max-age={cache_secs}"),
        )]),
        response_id_header_name: None,
    });
    let target = TcpTargetConfig {
        allowlist: OneOrSome::One(IpMaskSelection::Literal(IpMask::all())),
        server_tls: None,
        tcp_nodelay: true,
        tcp_keepalive: TcpKeepaliveOption::default(),
        action: TcpAction::Http(Box::new(HttpTcpActionConfig {
            http_protocols: HttpProtocols::BOTH,
            http2: Box::default(),
            http_timeouts: HttpTimeouts::default(),
            http_paths: HashMap::new(),
            default_http_action,
        })),
    };
    Ok(ServerConfig {
        address,
        use_iptables: false,
        target_configs: TargetConfigs::Tcp {
            tcp_max_connections: default_tcp_max_connections(),
            tcp_nodelay: true,
            tcp_keepalive: TcpKeepaliveOption::default(),
            targets: Box::new(OneOrSome::One(target)),
        },
    })
}

pub(super) async fn load_url(config_url: &str) -> std::io::Result<ServerConfig> {
    let url = Url::parse(config_url).map_err(|e| {
        std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            format!("Failed to parse url: {}", e),
        )
    })?;

    // query_pairs decodes once, but replaces invalid UTF-8; reject it before parsing.
    if let Some(query) = url.query() {
        percent_decode_str(query)
            .decode_utf8()
            .map_err(|error| std::io::Error::new(std::io::ErrorKind::InvalidInput, error))?;
    }

    let host = url.host().ok_or_else(|| {
        std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            "No host specified in URL format",
        )
    })?;

    let port = url.port().ok_or_else(|| {
        std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            "No port specified in URL format",
        )
    })?;

    let address = match host {
        url::Host::Ipv4(ip) => SocketAddr::new(ip.into(), port),
        url::Host::Ipv6(ip) => SocketAddr::new(ip.into(), port),
        url::Host::Domain(host) => tokio::net::lookup_host((host, port))
            .await?
            .next()
            .ok_or_else(|| {
                std::io::Error::new(
                    std::io::ErrorKind::InvalidInput,
                    "Unable to resolve bind address",
                )
            })?,
    };

    let config = match url.scheme() {
        "tcp" => {
            let mut locations = vec![];

            for (query_key, query_value) in url.query_pairs().into_owned() {
                match query_key.as_str() {
                    "target" | "target-address" => {
                        locations.push(TcpTargetLocation::Config(TcpTargetLocationConfig {
                            location: Location::Address(query_value.parse()?),
                            client_tls: ClientTlsConfig::default(),
                        }));
                    }
                    "target-path" => {
                        locations.push(TcpTargetLocation::Config(TcpTargetLocationConfig {
                            location: Location::Path(PathBuf::from(query_value)),
                            client_tls: ClientTlsConfig::default(),
                        }));
                    }
                    unknown_key => {
                        return Err(std::io::Error::new(
                            std::io::ErrorKind::InvalidInput,
                            format!("unknown TCP URL query key: {}", unknown_key),
                        ));
                    }
                }
            }

            if locations.is_empty() {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::InvalidInput,
                    "No target locations specified in URL query",
                ));
            }

            let tcp_target_config = TcpTargetConfig {
                allowlist: OneOrSome::One(IpMaskSelection::Literal(IpMask::all())),
                server_tls: None,
                tcp_nodelay: true,
                tcp_keepalive: TcpKeepaliveOption::default(),
                action: TcpAction::Raw(RawTcpActionConfig {
                    locations: OneOrSome::Some(locations),
                }),
            };

            Ok(ServerConfig {
                address,
                use_iptables: false,
                target_configs: TargetConfigs::Tcp {
                    tcp_max_connections: default_tcp_max_connections(),
                    tcp_nodelay: true,
                    tcp_keepalive: TcpKeepaliveOption::default(),
                    targets: Box::new(OneOrSome::One(tcp_target_config)),
                },
            })
        }
        "udp" => {
            let mut addresses = vec![];

            for (query_key, query_value) in url.query_pairs().into_owned() {
                match query_key.as_str() {
                    "target" | "target-address" => {
                        addresses.push(query_value.parse()?);
                    }
                    unknown_key => {
                        return Err(std::io::Error::new(
                            std::io::ErrorKind::InvalidInput,
                            format!("unknown UDP URL query key: {}", unknown_key),
                        ));
                    }
                }
            }

            if addresses.is_empty() {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::InvalidInput,
                    "No target addresses specified in URL query",
                ));
            }

            let udp_target_config = UdpTargetConfig {
                addresses: OneOrSome::Some(addresses),
                allowlist: OneOrSome::One(IpMaskSelection::Literal(IpMask::all())),
                association_timeout_secs: None,
            };

            Ok(ServerConfig {
                address,
                use_iptables: false,
                target_configs: TargetConfigs::Udp {
                    udp_max_associations: default_udp_max_associations(),
                    udp_queue_capacity: default_udp_queue_capacity(),
                    targets: OneOrSome::One(udp_target_config),
                },
            })
        }
        unknown_scheme => Err(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            format!("Unknown URL scheme: {}", unknown_scheme),
        )),
    }?;
    if !address.ip().to_canonical().is_loopback() {
        warn!(
            "URL shortcut on {} allows all source addresses with built-in firewall rules disabled",
            address
        );
    }
    Ok(config)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn ipv6_shortcut_binds_do_not_go_through_dns() {
        for scheme in ["tcp", "udp"] {
            for ip in ["::1", "::", "::ffff:127.0.0.1", "2001:db8::1"] {
                let config = load_url(&format!("{scheme}://[{ip}]:9000?target=127.0.0.1:80"))
                    .await
                    .unwrap();
                assert_eq!(config.address, SocketAddr::new(ip.parse().unwrap(), 9000));
            }
        }
    }

    #[tokio::test]
    async fn shortcut_ports_cannot_end_with_a_backslash() {
        for scheme in ["tcp", "udp"] {
            let error = load_url(&format!(
                r"{scheme}://127.0.0.1:9000\path?target=127.0.0.1:80"
            ))
            .await
            .unwrap_err();
            assert_eq!(error.kind(), std::io::ErrorKind::InvalidInput);
        }
    }

    #[tokio::test]
    async fn url_queries_are_decoded_once_and_reject_invalid_utf8() {
        for scheme in ["tcp", "udp"] {
            for query in ["target=%FF", "target=%C3%28", "%FF=localhost:80"] {
                let error = load_url(&format!("{scheme}://127.0.0.1:9000?{query}"))
                    .await
                    .unwrap_err();
                assert_eq!(error.kind(), std::io::ErrorKind::InvalidInput);
            }
            assert!(
                load_url(&format!("{scheme}://127.0.0.1:9000?target=127.0.0.1%3A80"))
                    .await
                    .is_ok()
            );
        }
        for (encoded, expected) in [
            ("%2Frun%2Fbackend.sock", "/run/backend.sock"),
            ("%2Frun%2F%25FF.sock", "/run/%FF.sock"),
            ("%2Frun%2Fa%252Fb.sock", "/run/a%2Fb.sock"),
            ("%2Frun%2Fa+b%2Bc.sock", "/run/a b+c.sock"),
        ] {
            let server = load_url(&format!("tcp://127.0.0.1:9000?target-path={encoded}"))
                .await
                .unwrap();
            let TargetConfigs::Tcp { targets, .. } = server.target_configs else {
                panic!("TCP expected")
            };
            let TcpAction::Raw(action) = &targets.iter().next().unwrap().action else {
                panic!("raw expected")
            };
            let (location, _) = action
                .locations
                .iter()
                .next()
                .unwrap()
                .clone()
                .into_components();
            assert!(
                matches!(location, Location::Path(path) if path == std::path::Path::new(expected))
            );
        }
    }

    #[tokio::test]
    async fn tcp_url_builds_single_target() {
        let server = load_url("tcp://0.0.0.0:9000?target=127.0.0.1:9001")
            .await
            .unwrap();
        let TargetConfigs::Tcp {
            tcp_max_connections,
            targets,
            ..
        } = server.target_configs
        else {
            panic!("expected TCP targets");
        };
        assert!(tcp_max_connections.is_none());
        assert_eq!(targets.into_vec().len(), 1);
    }

    #[tokio::test]
    async fn udp_urls_preserve_legacy_resource_defaults() {
        let server = load_url("udp://127.0.0.1:9000?target=127.0.0.1:9001")
            .await
            .unwrap();
        let TargetConfigs::Udp {
            udp_max_associations,
            udp_queue_capacity,
            ..
        } = server.target_configs
        else {
            panic!("UDP expected");
        };
        assert!(udp_max_associations.is_none());
        assert_eq!(udp_queue_capacity.get(), 1024);
    }
}
