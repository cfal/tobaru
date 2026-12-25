//! Prepares backend destinations and connects to them over TCP, Unix sockets or tunnels.

use crate::config::{
    parse_fingerprints, Location, NetLocation, NoneOrOne, TcpKeepaliveConfig, TcpTargetLocation,
};
use crate::net::failure::log_detail;
use crate::net::resolve_host;
use crate::net::stream::{AsyncStream, EstablishedStream};
use crate::tls::files::{read_client_identity, tls_pair_error};
use crate::tls::get_dummy_server_name;
use log::{debug, error};
use rustls::pki_types::ServerName;
use std::io;
use std::sync::Arc;
use tokio::net::{TcpStream, UnixStream};
use tokio::time::Duration;

pub(crate) struct TargetLocationData {
    pub(crate) location: Location,
    pub(crate) tls_connector: Option<(tokio_rustls::TlsConnector, ServerName<'static>)>,
    pub(crate) tunnel: Option<crate::tunnel::Binding>,
}

impl TargetLocationData {
    pub(crate) fn prepare(
        location: TcpTargetLocation,
        tunnels: &crate::tunnel::Registry,
    ) -> std::io::Result<Self> {
        let mut target = Self::try_from(location)?;
        target.bind(tunnels)?;
        Ok(target)
    }

    pub(crate) fn bind(&mut self, tunnels: &crate::tunnel::Registry) -> std::io::Result<()> {
        if let Location::Tunnel(reference) = &self.location {
            self.tunnel = Some(tunnels.bind(reference)?);
        }
        Ok(())
    }
    pub(crate) fn for_http(
        location: TcpTargetLocation,
        protocol: crate::config::HttpProtocol,
    ) -> std::io::Result<Self> {
        let mut target = Self::try_from(location)?;
        if protocol == crate::config::HttpProtocol::Http2 {
            if let Some((connector, _)) = &mut target.tls_connector {
                let mut config = connector.config().as_ref().clone();
                if !config.alpn_protocols.is_empty() && config.alpn_protocols != [b"h2".to_vec()] {
                    return Err(std::io::Error::other(
                        "HTTP/2 backend requires ALPN h2 only",
                    ));
                }
                config.alpn_protocols = vec![b"h2".to_vec()];
                *connector = Arc::new(config).into();
            }
        }
        Ok(target)
    }
}

impl TryFrom<TcpTargetLocation> for TargetLocationData {
    type Error = std::io::Error;

    fn try_from(tcp_target_location: TcpTargetLocation) -> std::io::Result<Self> {
        let (location, client_tls) = tcp_target_location.into_components();

        let client_cert = if client_tls.has_client_cert() {
            Some(read_client_identity(
                client_tls.cert().unwrap(),
                client_tls.key().unwrap(),
            )?)
        } else {
            None
        };

        // Extract and convert ALPN protocols to bytes
        let alpn_protocols: Vec<Vec<u8>> = client_tls
            .alpn_protocols()
            .clone()
            .into_vec()
            .into_iter()
            .map(|s| s.into_bytes())
            .collect();

        let server_fingerprints: Vec<String> = client_tls.server_fingerprints().clone().into_vec();
        parse_fingerprints("client_tls.server_fingerprints", &server_fingerprints)?;

        // Determine if SNI should be enabled
        // Only disable SNI when explicitly set to None (via YAML null)
        let enable_sni = !matches!(client_tls.sni_hostname(), NoneOrOne::None);

        Ok(Self {
            tunnel: None,
            tls_connector: if client_tls.is_enabled() {
                Some((
                    crate::tls::create_client_config_with_cert(
                        client_tls.should_verify(),
                        client_cert,
                        alpn_protocols,
                        enable_sni,
                        server_fingerprints,
                    )
                    .map_err(|e| match (client_tls.cert(), client_tls.key()) {
                        (Some(cert), Some(key)) => tls_pair_error("client_tls", cert, key)(e),
                        _ => e,
                    })?
                    .into(),
                    backend_server_name(&location, client_tls.sni_hostname())?,
                ))
            } else {
                None
            },
            location,
        })
    }
}

fn backend_server_name(
    location: &Location,
    sni_hostname: &NoneOrOne<String>,
) -> std::io::Result<ServerName<'static>> {
    let name = match (sni_hostname, location) {
        (NoneOrOne::One(name), _) => name,
        (_, Location::Address(addr)) => &addr.address,
        (_, Location::Path(_)) => return Ok(get_dummy_server_name()),
        (_, Location::Tunnel(_)) => {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                "Tunnel origin TLS requires an explicit valid sni_hostname",
            ));
        }
    };
    ServerName::try_from(name.clone()).map_err(|_| {
        std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            format!(
                "Invalid backend TLS server name \"{}\" for \"{}\"; configure a valid sni_hostname",
                name.escape_default(),
                location.to_string().escape_default()
            ),
        )
    })
}

/// Wraps a stream with a TLS connector if present.
async fn maybe_wrap_tls<S: AsyncStream + 'static>(
    stream: S,
    target_location: &TargetLocationData,
) -> std::io::Result<EstablishedStream> {
    if let Some((connector, server_name)) = &target_location.tls_connector {
        let tls_stream = connector
            .connect_with(server_name.clone(), stream, |server_conn| {
                server_conn.set_buffer_limit(Some(32768));
            })
            .await?;
        let negotiated_alpn = tls_stream.get_ref().1.alpn_protocol().map(<[u8]>::to_vec);
        Ok(EstablishedStream {
            io: Box::new(tls_stream),
            negotiated_alpn,
        })
    } else {
        Ok(EstablishedStream {
            io: Box::new(stream),
            negotiated_alpn: None,
        })
    }
}

#[derive(Debug)]
pub(crate) struct BackendFailure {
    pub(crate) location: String,
    cause: io::Error,
}

impl BackendFailure {
    pub(crate) fn at(target: &TargetLocationData, cause: io::Error) -> io::Error {
        io::Error::new(
            cause.kind(),
            Self {
                location: target.location.to_string(),
                cause,
            },
        )
    }

    pub(crate) fn get(error: &io::Error) -> Option<&Self> {
        error.get_ref()?.downcast_ref()
    }
}

impl std::fmt::Display for BackendFailure {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "cannot reach {}: ", self.location.escape_debug())?;
        f.write_str(&log_detail(&self.cause))
    }
}

impl std::error::Error for BackendFailure {}

pub(crate) async fn setup_target_stream(
    addr: &std::net::SocketAddr,
    target_location: &TargetLocationData,
    tcp_nodelay: bool,
    tcp_keepalive: Option<TcpKeepaliveConfig>,
) -> std::io::Result<Box<dyn AsyncStream>> {
    Ok(
        setup_http_target_stream(addr, target_location, tcp_nodelay, tcp_keepalive)
            .await
            .map_err(|error| BackendFailure::at(target_location, error))?
            .io,
    )
}

pub(crate) async fn setup_http_target_stream(
    addr: &std::net::SocketAddr,
    target_location: &TargetLocationData,
    tcp_nodelay: bool,
    tcp_keepalive: Option<TcpKeepaliveConfig>,
) -> std::io::Result<EstablishedStream> {
    match target_location.location {
        Location::Tunnel(_) => {
            let binding = target_location
                .tunnel
                .as_ref()
                .ok_or_else(|| std::io::Error::other("Unprepared tunnel destination"))?;
            let deadline = tokio::time::Instant::now() + binding.setup_timeout();
            tokio::time::timeout_at(deadline, async {
                let stream = binding.open(deadline).await?;
                maybe_wrap_tls(stream, target_location).await
            })
            .await
            .map_err(|_| {
                std::io::Error::new(
                    std::io::ErrorKind::TimedOut,
                    "Reverse tunnel backend setup timed out",
                )
            })?
        }
        Location::Address(NetLocation { ref address, port }) => {
            let target_addr = resolve_host((address.as_str(), port)).await?;
            let tcp_stream = TcpStream::connect(target_addr).await?;
            if tcp_nodelay {
                if let Err(e) = tcp_stream.set_nodelay(true) {
                    error!("Failed to set tcp_nodelay on target stream: {}", e);
                }
            }
            if let Some(keepalive_config) = tcp_keepalive {
                if let Err(e) = crate::net::socket::set_tcp_keepalive(
                    &tcp_stream,
                    Duration::from_secs(keepalive_config.idle_secs),
                    Duration::from_secs(keepalive_config.interval_secs),
                ) {
                    error!("Failed to set tcp_keepalive on target stream: {}", e);
                }
            }
            debug!(
                "Connected to remote: {} using local addr {:?}",
                addr,
                tcp_stream.local_addr()
            );

            maybe_wrap_tls(tcp_stream, target_location).await
        }
        Location::Path(ref path_buf) => {
            let unix_stream = UnixStream::connect(path_buf.as_path()).await?;
            debug!(
                "Connected to unix domain socket: {} using local addr {:?}",
                path_buf.as_path().display(),
                unix_stream.local_addr()
            );

            maybe_wrap_tls(unix_stream, target_location).await
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::HttpProtocol;
    use crate::test_util::identity;
    use crate::tls::{create_server_config, load_private_key};
    use std::net::{IpAddr, Ipv6Addr};
    use tokio::time::timeout;

    #[test]
    fn preparation_does_not_substitute_backend_tls_identities() {
        use serde_json::json;

        let prepare = |cfg| {
            TargetLocationData::try_from(serde_json::from_value::<TcpTargetLocation>(cfg).unwrap())
        };
        for cfg in [
            json!({"address":"127.0.0.1:443","client_tls":{"sni_hostname":"backend.0xff"}}),
            json!({"address":"backend.0xff:443","client_tls":true}),
            json!({"address":"backend.0xff:443","client_tls":{"sni_hostname":null}}),
            json!({"path":"/backend.sock","client_tls":{"sni_hostname":"backend.0xff"}}),
            json!({"tunnel":{"server":"hub","peer":"peer","service":"svc"},
                   "client_tls":{"sni_hostname":"backend.0xff"}}),
        ] {
            assert!(matches!(prepare(cfg), Err(e) if e.kind() == std::io::ErrorKind::InvalidInput));
        }
        let error = prepare(json!({
            "path":"/caf\u{e9}.sock","client_tls":{"sni_hostname":"caf\u{e9}.example"}
        }))
        .err()
        .expect("invalid TLS name accepted");
        assert_eq!(
            error.to_string(),
            r#"Invalid backend TLS server name "caf\u{e9}.example" for "/caf\u{e9}.sock"; configure a valid sni_hostname"#
        );
        let (connector, name) = prepare(json!({
            "address":"backend.0xff:443","client_tls":{"sni_hostname":"backend.example."}
        }))
        .unwrap()
        .tls_connector
        .unwrap();
        assert!(connector.config().enable_sni);
        assert_eq!(name.to_str(), "backend.example");

        let (connector, name) = prepare(json!({
            "address":"[::1]:443","client_tls":{"sni_hostname":null}
        }))
        .unwrap()
        .tls_connector
        .unwrap();
        assert!(!connector.config().enable_sni);
        assert_eq!(name, ServerName::from(IpAddr::V6(Ipv6Addr::LOCALHOST)));

        for (tls, sends_sni) in [(json!(true), true), (json!({"sni_hostname":null}), false)] {
            let (connector, name) = prepare(json!({"path":"/backend.sock", "client_tls":tls}))
                .unwrap()
                .tls_connector
                .unwrap();
            assert_eq!(connector.config().enable_sni, sends_sni);
            assert_eq!(name, get_dummy_server_name());
        }
    }

    #[tokio::test]
    async fn h2_backend_verifies_the_prepared_name_even_without_wire_sni() {
        let identity = identity("backend.example");
        let mut roots = rustls::RootCertStore::empty();
        roots.add(identity.cert.der().clone()).unwrap();
        let roots = Arc::new(roots);
        let acceptor = tokio_rustls::TlsAcceptor::from(Arc::new(
            create_server_config(
                vec![identity.cert.der().clone()],
                &load_private_key(identity.signing_key.serialize_pem().as_bytes()).unwrap(),
                vec![b"h2".to_vec()],
                &[],
                &[],
            )
            .unwrap(),
        ));
        for (address, sni, matches_cert) in [
            ("backend.example:443", None, true),
            ("other.example:443", None, false),
            ("other.example:443", Some("backend.example."), true),
        ] {
            let location = serde_json::from_value(serde_json::json!({
                "address": address, "client_tls": {"sni_hostname": sni}
            }))
            .unwrap();
            let mut target = TargetLocationData::for_http(location, HttpProtocol::Http2).unwrap();
            let (connector, _) = target.tls_connector.as_mut().unwrap();
            let mut config = connector.config().as_ref().clone();
            let verifier = rustls::client::WebPkiServerVerifier::builder_with_provider(
                roots.clone(),
                config.crypto_provider().clone(),
            )
            .build()
            .unwrap();
            config.dangerous().set_certificate_verifier(verifier);
            *connector = Arc::new(config).into();

            let (client_io, server_io) = UnixStream::pair().unwrap();
            let (client, server) = timeout(Duration::from_secs(5), async {
                tokio::join!(
                    maybe_wrap_tls(client_io, &target),
                    acceptor.accept(server_io)
                )
            })
            .await
            .unwrap();
            if matches_cert {
                assert_eq!(client.unwrap().negotiated_alpn.as_deref(), Some(&b"h2"[..]));
                assert_eq!(
                    server.unwrap().get_ref().1.server_name(),
                    sni.map(|s| s.trim_end_matches('.'))
                );
            } else {
                let error = client.err().expect("wrong-name certificate accepted");
                assert!(
                    matches!(
                        error
                            .get_ref()
                            .and_then(|e| e.downcast_ref::<rustls::Error>()),
                        Some(rustls::Error::InvalidCertificate(
                            rustls::CertificateError::NotValidForNameContext { .. }
                        ))
                    ),
                    "{error}"
                );
            }
        }
    }
}
