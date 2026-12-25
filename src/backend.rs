//! Prepares backend destinations and connects to them over TCP, Unix sockets or tunnels.

use crate::config::{
    parse_fingerprints, HttpProtocol, Location, NetLocation, NoneOrOne, OneOrSome,
    TcpKeepaliveConfig, TcpTargetConfig, TcpTargetLocation,
};
use crate::net::destinations::Destinations;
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

#[derive(Clone, Copy)]
pub(crate) struct BackendOptions {
    tcp_nodelay: bool,
    tcp_keepalive: Option<TcpKeepaliveConfig>,
}

impl From<&TcpTargetConfig> for BackendOptions {
    fn from(target: &TcpTargetConfig) -> Self {
        Self {
            tcp_nodelay: target.tcp_nodelay,
            tcp_keepalive: target.tcp_keepalive.resolve_for_target(),
        }
    }
}

enum Destination {
    Address(NetLocation),
    Path(std::path::PathBuf),
    Tunnel {
        name: String,
        binding: crate::tunnel::Binding,
    },
}

pub(crate) struct Backend {
    destination: Destination,
    options: BackendOptions,
    tls_connector: Option<(tokio_rustls::TlsConnector, ServerName<'static>)>,
}

impl std::fmt::Display for Backend {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match &self.destination {
            Destination::Address(address) => address.fmt(f),
            Destination::Path(path) => path.display().fmt(f),
            Destination::Tunnel { name, .. } => f.write_str(name),
        }
    }
}

impl Backend {
    pub(crate) fn prepare_all(
        locations: OneOrSome<TcpTargetLocation>,
        protocol: Option<HttpProtocol>,
        options: BackendOptions,
        tunnels: &crate::tunnel::Registry,
    ) -> io::Result<Destinations<Self>> {
        let entries = locations
            .into_iter()
            .map(|location| Self::prepare(location, protocol, options, tunnels))
            .collect::<io::Result<Vec<_>>>()?;
        Destinations::new(entries)
    }

    pub(crate) fn prepare(
        tcp_target_location: TcpTargetLocation,
        protocol: Option<HttpProtocol>,
        options: BackendOptions,
        tunnels: &crate::tunnel::Registry,
    ) -> io::Result<Self> {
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

        let tls_connector = if client_tls.is_enabled() {
            let mut config = crate::tls::create_client_config_with_cert(
                client_tls.should_verify(),
                client_cert,
                alpn_protocols,
                enable_sni,
                server_fingerprints,
            )
            .map_err(|e| match (client_tls.cert(), client_tls.key()) {
                (Some(cert), Some(key)) => tls_pair_error("client_tls", cert, key)(e),
                _ => e,
            })?;
            let name = backend_server_name(&location, client_tls.sni_hostname())?;
            if protocol == Some(HttpProtocol::Http2) {
                if !config.alpn_protocols.is_empty() && config.alpn_protocols != [b"h2".to_vec()] {
                    return Err(io::Error::other("HTTP/2 backend requires ALPN h2 only"));
                }
                Arc::make_mut(&mut config).alpn_protocols = vec![b"h2".to_vec()];
            }
            Some((config.into(), name))
        } else {
            None
        };
        let destination = match location {
            Location::Address(address) => Destination::Address(address),
            Location::Path(path) => Destination::Path(path),
            Location::Tunnel(ref reference) => Destination::Tunnel {
                name: location.to_string(),
                binding: tunnels.bind(reference)?,
            },
        };
        Ok(Self {
            destination,
            options,
            tls_connector,
        })
    }

    pub(crate) fn uses_tls(&self) -> bool {
        self.tls_connector.is_some()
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
    backend: &Backend,
) -> std::io::Result<EstablishedStream> {
    if let Some((connector, server_name)) = &backend.tls_connector {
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
    location: String,
    cause: io::Error,
}

impl BackendFailure {
    pub(crate) fn at(backend: &Backend, cause: io::Error) -> io::Error {
        io::Error::new(
            cause.kind(),
            Self {
                location: backend.to_string(),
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

/// Names the backend in the error if the connection fails.
pub(crate) async fn connect_named(
    addr: &std::net::SocketAddr,
    backend: &Backend,
) -> std::io::Result<Box<dyn AsyncStream>> {
    Ok(connect(addr, backend)
        .await
        .map_err(|error| BackendFailure::at(backend, error))?
        .io)
}

/// Returns the plain error so callers can name the backend outside their own deadline.
pub(crate) async fn connect(
    addr: &std::net::SocketAddr,
    backend: &Backend,
) -> std::io::Result<EstablishedStream> {
    match &backend.destination {
        Destination::Tunnel { binding, .. } => {
            let deadline = tokio::time::Instant::now() + binding.setup_timeout();
            tokio::time::timeout_at(deadline, async {
                let stream = binding.open(deadline).await?;
                maybe_wrap_tls(stream, backend).await
            })
            .await
            .map_err(|_| {
                std::io::Error::new(
                    std::io::ErrorKind::TimedOut,
                    "Reverse tunnel backend setup timed out",
                )
            })?
        }
        Destination::Address(NetLocation { address, port }) => {
            let target_addr = resolve_host((address.as_str(), *port)).await?;
            let tcp_stream = TcpStream::connect(target_addr).await?;
            if backend.options.tcp_nodelay {
                if let Err(e) = tcp_stream.set_nodelay(true) {
                    error!("Failed to set tcp_nodelay on target stream: {}", e);
                }
            }
            if let Some(keepalive_config) = backend.options.tcp_keepalive {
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

            maybe_wrap_tls(tcp_stream, backend).await
        }
        Destination::Path(path_buf) => {
            let unix_stream = UnixStream::connect(path_buf.as_path()).await?;
            debug!(
                "Connected to unix domain socket: {} using local addr {:?}",
                path_buf.as_path().display(),
                unix_stream.local_addr()
            );

            maybe_wrap_tls(unix_stream, backend).await
        }
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use crate::test_util::{identity, Files};
    use crate::tls::{create_server_config, load_private_key};
    use std::net::{IpAddr, Ipv6Addr};
    use tokio::time::timeout;

    pub(crate) const TEST_OPTIONS: BackendOptions = BackendOptions {
        tcp_nodelay: true,
        tcp_keepalive: None,
    };

    #[test]
    fn client_tls_file_errors_name_the_setting_and_path() {
        let files = Files::new();
        let unparsable = files.0.join("unparsable.pem");
        std::fs::write(&unparsable, "not a PEM file").unwrap();
        let first = identity("localhost");
        let cert = files.0.join("cert.pem");
        let key = files.0.join("key.pem");
        std::fs::write(&cert, first.cert.pem()).unwrap();
        std::fs::write(&key, first.signing_key.serialize_pem()).unwrap();
        let missing = "/does/not/exist.pem";
        for path in [missing, unparsable.to_str().unwrap()] {
            for (setting, tls) in [
                ("cert", serde_json::json!({"cert":path,"key":key})),
                ("key", serde_json::json!({"cert":cert,"key":path})),
            ] {
                let location = serde_json::from_value::<TcpTargetLocation>(
                    serde_json::json!({"address":"backend:443","client_tls":tls}),
                )
                .unwrap();
                let error = Backend::prepare(
                    location,
                    None,
                    TEST_OPTIONS,
                    &crate::tunnel::Registry::default(),
                )
                .err()
                .expect("accepted")
                .to_string();
                assert!(
                    error.contains(&format!("client_tls.{setting}"))
                        && error.contains(path)
                        && !error.contains(if setting == "cert" {
                            "client_tls.key"
                        } else {
                            "client_tls.cert"
                        }),
                    "{error}"
                );
            }
        }
    }

    pub(crate) struct SocketCase {
        settings: serde_json::Value,
        nodelay: bool,
        keepalive: Option<(u64, u64)>,
    }

    pub(crate) fn socket_cases() -> impl Iterator<Item = SocketCase> {
        use serde_json::json;

        [
            (json!({}), true, Some((120, 30))),
            (
                json!({"tcp_nodelay": false, "tcp_keepalive": true}),
                false,
                Some((120, 30)),
            ),
            (
                json!({"tcp_nodelay": true, "tcp_keepalive": false}),
                true,
                None,
            ),
            (
                json!({"tcp_keepalive": {"idle_secs": 77, "interval_secs": 19}}),
                true,
                Some((77, 19)),
            ),
        ]
        .into_iter()
        .map(|(settings, nodelay, keepalive)| SocketCase {
            settings,
            nodelay,
            keepalive,
        })
    }

    impl SocketCase {
        pub(crate) fn target(&self, mut config: serde_json::Value) -> TcpTargetConfig {
            config["allowlist"] = "127.0.0.1/32".into();
            config
                .as_object_mut()
                .unwrap()
                .extend(self.settings.as_object().unwrap().clone());
            serde_json::from_value(config).unwrap()
        }

        pub(crate) fn check(&self, backend: &Backend) {
            assert_eq!(backend.options.tcp_nodelay, self.nodelay);
            assert_eq!(
                backend
                    .options
                    .tcp_keepalive
                    .map(|k| (k.idle_secs, k.interval_secs)),
                self.keepalive
            );
        }
    }

    #[test]
    fn prepared_backends_use_the_target_socket_options() {
        let tunnels = crate::tunnel::Registry::default();
        for case in socket_cases() {
            let target = case.target(serde_json::json!({"location": "127.0.0.1:80"}));
            let options = BackendOptions::from(&target);
            let crate::config::TcpAction::Raw(raw) = target.action else {
                unreachable!()
            };
            let destinations =
                Backend::prepare_all(raw.locations, None, options, &tunnels).unwrap();
            case.check(destinations.next());
        }
    }

    #[test]
    fn preparation_does_not_substitute_backend_tls_identities() {
        use serde_json::json;

        let prepare = |cfg| {
            Backend::prepare(
                serde_json::from_value::<TcpTargetLocation>(cfg).unwrap(),
                None,
                TEST_OPTIONS,
                &crate::tunnel::Registry::default(),
            )
        };
        for cfg in [
            json!({"address":"127.0.0.1:443","client_tls":{"sni_hostname":"backend.0xff"}}),
            json!({"address":"backend.0xff:443","client_tls":true}),
            json!({"address":"backend.0xff:443","client_tls":{"sni_hostname":null}}),
            json!({"path":"/backend.sock","client_tls":{"sni_hostname":"backend.0xff"}}),
        ] {
            assert!(matches!(prepare(cfg), Err(e) if e.kind() == std::io::ErrorKind::InvalidInput));
        }
        let error = prepare(json!({
            "tunnel": {"server": "hub", "peer": "peer", "service": "svc"},
            "client_tls": {"sni_hostname": "backend.0xff"}
        }))
        .err()
        .expect("invalid tunnel TLS name accepted");
        assert_eq!(error.kind(), io::ErrorKind::InvalidInput);
        assert_eq!(
            error.to_string(),
            r#"Invalid backend TLS server name "backend.0xff" for "tunnel hub/peer/svc"; configure a valid sni_hostname"#
        );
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
            let mut target = Backend::prepare(
                location,
                Some(HttpProtocol::Http2),
                TEST_OPTIONS,
                &crate::tunnel::Registry::default(),
            )
            .unwrap();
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
