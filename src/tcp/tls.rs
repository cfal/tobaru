//! Configures server TLS and completes the handshake after ClientHello inspection.

use std::collections::HashSet;
use std::net::{Ipv6Addr, SocketAddr};
use std::sync::Arc;

use ip_network_table_deps_treebitmap::IpLookupTable;
use log::debug;
use tokio::net::TcpStream;

use super::Target;
use crate::config::{parse_fingerprints, AlpnValue, IpMask, ServerTlsConfig};
use crate::net::stream::EstablishedStream;
use crate::tls::files::{tls_error, tls_pair_error};
use crate::tls::{create_server_config, load_certs, load_private_key};

pub(super) enum TlsMode {
    Terminate {
        alpn_tls_config: Arc<rustls::ServerConfig>,
        no_alpn_tls_config: Arc<rustls::ServerConfig>,
    },
    Passthrough,
}

pub(super) struct TlsTarget {
    pub(super) config_order: usize,
    pub(super) handshake_timeout_secs: Option<std::num::NonZeroU64>,
    pub(super) allow_no_alpn: bool,
    pub(super) allow_any_alpn: bool,
    pub(super) alpn_protocols: HashSet<Vec<u8>>,
    pub(super) ip_lookup_table: IpLookupTable<Ipv6Addr, bool>,
    pub(super) tls_mode: TlsMode,
    pub(super) target_data: Arc<Target>,
}

impl TlsTarget {
    pub(super) async fn prepare(
        tls_config: &ServerTlsConfig,
        server_address: SocketAddr,
        config_order: usize,
        allowlist: &[IpMask],
        target_data: Arc<Target>,
    ) -> std::io::Result<Self> {
        if let Err(e) = tls_config.validate() {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                format!("Invalid server_tls config: {}", e),
            ));
        }

        let (allow_no_alpn, allow_any_alpn, alpn_protocols) =
            parse_alpn_config(&tls_config.alpn_protocols);

        let tls_mode = if tls_config.is_passthrough() {
            TlsMode::Passthrough
        } else {
            if tls_config.handshake_timeout().is_none() {
                log::warn!(
                    "TLS target on {} has no handshake_timeout_secs",
                    server_address
                );
            }

            terminate_mode(tls_config).await?
        };

        let mut config_lookup_table = IpLookupTable::new();
        for IpMask(addr, masklen) in allowlist {
            if config_lookup_table.insert(*addr, *masklen, true).is_some() {
                return Err(std::io::Error::other(format!(
                    "Address {}/{} is duplicated in the TLS config.",
                    addr, masklen
                )));
            }
        }

        Ok(Self {
            config_order,
            handshake_timeout_secs: tls_config.handshake_timeout(),
            allow_no_alpn,
            allow_any_alpn,
            alpn_protocols,
            ip_lookup_table: config_lookup_table,
            tls_mode,
            target_data,
        })
    }
}

async fn terminate_mode(tls_config: &ServerTlsConfig) -> std::io::Result<TlsMode> {
    let cert = tls_config.cert.as_ref().unwrap();
    let key = tls_config.key.as_ref().unwrap();

    let cert_bytes = tokio::fs::read(cert)
        .await
        .map_err(tls_error("server_tls.cert", cert))?;
    let certs = load_certs(&cert_bytes).map_err(tls_error("server_tls.cert", cert))?;
    let key_bytes = tokio::fs::read(key)
        .await
        .map_err(tls_error("server_tls.key", key))?;
    let private_key = load_private_key(&key_bytes).map_err(tls_error("server_tls.key", key))?;
    let mut ca_cert_bytes_vec = vec![];
    for (index, path) in tls_config.client_ca_certs.iter().enumerate() {
        let setting = format!("server_tls.client_ca_certs[{index}]");
        let bytes = tokio::fs::read(path)
            .await
            .map_err(tls_error(&setting, path))?;
        for ca in load_certs(&bytes).map_err(tls_error(&setting, path))? {
            rustls::RootCertStore::empty()
                .add(ca)
                .map_err(std::io::Error::other)
                .map_err(tls_error(&setting, path))?;
        }
        ca_cert_bytes_vec.push(bytes);
    }

    let (alpn_tls_config, no_alpn_tls_config) = build_rustls_configs(
        certs,
        &private_key,
        &tls_config.alpn_protocols,
        &tls_config.client_fingerprints,
        &ca_cert_bytes_vec,
    )
    .or_else(|error| {
        parse_fingerprints(
            "server_tls.client_fingerprints",
            &tls_config.client_fingerprints.clone().into_vec(),
        )?;
        Err(tls_pair_error("server_tls", cert, key)(error))
    })?;

    Ok(TlsMode::Terminate {
        alpn_tls_config,
        no_alpn_tls_config,
    })
}

/// Parse ALPN configuration into flags and exact protocol identifiers.
pub(super) fn parse_alpn_config(
    alpn_protocols: &crate::config::NoneOrSome<AlpnValue>,
) -> (bool, bool, HashSet<Vec<u8>>) {
    let mut allow_no_alpn = false;
    let mut allow_any_alpn = false;
    let mut protocols = HashSet::new();

    let alpn_list = if alpn_protocols.is_empty() {
        vec![AlpnValue::Any, AlpnValue::None]
    } else {
        alpn_protocols.clone().into_vec()
    };

    for alpn_protocol in alpn_list {
        match alpn_protocol {
            AlpnValue::None => allow_no_alpn = true,
            AlpnValue::Any => allow_any_alpn = true,
            AlpnValue::Specified(s) => {
                protocols.insert(s.into_bytes());
            }
        }
    }

    (allow_no_alpn, allow_any_alpn, protocols)
}

/// Build rustls configs for terminate mode
pub(super) fn build_rustls_configs(
    certs: Vec<rustls::pki_types::CertificateDer<'static>>,
    private_key: &rustls::pki_types::PrivateKeyDer<'static>,
    alpn_protocols: &crate::config::NoneOrSome<AlpnValue>,
    client_fingerprints: &crate::config::NoneOrSome<String>,
    client_ca_certs: &[Vec<u8>],
) -> std::io::Result<(Arc<rustls::ServerConfig>, Arc<rustls::ServerConfig>)> {
    let mut alpn_protocol_bytes = vec![];
    for proto in alpn_protocols.iter() {
        if let AlpnValue::Specified(s) = proto {
            alpn_protocol_bytes.push(s.as_bytes().to_vec());
        }
    }

    let client_fingerprint_vec: Vec<String> = client_fingerprints.clone().into_vec();

    if alpn_protocol_bytes.is_empty() {
        let tls_config = Arc::new(create_server_config(
            certs,
            private_key,
            alpn_protocol_bytes,
            &client_fingerprint_vec,
            client_ca_certs,
        )?);
        Ok((tls_config.clone(), tls_config))
    } else {
        let alpn_tls_config = create_server_config(
            certs,
            private_key,
            alpn_protocol_bytes.clone(),
            &client_fingerprint_vec,
            client_ca_certs,
        )?;
        let mut no_alpn_tls_config = alpn_tls_config.clone();
        no_alpn_tls_config.alpn_protocols = vec![];
        Ok((Arc::new(alpn_tls_config), Arc::new(no_alpn_tls_config)))
    }
}

/// Feed data into rustls ServerConnection
fn feed_server_connection(
    server_conn: &mut rustls::ServerConnection,
    data: &[u8],
) -> std::io::Result<()> {
    use std::io::Cursor;

    let mut cursor = Cursor::new(data);
    let mut i = 0;
    while i < data.len() {
        let n = server_conn.read_tls(&mut cursor).map_err(|e| {
            std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                format!("Failed to feed server connection: {e}"),
            )
        })?;
        if n == 0 {
            return Err(std::io::Error::new(
                std::io::ErrorKind::UnexpectedEof,
                "TLS replay made no progress",
            ));
        }
        i += n;
        server_conn
            .process_new_packets()
            .map_err(std::io::Error::other)?;
    }
    Ok(())
}

/// Handle terminate mode with parsed ClientHello - use TlsAcceptor directly
pub(super) async fn handle_terminate_with_parsed(
    stream: TcpStream,
    addr: &std::net::SocketAddr,
    client_hello_frame: Vec<u8>,
    target_data: Arc<TlsTarget>,
    tls_config: Arc<rustls::ServerConfig>,
) -> std::io::Result<(EstablishedStream, Arc<Target>)> {
    use tokio_rustls::TlsAcceptor;

    debug!("Terminate TLS for {}", addr);

    // Use TlsAcceptor directly - no need for LazyConfigAcceptor since we've already
    // parsed the ClientHello and selected the correct config
    let tls_acceptor = TlsAcceptor::from(tls_config);

    let accept_future = {
        let mut accept_error: Option<std::io::Error> = None;

        let accept_future = tls_acceptor.accept_with(stream, |server_conn| {
            server_conn.set_buffer_limit(Some(32768));

            // Feed the ClientHello we already parsed for routing
            if let Err(e) = feed_server_connection(server_conn, &client_hello_frame) {
                let _ = accept_error.insert(std::io::Error::other(format!(
                    "Failed to feed ClientHello to server connection: {e}"
                )));
                return;
            }

            // Process the fed data
            if let Err(e) = server_conn.process_new_packets() {
                let _ = accept_error.insert(std::io::Error::other(format!(
                    "Failed to process new packets: {e}"
                )));
            }
        });

        // `accept_with` feeds synchronously; release the bytes before awaiting.
        drop(client_hello_frame);

        if let Some(e) = accept_error {
            return Err(e);
        }

        accept_future
    };

    let tls_stream = crate::net::with_timeout(
        target_data.handshake_timeout_secs,
        "TLS handshake",
        accept_future,
    )
    .await?;
    let negotiated_alpn = tls_stream.get_ref().1.alpn_protocol().map(<[u8]>::to_vec);

    debug!("Completed TLS handshake for {}", addr);

    Ok((
        EstablishedStream {
            io: Box::new(tls_stream),
            negotiated_alpn,
        },
        target_data.target_data.clone(),
    ))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::{TcpKeepaliveOption, TcpTargetConfig};
    use crate::net::counter::Counters;
    use crate::tcp::connection::security_tests;
    use crate::tcp::{prepare_tcp_server, ListenerSettings};
    use crate::test_util::{identity, pair, Files};

    #[tokio::test]
    async fn tls_file_errors_name_the_setting_and_path() {
        let files = Files::new();
        let unparsable = files.0.join("unparsable.pem");
        std::fs::write(&unparsable, "not a PEM file").unwrap();
        let first = identity("localhost");
        let cert = files.0.join("cert.pem");
        let key = files.0.join("key.pem");
        std::fs::write(&cert, first.cert.pem()).unwrap();
        std::fs::write(&key, first.signing_key.serialize_pem()).unwrap();
        let address: SocketAddr = "127.0.0.1:0".parse().unwrap();
        let mut counters = Counters::default();
        let admission = counters.get(address);
        let prepare = |targets: Vec<TcpTargetConfig>| {
            let admission = admission.clone();
            async move {
                prepare_tcp_server(
                    ListenerSettings {
                        address,
                        use_iptables: false,
                        tcp_nodelay: true,
                        tcp_keepalive: TcpKeepaliveOption::default(),
                        max_connections: None,
                    },
                    targets,
                    admission,
                    &crate::tunnel::Registry::default(),
                )
                .await
            }
        };
        let target = |server_tls: serde_json::Value| {
            serde_json::from_value::<TcpTargetConfig>(serde_json::json!({
                "allowlist": "all", "server_tls": server_tls, "location": "127.0.0.1:9"
            }))
            .unwrap()
        };
        let missing = "/does/not/exist.pem";
        for path in [missing, unparsable.to_str().unwrap()] {
            for (setting, tls) in [
                ("cert", serde_json::json!({"cert":path,"key":key})),
                ("key", serde_json::json!({"cert":cert,"key":path})),
                (
                    "client_ca_certs[0]",
                    serde_json::json!({"cert":cert,"key":key,"client_ca_certs":[path]}),
                ),
            ] {
                let error = prepare(vec![target(tls)])
                    .await
                    .err()
                    .expect("accepted")
                    .to_string();
                assert!(
                    error.contains(&format!("server_tls.{setting}")) && error.contains(path),
                    "{error}"
                );
            }
        }
    }

    #[tokio::test(start_paused = true)]
    async fn termination_times_out_when_the_peer_stops_after_client_hello() {
        let identity = identity("localhost");
        let tls_config = Arc::new(
            create_server_config(
                load_certs(identity.cert.pem().as_bytes()).unwrap(),
                &load_private_key(identity.signing_key.serialize_pem().as_bytes()).unwrap(),
                vec![],
                &[],
                &[],
            )
            .unwrap(),
        );
        let client_config =
            crate::tls::create_client_config_with_cert(false, None, vec![], true, vec![]).unwrap();
        let mut client_tls = rustls::ClientConnection::new(
            client_config,
            rustls::pki_types::ServerName::try_from("localhost").unwrap(),
        )
        .unwrap();
        let mut hello = Vec::new();
        client_tls.write_tls(&mut hello).unwrap();
        let mut fragmented = Vec::new();
        for payload in hello[5..].chunks(7) {
            fragmented.extend([0x16, 3, 3]);
            fragmented.extend((payload.len() as u16).to_be_bytes());
            fragmented.extend(payload);
        }
        let (_client, server, peer) = pair().await;
        let target = Arc::new(TlsTarget {
            config_order: 0,
            handshake_timeout_secs: std::num::NonZeroU64::new(1),
            allow_no_alpn: true,
            allow_any_alpn: true,
            alpn_protocols: HashSet::new(),
            ip_lookup_table: IpLookupTable::new(),
            tls_mode: TlsMode::Terminate {
                alpn_tls_config: tls_config.clone(),
                no_alpn_tls_config: tls_config.clone(),
            },
            target_data: security_tests::raw_target("127.0.0.1:9".parse().unwrap()),
        });
        let error = handle_terminate_with_parsed(server, &peer, fragmented, target, tls_config)
            .await
            .err()
            .unwrap();
        assert_eq!(error.kind(), std::io::ErrorKind::TimedOut);
        assert_eq!(error.to_string(), "TLS handshake timed out");
    }
}
