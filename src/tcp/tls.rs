//! Configures server TLS and completes the handshake after ClientHello inspection.

use std::collections::HashSet;
use std::io;
use std::net::{Ipv6Addr, SocketAddr};
use std::num::NonZeroU64;
use std::sync::Arc;

use ip_network_table_deps_treebitmap::IpLookupTable;
use log::debug;
use tokio::net::TcpStream;

use super::Target;
use crate::config::{AlpnValue, IpMask, NoneOrSome, ServerTlsConfig, parse_fingerprints};
use crate::net::stream::EstablishedStream;
use crate::tls::create_server_config;
use crate::tls::files::{read_certs, read_identity, tls_error, tls_pair_error};

pub(super) enum TlsMode {
    Terminate {
        alpn_tls_config: Arc<rustls::ServerConfig>,
        no_alpn_tls_config: Arc<rustls::ServerConfig>,
    },
    Passthrough,
}

impl TlsMode {
    fn terminate(mut config: rustls::ServerConfig, alpn_protocols: &NoneOrSome<AlpnValue>) -> Self {
        let no_alpn_tls_config = Arc::new(config.clone());
        config.alpn_protocols = specified_protocols(alpn_protocols).collect();
        Self::Terminate {
            alpn_tls_config: Arc::new(config),
            no_alpn_tls_config,
        }
    }
}

pub(super) struct TlsTarget {
    pub(super) config_order: usize,
    pub(super) handshake_timeout_secs: Option<NonZeroU64>,
    pub(super) allow_no_alpn: bool,
    pub(super) allow_any_alpn: bool,
    pub(super) alpn_protocols: HashSet<Vec<u8>>,
    pub(super) ip_lookup_table: IpLookupTable<Ipv6Addr, ()>,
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
    ) -> io::Result<Self> {
        if let Err(e) = tls_config.validate() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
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
            // Live connections share the runtime during a reload, so a stalled file system must
            // not block it.
            let config = tls_config.clone();
            let config = tokio::task::spawn_blocking(move || server_config(&config))
                .await
                .map_err(io::Error::other)??;
            TlsMode::terminate(config, &tls_config.alpn_protocols)
        };

        let mut ip_lookup_table = IpLookupTable::new();
        for IpMask(addr, masklen) in allowlist {
            if ip_lookup_table.insert(*addr, *masklen, ()).is_some() {
                return Err(io::Error::other(format!(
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
            ip_lookup_table,
            tls_mode,
            target_data,
        })
    }
}

fn server_config(tls_config: &ServerTlsConfig) -> io::Result<rustls::ServerConfig> {
    let cert = tls_config.cert.as_ref().unwrap();
    let key = tls_config.key.as_ref().unwrap();
    let identity = read_identity("server_tls", cert, key)?;
    let mut client_cas = rustls::RootCertStore::empty();
    for (index, path) in tls_config.client_ca_certs.iter().enumerate() {
        let setting = format!("server_tls.client_ca_certs[{index}]");
        for ca in read_certs(&setting, path)? {
            client_cas
                .add(ca)
                .map_err(io::Error::other)
                .map_err(tls_error(&setting, path))?;
        }
    }
    let client_fingerprints = parse_fingerprints(
        "server_tls.client_fingerprints",
        &tls_config.client_fingerprints,
    )?;
    create_server_config(identity, client_fingerprints, client_cas).map_err(tls_pair_error(
        "server_tls",
        cert,
        key,
    ))
}

/// Returns whether clients without ALPN and with any protocol are accepted, and the protocols
/// accepted by name. Without a configured list every client is accepted.
pub(super) fn parse_alpn_config(
    alpn_protocols: &NoneOrSome<AlpnValue>,
) -> (bool, bool, HashSet<Vec<u8>>) {
    let accepts = |value| alpn_protocols.is_empty() || alpn_protocols.contains(&value);
    (
        accepts(AlpnValue::None),
        accepts(AlpnValue::Any),
        specified_protocols(alpn_protocols).collect(),
    )
}

fn specified_protocols(alpn_protocols: &NoneOrSome<AlpnValue>) -> impl Iterator<Item = Vec<u8>> {
    alpn_protocols.iter().filter_map(|protocol| match protocol {
        AlpnValue::Specified(name) => Some(name.as_bytes().to_vec()),
        AlpnValue::Any | AlpnValue::None => None,
    })
}

fn feed_server_connection(
    server_conn: &mut rustls::ServerConnection,
    mut data: &[u8],
) -> io::Result<()> {
    while !data.is_empty() {
        let n = server_conn.read_tls(&mut data).map_err(|e| {
            io::Error::new(
                io::ErrorKind::InvalidData,
                format!("Failed to feed server connection: {e}"),
            )
        })?;
        if n == 0 {
            return Err(io::Error::new(
                io::ErrorKind::UnexpectedEof,
                "TLS replay made no progress",
            ));
        }
        server_conn
            .process_new_packets()
            .map_err(io::Error::other)?;
    }
    Ok(())
}

/// Completes the handshake of a connection whose ClientHello has selected `tls_config`.
pub(super) async fn handshake(
    stream: TcpStream,
    addr: &SocketAddr,
    client_hello: Vec<u8>,
    tls_config: Arc<rustls::ServerConfig>,
    timeout_secs: Option<NonZeroU64>,
) -> io::Result<EstablishedStream> {
    debug!("Terminate TLS for {}", addr);

    let mut fed = Ok(());
    let accept = tokio_rustls::TlsAcceptor::from(tls_config).accept_with(stream, |server_conn| {
        server_conn.set_buffer_limit(Some(32768));
        fed = feed_server_connection(server_conn, &client_hello);
    });
    // `accept_with` feeds synchronously; release the bytes before awaiting.
    drop(client_hello);
    fed.map_err(|e| {
        io::Error::other(format!(
            "Failed to feed ClientHello to server connection: {e}"
        ))
    })?;
    let tls_stream = crate::net::with_timeout(timeout_secs, "TLS handshake", accept).await?;
    let negotiated_alpn = tls_stream.get_ref().1.alpn_protocol().map(<[u8]>::to_vec);

    debug!("Completed TLS handshake for {}", addr);

    Ok(EstablishedStream {
        io: Box::new(tls_stream),
        negotiated_alpn,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::tcp::connection::security_tests;
    use crate::test_util::{Files, write_test_pems};

    #[tokio::test]
    async fn prepared_tls_target_has_configured_handshake_timeout() {
        let files = Files::new();
        let (_, cert, key) = write_test_pems(&files);
        let address: SocketAddr = "127.0.0.1:0".parse().unwrap();
        for (setting, expected) in [
            (None, NonZeroU64::new(10)),
            (Some(serde_json::json!(7)), NonZeroU64::new(7)),
            (Some(serde_json::json!(null)), None),
        ] {
            let mut tls = serde_json::json!({"cert": cert, "key": key});
            if let Some(setting) = setting {
                tls["handshake_timeout_secs"] = setting;
            }
            let config: ServerTlsConfig = serde_json::from_value(tls).unwrap();
            let target = TlsTarget::prepare(
                &config,
                address,
                0,
                &[],
                security_tests::raw_target(address),
            )
            .await
            .unwrap();
            assert_eq!(target.handshake_timeout_secs, expected);
        }
    }
}
