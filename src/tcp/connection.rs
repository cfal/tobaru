//! Routes one TCP connection and relays its streams or hands it to HTTP.

use std::io;
use std::net::Ipv6Addr;
use std::sync::Arc;

use log::debug;
use tokio::net::TcpStream;
use tokio::time::{Duration, timeout};

use super::Target;
use super::routing::{self, AlpnMatch, RoutingTable, SelectedTarget};
use super::tls::{TlsMode, handle_terminate_with_parsed};
use crate::backend::connect_named;
use crate::http::Transport;
use crate::net::copy::copy_bidirectional;
use crate::net::failure::{LOG_DETAIL_LIMIT, idle_end, log_detail, reported};
use crate::net::stream::AsyncStream;

const CLIENT_HELLO_TIMEOUT: Duration = Duration::from_secs(5);
const SHUTDOWN_TIMEOUT: Duration = Duration::from_secs(5);

/// Takes ownership so the bytes are freed on return before bidirectional copy starts.
async fn write_replay(
    target_stream: &mut (impl tokio::io::AsyncWrite + Unpin),
    data: Vec<u8>,
) -> std::io::Result<usize> {
    tokio::io::AsyncWriteExt::write_all(target_stream, &data).await?;
    Ok(data.len())
}

/// Replays `initial_data` to `target`, copies in both directions and shuts both streams down
/// within one limit, so that a peer which stops reading cannot hold the connection. Returns the
/// first error.
async fn relay(
    mut source: Box<dyn AsyncStream>,
    mut target: Box<dyn AsyncStream>,
    initial_data: Option<Vec<u8>>,
) -> std::io::Result<()> {
    let has_initial_data = initial_data.is_some();
    let result = async {
        if let Some(data) = initial_data {
            let len = write_replay(&mut target, data).await?;
            debug!("Forwarded initial data ({len} bytes)");
        }
        copy_bidirectional(&mut source, &mut target, false, has_initial_data).await
    }
    .await;
    let _ = timeout(SHUTDOWN_TIMEOUT, async {
        tokio::join!(source.try_shutdown(), target.try_shutdown())
    })
    .await;
    result
}

/// Replay all wire bytes read ahead during protocol detection, including TLS.
async fn run_buffered_fallback(
    stream: TcpStream,
    addr: &std::net::SocketAddr,
    target_data: Arc<Target>,
    reader: crate::tls::reader::TlsReader,
) -> std::io::Result<()> {
    let buf = reader.into_replay();
    let initial_data = if buf.is_empty() { None } else { Some(buf) };
    run_stream_action(
        Box::new(stream),
        addr,
        target_data,
        initial_data,
        Transport::Plain,
    )
    .await
}

pub(super) async fn process_tls_stream(
    stream: TcpStream,
    addr: &std::net::SocketAddr,
    ip: Ipv6Addr,
    ip_targets: routing::IpTargets,
    routes: &RoutingTable,
) -> std::io::Result<()> {
    process_tls_stream_with_timeout(stream, addr, ip, ip_targets, routes, CLIENT_HELLO_TIMEOUT)
        .await
}

async fn process_tls_stream_with_timeout(
    mut stream: TcpStream,
    addr: &std::net::SocketAddr,
    ip: Ipv6Addr,
    ip_targets: routing::IpTargets,
    routes: &RoutingTable,
    client_hello_timeout: Duration,
) -> std::io::Result<()> {
    let mut reader = crate::tls::reader::TlsReader::new();

    // Try to parse ClientHello with timeout
    let parse_timeout = timeout(
        client_hello_timeout,
        crate::tls::client_hello::parse_client_hello(&mut reader, &mut stream),
    );

    let parsed = match parse_timeout.await {
        Ok(Ok(parsed)) => parsed,
        Ok(Err(e)) => {
            if let Some(target) = ip_targets.fallback(reader.starts_with_tls()) {
                debug!(
                    "Failed to parse TLS ClientHello from {}: {}, using fallback target",
                    addr, e
                );
                return run_buffered_fallback(stream, addr, target, reader).await;
            }
            if idle_end(&e) && reader.is_empty() {
                return Ok(());
            }
            log::info!("{addr} TLS ClientHello failed: {}", log_detail(&e));
            return Err(reported(e));
        }
        Err(elapsed) => {
            if let Some(target) = ip_targets.fallback(reader.starts_with_tls()) {
                if reader.starts_with_tls() {
                    log::info!("{addr} TLS ClientHello timed out, using fallback target");
                } else {
                    debug!("{addr} idle connection, using fallback target");
                }
                return run_buffered_fallback(stream, addr, target, reader).await;
            }
            let error = io::Error::new(
                io::ErrorKind::TimedOut,
                format!("TLS ClientHello parse timed out: {elapsed}"),
            );
            if reader.is_empty() {
                debug!("{addr} idle TLS connection timed out");
                return Err(reported(error));
            }
            return Err(error);
        }
    };

    debug!(
        "Parsed ClientHello from {} - SNI: {:?}, ALPN: {:?}",
        addr, parsed.server_name, parsed.alpn_protocols
    );

    let selected = routes.select(ip, &parsed, &ip_targets);
    if let Some(SelectedTarget::Raw(target)) = selected {
        return run_buffered_fallback(stream, addr, target, reader).await;
    }

    // Selection is final: execution errors must not retry through another route.
    if let Some(SelectedTarget::Tls(target, alpn)) = selected {
        let tls_config = match &target.tls_mode {
            TlsMode::Passthrough => {
                return run_buffered_fallback(stream, addr, target.target_data.clone(), reader)
                    .await;
            }
            TlsMode::Terminate {
                alpn_tls_config,
                no_alpn_tls_config,
            } => match alpn {
                AlpnMatch::Exact => alpn_tls_config.clone(),
                AlpnMatch::Any | AlpnMatch::Absent => no_alpn_tls_config.clone(),
            },
        };
        let buf = reader.into_replay();
        let (tls_stream, target_data) =
            handle_terminate_with_parsed(stream, addr, buf, target, tls_config)
                .await
                .map_err(|error| {
                    log::info!("{addr} TLS handshake failed: {}", log_detail(&error));
                    reported(error)
                })?;
        return run_stream_action(
            tls_stream.io,
            addr,
            target_data,
            None,
            Transport::Tls(tls_stream.negotiated_alpn.as_deref()),
        )
        .await;
    }

    // No matching target found
    let mut names = format!(
        "SNI: {}, ALPN: ",
        parsed.server_name.as_deref().unwrap_or("-")
    );
    if parsed.alpn_protocols.is_empty() {
        names.push('-');
    }
    for (index, protocol) in parsed.alpn_protocols.iter().enumerate() {
        if names.chars().count() >= LOG_DETAIL_LIMIT {
            break;
        }
        if index != 0 {
            names.push_str(", ");
        }
        names.push_str(&String::from_utf8_lossy(protocol));
    }
    log::info!("{addr} no matching TLS target for {}", log_detail(names));
    Err(reported(io::Error::other("No matching TLS target")))
}

pub(super) async fn run_stream_action(
    mut source_stream: Box<dyn AsyncStream>,
    addr: &std::net::SocketAddr,
    target_data: Arc<Target>,
    initial_data: Option<Vec<u8>>,
    transport: Transport<'_>,
) -> std::io::Result<()> {
    match target_data.as_ref() {
        Target::Raw { destinations } => {
            let backend = destinations.next();
            let target_stream = match connect_named(addr, backend).await {
                Ok(s) => s,
                Err(e) => {
                    let _ = source_stream.try_shutdown().await;
                    return Err(e);
                }
            };

            debug!("Copying: {} to {}", addr, backend,);

            relay(source_stream, target_stream, initial_data).await
        }
        Target::Http(http) => {
            crate::http::handle(source_stream, http, addr, initial_data, transport).await
        }
    }
}

#[cfg(test)]
pub(crate) mod destinations_tests;
#[cfg(test)]
pub(super) mod protocol_tests;
#[cfg(test)]
pub(super) mod security_tests;
