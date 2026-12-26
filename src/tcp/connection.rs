//! Routes one TCP connection and relays its streams or hands it to HTTP.

use std::io;
use std::net::Ipv6Addr;
use std::sync::Arc;

use log::debug;
use tokio::io::AsyncWriteExt;
use tokio::net::TcpStream;
use tokio::time::{Duration, timeout};

use super::Target;
use super::routing::{self, AlpnMatch, RoutingTable, SelectedTarget};
use super::tls::{TlsMode, handshake};
use crate::backend::connect_named;
use crate::http::Transport;
use crate::net::copy::copy_bidirectional;
use crate::net::failure::{LOG_DETAIL_LIMIT, idle_end, log_detail, reported};
use crate::net::stream::AsyncStream;
use crate::tls::client_hello::{ParsedClientHello, parse_client_hello};
use crate::tls::reader::TlsReader;

const CLIENT_HELLO_TIMEOUT: Duration = Duration::from_secs(5);
const SHUTDOWN_TIMEOUT: Duration = Duration::from_secs(5);

/// Replays `initial_data` to `target`, copies in both directions and shuts both streams down
/// within one limit, so that a peer which stops reading cannot hold the connection. Returns the
/// first error.
async fn relay(
    mut source: Box<dyn AsyncStream>,
    mut target: Box<dyn AsyncStream>,
    initial_data: Vec<u8>,
) -> std::io::Result<()> {
    let has_initial_data = !initial_data.is_empty();
    let result = async {
        if has_initial_data {
            target.write_all(&initial_data).await?;
            debug!("Forwarded initial data ({} bytes)", initial_data.len());
        }
        // The copy can last for hours and no longer needs the bytes.
        drop(initial_data);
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
    reader: TlsReader,
) -> std::io::Result<()> {
    run_stream_action(
        Box::new(stream),
        addr,
        target_data,
        reader.into_replay(),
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
    let mut reader = TlsReader::new();

    // Try to parse ClientHello with timeout
    let parse_timeout = timeout(
        client_hello_timeout,
        parse_client_hello(&mut reader, &mut stream),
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

    let (target, alpn) = match routes.select(ip, &parsed, &ip_targets) {
        Some(SelectedTarget::Tls(target, alpn)) => (target, alpn),
        Some(SelectedTarget::Raw(target)) => {
            return run_buffered_fallback(stream, addr, target, reader).await;
        }
        None => {
            log::info!(
                "{addr} no matching TLS target for {}",
                log_detail(offered_names(&parsed))
            );
            return Err(reported(io::Error::other("No matching TLS target")));
        }
    };

    // Selection is final: execution errors must not retry through another route.
    let TlsMode::Terminate {
        alpn_tls_config,
        no_alpn_tls_config,
    } = &target.tls_mode
    else {
        return run_buffered_fallback(stream, addr, target.target_data.clone(), reader).await;
    };
    let tls_config = if alpn == AlpnMatch::Exact {
        alpn_tls_config
    } else {
        no_alpn_tls_config
    };
    let tls_stream = handshake(
        stream,
        addr,
        reader.into_replay(),
        tls_config.clone(),
        target.handshake_timeout_secs,
    )
    .await
    .map_err(|error| {
        log::info!("{addr} TLS handshake failed: {}", log_detail(&error));
        reported(error)
    })?;
    run_stream_action(
        tls_stream.io,
        addr,
        target.target_data.clone(),
        Vec::new(),
        Transport::Tls(tls_stream.negotiated_alpn.as_deref()),
    )
    .await
}

/// Lists the offered protocols only as far as the log shows them.
fn offered_names(parsed: &ParsedClientHello) -> String {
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
    names
}

pub(super) async fn run_stream_action(
    mut source_stream: Box<dyn AsyncStream>,
    addr: &std::net::SocketAddr,
    target_data: Arc<Target>,
    initial_data: Vec<u8>,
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
            crate::http::handle(source_stream, http, addr, Some(initial_data), transport).await
        }
    }
}

#[cfg(test)]
pub(crate) mod destinations_tests;
#[cfg(test)]
pub(super) mod protocol_tests;
#[cfg(test)]
pub(super) mod security_tests;
