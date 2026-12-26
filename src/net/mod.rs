//! Shares socket, stream, copy, timing and connection failure handling across protocols.

pub(crate) mod copy;
pub(crate) mod counter;
pub(crate) mod destinations;
pub(crate) mod failure;
pub(crate) mod socket;
pub(crate) mod stream;

use std::future::Future;
use std::net::SocketAddr;
use std::pin::Pin;
use std::task::Poll;

use tokio::io::{AsyncRead, ReadBuf};
use tokio::net::{ToSocketAddrs, lookup_host};

pub async fn with_timeout<T>(
    seconds: Option<std::num::NonZeroU64>,
    operation: &str,
    future: impl std::future::Future<Output = std::io::Result<T>>,
) -> std::io::Result<T> {
    match seconds {
        Some(seconds) => {
            let deadline = tokio::time::Instant::now()
                .checked_add(std::time::Duration::from_secs(seconds.get()))
                .ok_or_else(|| {
                    std::io::Error::new(std::io::ErrorKind::InvalidInput, "Timeout is too large")
                })?;
            tokio::time::timeout_at(deadline, future)
                .await
                .map_err(|_| {
                    std::io::Error::new(
                        std::io::ErrorKind::TimedOut,
                        format!("{operation} timed out"),
                    )
                })?
        }
        None => future.await,
    }
}

pub async fn resolve_host<T>(host: T) -> std::io::Result<std::net::SocketAddr>
where
    T: ToSocketAddrs,
{
    lookup_host(host)
        .await?
        .next()
        .ok_or_else(|| std::io::Error::other("Unable to resolve host"))
}

/// Accepts until an attempt succeeds, pausing one second after each failure and logging an
/// outage once under `target` and `name`, as `RUST_LOG` filters listeners by that target.
pub async fn accept_retry<T, F: Future<Output = std::io::Result<T>>>(
    mut accept: impl FnMut() -> F,
    address: SocketAddr,
    (target, name): (&'static str, &'static str),
) -> T {
    let mut failed = false;
    loop {
        match accept().await {
            Ok(accepted) => {
                if failed {
                    log::info!(target: target, "{name} accept recovered on {address}");
                }
                return accepted;
            }
            Err(error) => {
                if !failed {
                    log::warn!(
                        target: target,
                        "{name} accept failed on {address}: {error}; retrying"
                    );
                    failed = true;
                }
                // Resource exhaustion and aborted connections must not kill other listeners.
                tokio::time::sleep(std::time::Duration::from_secs(1)).await;
            }
        }
    }
}

/// Returns whether a backend connection can be reused. With no outstanding request, ready
/// bytes, EOF and errors all forbid reuse.
pub async fn transport_is_idle<R: AsyncRead + Unpin>(stream: &mut R) -> bool {
    std::future::poll_fn(|cx| {
        let mut byte = [0];
        let mut buffer = ReadBuf::new(&mut byte);
        Poll::Ready(
            Pin::new(&mut *stream)
                .poll_read(cx, &mut buffer)
                .is_pending(),
        )
    })
    .await
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::time::Instant;

    #[tokio::test(start_paused = true)]
    async fn accept_errors_retry_with_backoff_until_recovery() {
        let start = Instant::now();
        let mut attempts = 0;
        let accepted = accept_retry(
            || {
                attempts += 1;
                std::future::ready(match attempts {
                    1 => Err(std::io::Error::from_raw_os_error(24)),
                    2 => Err(std::io::Error::from(std::io::ErrorKind::ConnectionAborted)),
                    _ => Ok(42),
                })
            },
            "0.0.0.0:7443".parse().unwrap(),
            ("tobaru::tunnel::server", "Tunnel"),
        )
        .await;
        assert_eq!(accepted, 42);
        assert_eq!(attempts, 3);
        assert_eq!(start.elapsed(), std::time::Duration::from_secs(2));
    }
}
