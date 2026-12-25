//! Defines async streams, established streams with negotiated ALPN and response tracking.

use async_trait::async_trait;
use socket2::SockRef;
use std::{
    pin::Pin,
    task::{Context, Poll},
};
use tokio::io::{AsyncRead, AsyncWrite, AsyncWriteExt};
use tokio::net::{TcpStream, UnixStream};

pub(crate) struct EstablishedStream {
    pub(crate) io: Box<dyn AsyncStream>,
    pub(crate) negotiated_alpn: Option<Vec<u8>>,
}

#[async_trait]
pub trait AsyncStream: AsyncRead + AsyncWrite + Unpin + Send {
    async fn try_shutdown(&mut self) -> std::io::Result<()>;
}

#[async_trait]
impl AsyncStream for TcpStream {
    async fn try_shutdown(&mut self) -> std::io::Result<()> {
        let _ = self.shutdown().await;

        // AsyncWrite::poll_shutdown only shuts down the write half.
        SockRef::from(&*self).shutdown(std::net::Shutdown::Both)
    }
}

#[async_trait]
impl AsyncStream for UnixStream {
    async fn try_shutdown(&mut self) -> std::io::Result<()> {
        self.shutdown().await
    }
}

#[async_trait]
impl<IO> AsyncStream for tokio_rustls::client::TlsStream<IO>
where
    IO: AsyncStream,
{
    async fn try_shutdown(&mut self) -> std::io::Result<()> {
        let _ = self.shutdown().await;
        self.get_mut().0.try_shutdown().await
    }
}

#[async_trait]
impl<IO> AsyncStream for tokio_rustls::server::TlsStream<IO>
where
    IO: AsyncStream,
{
    async fn try_shutdown(&mut self) -> std::io::Result<()> {
        let _ = self.shutdown().await;
        self.get_mut().0.try_shutdown().await
    }
}

/// Tracks response writes because an orderly close can make a partial response look complete.
pub(crate) struct ResponseStream {
    inner: Box<dyn AsyncStream>,
    pub started: bool,
}
impl ResponseStream {
    pub fn new(inner: Box<dyn AsyncStream>) -> Self {
        Self {
            inner,
            started: false,
        }
    }
}

impl AsyncRead for ResponseStream {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut tokio::io::ReadBuf<'_>,
    ) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.inner).poll_read(cx, buf)
    }
}
impl AsyncWrite for ResponseStream {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<std::io::Result<usize>> {
        let result = Pin::new(&mut self.inner).poll_write(cx, buf);
        if matches!(result, Poll::Ready(Ok(n)) if n > 0) {
            self.started = true;
        }
        result
    }
    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.inner).poll_flush(cx)
    }
    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.inner).poll_shutdown(cx)
    }
}
#[async_trait]
impl AsyncStream for ResponseStream {
    async fn try_shutdown(&mut self) -> std::io::Result<()> {
        self.inner.try_shutdown().await
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::test_util::{checked, pair};
    use tokio::io::AsyncReadExt;

    #[tokio::test]
    async fn tcp_try_shutdown_closes_both_halves() {
        checked(async {
            let (mut client, mut server, _) = pair().await;
            server.try_shutdown().await.unwrap();
            assert_eq!(server.read(&mut [0]).await.unwrap(), 0);
            assert_eq!(client.read(&mut [0]).await.unwrap(), 0);
        })
        .await;
    }
}
