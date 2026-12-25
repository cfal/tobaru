use std::collections::VecDeque;
use std::future::Future;
use std::io;
use std::net::SocketAddr;
use std::path::PathBuf;
use std::pin::Pin;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;
use std::task::{Context, Poll};
use std::time::Duration;

use rcgen::{CertifiedKey, KeyPair};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::net::{TcpListener, TcpSocket, TcpStream};
use tokio::task::JoinHandle;

pub(crate) fn identity(name: &str) -> CertifiedKey<KeyPair> {
    rcgen::generate_simple_self_signed(vec![name.to_owned()]).unwrap()
}

pub(crate) struct Files(pub(crate) PathBuf);

impl Files {
    pub(crate) fn new() -> Self {
        static NEXT_ID: AtomicUsize = AtomicUsize::new(0);
        let parent = PathBuf::from(std::env::var_os("HOME").unwrap()).join("tmp");
        std::fs::create_dir_all(&parent).unwrap();
        loop {
            let id = NEXT_ID.fetch_add(1, Ordering::Relaxed);
            let root = parent.join(format!("tobaru-test-{}-{id}", std::process::id()));
            match std::fs::create_dir(&root) {
                Ok(()) => return Self(std::fs::canonicalize(root).unwrap()),
                Err(error) if error.kind() == io::ErrorKind::AlreadyExists => continue,
                Err(error) => panic!("Cannot create test directory: {error}"),
            }
        }
    }
}

impl Drop for Files {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

pub(crate) fn write_test_pems(files: &Files) -> (PathBuf, PathBuf, PathBuf) {
    let unparsable = files.0.join("unparsable.pem");
    std::fs::write(&unparsable, "not a PEM file").unwrap();
    let first = identity("localhost");
    let cert = files.0.join("cert.pem");
    let key = files.0.join("key.pem");
    std::fs::write(&cert, first.cert.pem()).unwrap();
    std::fs::write(&key, first.signing_key.serialize_pem()).unwrap();
    (unparsable, cert, key)
}

pub(crate) struct Task<T>(pub(crate) JoinHandle<T>);

impl<T> Drop for Task<T> {
    fn drop(&mut self) {
        self.0.abort();
    }
}

pub(crate) async fn checked(test: impl Future<Output = ()>) {
    tokio::time::timeout(Duration::from_secs(10), test)
        .await
        .expect("test timed out");
}

pub(crate) async fn listener() -> (TcpListener, SocketAddr) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    (listener, address)
}

/// Reserves a port that refuses connections. Another test could take the port once the socket is dropped.
pub(crate) fn closed_port() -> (TcpSocket, SocketAddr) {
    let socket = TcpSocket::new_v4().unwrap();
    socket.bind("127.0.0.1:0".parse().unwrap()).unwrap();
    let address = socket.local_addr().unwrap();
    (socket, address)
}

pub(crate) async fn pair() -> (TcpStream, TcpStream, SocketAddr) {
    let (listener, address) = listener().await;
    let (client, accepted) = tokio::join!(TcpStream::connect(address), listener.accept());
    let (server, peer) = accepted.unwrap();
    (client.unwrap(), server, peer)
}

pub(crate) enum ReadStep {
    Data(Vec<u8>),
    Pending,
    Error(io::ErrorKind),
    Eof,
}

pub(crate) struct ScriptedIo {
    reads: VecDeque<ReadStep>,
    offset: usize,
    pub written: Vec<u8>,
    write_limit: usize,
    write_pending: bool,
    fail_after: Option<usize>,
    /// Calls to `try_shutdown` that returned.
    pub shutdowns: Arc<AtomicUsize>,
    shutdown_ends: bool,
}

impl ScriptedIo {
    pub(crate) fn new(reads: impl IntoIterator<Item = ReadStep>) -> Self {
        Self {
            reads: reads.into_iter().collect(),
            offset: 0,
            written: Vec::new(),
            write_limit: usize::MAX,
            write_pending: false,
            fail_after: None,
            shutdowns: Arc::new(AtomicUsize::new(0)),
            shutdown_ends: true,
        }
    }

    pub(crate) fn split(bytes: &[u8], at: usize) -> Self {
        Self::new([
            ReadStep::Data(bytes[..at].to_vec()),
            ReadStep::Pending,
            ReadStep::Data(bytes[at..].to_vec()),
        ])
    }

    pub(crate) fn short_writes(mut self, limit: usize) -> Self {
        assert!(limit > 0);
        self.write_limit = limit;
        self
    }

    pub(crate) fn fail_writes_after(mut self, length: usize) -> Self {
        self.fail_after = Some(length);
        self
    }

    /// Leaves `try_shutdown` unfinished, as it is for a peer that stops reading.
    pub(crate) fn hanging_shutdown(mut self) -> Self {
        self.shutdown_ends = false;
        self
    }
}

impl AsyncRead for ScriptedIo {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buffer: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        if buffer.remaining() == 0 {
            return Poll::Ready(Ok(()));
        }
        loop {
            match self.reads.front() {
                Some(ReadStep::Data(bytes)) => {
                    let length = buffer.remaining().min(bytes.len() - self.offset);
                    buffer.put_slice(&bytes[self.offset..self.offset + length]);
                    let exhausted = self.offset + length == bytes.len();
                    self.offset += length;
                    if exhausted {
                        self.reads.pop_front();
                        self.offset = 0;
                    }
                    if length > 0 {
                        return Poll::Ready(Ok(()));
                    }
                }
                Some(ReadStep::Pending) => {
                    self.reads.pop_front();
                    cx.waker().wake_by_ref();
                    return Poll::Pending;
                }
                Some(ReadStep::Error(kind)) => {
                    let error = io::Error::new(*kind, "scripted read failure");
                    self.reads.pop_front();
                    return Poll::Ready(Err(error));
                }
                Some(ReadStep::Eof) | None => return Poll::Ready(Ok(())),
            }
        }
    }
}

impl AsyncWrite for ScriptedIo {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        bytes: &[u8],
    ) -> Poll<io::Result<usize>> {
        if bytes.is_empty() {
            return Poll::Ready(Ok(0));
        }
        if !self.write_pending {
            self.write_pending = true;
            cx.waker().wake_by_ref();
            return Poll::Pending;
        }
        self.write_pending = false;
        let remaining = self.fail_after.unwrap_or(usize::MAX) - self.written.len();
        if remaining == 0 {
            return Poll::Ready(Err(io::Error::new(
                io::ErrorKind::BrokenPipe,
                "scripted write failure",
            )));
        }
        let length = bytes.len().min(self.write_limit).min(remaining);
        self.written.extend_from_slice(&bytes[..length]);
        Poll::Ready(Ok(length))
    }

    fn poll_flush(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }

    fn poll_shutdown(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }
}

#[async_trait::async_trait]
impl crate::net::stream::AsyncStream for ScriptedIo {
    async fn try_shutdown(&mut self) -> io::Result<()> {
        if !self.shutdown_ends {
            std::future::pending::<()>().await;
        }
        self.shutdowns.fetch_add(1, Ordering::Relaxed);
        Ok(())
    }
}
