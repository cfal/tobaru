use std::collections::{BTreeSet, HashSet};
use std::future::Future;
use std::sync::Arc;

use tokio::net::{TcpListener, TcpStream};
use tokio::sync::mpsc;
use tokio::time::{Duration, Instant, timeout_at};

use super::broker::{Endpoint, Peer, Session};
use super::protocol::{ALPN, Id, Message};
use super::state::Gate;
use super::stream::ServerIo;
use crate::test_util::{identity, tls_identity};
use crate::tls::{create_client_config, create_server_config};

/// Waits up to five seconds of real time for sockets, while the paused clock stands still.
pub async fn settle<T>(future: impl Future<Output = T>) -> Option<T> {
    let started = std::time::Instant::now();
    tokio::select! {
        biased;
        result = future => Some(result),
        // The clock jumps to the next timer as soon as all tasks wait, so one keeps yielding.
        _ = async {
            while started.elapsed() < Duration::from_secs(5) {
                tokio::task::yield_now().await;
            }
        } => None,
    }
}

/// Returns the result of a future that a timer ends at `deadline`. Needs a paused clock.
pub async fn ends_at<T>(deadline: Instant, future: impl Future<Output = T>) -> T {
    let margin = Duration::from_millis(1);
    tokio::pin!(future);
    assert!(
        timeout_at(deadline - margin, &mut future).await.is_err(),
        "ended before its deadline"
    );
    timeout_at(deadline + margin, future)
        .await
        .expect("did not end at its deadline")
}

#[track_caller]
pub fn expect_create_data(messages: &mut mpsc::Receiver<Message>) -> Id {
    let Message::CreateData { channel_id } = messages.try_recv().unwrap() else {
        panic!("expected creation credit")
    };
    channel_id
}

pub fn harness(active: usize) -> (Arc<Peer>, Arc<Session>, mpsc::Receiver<Message>) {
    let config = serde_json::from_value(serde_json::json!({
        "client_fingerprints":["ab".repeat(32)], "services":["web"],
        "max_active_connections":active, "max_pending_opens":active,
    }))
    .unwrap();
    let gate = Arc::new(Gate::default());
    gate.activate();
    let peer = Arc::new(Peer::new(
        gate,
        config,
        Arc::new(Endpoint::new(Arc::default(), Arc::default(), 16)),
        Arc::default(),
        Arc::default(),
        Arc::default(),
    ));
    let (writer, rx) = mpsc::channel(64);
    let session = Arc::new(Session::new(
        Id::new(),
        vec![1],
        HashSet::from(["web".into()]),
        writer,
    ));
    peer.install(session.clone()).unwrap();
    (peer, session, rx)
}

pub struct Tls {
    pub server: Arc<rustls::ServerConfig>,
    pub connector: tokio_rustls::TlsConnector,
    pub fingerprint: Vec<u8>,
}

impl Tls {
    pub fn new() -> Self {
        let identity = identity("localhost");
        let fingerprint = crate::tls::fingerprint(identity.cert.der());
        let pins = BTreeSet::from([fingerprint.clone()]);
        let mut server = create_server_config(
            tls_identity(&identity),
            pins.clone(),
            rustls::RootCertStore::empty(),
        )
        .unwrap();
        server.alpn_protocols = vec![ALPN.to_vec()];
        let mut client = create_client_config(false, Some(tls_identity(&identity)), pins).unwrap();
        client.alpn_protocols = vec![ALPN.to_vec()];
        Self {
            server: Arc::new(server),
            connector: Arc::new(client).into(),
            fingerprint,
        }
    }

    // Needs a running clock or `settle`; paused time can expire before socket I/O completes.
    pub async fn pair(&self) -> (ServerIo, tokio_rustls::client::TlsStream<TcpStream>) {
        tokio::time::timeout(std::time::Duration::from_secs(5), async {
            let listener = TcpListener::bind("0.0.0.0:0").await.unwrap();
            let address = ("127.0.0.1", listener.local_addr().unwrap().port());
            let (server, client) = tokio::join!(
                async {
                    let (socket, _) = listener.accept().await.unwrap();
                    socket.set_nodelay(true).unwrap();
                    tokio_rustls::TlsAcceptor::from(self.server.clone())
                        .accept(socket)
                        .await
                        .unwrap()
                },
                async {
                    let socket = TcpStream::connect(address).await.unwrap();
                    socket.set_nodelay(true).unwrap();
                    self.connector
                        .connect("localhost".try_into().unwrap(), socket)
                        .await
                        .unwrap()
                },
            );
            (server, client)
        })
        .await
        .expect("TLS pair setup timed out")
    }
}
