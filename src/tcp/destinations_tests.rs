use super::*;
use crate::config::{Http2Config, HttpProtocol, Location};
use crate::http::h2::tests::{action, collect, h2_backend, http_target, is_proxy_reset, runtime};
use crate::test_util::{checked, closed_port, listener, pair, Task};
use bytes::Bytes;
use serde_json::json;
use std::net::Ipv4Addr;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{UdpSocket, UnixStream};
use tokio::task::JoinSet;

const FIRST: u8 = b'A';
const SECOND: u8 = b'B';
const PEER: SocketAddr = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 1);

/// One request of a client: the backend that answers it, a backend that cannot be reached, a
/// limit that refuses it, or the end of the client.
#[derive(Clone, Copy, Debug, PartialEq)]
pub(crate) enum Step {
    Hit(usize, u8),
    Unreachable(usize),
    Refused(usize),
    Closed(usize),
}

impl Step {
    pub(crate) fn client(self) -> usize {
        match self {
            Step::Hit(client, _)
            | Step::Unreachable(client)
            | Step::Refused(client)
            | Step::Closed(client) => client,
        }
    }

    /// Returns the label of the backend that answers, if one does.
    pub(crate) fn label(self) -> Option<u8> {
        match self {
            Step::Hit(_, label) => Some(label),
            _ => None,
        }
    }
}

/// Panics unless `answer` is what `step` expects: the label of a backend or the error of the
/// proxy, which only the second destination causes.
fn check(step: Step, answer: std::io::Result<u8>, second: SocketAddr) {
    let expected = match (step, &answer) {
        (Step::Unreachable(_), Err(error)) => {
            error.kind() == std::io::ErrorKind::ConnectionRefused
                && error
                    .to_string()
                    .starts_with(&format!("cannot reach {second}: "))
        }
        (Step::Refused(_), Err(error)) => error.to_string() == "max_backend_connections reached",
        (_, Ok(label)) => Some(*label) == step.label(),
        _ => false,
    };
    assert!(expected, "{step:?}: {answer:?}");
}

struct Scenario {
    name: &'static str,
    /// The second destination cannot be reached.
    unreachable: bool,
    limit: Option<std::num::NonZeroUsize>,
    steps: &'static [Step],
}

const ORDER: Scenario = Scenario {
    name: "takes turns, starting with the first",
    unreachable: false,
    limit: None,
    steps: &[
        Step::Hit(0, FIRST),
        Step::Hit(1, SECOND),
        Step::Hit(2, FIRST),
    ],
};

const FAILED: Scenario = Scenario {
    name: "moves on after a failed attempt",
    unreachable: true,
    limit: None,
    steps: &[
        Step::Hit(0, FIRST),
        Step::Unreachable(1),
        Step::Hit(2, FIRST),
    ],
};

const REUSED: Scenario = Scenario {
    name: "keeps the turn while a connection or association is reused",
    unreachable: false,
    limit: None,
    steps: &[
        Step::Hit(0, FIRST),
        Step::Hit(0, FIRST),
        Step::Hit(1, SECOND),
    ],
};

/// The first client keeps its connection or association, so that the limit is full for the second.
const LIMITED: Scenario = Scenario {
    name: "keeps the turn while the limit refuses a request",
    unreachable: false,
    limit: std::num::NonZeroUsize::new(1),
    steps: &[
        Step::Hit(0, FIRST),
        Step::Refused(1),
        Step::Closed(0),
        Step::Hit(0, SECOND),
    ],
};

#[derive(Clone, Copy, Debug)]
enum Path {
    Raw,
    Passthrough,
    Udp,
    /// Client and backend protocol of an HTTP route.
    Http(HttpProtocol, HttpProtocol),
}

impl Path {
    /// Returns the scenarios of this path. Behind an HTTP/2 client, an HTTP/1 backend keeps no
    /// connection between two requests, so the limit has a test of its own in src/http/h2.
    fn scenarios(self) -> &'static [Scenario] {
        match self {
            Path::Raw
            | Path::Passthrough
            | Path::Http(HttpProtocol::Http2, HttpProtocol::Http1) => &[ORDER, FAILED],
            Path::Http(HttpProtocol::Http1, HttpProtocol::Http1) => &[ORDER, FAILED, REUSED],
            Path::Udp | Path::Http(..) => &[ORDER, FAILED, REUSED, LIMITED],
        }
    }

    /// Starts a backend that answers this path with `label`.
    async fn site(self, label: u8) -> Site {
        let (address, task) = match self {
            // Reads to the end before it closes: unread bytes reset the connection and lose the answer.
            Path::Raw | Path::Passthrough => {
                let (listener, address) = listener().await;
                let task = Task(tokio::spawn(async move {
                    while let Ok((mut stream, _)) = listener.accept().await {
                        let _ = stream.read_to_end(&mut Vec::new()).await;
                        let _ = stream.write_all(&[label]).await;
                    }
                }));
                (address, task)
            }
            Path::Udp => {
                let socket = Arc::new(UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap());
                let address = socket.local_addr().unwrap();
                let task = Task(tokio::spawn(async move {
                    let mut buffer = [0; 1];
                    while let Ok((_, peer)) = socket.recv_from(&mut buffer).await {
                        let _ = socket.send_to(&[label], peer).await;
                    }
                }));
                (address, task)
            }
            Path::Http(_, HttpProtocol::Http2) => {
                let (address, _, task) = h2_backend(move |_, mut response| async move {
                    let mut send = response
                        .send_response(http::Response::new(()), false)
                        .unwrap();
                    send.send_data(vec![label].into(), true).unwrap();
                })
                .await;
                (address, task)
            }
            Path::Http(..) => {
                let (listener, address) = listener().await;
                let answer = format!(
                    "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n1\r\n{}\r\n0\r\n\r\n",
                    char::from(label)
                );
                let task = Task(tokio::spawn(async move {
                    let mut connections = JoinSet::new();
                    while let Ok((mut stream, _)) = listener.accept().await {
                        let answer = answer.clone();
                        connections.spawn(async move {
                            while head(&mut stream).await.is_ok() {
                                let _ = stream.write_all(answer.as_bytes()).await;
                            }
                        });
                    }
                }));
                (address, task)
            }
        };
        Site {
            address,
            reachable: true,
            _task: task,
        }
    }

    async fn run(
        self,
        destinations: [Site; 2],
        limit: Option<std::num::NonZeroUsize>,
        steps: &'static [Step],
    ) {
        match self {
            Path::Raw => {
                let second = destinations[1].address;
                clients(Protocol::Raw, target(&destinations), steps, second).await
            }
            Path::Passthrough => passthrough(destinations, steps).await,
            Path::Udp => crate::udp::tests::destinations(destinations, limit, steps).await,
            Path::Http(client, backend) => http(client, backend, destinations, limit, steps).await,
        }
    }
}

/// A backend that answers every request with its label, or a port that refuses connections.
pub(crate) struct Site {
    pub address: SocketAddr,
    pub reachable: bool,
    _task: Task<()>,
}

impl Site {
    fn closed() -> Self {
        let (reserved, address) = closed_port();
        Self {
            address,
            reachable: false,
            _task: Task(tokio::spawn(async move {
                let _reserved = reserved;
                std::future::pending().await
            })),
        }
    }
}

/// Reads a request head up to its empty line. Fails at EOF.
async fn head(stream: &mut (impl tokio::io::AsyncRead + Unpin)) -> std::io::Result<()> {
    let mut tail = [0; 4];
    while tail != *b"\r\n\r\n" {
        tail.copy_within(1..4, 0);
        stream.read_exact(&mut tail[3..]).await?;
    }
    Ok(())
}

/// Reads a response head and the single byte of its chunked body.
async fn label(stream: &mut (impl tokio::io::AsyncRead + Unpin)) -> std::io::Result<u8> {
    head(stream).await?;
    let mut chunk = [0; 3];
    stream.read_exact(&mut chunk).await?;
    assert_eq!(&chunk, b"1\r\n");
    let mut byte = [0];
    stream.read_exact(&mut byte).await?;
    // The last chunk ends the response, so that a next one can be read.
    let mut last = [0; 7];
    stream.read_exact(&mut last).await?;
    assert_eq!(&last, b"\r\n0\r\n\r\n");
    Ok(byte[0])
}

/// Returns a raw route to the destinations.
fn target(destinations: &[Site; 2]) -> Arc<TargetData> {
    let location_data = destinations
        .iter()
        .map(|site| TargetLocationData {
            location: Location::Address(site.address.to_string().parse().unwrap()),
            tls_connector: None,
            tunnel: None,
        })
        .collect::<Vec<_>>();
    Arc::new(TargetData {
        tcp_nodelay: true,
        tcp_keepalive: None,
        action_data: TargetActionData::Raw {
            location_data: Destinations::new(location_data).unwrap(),
        },
    })
}

async fn passthrough(destinations: [Site; 2], steps: &'static [Step]) {
    let mut tls = security_tests::tls_target(destinations[0].address);
    tls.target_data = target(&destinations);
    let mut routes = RoutingTable::default();
    routes.insert_tls(&Default::default(), Arc::new(tls));
    let routes = Arc::new(routes);
    let hello = client_hello();
    for &step in steps {
        let (mut client, server, peer) = pair().await;
        let _ = client.write_all(&hello).await;
        let _ = client.shutdown().await;
        let routes = routes.clone();
        let proxy = tokio::spawn(async move {
            let ip = Ipv6Addr::LOCALHOST;
            process_tls_stream(server, &peer, ip, routes.ip_targets(ip), &routes).await
        });
        let answer = client.read_u8().await;
        let result = proxy.await.unwrap();
        assert_eq!(answer.is_ok(), result.is_ok(), "{step:?}: {result:?}");
        check(
            step,
            answer.map_err(|_| result.unwrap_err()),
            destinations[1].address,
        );
    }
}

fn client_hello() -> Vec<u8> {
    let mut tls = rustls::ClientConnection::new(
        security_tests::client_config(),
        rustls::pki_types::ServerName::try_from("localhost").unwrap(),
    )
    .unwrap();
    let mut hello = Vec::new();
    tls.write_tls(&mut hello).unwrap();
    hello
}

/// How a client talks to the proxy.
#[derive(Clone, Copy)]
enum Protocol {
    Raw,
    Http1,
    Http2,
}

enum Stream {
    Raw(UnixStream),
    Http1(UnixStream),
    Http2 {
        sender: h2::client::SendRequest<Bytes>,
        _driver: Task<()>,
    },
}

/// A client and the proxy task that serves its connection.
struct Client {
    proxy: Task<std::io::Result<()>>,
    stream: Stream,
}

impl Client {
    /// Connects through the entry point of a listener, which tells the protocols apart.
    async fn connect(protocol: Protocol, target: Arc<TargetData>) -> Self {
        let (client, server) = UnixStream::pair().unwrap();
        let proxy = Task(tokio::spawn(async move {
            run_stream_action(Box::new(server), &PEER, target, None).await
        }));
        let stream = match protocol {
            Protocol::Raw => Stream::Raw(client),
            Protocol::Http1 => Stream::Http1(client),
            Protocol::Http2 => {
                let (sender, connection) = h2::client::handshake(client).await.unwrap();
                let _driver = Task(tokio::spawn(async move {
                    let _ = connection.await;
                }));
                Stream::Http2 { sender, _driver }
            }
        };
        Self { proxy, stream }
    }

    /// Sends one request and returns the label of the backend that answers.
    async fn request(&mut self) -> std::io::Result<u8> {
        match &mut self.stream {
            Stream::Raw(socket) => {
                let _ = socket.write_all(b"g").await;
                let _ = socket.shutdown().await;
                socket.read_u8().await
            }
            Stream::Http1(socket) => {
                let _ = socket
                    .write_all(b"GET / HTTP/1.1\r\nHost: a.test\r\n\r\n")
                    .await;
                label(socket).await
            }
            Stream::Http2 { sender, .. } => exchange(sender).await,
        }
    }
}

/// Sends one HTTP/2 request. Fails when the proxy resets its stream.
async fn exchange(sender: &h2::client::SendRequest<Bytes>) -> std::io::Result<u8> {
    let request = http::Request::get("http://example.test/").body(()).unwrap();
    let mut sender = sender.clone().ready().await.unwrap();
    let (response, _) = sender.send_request(request, true).unwrap();
    match response.await {
        Ok(response) => Ok(collect(response.into_body()).await.0[0]),
        Err(error) => {
            assert!(is_proxy_reset(&error), "{error}");
            Err(std::io::Error::other(error))
        }
    }
}

/// Runs the steps against one route, as a listener serves all its clients from one.
async fn clients(
    protocol: Protocol,
    target: Arc<TargetData>,
    steps: &'static [Step],
    second: SocketAddr,
) {
    let mut clients: Vec<Option<Client>> = Vec::new();
    for &step in steps {
        while clients.len() <= step.client() {
            clients.push(None);
        }
        if let Step::Closed(_) = step {
            let client = clients[step.client()].take().unwrap();
            let Client { mut proxy, stream } = client;
            // The proxy releases the backend connection of the client before it returns.
            drop(stream);
            let _ = (&mut proxy.0).await.unwrap();
            continue;
        }
        if clients[step.client()].is_none() {
            clients[step.client()] = Some(Client::connect(protocol, target.clone()).await);
        }
        let served = clients[step.client()].as_mut().unwrap();
        match (served.request().await, &served.stream) {
            // The client only sees a reset. The tests of the HTTP/2 client check the errors behind it.
            (answer, Stream::Http2 { .. }) => assert_eq!(answer.ok(), step.label(), "{step:?}"),
            (Ok(label), _) => check(step, Ok(label), second),
            // Elsewhere the proxy ends with the error.
            (Err(_), _) => {
                let mut client = clients[step.client()].take().unwrap();
                let error = (&mut client.proxy.0).await.unwrap().unwrap_err();
                check(step, Err(error), second);
            }
        }
    }
}

async fn http(
    client: HttpProtocol,
    backend: HttpProtocol,
    destinations: [Site; 2],
    limit: Option<std::num::NonZeroUsize>,
    steps: &'static [Step],
) {
    let locations: Vec<String> = destinations
        .iter()
        .map(|site| site.address.to_string())
        .collect();
    let protocol = if backend == HttpProtocol::Http2 {
        "http2"
    } else {
        "http1"
    };
    let mut config = Http2Config::default();
    config.max_backend_connections = limit.unwrap_or(config.max_backend_connections);
    let target = http_target(runtime(
        action(json!({
            "type": "forward",
            "locations": locations,
            "upstream_protocol": protocol,
        })),
        config,
        None,
    ));
    let client = if client == HttpProtocol::Http1 {
        Protocol::Http1
    } else {
        Protocol::Http2
    };
    clients(client, target, steps, destinations[1].address).await;
}

#[tokio::test]
async fn every_path_starts_with_the_first_destination_and_moves_on_only_when_it_connects() {
    use HttpProtocol::{Http1, Http2};
    let mut failures = Vec::new();
    for path in [
        Path::Raw,
        Path::Passthrough,
        Path::Udp,
        Path::Http(Http1, Http1),
        Path::Http(Http1, Http2),
        Path::Http(Http2, Http1),
        Path::Http(Http2, Http2),
    ] {
        for scenario in path.scenarios() {
            let destinations = [
                path.site(FIRST).await,
                if scenario.unreachable {
                    Site::closed()
                } else {
                    path.site(SECOND).await
                },
            ];
            let run = tokio::spawn(async move {
                checked(async { path.run(destinations, scenario.limit, scenario.steps).await })
                    .await
            });
            if let Err(error) = run.await {
                failures.push(format!("{path:?}, {}: {error}", scenario.name));
            }
        }
    }
    assert!(failures.is_empty(), "{}", failures.join("\n"));
}
