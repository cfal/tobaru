//! Checks HTTP protocol selection, read-ahead and detection failures.
use super::h2::tests::{collect, get, message, runtime};
use super::{HttpTarget, Transport, handle};
use crate::config::{HttpProtocols, NoneOrOne};
use crate::net::failure::is_reported;
use crate::test_util::{Task, checked};
use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::UnixStream;

const PEER: SocketAddr = SocketAddr::new(IpAddr::V4(std::net::Ipv4Addr::LOCALHOST), 1);

pub(crate) fn target(protocols: HttpProtocols) -> Arc<HttpTarget> {
    let mut http = runtime(message("selected"), Default::default());
    http.http_protocols = protocols;
    Arc::new(http)
}

async fn dispatch(
    server: UnixStream,
    protocols: HttpProtocols,
    initial: Vec<u8>,
    transport: Transport<'_>,
) -> std::io::Result<()> {
    handle(
        Box::new(server),
        &target(protocols),
        &PEER,
        initial,
        transport,
    )
    .await
}

#[tokio::test]
async fn h1_dispatch_replays_read_ahead_and_preserves_extension_methods() {
    checked(async {
        for method in ["GET", "POST", "PUT", "PATCH", "PRINT"] {
            let request = format!("{method} / HTTP/1.1\r\nHost: example\r\n\r\n");
            for buffered in [0, 1, 3, 4, request.len()] {
                let (mut client, server) = UnixStream::pair().unwrap();
                let initial = request.as_bytes()[..buffered].to_vec();
                let owner = tokio::spawn(dispatch(
                    server,
                    HttpProtocols::BOTH,
                    initial,
                    Transport::Plain,
                ));
                client
                    .write_all(&request.as_bytes()[buffered..])
                    .await
                    .unwrap();
                let mut response = String::new();
                client.read_to_string(&mut response).await.unwrap();
                owner.await.unwrap().unwrap();
                assert!(response.starts_with("HTTP/1.1 200"), "{response:?}");
                assert!(
                    response.ends_with("8\r\nselected\r\n0\r\n\r\n"),
                    "{response:?}"
                );
            }
        }
    })
    .await;
}

#[tokio::test]
async fn h2_dispatch_replays_preface_and_settings_read_ahead() {
    checked(async {
        for (protocols, transport) in [
            (HttpProtocols::BOTH, Transport::Plain),
            (
                HttpProtocols {
                    http1: false,
                    http2: true,
                    explicit: true,
                },
                Transport::Plain,
            ),
            (HttpProtocols::BOTH, Transport::Tls(Some(b"h2"))),
        ] {
            for buffered in [0, 1, 3, 4, 24, 33] {
                let (client, mut server) = UnixStream::pair().unwrap();
                let owner = tokio::spawn(async move {
                    let mut initial = vec![0; buffered];
                    server.read_exact(&mut initial).await.unwrap();
                    dispatch(server, protocols, initial, transport).await
                });
                let (mut send, connection) = h2::client::handshake(client).await.unwrap();
                let driver = Task(tokio::spawn(connection));
                let (response, _) = send.send_request(get("http://example/"), true).unwrap();
                let response = response.await.unwrap();
                assert_eq!(response.status(), 200);
                assert_eq!(collect(response.into_body()).await.0, b"selected");
                drop((send, driver));
                let _ = owner.await.unwrap();
            }
        }
    })
    .await;
}

#[tokio::test]
async fn tls_h1_and_no_alpn_never_sniff_the_reserved_method() {
    checked(async {
        for alpn in [None, Some(&b"http/1.1"[..]), Some(&b"legacy-http"[..])] {
            let (mut client, server) = UnixStream::pair().unwrap();
            let owner = tokio::spawn(dispatch(
                server,
                HttpProtocols::BOTH,
                vec![],
                Transport::Tls(alpn),
            ));
            client
                .write_all(b"PRI / HTTP/1.1\r\nHost: example\r\n\r\n")
                .await
                .unwrap();
            let mut response = String::new();
            client.read_to_string(&mut response).await.unwrap();
            owner.await.unwrap().unwrap();
            assert!(response.starts_with("HTTP/1.1 200"));
        }
    })
    .await;
}

#[tokio::test]
async fn disabled_protocols_and_invalid_h2_prefaces_never_fall_back() {
    checked(async {
        let h1 = HttpProtocols {
            http1: true,
            http2: false,
            explicit: true,
        };
        let h2 = HttpProtocols {
            http1: false,
            http2: true,
            explicit: true,
        };
        for (protocols, transport, request) in [
            (
                h1,
                Transport::Plain,
                &b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n"[..],
            ),
            (
                h2,
                Transport::Plain,
                &b"GET / HTTP/1.1\r\nHost: example\r\n\r\n"[..],
            ),
            (
                HttpProtocols::BOTH,
                Transport::Plain,
                &b"PRI / HTTP/1.1\r\nHost: example\r\n\r\n"[..],
            ),
            (
                HttpProtocols::BOTH,
                Transport::Tls(Some(b"http/1.1")),
                &b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n"[..],
            ),
            (
                HttpProtocols::BOTH,
                Transport::Tls(Some(b"h2")),
                &b"GET / HTTP/1.1\r\nHost: example\r\n\r\n"[..],
            ),
            (h1, Transport::Tls(Some(b"h2")), &b""[..]),
            (h2, Transport::Tls(Some(b"http/1.1")), &b""[..]),
            (h2, Transport::Tls(None), &b""[..]),
        ] {
            let (mut client, server) = UnixStream::pair().unwrap();
            client.write_all(request).await.unwrap();
            client.shutdown().await.unwrap();
            assert!(
                dispatch(server, protocols, vec![], transport)
                    .await
                    .is_err()
            );
        }
    })
    .await;
}

#[tokio::test(start_paused = true)]
async fn detection_uses_the_request_header_timeout_override() {
    let (_client, server) = UnixStream::pair().unwrap();
    let mut target = target(HttpProtocols::BOTH);
    Arc::get_mut(&mut target)
        .unwrap()
        .http_timeouts
        .request_header_timeout_secs = NoneOrOne::One(std::num::NonZeroU64::new(1).unwrap());
    let start = tokio::time::Instant::now();
    let error = handle(Box::new(server), &target, &PEER, vec![], Transport::Plain)
        .await
        .unwrap_err();
    assert_eq!(error.kind(), std::io::ErrorKind::TimedOut);
    assert_eq!(start.elapsed(), Duration::from_secs(1));
    assert!(is_reported(&error));
}

#[tokio::test]
async fn detection_marks_empty_and_partial_eof_as_reported() {
    for prefix in [b"".as_slice(), b"PR"] {
        let (mut client, server) = UnixStream::pair().unwrap();
        client.write_all(prefix).await.unwrap();
        client.shutdown().await.unwrap();
        let error = dispatch(server, HttpProtocols::BOTH, vec![], Transport::Plain)
            .await
            .unwrap_err();
        assert_eq!(error.kind(), std::io::ErrorKind::UnexpectedEof);
        assert!(is_reported(&error), "{prefix:?}");
    }
}
