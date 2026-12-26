use super::h2::tests::{action, forward_to, message, runtime, testing_context};
use super::*;
use crate::config::HttpTimeouts;
use std::io::ErrorKind;
use tokio::time::{Duration, sleep};

#[async_trait::async_trait]
impl crate::net::stream::AsyncStream for tokio::io::DuplexStream {
    async fn try_shutdown(&mut self) -> std::io::Result<()> {
        tokio::io::AsyncWriteExt::shutdown(self).await
    }
}

fn session<'a>(stream: tokio::io::DuplexStream, timeouts: HttpTimeouts) -> Session<'a> {
    let mut h2 = testing_context(Default::default());
    std::sync::Arc::get_mut(&mut h2.target)
        .unwrap()
        .http_timeouts = timeouts;
    Session {
        access: Default::default(),
        h2,
        tls: false,
        stream: super::ResponseStream::new(Box::new(stream)),
        reader: Some(line_reader::LineReader::new()),
        cached_target: None,
    }
}

#[tokio::test(start_paused = true)]
async fn local_body_deadline_includes_chunk_trailers_and_does_not_reset() {
    for action in [
        message(""),
        action(serde_json::json!({"type":"serve-directory", "path":"."})),
    ] {
        let http = runtime(action, Default::default());
        for body in [
            "Content-Length: 100\r\n\r\nx",
            "Transfer-Encoding: chunked\r\n\r\n0\r\nX-Trailer: ",
        ] {
            let (mut client, stream) = tokio::io::duplex(4096);
            let mut session = session(
                stream,
                HttpTimeouts {
                    local_body_timeout_secs: std::num::NonZeroU64::new(1),
                    ..Default::default()
                },
            );
            client
                .write_all(format!("GET / HTTP/1.1\r\nHost: a.test\r\n{body}").as_bytes())
                .await
                .unwrap();
            let data = session.read_request(false).await.unwrap();
            let request = Request::new(data, "test#1".into(), &http).unwrap();
            let (result, ()) = tokio::join!(session.dispatch(request), async {
                sleep(Duration::from_millis(600)).await;
                client.write_all(b"x").await.unwrap();
                sleep(Duration::from_millis(600)).await;
            });
            let error = result.err().unwrap();
            assert_eq!(error.kind(), ErrorKind::TimedOut);
            assert_eq!(error.to_string(), "HTTP local request body timed out");
        }
    }
}

#[tokio::test(start_paused = true)]
async fn local_body_deadline_allows_completion_and_can_be_disabled() {
    for seconds in [None, std::num::NonZeroU64::new(3)] {
        let (mut client, stream) = tokio::io::duplex(4096);
        let mut session = session(
            stream,
            HttpTimeouts {
                local_body_timeout_secs: seconds,
                ..Default::default()
            },
        );
        let http = runtime(message(""), Default::default());
        client
            .write_all(b"GET / HTTP/1.1\r\nContent-Length: 1\r\n\r\n")
            .await
            .unwrap();
        let data = session.read_request(false).await.unwrap();
        let request = Request::new(data, "test#1".into(), &http).unwrap();
        let (result, ()) = tokio::join!(session.dispatch(request), async {
            sleep(Duration::from_secs(2)).await;
            client.write_all(b"x").await.unwrap();
        });
        assert!(matches!(result.unwrap(), Outcome::Close));
    }
}

#[tokio::test(start_paused = true)]
async fn request_header_deadline_does_not_reset_on_partial_progress() {
    let (mut client, stream) = tokio::io::duplex(4096);
    let mut session = session(
        stream,
        HttpTimeouts {
            request_header_timeout_secs: crate::config::NoneOrOne::One(
                std::num::NonZeroU64::new(1).unwrap(),
            ),
            ..Default::default()
        },
    );
    let (result, ()) = tokio::join!(session.read_request(false), async {
        sleep(Duration::from_millis(600)).await;
        client.write_all(b"GET / HTTP/1.1\r\n").await.unwrap();
        sleep(Duration::from_millis(600)).await;
    });
    let error = result.err().unwrap();
    assert_eq!(error.kind(), ErrorKind::TimedOut);
    assert_eq!(error.to_string(), "HTTP request headers timed out");
}

#[tokio::test(start_paused = true)]
async fn keepalive_idle_and_header_deadlines_are_separate() {
    let (mut client, stream) = tokio::io::duplex(4096);
    let mut session = session(
        stream,
        HttpTimeouts {
            request_header_timeout_secs: crate::config::NoneOrOne::One(
                std::num::NonZeroU64::new(1).unwrap(),
            ),
            keepalive_idle_timeout_secs: std::num::NonZeroU64::new(5),
            ..Default::default()
        },
    );
    let (result, ()) = tokio::join!(session.read_request(true), async {
        sleep(Duration::from_secs(4)).await;
        client.write_all(b"GET / HTTP/1.1\r\n").await.unwrap();
        sleep(Duration::from_millis(500)).await;
        client.write_all(b"Host: a.test\r\n\r\n").await.unwrap();
    });
    session.reader = Some(result.unwrap().into_reader());
    let error = session.read_request(true).await.err().unwrap();
    assert_eq!(error.kind(), ErrorKind::TimedOut);
    assert_eq!(error.to_string(), "HTTP keepalive idle timed out");
}

#[tokio::test(start_paused = true)]
async fn default_frontend_header_and_idle_timeouts_are_finite() {
    for (keepalive, seconds) in [(false, 10), (true, 60)] {
        let (_client, stream) = tokio::io::duplex(4096);
        let mut session = session(stream, HttpTimeouts::default());
        let start = tokio::time::Instant::now();
        assert_eq!(
            session.read_request(keepalive).await.err().unwrap().kind(),
            ErrorKind::TimedOut
        );
        assert_eq!(start.elapsed(), Duration::from_secs(seconds));
    }
}

#[tokio::test(start_paused = true)]
async fn explicit_null_timeouts_allow_delayed_headers() {
    let (mut client, stream) = tokio::io::duplex(4096);
    let mut session = session(
        stream,
        serde_json::from_value(serde_json::json!({
            "request_header_timeout_secs":null, "keepalive_idle_timeout_secs":null
        }))
        .unwrap(),
    );
    let (result, ()) = tokio::join!(session.read_request(true), async {
        sleep(Duration::from_secs(3600)).await;
        client.write_all(b"GET / HTTP/1.1\r\n\r\n").await.unwrap();
    });
    assert_eq!(result.unwrap().first_line(), "GET / HTTP/1.1");
}

#[tokio::test(start_paused = true)]
async fn forwarding_times_out_response_headers_but_not_the_body() {
    for send_headers in [false, true] {
        let (mut client, stream) = tokio::io::duplex(4096);
        let (upstream, mut server) = tokio::io::duplex(4096);
        let http = runtime(forward_to("127.0.0.1:1", "http1"), Default::default());
        let mut session = session(
            stream,
            HttpTimeouts {
                response_header_timeout_secs: std::num::NonZeroU64::new(1),
                ..Default::default()
            },
        );
        let Action::Forward(cached) = &http.default_http_action else {
            unreachable!()
        };
        session.cached_target = Some(CachedTarget {
            action: cached,
            stream: Box::new(upstream),
            reader: line_reader::LineReader::new(),
        });
        client
            .write_all(b"GET / HTTP/1.1\r\nHost: a.test\r\n\r\n")
            .await
            .unwrap();
        let data = session.read_request(false).await.unwrap();
        let request = Request::new(data, "test#1".into(), &http).unwrap();
        let (result, ()) = tokio::join!(session.dispatch(request), async {
            let mut bytes = [0; 512];
            assert!(server.read(&mut bytes).await.unwrap() > 0);
            if send_headers {
                server
                    .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\n")
                    .await
                    .unwrap();
            } else {
                server
                    .write_all(b"HTTP/1.1 103 Early Hints\r\n\r\n")
                    .await
                    .unwrap();
            }
            sleep(Duration::from_secs(2)).await;
            if send_headers {
                server.write_all(b"OK").await.unwrap();
            }
        });
        if send_headers {
            assert!(matches!(result.unwrap(), Outcome::Close));
            drop(session);
            let mut response = Vec::new();
            client.read_to_end(&mut response).await.unwrap();
            assert!(response.ends_with(b"\r\n\r\nOK"));
        } else {
            let error = result.err().unwrap();
            assert_eq!(error.kind(), ErrorKind::TimedOut);
            assert_eq!(error.to_string(), "HTTP response headers timed out");
        }
    }
}
