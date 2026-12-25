use super::*;
use crate::config::{HttpPathAction, HttpTimeouts};
use crate::http::message::{BodyFrame, ReceiveBody};
use crate::test_util::{checked, listener as backend, Files, Task};
use http::{HeaderMap, HeaderValue};
use serde_json::{json, Value};
use std::future::Future;
use std::sync::atomic::{AtomicUsize, Ordering};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, UnixStream};

pub(crate) mod forwarding;
mod timeouts;
mod wire;

pub(crate) fn action(value: Value) -> TargetHttpActionData {
    let config: HttpPathAction = serde_json::from_value(value).unwrap();
    config.try_into().unwrap()
}

pub(crate) fn testing_context() -> Context {
    Context {
        addr: "127.0.0.1:1".parse().unwrap(),
        nodelay: true,
        keepalive: None,
        config: Http2Config::default(),
        timeouts: HttpTimeouts::default(),
        clients: Clients::default(),
        backends: Arc::new(Semaphore::new(256)),
        physical_backends: Arc::new(Semaphore::new(256)),
    }
}

pub(crate) fn runtime(
    action: TargetHttpActionData,
    config: Http2Config,
    reload: Option<watch::Receiver<()>>,
) -> HttpTargetData {
    HttpTargetData {
        http_protocols: crate::config::HttpProtocols::BOTH,
        path_configs: radix_trie::Trie::new(),
        default_http_action: action,
        http_timeouts: HttpTimeouts::default(),
        http2: config,
        h2_admission: Admission::new(config, reload),
    }
}

async fn frontend(
    action: TargetHttpActionData,
) -> (
    h2::client::SendRequest<Bytes>,
    Task<()>,
    Task<std::io::Result<()>>,
) {
    configured_frontend(runtime(action, Http2Config::default(), None)).await
}

pub(crate) async fn configured_frontend(
    http: HttpTargetData,
) -> (
    h2::client::SendRequest<Bytes>,
    Task<()>,
    Task<std::io::Result<()>>,
) {
    shared_frontend(http_target(http)).await
}

/// Tells whether the proxy reset the stream, as it does with a request that gets no answer.
pub(crate) fn is_proxy_reset(error: &h2::Error) -> bool {
    error.is_reset() && error.is_remote() && error.reason() == Some(h2::Reason::INTERNAL_ERROR)
}

pub(crate) fn http_target(http: HttpTargetData) -> Arc<TargetData> {
    Arc::new(TargetData {
        tcp_nodelay: true,
        tcp_keepalive: None,
        action_data: TargetActionData::Http(Box::new(http)),
    })
}

/// Connects a new client to a target that other clients may share.
pub(crate) async fn shared_frontend(
    target: Arc<TargetData>,
) -> (
    h2::client::SendRequest<Bytes>,
    Task<()>,
    Task<std::io::Result<()>>,
) {
    let (client, proxy) = UnixStream::pair().unwrap();
    let server = Task(tokio::spawn(handle(
        Box::new(proxy),
        "127.0.0.1:1".parse().unwrap(),
        target,
        None,
    )));
    let (send, connection) = h2::client::Builder::new()
        .enable_push(false)
        .initial_window_size(1024)
        .initial_connection_window_size(1024 * 1024)
        .handshake(client)
        .await
        .unwrap();
    let driver = Task(tokio::spawn(async move {
        let _ = connection.await;
    }));
    (send, driver, server)
}

pub(crate) async fn collect(body: h2::RecvStream) -> (Vec<u8>, HeaderMap) {
    let mut source = body::H2Body::new(body);
    let mut data = Vec::new();
    let mut trailers = HeaderMap::new();
    while let Some(frame) = source.next().await.unwrap() {
        match frame {
            BodyFrame::Data(bytes) => {
                source.release(bytes.len()).unwrap();
                data.extend_from_slice(&bytes);
            }
            BodyFrame::Trailers(fields) => trailers = fields,
        }
    }
    (data, trailers)
}

pub(super) async fn head(io: &mut (impl AsyncRead + Unpin)) -> Vec<u8> {
    let mut data = Vec::new();
    while !data.ends_with(b"\r\n\r\n") {
        data.push(io.read_u8().await.unwrap());
        assert!(data.len() < 65536);
    }
    data
}

pub(crate) async fn h2_backend<F, Fut>(
    handler: F,
) -> (std::net::SocketAddr, Arc<AtomicUsize>, Task<()>)
where
    F: Fn(Request<h2::RecvStream>, h2::server::SendResponse<Bytes>) -> Fut + Send + Sync + 'static,
    Fut: Future<Output = ()> + Send + 'static,
{
    let (listener, addr) = backend().await;
    let count = Arc::new(AtomicUsize::new(0));
    let counted = count.clone();
    let handler = Arc::new(handler);
    let task = Task(tokio::spawn(async move {
        let mut connections = JoinSet::new();
        loop {
            tokio::select! {
                connection = listener.accept() => {
                    let (io, _) = connection.unwrap();
                    counted.fetch_add(1, Ordering::SeqCst);
                    let handler = handler.clone();
                    connections.spawn(async move {
                        let mut connection = h2::server::handshake(io).await.unwrap();
                        let mut requests = JoinSet::new();
                        loop {
                            tokio::select! {
                                next = connection.accept() => match next {
                                    Some(Ok((request, response))) => { requests.spawn(handler(request, response)); }
                                    _ => break,
                                },
                                Some(result) = requests.join_next(), if !requests.is_empty() => result.unwrap(),
                            }
                        }
                        while let Some(result) = requests.join_next().await {
                            result.unwrap();
                        }
                    });
                }
                Some(result) = connections.join_next(), if !connections.is_empty() => result.unwrap(),
            }
        }
    }));
    (addr, count, task)
}

#[tokio::test]
async fn local_get_head_expect_and_sibling_requests() {
    checked(async {
    let (mut client, _driver, _server) = frontend(action(json!({"type":"serve-message", "status_code":200, "content":"hello", "response_id_header_name":"x-id"}))).await;
    for method in ["GET", "HEAD", "GET"] {
        let request = Request::builder().method(method).uri("https://example.test/").body(()).unwrap();
        let (response, _) = client.send_request(request, true).unwrap();
        let response = response.await.unwrap();
        assert_eq!(response.status(), 200);
        assert!(response.headers().contains_key("x-id"));
        assert_eq!(collect(response.into_body()).await.0, if method == "HEAD" { b"".as_slice() } else { b"hello" });
    }
    let request = Request::builder().method("POST").uri("https://example.test/").header("expect", "100-continue").body(()).unwrap();
    let (response, _upload) = client.send_request(request, false).unwrap();
    assert_eq!(response.await.unwrap().status(), 417);
}).await
}

#[tokio::test]
async fn directory_not_found_content_is_opt_in_and_head_is_bodyless() {
    checked(async {
        let files = Files::new();
        let root = files.0.join("missing");
        assert!(!root.exists());
        for content in [None, Some("Not Found"), Some(""), Some("missing \u{2603}")] {
            let (mut client, _driver, _server) = frontend(action(json!({
                "type":"serve-directory", "path":root,
                "not_found_content":content,
                "response_headers":{"cache-control":"max-age=3600"},
                "response_id_header_name":"x-id"
            })))
            .await;
            for method in ["GET", "HEAD", "GET"] {
                let request = Request::builder()
                    .method(method)
                    .uri("https://example.test/missing")
                    .body(())
                    .unwrap();
                let (response, _) = client.send_request(request, true).unwrap();
                let response = response.await.unwrap();
                assert_eq!(response.status(), 404);
                assert!(response.headers().contains_key("x-id"));
                assert!(!response.headers().contains_key("cache-control"));
                if let Some(content) = content {
                    assert_eq!(response.headers()["content-type"], "text/plain");
                    assert_eq!(
                        response.headers()["content-length"],
                        content.len().to_string()
                    );
                } else {
                    assert!(!response.headers().contains_key("content-type"));
                    assert!(!response.headers().contains_key("content-length"));
                }
                let body = collect(response.into_body()).await.0;
                assert_eq!(
                    body,
                    if method == "HEAD" {
                        b""
                    } else {
                        content.unwrap_or_default().as_bytes()
                    }
                );
            }
        }
    })
    .await;
}

#[tokio::test]
async fn directory_configured_mixed_case_content_type_has_single_value() {
    checked(async {
        let files = Files::new();
        let dir = &files.0;
        std::fs::write(dir.join("page.html"), "hello").unwrap();
        let (mut client, _driver, _server) = frontend(action(json!({
            "type":"serve-directory", "path":dir,
            "response_headers":{"cOnTeNt-TyPe":"application/x-configured"}
        })))
        .await;
        let request = Request::builder()
            .method("GET")
            .uri("https://example.test/page.html")
            .body(())
            .unwrap();
        let (response, _) = client.send_request(request, true).unwrap();
        let response = response.await.unwrap();
        assert_eq!(response.status(), 200);
        assert_eq!(response.headers().get_all("content-type").iter().count(), 1);
        assert_eq!(
            response.headers()["content-type"],
            "application/x-configured"
        );
        assert_eq!(collect(response.into_body()).await.0, b"hello");
    })
    .await;
}

#[tokio::test]
async fn h2_to_h1_preserves_interim_cookies_binary_and_trailers() {
    checked(async {
    let (listener, addr) = backend().await;
    let backend = Task(tokio::spawn(async move {
        let (mut io, _) = listener.accept().await.unwrap();
        let _ = head(&mut io).await;
        io.write_all(b"HTTP/1.1 103 Early Hints\r\nLink: </a>\r\n\r\nHTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\nConnection: close, x-private\r\nx-private: hidden\r\nSet-Cookie: a=1\r\nSet-Cookie: b=2\r\nx-opaque: \xff\r\n\r\n2\r\nOK\r\n0\r\nx-end: one\r\nx-end: two\r\n\r\n").await.unwrap();
    }));
    let (mut client, _driver, _server) = frontend(action(json!({"type":"forward", "location":addr.to_string()}))).await;
    let (mut response, _) = client.send_request(Request::builder().uri("https://example.test/").body(()).unwrap(), true).unwrap();
    let informational = std::future::poll_fn(|cx| response.poll_informational(cx)).await.unwrap().unwrap();
    assert_eq!(informational.status(), 103);
    let response = response.await.unwrap();
    assert_eq!(response.headers().get_all("set-cookie").iter().count(), 2);
    assert_eq!(response.headers()["x-opaque"].as_bytes(), b"\xff");
    assert!(!response.headers().contains_key("x-private"));
    let (body, trailers) = collect(response.into_body()).await;
    assert_eq!(body, b"OK");
    assert_eq!(trailers.get_all("x-end").iter().count(), 2);
    assert!(backend.0.is_finished());
}).await
}

#[tokio::test]
async fn fixed_length_upload_uses_trailer_capable_h1_framing() {
    checked(async {
        let (listener, addr) = backend().await;
        let (captured, capture) = tokio::sync::oneshot::channel();
        let _backend = Task(tokio::spawn(async move {
            let (mut io, _) = listener.accept().await.unwrap();
            let header = head(&mut io).await;
            assert!(String::from_utf8_lossy(&header).contains("transfer-encoding: chunked"));
            assert!(!String::from_utf8_lossy(&header).contains("content-length"));
            let mut body = Vec::new();
            while !body.ends_with(b"x-proof: yes\r\n\r\n") {
                body.push(io.read_u8().await.unwrap());
            }
            captured.send(body).unwrap();
            io.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n")
                .await
                .unwrap();
        }));
        let (mut client, _driver, _server) = frontend(action(
            json!({"type":"forward", "location":addr.to_string()}),
        ))
        .await;
        let (response, mut upload) = client
            .send_request(
                Request::builder()
                    .method("POST")
                    .uri("https://example.test/")
                    .header("content-length", "5")
                    .body(())
                    .unwrap(),
                false,
            )
            .unwrap();
        upload
            .send_data(Bytes::from_static(b"hello"), false)
            .unwrap();
        let mut trailers = HeaderMap::new();
        trailers.insert("x-proof", HeaderValue::from_static("yes"));
        upload.send_trailers(trailers).unwrap();
        assert_eq!(response.await.unwrap().status(), 200);
        assert_eq!(
            capture.await.unwrap(),
            b"5\r\nhello\r\n0\r\nx-proof: yes\r\n\r\n"
        );
    })
    .await
}

#[tokio::test]
async fn early_rejection_does_not_wait_for_upload_end() {
    checked(async {
        let (listener, addr) = backend().await;
        let _backend = Task(tokio::spawn(async move {
            let (mut io, _) = listener.accept().await.unwrap();
            let _ = head(&mut io).await;
            io.write_all(b"HTTP/1.1 413 Too Large\r\nContent-Length: 6\r\n\r\nDENIED")
                .await
                .unwrap();
        }));
        let (mut client, _driver, _server) = frontend(action(
            json!({"type":"forward", "location":addr.to_string()}),
        ))
        .await;
        let (response, mut upload) = client
            .send_request(
                Request::builder()
                    .method("POST")
                    .uri("https://example.test/")
                    .header("content-length", "100")
                    .body(())
                    .unwrap(),
                false,
            )
            .unwrap();
        upload.send_data(Bytes::from_static(b"x"), false).unwrap();
        let response = response.await.unwrap();
        assert_eq!(response.status(), 413);
        assert_eq!(collect(response.into_body()).await.0, b"DENIED");
    })
    .await
}

#[tokio::test]
async fn h2_to_h2_is_duplex_and_preserves_both_trailers() {
    checked(async {
        let (addr, count, _backend) = h2_backend(|mut request, mut response| async move {
            response
                .send_informational(Response::builder().status(100).body(()).unwrap())
                .unwrap();
            response
                .send_informational(Response::builder().status(103).body(()).unwrap())
                .unwrap();
            let mut send = response
                .send_response(Response::builder().status(200).body(()).unwrap(), false)
                .unwrap();
            while let Some(data) = request.body_mut().data().await {
                let data = data.unwrap();
                request
                    .body_mut()
                    .flow_control()
                    .release_capacity(data.len())
                    .unwrap();
                send.send_data(data, false).unwrap();
            }
            let trailers = request.body_mut().trailers().await.unwrap().unwrap();
            send.send_trailers(trailers).unwrap();
        })
        .await;
        let (mut client, _driver, _server) = frontend(action(
            json!({"type":"forward", "location":addr.to_string(), "upstream_protocol":"http2"}),
        ))
        .await;
        let (mut response, mut upload) = client
            .send_request(
                Request::builder()
                    .method("POST")
                    .uri("https://example.test/")
                    .body(())
                    .unwrap(),
                false,
            )
            .unwrap();
        for status in [100, 103] {
            assert_eq!(
                std::future::poll_fn(|cx| response.poll_informational(cx))
                    .await
                    .unwrap()
                    .unwrap()
                    .status(),
                status
            );
        }
        let mut response = response.await.unwrap();
        assert_eq!(response.status(), 200);
        upload
            .send_data(Bytes::from_static(b"first"), false)
            .unwrap();
        let data = response.body_mut().data().await.unwrap().unwrap();
        assert_eq!(data, b"first".as_slice());
        response
            .body_mut()
            .flow_control()
            .release_capacity(data.len())
            .unwrap();
        upload
            .send_data(Bytes::from_static(b"second"), false)
            .unwrap();
        let mut trailers = HeaderMap::new();
        trailers.insert("x-end", HeaderValue::from_static("yes"));
        upload.send_trailers(trailers).unwrap();
        let (body, trailers) = collect(response.into_body()).await;
        assert_eq!(body, b"second");
        assert_eq!(trailers["x-end"], "yes");
        assert_eq!(count.load(Ordering::SeqCst), 1);
    })
    .await
}

#[tokio::test]
async fn h1_to_h2_streams_and_reuses_backend() {
    checked(async {
    let (addr, count, _backend) = h2_backend(|request, mut response| async move {
        assert_eq!(request.uri().authority().unwrap(), "example.test");
        let mut send = response.send_response(Response::builder().status(200).header("set-cookie", "a").header("set-cookie", "b").body(()).unwrap(), false).unwrap();
        send.send_data(Bytes::from_static(b"OK"), true).unwrap();
    }).await;
    let (mut client, server) = UnixStream::pair().unwrap();
    let _session = Task(tokio::spawn(async move {
        let http = runtime(action(json!({"type":"forward", "location":addr.to_string(), "upstream_protocol":"http2"})), Http2Config::default(), None);
        crate::http::handle_http_stream(true, None, &http, Box::new(server), &"127.0.0.1:1".parse().unwrap(), None, false).await.unwrap();
    }));
    for close in [false, true] {
        client.write_all(format!("GET / HTTP/1.1\r\nHost: example.test\r\nConnection: {}\r\n\r\n", if close { "close" } else { "keep-alive" }).as_bytes()).await.unwrap();
        let header = head(&mut client).await;
        assert!(header.starts_with(b"HTTP/1.1 200"));
        assert_eq!(String::from_utf8_lossy(&header).matches("set-cookie:").count(), 2);
        let mut wire = [0;12]; client.read_exact(&mut wire).await.unwrap();
        assert_eq!(&wire, b"2\r\nOK\r\n0\r\n\r\n");
    }
    assert_eq!(count.load(Ordering::SeqCst), 1);
}).await
}

#[tokio::test]
async fn reset_cancels_backend_and_keeps_sibling_alive() {
    checked(async {
        let (listener, addr) = backend().await;
        let (eof, got_eof) = tokio::sync::oneshot::channel();
        let _backend = Task(tokio::spawn(async move {
            let (mut io, _) = listener.accept().await.unwrap();
            let _ = head(&mut io).await;
            let n = io.read(&mut [0; 1]).await.unwrap();
            eof.send(n).unwrap();
        }));
        let mut http = runtime(
            action(json!({"type":"serve-message", "status_code":200, "content":"alive"})),
            Http2Config::default(),
            None,
        );
        http.path_configs.insert(
            "/slow/".into(),
            vec![crate::http::target::TargetHttpPathData {
                required_request_headers: Default::default(),
                http_action: action(json!({"type":"forward", "location":addr.to_string()})),
            }],
        );
        let (mut client, _driver, _server) = configured_frontend(http).await;
        let (warm, _) = client
            .send_request(
                Request::builder()
                    .uri("http://example.test/")
                    .body(())
                    .unwrap(),
                true,
            )
            .unwrap();
        assert_eq!(warm.await.unwrap().status(), 200);
        let (response, mut send) = client
            .send_request(
                Request::builder()
                    .uri("https://example.test/slow/")
                    .body(())
                    .unwrap(),
                true,
            )
            .unwrap();
        tokio::time::sleep(Duration::from_millis(40)).await;
        send.send_reset(h2::Reason::CANCEL);
        drop(response);
        assert_eq!(got_eof.await.unwrap(), 0);
        let (response, _) = client
            .send_request(
                Request::builder()
                    .uri("https://example.test/")
                    .body(())
                    .unwrap(),
                true,
            )
            .unwrap();
        assert_eq!(
            collect(response.await.unwrap().into_body()).await.0,
            b"alive"
        );
    })
    .await
}

#[tokio::test]
async fn blocked_response_does_not_starve_sibling() {
    checked(async {
        let mut http = runtime(
            action(
                json!({"type":"serve-message", "status_code":200, "content":"x".repeat(131072)}),
            ),
            Http2Config::default(),
            None,
        );
        http.path_configs.insert(
            "/fast/".into(),
            vec![crate::http::target::TargetHttpPathData {
                required_request_headers: Default::default(),
                http_action: action(
                    json!({"type":"serve-message", "status_code":200, "content":"fast"}),
                ),
            }],
        );
        http.path_configs.insert(
            "/miss".into(),
            vec![crate::http::target::TargetHttpPathData {
                required_request_headers: Default::default(),
                http_action: action(json!("close")),
            }],
        );
        let (mut client, _driver, _server) = configured_frontend(http).await;
        let (slow, _unfinished_upload) = client
            .send_request(
                Request::builder()
                    .method("POST")
                    .uri("http://example.test/slow/")
                    .body(())
                    .unwrap(),
                false,
            )
            .unwrap();
        let mut slow = slow.await.unwrap().into_body();
        let first = slow.data().await.unwrap().unwrap();
        assert_eq!(first.len(), 1024);
        assert!(tokio::time::timeout(Duration::from_millis(30), slow.data())
            .await
            .is_err());
        for _ in 0..80 {
            let (miss, mut upload) = client
                .send_request(
                    Request::builder()
                        .method("POST")
                        .uri("http://example.test/miss")
                        .body(())
                        .unwrap(),
                    false,
                )
                .unwrap();
            upload
                .send_data(Bytes::from_static(b"body"), false)
                .unwrap();
            assert_eq!(
                miss.await.unwrap_err().reason(),
                Some(h2::Reason::INTERNAL_ERROR)
            );
        }
        let (fast, _) = client
            .send_request(
                Request::builder()
                    .uri("http://example.test/fast/")
                    .body(())
                    .unwrap(),
                true,
            )
            .unwrap();
        assert_eq!(collect(fast.await.unwrap().into_body()).await.0, b"fast");
        slow.flow_control().release_capacity(first.len()).unwrap();
        assert_eq!(collect(slow).await.0.len() + first.len(), 131072);
    })
    .await;
}

#[tokio::test]
async fn reload_bounds_drain_and_joins_backend() {
    checked(async {
        let (listener, addr) = backend().await;
        let (accepted, accept) = tokio::sync::oneshot::channel();
        let (closed, close) = tokio::sync::oneshot::channel();
        let _backend = Task(tokio::spawn(async move {
            let (mut io, _) = listener.accept().await.unwrap();
            head(&mut io).await;
            accepted.send(()).unwrap();
            closed.send(io.read(&mut [0]).await.unwrap()).unwrap();
        }));
        let (generation, reload) = watch::channel(());
        let config = Http2Config {
            drain_timeout_secs: 1.try_into().unwrap(),
            ..Default::default()
        };
        let http = runtime(
            action(json!({"type":"forward", "location":addr.to_string()})),
            config,
            Some(reload),
        );
        let (mut client, _driver, mut server) = configured_frontend(http).await;
        let (response, _) = client
            .send_request(
                Request::builder()
                    .uri("http://example.test/")
                    .body(())
                    .unwrap(),
                true,
            )
            .unwrap();
        accept.await.unwrap();
        drop(generation);
        assert!(tokio::time::timeout(Duration::from_secs(3), &mut server.0)
            .await
            .unwrap()
            .unwrap()
            .is_ok());
        assert!(response.await.is_err());
        assert_eq!(close.await.unwrap(), 0);
        assert!(client.ready().await.is_err());
    })
    .await;
}

#[tokio::test]
async fn early_h1_rejection_half_closes_upload_before_response_eof() {
    checked(async {
        let (listener, addr) = backend().await;
        let _backend = Task(tokio::spawn(async move {
            let (mut io, _) = listener.accept().await.unwrap();
            head(&mut io).await;
            io.write_all(b"HTTP/1.1 413 Too Large\r\nConnection: close\r\n\r\nfirst")
                .await
                .unwrap();
            let mut discarded = Vec::new();
            io.read_to_end(&mut discarded).await.unwrap();
            io.write_all(b"last").await.unwrap();
        }));
        let (mut client, _driver, _server) = frontend(action(
            json!({"type":"forward", "location":addr.to_string()}),
        ))
        .await;
        let (response, _upload) = client
            .send_request(
                Request::builder()
                    .method("POST")
                    .uri("http://example.test/")
                    .body(())
                    .unwrap(),
                false,
            )
            .unwrap();
        let response = response.await.unwrap();
        assert_eq!(response.status(), 413);
        assert_eq!(collect(response.into_body()).await.0, b"firstlast");
    })
    .await;
}

#[tokio::test]
async fn request_validation_is_stream_local() {
    checked(async {
        let (mut client, _driver, _server) = frontend(action(
            json!({"type":"serve-message", "status_code":200, "content":"ok"}),
        ))
        .await;
        let (warm, _) = client
            .send_request(
                Request::builder()
                    .uri("http://example.test/")
                    .body(())
                    .unwrap(),
                true,
            )
            .unwrap();
        assert_eq!(warm.await.unwrap().status(), 200);
        for host in ["different.test", "example.test:bad"] {
            let (response, _) = client
                .send_request(
                    Request::builder()
                        .uri("http://example.test/")
                        .header("host", host)
                        .body(())
                        .unwrap(),
                    true,
                )
                .unwrap();
            assert_eq!(
                response.await.unwrap_err().reason(),
                Some(h2::Reason::PROTOCOL_ERROR)
            );
        }
        let (response, _) = client
            .send_request(
                Request::builder()
                    .method("CONNECT")
                    .uri("example.test:443")
                    .body(())
                    .unwrap(),
                true,
            )
            .unwrap();
        assert_eq!(
            response.await.unwrap_err().reason(),
            Some(h2::Reason::PROTOCOL_ERROR)
        );
        let (response, _) = client
            .send_request(
                Request::builder()
                    .uri("http://example.test/")
                    .body(())
                    .unwrap(),
                true,
            )
            .unwrap();
        assert_eq!(collect(response.await.unwrap().into_body()).await.0, b"ok");
    })
    .await;
}

#[tokio::test]
async fn backend_push_is_disabled_and_violations_fail_the_exchange() {
    checked(async {
        let (listener, addr) = backend().await;
        let (checked_settings, settings) = tokio::sync::oneshot::channel();
        let _backend = Task(tokio::spawn(async move {
            let (mut io, _) = listener.accept().await.unwrap();
            let mut preface = [0; 24];
            io.read_exact(&mut preface).await.unwrap();
            assert_eq!(&preface, b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n");
            io.write_all(&[0, 0, 0, 4, 0, 0, 0, 0, 0]).await.unwrap();
            let mut disabled = false;
            loop {
                let mut frame = [0; 9];
                io.read_exact(&mut frame).await.unwrap();
                let size =
                    ((frame[0] as usize) << 16) | ((frame[1] as usize) << 8) | frame[2] as usize;
                let mut payload = vec![0; size];
                io.read_exact(&mut payload).await.unwrap();
                if frame[3] == 4 && frame[4] == 0 {
                    disabled = payload.as_chunks::<6>().0.contains(&[0, 2, 0, 0, 0, 0]);
                    io.write_all(&[0, 0, 0, 4, 1, 0, 0, 0, 0]).await.unwrap();
                }
                if frame[3] == 1 {
                    break;
                }
            }
            checked_settings.send(disabled).unwrap();
            let mut push = vec![
                0, 0, 21, 5, 4, 0, 0, 0, 1, 0, 0, 0, 2, 0x82, 0x86, 0x84, 0x41, 12,
            ];
            push.extend_from_slice(b"example.test");
            io.write_all(&push).await.unwrap();
            let mut remainder = Vec::new();
            let _ = io.read_to_end(&mut remainder).await;
        }));
        let (mut client, _driver, _server) = frontend(action(
            json!({"type":"forward", "location":addr.to_string(), "upstream_protocol":"http2"}),
        ))
        .await;
        let (response, _) = client
            .send_request(
                Request::builder()
                    .uri("http://example.test/")
                    .body(())
                    .unwrap(),
                true,
            )
            .unwrap();
        assert!(settings.await.unwrap());
        assert_eq!(
            response.await.unwrap_err().reason(),
            Some(h2::Reason::INTERNAL_ERROR)
        );
    })
    .await;
}

#[tokio::test]
async fn goaway_drains_accepted_streams_without_replay() {
    checked(async {
        let (listener, addr) = backend().await;
        let accepted = Arc::new(AtomicUsize::new(0));
        let count = accepted.clone();
        let _backend = Task(tokio::spawn(async move {
            for _ in 0..2 {
                let (io, _) = listener.accept().await.unwrap();
                let mut connection = h2::server::handshake(io).await.unwrap();
                let (_, mut response) = connection.accept().await.unwrap().unwrap();
                count.fetch_add(1, Ordering::SeqCst);
                let mut body = response
                    .send_response(Response::builder().status(200).body(()).unwrap(), false)
                    .unwrap();
                connection.graceful_shutdown();
                body.send_data(Bytes::from_static(b"accepted"), true)
                    .unwrap();
                while connection.accept().await.is_some() {}
            }
        }));
        let (mut client, _driver, _server) = frontend(action(
            json!({"type":"forward", "location":addr.to_string(), "upstream_protocol":"http2"}),
        ))
        .await;
        let mut completed = 0;
        for _ in 0..3 {
            let (response, _) = client
                .send_request(
                    Request::builder()
                        .uri("http://example.test/")
                        .body(())
                        .unwrap(),
                    true,
                )
                .unwrap();
            let response = response.await;
            if let Ok(response) = response {
                assert_eq!(response.status(), 200);
                assert_eq!(collect(response.into_body()).await.0, b"accepted");
                completed += 1;
            } else {
                assert_eq!(
                    response.unwrap_err().reason(),
                    Some(h2::Reason::INTERNAL_ERROR)
                );
            }
            if completed == 2 {
                break;
            }
        }
        assert_eq!(completed, 2);
        assert_eq!(accepted.load(Ordering::SeqCst), 2);
    })
    .await;
}

#[tokio::test]
async fn backend_admission_is_bounded_and_recovers_after_reset() {
    checked(async {
        let (listener, addr) = backend().await;
        let (accepted, accept) = tokio::sync::oneshot::channel();
        let _backend = Task(tokio::spawn(async move {
            let (mut io, _) = listener.accept().await.unwrap();
            head(&mut io).await;
            accepted.send(()).unwrap();
            let mut bytes = Vec::new();
            io.read_to_end(&mut bytes).await.unwrap();
            let (mut io, _) = listener.accept().await.unwrap();
            head(&mut io).await;
            io.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n")
                .await
                .unwrap();
        }));
        let config = Http2Config {
            max_backend_connections: 1.try_into().unwrap(),
            ..Default::default()
        };
        let mut http = runtime(
            action(json!({"type":"forward","location":addr.to_string()})),
            config,
            None,
        );
        http.path_configs.insert(
            "/warm".into(),
            vec![crate::http::target::TargetHttpPathData {
                required_request_headers: Default::default(),
                http_action: action(
                    json!({"type":"serve-message","status_code":200,"content":"ok"}),
                ),
            }],
        );
        let (mut client, _driver, _server) = configured_frontend(http).await;
        let (warm, _) = client
            .send_request(
                Request::builder()
                    .uri("http://example.test/warm")
                    .body(())
                    .unwrap(),
                true,
            )
            .unwrap();
        assert_eq!(warm.await.unwrap().status(), 200);
        let request = || {
            Request::builder()
                .uri("http://example.test/")
                .body(())
                .unwrap()
        };
        let (first, mut cancel) = client.send_request(request(), true).unwrap();
        accept.await.unwrap();
        let (overloaded, _) = client.send_request(request(), true).unwrap();
        assert_eq!(
            overloaded.await.unwrap_err().reason(),
            Some(h2::Reason::INTERNAL_ERROR)
        );
        cancel.send_reset(h2::Reason::CANCEL);
        drop(first);
        for _ in 0..20 {
            tokio::time::sleep(Duration::from_millis(10)).await;
            let (response, _) = client.send_request(request(), true).unwrap();
            match response.await {
                Ok(response) => {
                    assert_eq!(response.status(), 200);
                    return;
                }
                Err(e) => assert_eq!(e.reason(), Some(h2::Reason::INTERNAL_ERROR)),
            }
        }
        panic!("backend permit was not released");
    })
    .await;
}

#[tokio::test]
async fn local_bodyless_statuses_and_config_validation() {
    checked(async {
        for status in [204, 205, 304] {
            let (mut client, _driver, _server) = frontend(action(
                json!({"type":"serve-message", "status_code":status, "content":"not on wire"}),
            ))
            .await;
            for method in ["GET", "HEAD"] {
                let (response, _) = client
                    .send_request(
                        Request::builder()
                            .method(method)
                            .uri("http://example.test/")
                            .body(())
                            .unwrap(),
                        true,
                    )
                    .unwrap();
                let response = response.await.unwrap();
                assert_eq!(response.status().as_u16(), status);
                assert!(collect(response.into_body()).await.0.is_empty());
            }
        }
        for fields in [
            json!({"connection":"close"}),
            json!({"content-length":"100"}),
        ] {
            assert!(serde_json::from_value::<HttpPathAction>(json!({
                "type":"serve-message", "status_code":200,
                "content":"short", "response_headers":fields
            }))
            .is_err());
            let mut action =
                action(json!({"type":"serve-message", "status_code":200, "content":"short"}));
            let TargetHttpActionData::ServeMessage {
                response_headers, ..
            } = &mut action
            else {
                unreachable!()
            };
            *response_headers = serde_json::from_value(fields).unwrap();
            let http = runtime(action, Http2Config::default(), None);
            assert!(validate_config(&http).is_err());
        }
    })
    .await;
}

#[tokio::test]
async fn directory_not_found_preflight_validates_id_headers() {
    for name in [
        "keep-alive",
        "Proxy-Connection",
        "http2-settings",
        "te",
        "bad:name",
        "",
    ] {
        for content in [Some("Not Found"), Some(""), None] {
            let directory = TargetHttpActionData::ServeDirectory {
                path: ".".into(),
                not_found_content: content.map(str::to_owned),
                response_headers: Default::default(),
                response_id_header_name: Some(name.into()),
            };
            let http = runtime(directory, Http2Config::default(), None);
            assert_eq!(
                validate_config(&http).is_err(),
                content.is_some(),
                "{name}, {content:?}"
            );
        }
    }
}

#[tokio::test]
async fn directory_not_found_preflight_counts_generated_headers() {
    let config: Http2Config = serde_json::from_value(json!({"max_header_list_size":1024})).unwrap();
    // 864 + (27-byte ID + 32 overhead) + (text/plain: 54) + (length: 47) = 1024.
    for (name_len, accepted) in [(864, true), (865, false), (920, false)] {
        for routed in [false, true] {
            let directory = action(json!({
                "type":"serve-directory", "path":".", "not_found_content":"Not Found",
                "response_id_header_name":"x".repeat(name_len),
                "response_headers":{"x-file-only":"f".repeat(950)}
            }));
            let mut http = runtime(TargetHttpActionData::CloseConnection, config, None);
            if routed {
                http.path_configs.insert(
                    "/files".into(),
                    vec![crate::http::target::TargetHttpPathData {
                        required_request_headers: Default::default(),
                        http_action: directory,
                    }],
                );
            } else {
                http.default_http_action = directory;
            }
            assert_eq!(
                validate_config(&http).is_ok(),
                accepted,
                "{name_len}, routed: {routed}"
            );
        }
    }
}

#[tokio::test]
async fn routing_uses_path_segments_and_ignores_queries() {
    checked(async {
        let message = |content| {
            action(json!({
                "type":"serve-message", "status_code":200, "content":content
            }))
        };
        let mut http = runtime(message("default"), Http2Config::default(), None);
        for (path, content) in [("/", "root"), ("/api", "api"), ("/api/deep", "deep")] {
            http.path_configs.insert(
                path.into(),
                vec![crate::http::target::TargetHttpPathData {
                    required_request_headers: Default::default(),
                    http_action: message(content),
                }],
            );
        }
        let (mut client, _driver, _server) = configured_frontend(http).await;
        for (path, expected) in [
            ("/api?next=/apiary", "api"),
            ("/apiary", "root"),
            ("/api/deeper", "api"),
            ("/api/deep?x=1", "deep"),
            ("/api/deep/file", "deep"),
        ] {
            let request = Request::builder()
                .uri(format!("https://example.test{path}"))
                .body(())
                .unwrap();
            let (response, _) = client.send_request(request, true).unwrap();
            assert_eq!(
                collect(response.await.unwrap().into_body()).await.0,
                expected.as_bytes()
            );
        }
    })
    .await;
}

#[tokio::test]
async fn duplicate_route_headers_fail_before_upstream_io_and_keep_siblings_alive() {
    checked(async {
        let (listener, address) = backend().await;
        let mut http = runtime(
            action(json!({"type":"serve-message", "status_code":200, "content":"default"})),
            Http2Config::default(),
            None,
        );
        http.path_configs.insert(
            "/api".into(),
            vec![crate::http::target::TargetHttpPathData {
                required_request_headers: std::collections::HashMap::from([
                    (
                        "x-key".into(),
                        crate::config::HttpValueMatch::Single("secret".into()),
                    ),
                    ("x-other".into(), crate::config::HttpValueMatch::Any),
                ]),
                http_action: action(json!({"type":"forward", "location":address.to_string()})),
            }],
        );
        let (mut client, _driver, _server) = configured_frontend(http).await;
        let (warm, _) = client
            .send_request(
                Request::builder()
                    .uri("http://example.test/")
                    .body(())
                    .unwrap(),
                true,
            )
            .unwrap();
        assert_eq!(warm.await.unwrap().status(), 200);
        for include_other in [false, true] {
            for values in [
                ["wrong", "secret"],
                ["secret", "wrong"],
                ["secret", "secret"],
            ] {
                let mut request = Request::builder()
                    .uri("https://example.test/api")
                    .header("x-key", values[0])
                    .header("x-key", values[1]);
                if include_other {
                    request = request.header("x-other", "present");
                }
                let (response, _) = client
                    .send_request(request.body(()).unwrap(), true)
                    .unwrap();
                assert_eq!(
                    response.await.unwrap_err().reason(),
                    Some(h2::Reason::INTERNAL_ERROR)
                );
            }
        }
        assert!(
            tokio::time::timeout(Duration::from_millis(5), listener.accept())
                .await
                .is_err()
        );
        let (response, _) = client
            .send_request(
                Request::builder()
                    .uri("https://example.test/api")
                    .header("x-key", "secret")
                    .body(())
                    .unwrap(),
                true,
            )
            .unwrap();
        assert_eq!(
            collect(response.await.unwrap().into_body()).await.0,
            b"default"
        );
    })
    .await;
}

#[tokio::test]
async fn retired_generation_does_not_wait_for_h2_preface() {
    let (generation, retired) = watch::channel(());
    let http = runtime(
        action(json!({"type":"serve-message", "status_code":200, "content":"ok"})),
        Http2Config::default(),
        Some(retired),
    );
    let target = Arc::new(TargetData {
        tcp_nodelay: true,
        tcp_keepalive: None,
        action_data: TargetActionData::Http(Box::new(http)),
    });
    let (_peer, io) = UnixStream::pair().unwrap();
    let mut server = Task(tokio::spawn(handle(
        Box::new(io),
        "127.0.0.1:1".parse().unwrap(),
        target,
        None,
    )));
    tokio::task::yield_now().await;
    drop(generation);
    assert!(tokio::time::timeout(Duration::from_secs(1), &mut server.0)
        .await
        .unwrap()
        .unwrap()
        .is_ok());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn cancelled_h2_sections_do_not_poison_reuse_or_siblings() {
    checked(async {
        let (finish, finished) = watch::channel(false);
        let (addr, count, _backend) = h2_backend(move |request, mut response| {
            let mut finished = finished.clone();
            async move {
                if request.uri().path() == "/cancel" {
                    response
                        .send_informational(Response::builder().status(103).body(()).unwrap())
                        .unwrap();
                    let _ = std::future::poll_fn(|cx| response.poll_reset(cx)).await;
                } else {
                    response
                        .send_informational(Response::builder().status(103).body(()).unwrap())
                        .unwrap();
                    if !*finished.borrow() {
                        finished.changed().await.unwrap();
                    }
                    let mut send = response
                        .send_response(Response::builder().status(200).body(()).unwrap(), false)
                        .unwrap();
                    send.send_data(Bytes::from_static(b"sibling"), true)
                        .unwrap();
                }
            }
        })
        .await;
        let config = Http2Config {
            max_backend_connections: 2.try_into().unwrap(),
            ..Default::default()
        };
        let (mut client, _driver, _server) = configured_frontend(runtime(
            action(
                json!({"type":"forward", "location":addr.to_string(), "upstream_protocol":"http2"}),
            ),
            config,
            None,
        ))
        .await;
        let (mut sibling, _) = client
            .send_request(
                Request::builder()
                    .uri("http://example.test/sibling")
                    .body(())
                    .unwrap(),
                true,
            )
            .unwrap();
        assert_eq!(
            std::future::poll_fn(|cx| sibling.poll_informational(cx))
                .await
                .unwrap()
                .unwrap()
                .status(),
            103
        );
        for _ in 0..4 {
            let (mut response, mut cancel) = client
                .send_request(
                    Request::builder()
                        .uri("http://example.test/cancel")
                        .body(())
                        .unwrap(),
                    true,
                )
                .unwrap();
            assert_eq!(
                std::future::poll_fn(|cx| response.poll_informational(cx))
                    .await
                    .unwrap()
                    .unwrap()
                    .status(),
                103
            );
            cancel.send_reset(h2::Reason::CANCEL);
            drop(response);
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        finish.send(true).unwrap();
        assert_eq!(
            collect(sibling.await.unwrap().into_body()).await.0,
            b"sibling"
        );
        assert_eq!(count.load(Ordering::SeqCst), 1);
    })
    .await;
}

#[tokio::test]
async fn cold_connect_waiters_share_an_absolute_setup_deadline() {
    checked(async {
        let (listener, addr) = backend().await;
        let _backend = Task(tokio::spawn(async move {
            let mut sockets = Vec::new();
            loop { sockets.push(listener.accept().await.unwrap().0); }
        }));
        let config = Http2Config { connect_timeout_secs: 1.try_into().unwrap(), ..Default::default() };
        let (mut client, _driver, _server) = configured_frontend(runtime(action(json!({"type":"forward", "upstream_protocol":"http2", "location":{"address":addr.to_string(), "client_tls":{"verify":false}}})), config, None)).await;
        let start = tokio::time::Instant::now();
        let mut responses = Vec::new();
        for _ in 0..8 {
            responses.push(client.send_request(Request::builder().uri("http://example.test/").body(()).unwrap(), true).unwrap().0);
        }
        tokio::time::timeout(Duration::from_secs(3), async {
            for response in responses { assert_eq!(response.await.unwrap_err().reason(), Some(h2::Reason::INTERNAL_ERROR)); }
        }).await.expect("slot waiters exceeded their connect deadline");
        assert!(start.elapsed() < Duration::from_secs(3));
    }).await;
}

#[tokio::test]
async fn h1_overload_writes_nothing() {
    let mut context = testing_context();
    context.backends = Arc::new(Semaphore::new(0));
    let action =
        action(json!({"type":"forward", "upstream_protocol":"http2", "location":"127.0.0.1:1"}));
    let mut output = crate::http::bridge::H1Response::new(Vec::new(), http::Method::GET, false);
    let mut body = crate::http::bridge::H1Body::new(
        &b""[..],
        crate::http::line_reader::LineReader::new(),
        crate::http::bridge::Framing::Empty,
        65536,
    );
    assert!(exchange::forward(
        &context,
        exchange::Plan {
            action: &action,
            base_path: "/",
            request_id: "test"
        },
        Request::builder()
            .uri("http://example.test/")
            .body(())
            .unwrap(),
        &mut body,
        &mut output,
        false
    )
    .await
    .is_err());
    assert!(output.body.io.is_empty());
}

#[test]
fn redirect_requires_path_boundary() {
    for (base_path, prefix, input, expected) in [
        (
            "/public",
            "/internal",
            "/internal-other/x",
            "/internal-other/x",
        ),
        ("/public", "/internal", "/internal/x", "/public/x"),
        ("/public", "/", "//other.example/x", "//other.example/x"),
        ("/public", "/", "/\\other.example/x", "/\\other.example/x"),
        ("/public", "/", "/\tnext", "/public/\tnext"),
        ("/public", "/", "/\t/other.example", "/\t/other.example"),
        ("/public", "/", "/\t\\other.example", "/\t\\other.example"),
        ("/public", "/", "/\t\t/other.example", "/\t\t/other.example"),
        (
            "/",
            "/internal",
            "/internal/\\other.example/x/",
            "/other.example/x/",
        ),
        (
            "/",
            "/internal",
            "/internal/\t/\\other.example/x/",
            "/other.example/x/",
        ),
        ("/public", "/", "/next", "/public/next"),
        (
            "/",
            "/internal",
            "/internal//other.example/x/",
            "/other.example/x/",
        ),
    ] {
        let action =
            action(json!({"type":"forward","location":"localhost:80","replacement_path":prefix}));
        let plan = exchange::Plan {
            action: &action,
            base_path,
            request_id: "test",
        };
        let mut response = Response::builder()
            .header("location", input)
            .body(())
            .unwrap();
        plan.response(&mut response, 8192).unwrap();
        assert_eq!(response.headers()["location"], expected);
    }
}

#[tokio::test(start_paused = true)]
async fn h2_idle_timeout_restarts_after_a_running_request() {
    let mut http = runtime(
        action(json!({"type":"serve-message", "status_code":200, "content":"x".repeat(131072)})),
        Http2Config::default(),
        None,
    );
    http.http_timeouts.keepalive_idle_timeout_secs = std::num::NonZeroU64::new(5);
    let (mut client, _driver, mut server) = configured_frontend(http).await;
    let request = Request::builder()
        .uri("http://example.test/")
        .body(())
        .unwrap();
    let (response, _) = client.send_request(request, true).unwrap();
    let mut response = response.await.unwrap();
    let first = response.body_mut().data().await.unwrap().unwrap();
    assert_eq!(first.len(), 1024);
    tokio::time::advance(Duration::from_secs(6)).await;
    assert!(!server.0.is_finished());
    response
        .body_mut()
        .flow_control()
        .release_capacity(first.len())
        .unwrap();
    assert_eq!(
        collect(response.into_body()).await.0.len() + first.len(),
        131072
    );
    let start = tokio::time::Instant::now();
    tokio::time::timeout(Duration::from_secs(6), &mut server.0)
        .await
        .unwrap()
        .unwrap()
        .unwrap();
    assert_eq!(start.elapsed(), Duration::from_secs(5));
}
