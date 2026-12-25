use super::super::tests::{
    action, collect, configured_frontend, h2_backend, head, http_target, is_proxy_reset, runtime,
    shared_frontend, testing_context,
};
use super::super::Context;
use super::*;
use crate::test_util::{checked, listener as backend, Task};
use http::{Request, Response};
use serde_json::json;
use std::sync::atomic::AtomicUsize;
use tokio::io::AsyncWriteExt;

fn upstream_request() -> Request<()> {
    Request::builder()
        .uri("http://example.test/")
        .body(())
        .unwrap()
}

async fn finish_upstream(open: OpenRequest) {
    let OpenRequest { response, .. } = open;
    let response = response.await.unwrap();
    assert_eq!(response.status(), 200);
    assert!(collect(response.into_body()).await.0.is_empty());
}

fn upstream(addr: std::net::SocketAddr) -> TargetHttpActionData {
    action(json!({"type":"forward", "location":addr.to_string(), "upstream_protocol":"http2"}))
}

fn limited(limit: usize) -> Context {
    let mut context = testing_context();
    context.config.max_backend_connections = limit.try_into().unwrap();
    context.physical_backends = Arc::new(Semaphore::new(limit));
    context
}

async fn open(context: &Context, action: &TargetHttpActionData) -> std::io::Result<OpenRequest> {
    context
        .clients
        .open(action, upstream_request(), true, context)
        .await
}

async fn idle(context: &Context, addr: std::net::SocketAddr, count: usize) {
    for _ in 0..count {
        finish_upstream(open(context, &upstream(addr)).await.unwrap()).await;
    }
}

async fn responding_backend() -> (std::net::SocketAddr, Arc<AtomicUsize>, Task<()>) {
    h2_backend(|_, mut response| async move {
        response.send_response(Response::new(()), true).unwrap();
    })
    .await
}

fn refused(context: &Context, action: &TargetHttpActionData) -> std::io::Error {
    use futures::FutureExt;
    match open(context, action).now_or_never() {
        Some(Err(error)) => error,
        Some(Ok(_)) => panic!("over-limit action was accepted"),
        None => panic!("action waited for a permit"),
    }
}

#[tokio::test]
async fn upstream_action_limit_refuses_a_busy_seventeenth() {
    checked(async {
        let (addr, _, _backend) = h2_backend(|_, _| std::future::pending()).await;
        let context = limited(32);
        let mut running = Vec::new();
        for _ in 0..16 {
            running.push(open(&context, &upstream(addr)).await.unwrap());
        }
        let error = refused(&context, &upstream(addr));
        assert_eq!(error.kind(), std::io::ErrorKind::WouldBlock);
        assert_eq!(error.to_string(), "Too many active upstream actions");
    })
    .await;
}

#[tokio::test]
async fn empty_upstream_action_eviction_does_not_wait_for_a_permit() {
    checked(async {
        let (_closed, dead) = crate::test_util::closed_port();
        let context = limited(1);
        for _ in 0..16 {
            assert!(open(&context, &upstream(dead)).await.is_err());
        }
        let (addr, _, _backend) = responding_backend().await;
        let mut other = limited(1);
        other.physical_backends = context.physical_backends.clone();
        let _running = open(&other, &upstream(addr)).await.unwrap();
        let error = refused(&context, &upstream(dead));
        assert_eq!(error.to_string(), "max_backend_connections reached");
    })
    .await;
}

#[tokio::test]
async fn unhealthy_upstream_action_does_not_wait_for_a_permit() {
    checked(async {
        let context = limited(1);
        let (addr, _, backend) = h2_backend(|_, _| std::future::pending()).await;
        let existing = upstream(addr);
        let request = open(&context, &existing).await.unwrap();
        drop(backend);
        assert!(request.response.await.is_err());

        let (addr, _, _backend) = responding_backend().await;
        let mut other = limited(1);
        other.physical_backends = context.physical_backends.clone();
        let _running = open(&other, &upstream(addr)).await.unwrap();
        let error = refused(&context, &existing);
        assert_eq!(error.to_string(), "max_backend_connections reached");
    })
    .await;
}

#[tokio::test]
async fn idle_upstream_actions_allow_two_new_actions_together() {
    checked(async {
        for limit in [16, 32] {
            let (addr, count, _backend) = responding_backend().await;
            let context = limited(limit);
            idle(&context, addr, 16).await;
            let (first, second) = (upstream(addr), upstream(addr));
            let (a, b) = tokio::join!(open(&context, &first), open(&context, &second));
            tokio::join!(finish_upstream(a.unwrap()), finish_upstream(b.unwrap()));
            assert_eq!(count.load(Ordering::SeqCst), 18);
        }
    })
    .await;
}

#[tokio::test]
async fn upstream_shared_limit_skips_ended_driver() {
    checked(async {
        let a = limited(31);
        let mut b = limited(31);
        b.physical_backends = a.physical_backends.clone();
        let (dead, _, driver) = h2_backend(|_, _| std::future::pending()).await;
        let request = open(&a, &upstream(dead)).await.unwrap();
        drop(driver);
        assert!(request.response.await.is_err());
        drop(request._client);
        let (addr, _, _backend) = responding_backend().await;
        idle(&a, addr, 15).await;
        idle(&b, addr, 16).await;
        assert_eq!(a.physical_backends.available_permits(), 0);
        tokio::join!(idle(&a, addr, 1), idle(&b, addr, 1));
    })
    .await;
}

#[tokio::test]
async fn upstream_shared_limit_skips_failed_connect() {
    checked(async {
        let a = limited(15);
        let mut b = limited(15);
        b.physical_backends = a.physical_backends.clone();
        let (_closed, dead) = crate::test_util::closed_port();
        for _ in 0..2 {
            let error = open(&a, &upstream(dead)).await.err().unwrap();
            assert_eq!(error.kind(), io::ErrorKind::ConnectionRefused);
            let expected = format!("cannot reach {dead}: ");
            assert!(error.to_string().starts_with(&expected), "{error}");
        }
        let (addr, _, _backend) = responding_backend().await;
        idle(&a, addr, 14).await;
        let _running = open(&b, &upstream(addr)).await.unwrap();
        idle(&a, addr, 1).await;
    })
    .await;
}

#[tokio::test]
async fn upstream_aborted_driver_releases_connection_and_allows_retry() {
    checked(async {
        let context = limited(1);
        let (addr, _, _backend) = responding_backend().await;
        let action = upstream(addr);
        let request = open(&context, &action).await.unwrap();
        request._client.driver.abort();
        assert!(request.response.await.is_err());
        assert_eq!(context.physical_backends.available_permits(), 1);
        finish_upstream(open(&context, &action).await.unwrap()).await;
    })
    .await;
}

#[tokio::test]
async fn upstream_cancelled_connect_releases_permits() {
    use futures::FutureExt;
    checked(async {
        let context = limited(16);
        let (addr, _, _backend) = responding_backend().await;
        idle(&context, addr, 16).await;
        let (_listener, pending) = backend().await;
        for exhausted in [false, true] {
            if exhausted {
                while tokio::task::consume_budget().now_or_never().is_some() {}
            }
            assert!(open(&context, &upstream(pending)).now_or_never().is_none());
            assert_eq!(context.physical_backends.available_permits(), 1);
            assert_eq!(context.clients.live.available_permits(), 1);
            idle(&context, addr, 1).await;
        }
    })
    .await;
}

#[tokio::test]
async fn upstream_same_action_shares_last_idle_connection_slot() {
    checked(async {
        let context = limited(16);
        let (addr, count, _backend) = responding_backend().await;
        let mut running = Vec::new();
        for _ in 0..15 {
            running.push(open(&context, &upstream(addr)).await.unwrap());
        }
        idle(&context, addr, 1).await;
        let new = upstream(addr);
        let (a, b) = tokio::join!(open(&context, &new), open(&context, &new));
        tokio::join!(finish_upstream(a.unwrap()), finish_upstream(b.unwrap()));
        assert_eq!(count.load(Ordering::SeqCst), 17);
        for request in running {
            finish_upstream(request).await;
        }
    })
    .await;
}

#[tokio::test]
async fn upstream_small_limit_reclaims_only_idle_connections() {
    checked(async {
        let context = limited(2);
        let (addr, _, _backend) = responding_backend().await;
        idle(&context, addr, 2).await;
        let a = open(&context, &upstream(addr)).await.unwrap();
        let b = open(&context, &upstream(addr)).await.unwrap();
        let error = refused(&context, &upstream(addr));
        assert_eq!(error.to_string(), "max_backend_connections reached");
        tokio::join!(finish_upstream(a), finish_upstream(b));
    })
    .await;
}

#[tokio::test]
async fn upstream_unhealthy_connection_drains_while_replaced() {
    checked(async {
        let context = limited(2);
        let (addr, count, _backend) = responding_backend().await;
        let action = upstream(addr);
        let first = open(&context, &action).await.unwrap();
        first._client.healthy.store(false, Ordering::Release);
        let second = open(&context, &action).await.unwrap();
        assert_eq!(context.physical_backends.available_permits(), 0);
        tokio::join!(finish_upstream(first), finish_upstream(second));
        assert_eq!(count.load(Ordering::SeqCst), 2);
        assert_eq!(context.physical_backends.available_permits(), 1);
    })
    .await;
}

#[tokio::test]
async fn upstream_eviction_transfers_permits_past_waiter() {
    checked(async {
        let (addr, _, _backend) = responding_backend().await;
        for count in [1, 16] {
            let context = limited(count);
            idle(&context, addr, count).await;
            let mut other = std::pin::pin!(context.physical_backends.clone().acquire_owned());
            assert!(futures::poll!(&mut other).is_pending());
            idle(&context, addr, 2).await;
            assert!(futures::poll!(&mut other).is_pending());
        }
    })
    .await;
}

#[tokio::test]
async fn upstream_unhealthy_idle_replacement_keeps_permits_past_waiter() {
    checked(async {
        let context = limited(1);
        let (addr, count, _backend) = responding_backend().await;
        let action = upstream(addr);
        let first = open(&context, &action).await.unwrap();
        first._client.healthy.store(false, Ordering::Release);
        finish_upstream(first).await;
        let mut other = std::pin::pin!(context.physical_backends.clone().acquire_owned());
        assert!(futures::poll!(&mut other).is_pending());
        finish_upstream(open(&context, &action).await.unwrap()).await;
        assert!(futures::poll!(&mut other).is_pending());
        assert_eq!(count.load(Ordering::SeqCst), 2);
    })
    .await;
}

#[tokio::test]
async fn upstream_h1_skips_empty_entries_and_keeps_permit_past_waiter() {
    checked(async {
        let context = limited(1);
        let (_closed, dead) = crate::test_util::closed_port();
        for _ in 0..2 {
            assert!(open(&context, &upstream(dead)).await.is_err());
        }
        let (addr, _, _backend) = responding_backend().await;
        idle(&context, addr, 1).await;
        let mut other = std::pin::pin!(context.physical_backends.clone().acquire_owned());
        assert!(futures::poll!(&mut other).is_pending());
        let _permit = context
            .clients
            .acquire_h1(&context.physical_backends)
            .unwrap();
        assert!(futures::poll!(&mut other).is_pending());
        assert_eq!(context.clients.live.available_permits(), 16);
    })
    .await;
}

#[tokio::test]
async fn upstream_h1_reclaims_idle_h2_connection() {
    checked(async {
        let (addr, count, _backend) = responding_backend().await;
        let (listener, h1) = backend().await;
        let mut other = limited(1);
        let mut http = runtime(upstream(addr), other.config, None);
        other.physical_backends = http.h2_admission.physical_backends.clone();
        http.path_configs.insert(
            "/h1".into(),
            vec![crate::http::target::TargetHttpPathData {
                required_request_headers: Default::default(),
                http_action: action(json!({"type":"forward","location":h1.to_string()})),
            }],
        );
        let (mut client, _driver, _proxy) = configured_frontend(http).await;
        let (response, _) = client.send_request(upstream_request(), true).unwrap();
        assert_eq!(response.await.unwrap().status(), 200);
        let request = Request::builder()
            .uri("http://example.test/h1")
            .body(())
            .unwrap();
        let (response, _) = client.send_request(request, true).unwrap();
        let (mut io, _) = listener.accept().await.unwrap();
        head(&mut io).await;
        let error = refused(&other, &upstream(addr));
        assert_eq!(error.to_string(), "max_backend_connections reached");
        io.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nh1")
            .await
            .unwrap();
        let response = response.await.unwrap();
        assert_eq!(response.status(), 200);
        assert_eq!(collect(response.into_body()).await.0, b"h1");
        let (response, _) = client.send_request(upstream_request(), true).unwrap();
        assert_eq!(response.await.unwrap().status(), 200);
        assert_eq!(count.load(Ordering::SeqCst), 2);
    })
    .await;
}

#[tokio::test]
async fn a_request_to_an_h1_backend_refused_by_the_physical_limit_keeps_the_turn() {
    use crate::config::Http2Config;
    checked(async {
        let (listener, addr) = backend().await;
        let _responder = Task(tokio::spawn(async move {
            let (mut io, _) = listener.accept().await.unwrap();
            head(&mut io).await;
            io.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n")
                .await
                .unwrap();
        }));
        let http = runtime(
            // Nothing listens on port 0, so moving on to the second destination fails.
            action(json!({"type":"forward","locations":[addr.to_string(), "127.0.0.1:0"]})),
            Http2Config {
                max_backend_connections: 1.try_into().unwrap(),
                ..Default::default()
            },
            None,
        );
        // Takes the only permit for a physical connection and leaves the exchange limit
        // free, so that the check before the destination refuses the request.
        let physical = http
            .h2_admission
            .physical_backends
            .clone()
            .acquire_owned()
            .await
            .unwrap();
        let target = http_target(http);
        let (mut client, _driver, _proxy) = shared_frontend(target.clone()).await;
        let (response, _) = client.send_request(upstream_request(), true).unwrap();
        assert!(is_proxy_reset(&response.await.unwrap_err()));
        drop(physical);
        // An unanswered request ends its connection, so the next one comes from a new client.
        let (mut client, _driver, _proxy) = shared_frontend(target).await;
        let (response, _) = client.send_request(upstream_request(), true).unwrap();
        assert_eq!(response.await.unwrap().status(), 200);
    })
    .await;
}
