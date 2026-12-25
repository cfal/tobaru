//! Checks backend validation during HTTP target preparation.
use super::*;
use serde_json::{json, Value};
use std::io;

async fn prepare(target: Value) -> io::Result<impl std::future::Future<Output = io::Result<()>>> {
    prepare_tcp_server(
        ListenerSettings {
            address: "127.0.0.1:0".parse().unwrap(),
            use_iptables: false,
            tcp_nodelay: true,
            tcp_keepalive: TcpKeepaliveOption::default(),
            max_connections: None,
        },
        vec![serde_json::from_value(target).unwrap()],
        Arc::default(),
        &crate::tunnel::Registry::default(),
    )
    .await
}

#[tokio::test]
async fn prepared_http_backends_reject_invalid_names_and_unbound_tunnels() {
    let tunnel = json!({"server":"hub","peer":"edge","service":"web"});
    for (location, message) in [
        (
            json!({"address":"127.0.0.1:443","client_tls":{"sni_hostname":"backend.0xff"}}),
            r#"Invalid backend TLS server name "backend.0xff" for "127.0.0.1:443"; configure a valid sni_hostname"#,
        ),
        (
            json!({"tunnel":tunnel,"client_tls":true}),
            "Tunnel origin TLS requires an explicit valid sni_hostname",
        ),
        (
            json!({"tunnel":tunnel}),
            "Unresolved or unauthorized tunnel destination",
        ),
    ] {
        let action = json!({"type":"forward","location":location});
        for target in [
            json!({"allowlist":"127.0.0.1/32","default_http_action":action}),
            json!({"allowlist":"127.0.0.1/32","default_http_action":"close","http_paths":{"/":{"http_action":action}}}),
        ] {
            let error = prepare(target)
                .await
                .err()
                .expect("invalid backend accepted");
            assert_eq!(error.kind(), io::ErrorKind::InvalidInput);
            assert_eq!(error.to_string(), message);
        }
    }
}

#[tokio::test]
async fn http1_only_target_checks_http2_backend_limits() {
    let target = |limit: u32| {
        json!({
            "allowlist": "127.0.0.1/32",
            "http_protocols": ["http1"],
            "http2": {"max_backend_connections": limit},
            "default_http_action": {
                "type": "forward", "upstream_protocol": "http2", "location": "127.0.0.1:443"
            }
        })
    };
    drop(prepare(target(65536)).await.unwrap());
    let error = prepare(target(65537))
        .await
        .err()
        .expect("invalid limit accepted");
    assert_eq!(error.kind(), std::io::ErrorKind::Other);
    assert_eq!(error.to_string(), "HTTP/2 limits exceed supported bounds");
}

#[tokio::test]
async fn http2_backend_rejects_http1_alpn() {
    let error = prepare(json!({
        "allowlist": "127.0.0.1/32",
        "default_http_action": {
            "type": "forward",
            "upstream_protocol": "http2",
            "location": {
                "address": "127.0.0.1:443",
                "client_tls": {"alpn_protocols": ["http/1.1"]}
            }
        }
    }))
    .await
    .err()
    .expect("HTTP/1.1 ALPN accepted for HTTP/2 backend");
    assert_eq!(error.to_string(), "HTTP/2 backend requires ALPN h2 only");
}

#[tokio::test]
async fn h2_local_validation_applies_to_default_and_explicit_protocols() {
    for (protocols, allowed) in [
        (None, true),
        (Some(json!(["http1", "http2"])), false),
        (Some(json!(["http2"])), false),
        (Some(json!(["http1"])), true),
    ] {
        let mut value = json!({
            "allowlist":"127.0.0.1/32",
            "default_http_action":{
                "type":"serve-message", "status_code":200,
                "response_headers":{"proxy-connection":"keep-alive"}
            }
        });
        if let Some(protocols) = protocols {
            value["http_protocols"] = protocols;
        }
        let config = serde_json::from_value(value).unwrap();
        let result = prepare_tcp_server(
            ListenerSettings {
                address: SocketAddr::from(([0, 0, 0, 0], 0)),
                use_iptables: false,
                tcp_nodelay: true,
                tcp_keepalive: TcpKeepaliveOption::default(),
                max_connections: std::num::NonZeroUsize::new(256),
            },
            vec![config],
            Arc::new(Counter::default()),
            &crate::tunnel::Registry::default(),
        )
        .await;
        assert_eq!(result.is_ok(), allowed);
    }
}
