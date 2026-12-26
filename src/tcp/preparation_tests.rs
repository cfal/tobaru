//! Checks what preparing a listener refuses.
use super::*;
use serde_json::{Value, json};
use std::io;

async fn prepare(target: Value) -> io::Result<()> {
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
    .map(drop)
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
            let error = prepare(target).await.expect_err("invalid backend accepted");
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
    prepare(target(65536)).await.unwrap();
    let error = prepare(target(65537))
        .await
        .expect_err("invalid limit accepted");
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
    .expect_err("HTTP/1.1 ALPN accepted for HTTP/2 backend");
    assert_eq!(error.to_string(), "HTTP/2 backend requires ALPN h2 only");
}

#[tokio::test]
async fn server_tls_file_errors_name_the_setting_and_path() {
    let files = crate::test_util::Files::new();
    let (unparsable, cert, key) = crate::test_util::write_test_pems(&files);
    let missing = files.0.join("missing.pem");
    for (path, kind) in [
        (missing.to_str().unwrap(), io::ErrorKind::NotFound),
        (unparsable.to_str().unwrap(), io::ErrorKind::Other),
    ] {
        for (setting, server_tls) in [
            ("cert", json!({"cert": path, "key": key})),
            ("key", json!({"cert": cert, "key": path})),
            (
                "client_ca_certs[0]",
                json!({"cert": cert, "key": key, "client_ca_certs": [path]}),
            ),
        ] {
            let error = prepare(json!({
                "allowlist": "127.0.0.1/32",
                "location": "127.0.0.1:8080",
                "server_tls": server_tls,
            }))
            .await
            .expect_err("bad TLS file accepted");
            assert_eq!(error.kind(), kind, "{error}");
            let error = error.to_string();
            assert!(
                error.contains(&format!("server_tls.{setting}")) && error.contains(path),
                "{error}"
            );
        }
    }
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
        assert_eq!(prepare(value).await.is_ok(), allowed);
    }
}
