use super::load::deserialize_configs;
use super::*;
use crate::test_util::Files;
use serde_json::{Value, json};

#[test]
fn yaml_scalar_types_and_json_value_conversion_remain_compatible() {
    let actual: Value = serde_yaml::from_str(
        "truth: true\nfalsehood: false\nnull_value: null\nempty:\ninteger: 42\nfloat: 1.5\nleading_zero: 012\nyes_string: yes\ndate_string: 2026-10-10\nquoted: '42'\n",
    ).unwrap();
    assert_eq!(
        actual,
        json!({
            "truth": true, "falsehood": false, "null_value": null, "empty": null,
            "integer": 42, "float": 1.5, "leading_zero": "012", "yes_string": "yes",
            "date_string": "2026-10-10", "quoted": "42"
        })
    );
    assert_eq!(
        serde_yaml::from_str::<Value>(&serde_yaml::to_string(&actual).unwrap()).unwrap(),
        actual
    );
}

#[test]
fn yaml_aliases_custom_actions_and_nulls_match_json_configuration() {
    let yaml = r#"
- address: &bind 127.0.0.1:9000
  transport: tcp
  target: &target
    allowlist: [127.0.0.1/32, clients]
    tcp_keepalive: null
    http_timeouts:
      request_header_timeout_secs: null
      response_header_timeout_secs: 17
    http_paths:
      /api:
        required_request_headers:
          host: example.test
        http_action:
          type: forward
          location: 127.0.0.1:9001
    default_http_action:
      type: serve-message
      status_code: 200
      content: |
        first line
        second line
- bindAddress: *bind
  target: *target
"#;
    let expected_target = json!({
        "allowlist": ["127.0.0.1/32", "clients"], "tcp_keepalive": null,
        "http_timeouts": {"request_header_timeout_secs": null, "response_header_timeout_secs": 17},
        "http_paths": {"/api": {"required_request_headers": {"host": "example.test"}, "http_action": {"type":"forward", "location":"127.0.0.1:9001"}}},
        "default_http_action": {"type":"serve-message", "status_code":200, "content":"first line\nsecond line\n"}
    });
    let expected = json!([
        {"address":"127.0.0.1:9000", "transport":"tcp", "target":expected_target},
        {"bindAddress":"127.0.0.1:9000", "target":expected_target},
    ]);
    let yaml_configs = deserialize_configs(yaml.into(), "config.yaml").unwrap();
    let json_configs = deserialize_configs(expected.to_string(), "config.json").unwrap();
    assert_eq!(format!("{yaml_configs:?}"), format!("{json_configs:?}"));
}

#[test]
fn yaml_merge_keys_are_not_implicitly_expanded() {
    let value: Value =
        serde_yaml::from_str("defaults: &base {a: 1}\nchild: {<<: *base, b: 2}\n").unwrap();
    assert_eq!(
        value,
        json!({"defaults":{"a":1}, "child":{"<<":{"a":1}, "b":2}})
    );
    assert!(deserialize_configs(
        "- group: clients\n  ip_masks: &masks [127.0.0.1]\n- <<: {address: '127.0.0.1:9000'}\n  target: {allowlist: *masks, location: '127.0.0.1:9001'}\n".into(),
        "config.yaml",
    ).is_err());
}

#[test]
fn yaml_errors_retain_locations() {
    let error = serde_yaml::from_str::<serde_yaml::Value>("key: 1\nkey: 2\n").unwrap_err();
    assert!(error.to_string().contains("duplicate"));
    assert!(error.location().is_some());
    // serde_json::Value keeps the last of two equal keys, so config files use keys::parse.
    let value: Value = serde_yaml::from_str("key: 1\nkey: 2\n").unwrap();
    assert_eq!(value, json!({"key":2}));
    for input in ["key: [\n", "key: *missing\n", "---\na: 1\n---\na: 2\n"] {
        assert!(serde_yaml::from_str::<Value>(input).is_err());
    }
}

#[test]
fn repeated_keys_are_rejected_in_yaml_and_json_at_every_depth() {
    let yaml = |text: &str| {
        deserialize_configs(text.to_owned(), "config.yaml")
            .err()
            .map(|error| error.to_string())
    };
    let json = |text: &str| {
        deserialize_configs(text.to_owned(), "config.json")
            .err()
            .map(|error| error.to_string())
    };
    for (yaml_text, json_text, key) in [
        (
            "- address: 127.0.0.1:8080\n  address: 127.0.0.1:8081\n",
            "[{\"address\":\"127.0.0.1:8080\",\"address\":\"127.0.0.1:8081\"}]",
            "address",
        ),
        (
            "- address: 127.0.0.1:8080
  targets:
    - allowlist: all
      server_tls:
        client_fingerprints: [aa]
      server_tls: {}
      location: backend:443
",
            "[{\"address\":\"127.0.0.1:8080\",\"targets\":[{\"allowlist\":\"all\",\
             \"server_tls\":{\"client_fingerprints\":[\"aa\"]},\"server_tls\":{},\"location\":\"backend:443\"}]}]",
            "server_tls",
        ),
        (
            "- address: 127.0.0.1:8080
  targets:
    - allowlist: all
      location: backend:443
      location: other:443
",
            "[{\"address\":\"127.0.0.1:8080\",\"targets\":[{\"allowlist\":\"all\",\"location\":\"backend:443\",\"location\":\"other:443\"}]}]",
            "location",
        ),
        (
            "- address: 127.0.0.1:8080
  targets:
    - allowlist: all
      http_paths:
        /:
          http_action: close
          http_action: close
      default_http_action: close
",
            "[{\"address\":\"127.0.0.1:8080\",\"targets\":[{\"allowlist\":\"all\",\"http_paths\":\
             {\"/\":{\"http_action\":\"close\",\"http_action\":\"close\"}},\"default_http_action\":\"close\"}]}]",
            "http_action",
        ),
        (
            "- address: 127.0.0.1:8080
  targets:
    - allowlist: all
      default_http_action:
        type: serve-message
        status_code: 200
        response_headers:
          X-Test: a
          X-Test: b
",
            "[{\"address\":\"127.0.0.1:8080\",\"targets\":[{\"allowlist\":\"all\",\"default_http_action\":\
             {\"type\":\"serve-message\",\"status_code\":200,\"response_headers\":{\"X-Test\":\"a\",\"X-Test\":\"b\"}}}]}]",
            "X-Test",
        ),
    ] {
        let error = yaml(yaml_text).expect("YAML with a repeated key was accepted");
        assert!(error.contains(&format!("duplicate key `{key}`")), "{error}");
        assert!(
            error.contains("at line ") && error.contains(" column "),
            "{error}"
        );
        let error = json(json_text).expect("JSON with a repeated key was accepted");
        assert!(error.contains(&format!("duplicate key `{key}`")), "{error}");
        assert!(
            error.contains("at line ") && error.contains(" column "),
            "{error}"
        );
    }
    let error = json("{\"address\": \"127.0.0.1:8080\", \"address\": \"127.0.0.1:8081\"}").unwrap();
    assert!(error.contains("duplicate key `address`"), "{error}");
}

#[test]
fn every_tracked_example_parses() {
    for (name, text) in [
        (
            "bookmarks.yml",
            include_str!("../../examples/bookmarks.yml"),
        ),
        (
            "first-config.yml",
            include_str!("../../examples/first-config.yml"),
        ),
        (
            "host_header_routing.yml",
            include_str!("../../examples/host_header_routing.yml"),
        ),
        (
            "reverse_tunnel_client.yml",
            include_str!("../../examples/reverse_tunnel_client.yml"),
        ),
        (
            "reverse_tunnel_public.yml",
            include_str!("../../examples/reverse_tunnel_public.yml"),
        ),
        (
            "sni_passthrough.yml",
            include_str!("../../examples/sni_passthrough.yml"),
        ),
        (
            "wildcard_sni.yml",
            include_str!("../../examples/wildcard_sni.yml"),
        ),
    ] {
        // The public tunnel example shows a placeholder where a fingerprint belongs.
        let text = text.replace("<home-agent certificate SHA-256>", &"ab".repeat(32));
        let configs =
            deserialize_configs(text, name).unwrap_or_else(|error| panic!("{name}: {error}"));
        assert!(!configs.is_empty(), "{name}");
    }
}

#[tokio::test]
async fn config_file_errors_name_the_file() {
    let error = load_runtime_config(vec!["/does/not/exist.yml".into()], vec![])
        .await
        .err()
        .expect("a missing config file was accepted");
    assert_eq!(error.kind(), std::io::ErrorKind::NotFound);
    assert_eq!(
        error.to_string(),
        "cannot read config file /does/not/exist.yml: No such file or directory (os error 2)"
    );
    let error = deserialize_configs(
        "- address: 127.0.0.1:8080\n  too: 1\n".into(),
        "/srv/tobaru.yml",
    )
    .unwrap_err();
    assert_eq!(
        error.to_string(),
        "invalid configuration in /srv/tobaru.yml: unknown key `too` in 127.0.0.1:8080; expected one of `address` (also `bindAddress`), `transport`, `use_iptables` (also `iptables`), `targets` (also `target`), `tcp_max_connections`, `tcp_nodelay`, `tcp_keepalive`"
    );
    let error = deserialize_configs("- address: [\n".into(), "/srv/tobaru.yml").unwrap_err();
    assert!(error.to_string().contains("/srv/tobaru.yml"));
    let error = deserialize_configs("[{".into(), "/srv/tobaru.json").unwrap_err();
    assert!(
        error
            .to_string()
            .starts_with("failed to parse config JSON file /srv/tobaru.json: "),
        "{error}"
    );
}

#[test]
fn all_configuration_blocks_accept_their_documented_settings() {
    let yaml = "
- group: trusted
  ip_masks: [127.0.0.1]
- address: 127.0.0.1:53
  transport: udp
  udp_max_associations: 10
  udp_queue_capacity: 3
  use_iptables: false
  targets: {allowlist: trusted, addresses: [localhost:53], association_timeout_secs: 5}
- address: 127.0.0.1:8080
  transport: tcp
  use_iptables: false
  tcp_max_connections: 32
  tcp_nodelay: true
  tcp_keepalive: {idle_secs: 30, interval_secs: 10}
  targets:
    - protocol: raw
      allowlist: trusted
      tcp_nodelay: true
      tcp_keepalive: false
      server_tls:
        mode: terminate
        cert: server.pem
        key: key.pem
        optional: false
        handshake_timeout_secs: 5
        sni_hostnames: [localhost]
        alpn_protocols: [custom]
        client_ca_certs: [ca.pem]
        client_fingerprints: [PIN]
      locations:
        - path: /run/sock
        - address: localhost:443
          client_tls: {verify: true, cert: client.pem, key: key.pem, sni_hostname: localhost, alpn_protocols: [custom], server_fingerprints: [PIN]}
        - address: localhost:444
          client_tls: {alpn_protocol: custom}
        - tunnel: {server: edge, peer: home, service: web}
    - allowlist: all
      address: localhost:80
    - protocol: http
      allowlist: all
      tcp_nodelay: true
      tcp_keepalive: true
      http_protocols: [http1, http2]
      http2:
        max_concurrent_streams: 4
        max_connections: 8
        max_backend_connections: 8
        max_header_list_size: 4096
        header_timeout_secs: 5
        connect_timeout_secs: 5
        body_progress_timeout_secs: 5
        drain_timeout_secs: 5
      http_timeouts:
        request_header_timeout_secs: 5
        response_header_timeout_secs: 5
        upstream_body_progress_timeout_secs: 5
        keepalive_idle_timeout_secs: 5
        local_body_timeout_secs: 5
      http_paths:
        /:
          required_request_headers: {Host: localhost}
          http_action:
            type: forward
            upstream_protocol: http2
            locations: [localhost:8000]
            replacement_path: /api
            request_header_patch: {default_headers: {X-A: a}, overwrite_headers: {X-B: b}, remove_headers: [X-C]}
            response_header_patch: {remove_headers: [X-D]}
            request_id_header_name: X-Id
            response_id_header_name: X-Id
        /other:
          http_action: {type: forward, location: localhost:80}
        /files:
          http_action: {type: serve-directory, path: /srv, not_found_content: missing, response_headers: {X-A: a}, response_id_header_name: X-Id}
        /close:
          http_action: {type: close}
      default_http_action: {type: serve-message, status_code: 200, status_message: OK, content: ok, response_headers: {X-A: a}, response_id_header_name: X-Id}
- tunnel_server: edge
  address: 127.0.0.1:7443
  server_tls: {cert: server.pem, key: key.pem}
  max_connections: 32
  max_handshakes: 8
  peers:
    home: {client_fingerprints: [PIN], services: [web], max_active_connections: 8, max_pending_opens: 4, open_timeout_secs: 5}
- tunnel_client: home
  server: localhost:7443
  client_tls: {cert: client.pem, key: key.pem, verify: true, server_fingerprints: [PIN], sni_hostname: localhost}
  services: {web: {location: localhost:8080}}
  max_active_connections: 16
  max_data_connections: 8
  max_concurrent_local_dials: 4
";
    deserialize_configs(yaml.replace("PIN", &"ab".repeat(32)), "all.yml").unwrap();
}

#[test]
fn empty_yaml_files_contribute_no_entries() {
    for text in ["", "  # empty\n\n# comment\n"] {
        assert!(
            deserialize_configs(text.into(), "empty.yml")
                .unwrap()
                .is_empty()
        );
    }
}

#[test]
fn comma_separated_json_entries_remain_supported() {
    let text = r#"{"group":"one","ip_masks":["127.0.0.1"]},
    {"group":"two","ip_masks":["127.0.0.2"]}"#;
    assert_eq!(
        deserialize_configs(text.into(), "groups.json")
            .unwrap()
            .len(),
        2
    );
}

#[test]
fn yaml_errors_point_at_the_offending_key() {
    for (key, expected) in [
        ("address", "duplicate key `address`"),
        ("<<", "YAML merge keys are not supported"),
    ] {
        let input = format!("- address: localhost:80\n  target: {{}}\n  {key}: value\n");
        let message = deserialize_configs(input, "config.yml")
            .unwrap_err()
            .to_string();
        assert!(
            message.contains(expected) && message.contains("line 3 column 3"),
            "{message}"
        );
    }
}

#[test]
fn positional_lists_cannot_bypass_mapping_checks() {
    let cases = [
        (
            "address: localhost:80\n  target: {allowlist: all, default_http_action: close, http_paths: {/x: [[{}, {type: forward, location: x:80, typo: 1}]]}}",
            "http_paths",
        ),
        (
            "address: localhost:80\n  target: {allowlist: all, location: x:80, server_tls: []}",
            "server_tls",
        ),
        (
            "address: localhost:80\n  target: {allowlist: all, default_http_action: {type: forward, location: x:80, request_header_patch: []}}",
            "request_header_patch",
        ),
        ("tunnel_server: edge\n  peers: {home: []}", "peers"),
        ("tunnel_client: home\n  services: {web: [x:80]}", "services"),
        (
            "address: localhost:80\n  target: {allowlist: all, location: {tunnel: [a,b,c]}}",
            "tunnel",
        ),
    ];
    for (entry, path) in cases {
        let message = deserialize_configs(format!("- {entry}"), "config.yml")
            .unwrap_err()
            .to_string();
        assert!(
            message.contains(path) && message.contains("expected a mapping"),
            "{message}"
        );
    }
}

#[test]
fn only_named_transports_are_accepted() {
    for transport in ["0", "1", "upd", "UDP", "null", "true", "[]", "{}"] {
        let text = format!(
            "- address: 127.0.0.1:80\n  transport: {transport}\n  target: {{allowlist: all, location: 'localhost:80', typo: true}}"
        );
        let message = deserialize_configs(text, "config.yml")
            .unwrap_err()
            .to_string();
        assert!(
            message.contains("invalid `transport` in 127.0.0.1:80; expected `tcp` or `udp`"),
            "{transport}: {message}"
        );
    }
}

#[test]
fn invalid_route_protocol_names_the_route() {
    let invalid = json!({"http_action": {"type": "forward", "location": "localhost:80", "upstream_protocol": "bad"}});
    for (entries, index) in [
        (invalid.clone(), ""),
        (json!([{"http_action": "close"}, invalid]), "[1]"),
    ] {
        let config = json!([{"address": "127.0.0.1:80", "target": {
            "allowlist": "all", "default_http_action": "close", "http_paths": {"/api": entries}
        }}]);
        let message = deserialize_configs(config.to_string(), "config.yml")
            .unwrap_err()
            .to_string();
        let expected = format!(
            "http_paths[\"/api\"]{index}.http_action.upstream_protocol: unknown variant `bad`"
        );
        assert!(message.contains(&expected), "{message}");
    }
}

#[test]
fn invalid_http_protocol_values_keep_serde_errors() {
    let cases = [
        (
            "target: {allowlist: all, default_http_action: close, http2: {}, http_protocols: http2}",
            "http_protocols: ",
            "expected a sequence",
        ),
        (
            "target: {allowlist: all, default_http_action: {type: forward, location: x:80, upstream_protocol: bad}, http2: {}}",
            "default_http_action.upstream_protocol: ",
            "unknown variant `bad`",
        ),
    ];
    for (entry, setting, expected) in cases {
        let message = deserialize_configs(
            format!("- {{address: '127.0.0.1:80', {entry}}}"),
            "config.yml",
        )
        .unwrap_err()
        .to_string();
        assert!(
            message.contains(setting) && message.contains(expected),
            "{message}"
        );
    }
}

#[test]
fn key_errors_are_bounded() {
    let keys = (0..23)
        .map(|i| format!("  bad{i}: true\n"))
        .collect::<String>();
    let message = deserialize_configs(format!("- address: localhost:80\n{keys}"), "config.yml")
        .unwrap_err()
        .to_string();
    assert_eq!(message.matches("unknown key").count(), 20);
    assert!(message.ends_with("; and 3 more"), "{message}");
}

#[tokio::test]
async fn optional_tls_loads_as_a_tls_target_and_a_plain_one() {
    async fn load(files: &Files, text: &str) -> Vec<ServerConfig> {
        let path = files.0.join("config.yml");
        std::fs::write(&path, text).unwrap();
        load_runtime_config(vec![path.to_str().unwrap().into()], vec![])
            .await
            .unwrap()
            .servers
    }
    let files = Files::new();
    let migrated = load(
        &files,
        "
- address: 127.0.0.1:8443
  transport: tcp
  tcp_nodelay: false
  target:
    allowlist: [127.0.0.1/32]
    tcp_nodelay: false
    tcp_keepalive: {idle_secs: 30, interval_secs: 10}
    server_tls: {cert: server.pem, key: key.pem, sni_hostnames: [localhost], alpn_protocols: [h2], handshake_timeout_secs: 5, optional: true}
    location: backend:443
",
    )
    .await;
    let explicit = load(
        &files,
        "
- address: 127.0.0.1:8443
  transport: tcp
  tcp_nodelay: false
  targets:
    - allowlist: [127.0.0.1/32]
      tcp_nodelay: false
      tcp_keepalive: {idle_secs: 30, interval_secs: 10}
      server_tls: {cert: server.pem, key: key.pem, sni_hostnames: [localhost], alpn_protocols: [h2], handshake_timeout_secs: 5}
      location: backend:443
    - allowlist: [127.0.0.1/32]
      tcp_nodelay: false
      tcp_keepalive: {idle_secs: 30, interval_secs: 10}
      location: backend:443
",
    )
    .await;
    let TargetConfigs::Tcp { targets, .. } = &migrated[0].target_configs else {
        panic!("TCP expected")
    };
    let mut targets = targets.iter();
    let tls = targets.next().unwrap().server_tls.as_ref().unwrap();
    assert!(!tls.optional);
    assert!(targets.next().unwrap().server_tls.is_none());
    assert!(targets.next().is_none());
    assert_eq!(format!("{migrated:?}"), format!("{explicit:?}"));
}
