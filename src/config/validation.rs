use super::{
    AlpnValue, HttpHeaderPatch, HttpPathAction, HttpProtocols, HttpServeDirectoryConfig,
    NoneOrSome, ServerTlsConfig,
};

impl HttpProtocols {
    pub fn resolve(protocols: Self, tls: Option<&mut ServerTlsConfig>) -> std::io::Result<Self> {
        let Some(tls) = tls else {
            return Ok(protocols);
        };
        if protocols.explicit && matches!(tls.alpn_protocols, NoneOrSome::Unspecified) {
            let mut alpn = Vec::new();
            if protocols.http2 {
                alpn.push(AlpnValue::Specified("h2".into()));
            }
            if protocols.http1 {
                alpn.push(AlpnValue::Specified("http/1.1".into()));
                alpn.push(AlpnValue::None);
            }
            tls.alpn_protocols = NoneOrSome::Some(alpn);
        }
        if tls.alpn_protocols.is_empty() && !protocols.http1 {
            return Err(std::io::Error::other("HTTP/2-only TLS requires ALPN h2"));
        }
        for value in tls.alpn_protocols.iter() {
            if matches!(value, AlpnValue::Specified(name) if name == "h2") {
                if !protocols.http2 {
                    return Err(std::io::Error::other(
                        "server_tls.alpn_protocols lists h2, but http_protocols does not enable http2",
                    ));
                }
            } else if !protocols.http1 {
                return Err(std::io::Error::other(
                    "server_tls.alpn_protocols permits HTTP/1, but http_protocols does not enable http1",
                ));
            }
        }
        Ok(protocols)
    }
}

fn header_name(name: &str) -> Result<(), String> {
    if !crate::http::syntax::is_token(name.as_bytes()) {
        return Err(format!("Invalid HTTP header name: {name:?}"));
    }
    Ok(())
}

fn header_value(value: &str) -> Result<(), String> {
    if !crate::http::syntax::is_field_value(value.as_bytes()) {
        return Err("HTTP metadata must not contain control characters".into());
    }
    Ok(())
}

fn headers(fields: &std::collections::HashMap<String, String>) -> Result<(), String> {
    for (name, value) in fields {
        header_name(name)?;
        header_value(value)?;
    }
    Ok(())
}

fn non_framing_header(name: &str) -> Result<(), String> {
    header_name(name)?;
    if [
        "content-length",
        "transfer-encoding",
        "connection",
        "trailer",
        "upgrade",
    ]
    .iter()
    .any(|reserved| name.eq_ignore_ascii_case(reserved))
    {
        return Err(format!("HTTP header is managed by the server: {name}"));
    }
    Ok(())
}

fn local_response_headers(
    fields: &std::collections::HashMap<String, String>,
) -> Result<(), String> {
    headers(fields)?;
    for name in fields.keys() {
        non_framing_header(name)?;
    }
    Ok(())
}

fn local_response_id_header(name: &str) -> Result<(), String> {
    non_framing_header(name)?;
    if name.eq_ignore_ascii_case("content-type") {
        return Err(format!("HTTP header is managed by the server: {name}"));
    }
    Ok(())
}

impl HttpHeaderPatch {
    fn validate(&self) -> Result<(), String> {
        headers(&self.default_headers)?;
        headers(&self.overwrite_headers)?;
        for name in &self.remove_headers {
            header_name(name)?;
        }
        Ok(())
    }
}

impl HttpServeDirectoryConfig {
    pub(crate) fn validate_response_id_header(&self) -> Result<(), String> {
        if let Some(name) = &self.response_id_header_name {
            local_response_id_header(name)?;
        }
        Ok(())
    }
}

impl HttpPathAction {
    pub(super) fn validate(&self) -> Result<(), String> {
        match self {
            Self::CloseConnection => {}
            Self::ServeMessage(config) => {
                if !(200..600).contains(&config.status_code) {
                    return Err(
                        "serve-message requires a final HTTP status code between 200 and 599"
                            .into(),
                    );
                }
                if let Some(message) = &config.status_message {
                    header_value(message)?;
                }
                local_response_headers(&config.response_headers)?;
                if let Some(name) = config.response_id_header_name.as_deref() {
                    local_response_id_header(name)?;
                }
            }
            Self::ServeDirectory(config) => {
                config.validate_response_id_header()?;
                local_response_headers(&config.response_headers)?;
            }
            Self::Forward(config) => {
                if let Some(path) = &config.replacement_path {
                    if path.chars().any(|c| c.is_whitespace() || c.is_control()) {
                        return Err("HTTP replacement_path must not contain whitespace or control characters".into());
                    }
                }
                for patch in [&config.request_header_patch, &config.response_header_patch]
                    .into_iter()
                    .flatten()
                {
                    patch.validate()?;
                }
                for name in [
                    config.request_id_header_name.as_deref(),
                    config.response_id_header_name.as_deref(),
                ]
                .into_iter()
                .flatten()
                {
                    non_framing_header(name)?;
                }
            }
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn http2_policy_is_explicit_and_bounded() {
        use super::super::{Http2Config, HttpProtocol, HttpTcpActionConfig};
        let config: HttpTcpActionConfig =
            serde_json::from_value(json!({"default_http_action":"close"})).unwrap();
        assert_eq!(
            config.http_protocols,
            HttpProtocols {
                http1: true,
                http2: false,
                explicit: false
            }
        );
        assert_eq!(config.http2.max_concurrent_streams.get(), 64);
        let HttpPathAction::Forward(config) =
            serde_json::from_value(json!({"type":"forward", "location":"localhost:80"})).unwrap()
        else {
            panic!()
        };
        assert_eq!(config.upstream_protocol, HttpProtocol::Http1);
        for value in [
            json!({"prior_knowledge":true}),
            json!({"max_concurrent_streams":0}),
            json!({"header_timeout_secs":0}),
            json!({"typo":1}),
        ] {
            assert!(serde_json::from_value::<Http2Config>(value).is_err());
        }
        for value in [
            json!({"max_concurrent_streams":4097}),
            json!({"max_header_list_size":1048577}),
            json!({"drain_timeout_secs":86401}),
        ] {
            assert!(serde_json::from_value::<Http2Config>(value)
                .unwrap()
                .validate()
                .is_err());
        }
        assert!(serde_json::from_value::<HttpPathAction>(
            json!({"type":"forward", "location":"localhost:80", "upstream_protocol":"http3"})
        )
        .is_err());
    }

    #[test]
    fn http_protocol_allowlist_is_nonempty_and_unambiguous() {
        for value in [
            json!([]),
            json!(["http1", "http1"]),
            json!(["http3"]),
            json!(null),
            json!("http2"),
        ] {
            assert!(serde_json::from_value::<HttpProtocols>(value).is_err());
        }
        for (value, http1, http2) in [
            (json!(["http1"]), true, false),
            (json!(["http2"]), false, true),
            (json!(["http1", "http2"]), true, true),
            (json!(["http2", "http1"]), true, true),
        ] {
            let protocols: HttpProtocols = serde_json::from_value(value).unwrap();
            assert_eq!(
                protocols,
                HttpProtocols {
                    http1,
                    http2,
                    explicit: true
                }
            );
            assert_eq!(HttpProtocols::resolve(protocols, None).unwrap(), protocols);
        }
    }

    #[test]
    fn http_tls_derives_alpn_only_when_unspecified() {
        let mut tls: ServerTlsConfig = serde_json::from_value(json!({})).unwrap();
        HttpProtocols::resolve(HttpProtocols::default(), Some(&mut tls)).unwrap();
        assert!(matches!(tls.alpn_protocols, NoneOrSome::Unspecified));
        let mut tls: ServerTlsConfig =
            serde_json::from_value(json!({"alpn_protocols":["h2"]})).unwrap();
        assert!(
            HttpProtocols::resolve(HttpProtocols::default(), Some(&mut tls))
                .unwrap_err()
                .to_string()
                .contains("lists h2, but http_protocols does not enable http2")
        );
        for (http1, http2, expected) in [
            (true, true, vec!["h2", "http/1.1", "none"]),
            (true, false, vec!["http/1.1", "none"]),
            (false, true, vec!["h2"]),
        ] {
            let protocols = HttpProtocols {
                http1,
                http2,
                explicit: true,
            };
            let mut tls: ServerTlsConfig = serde_json::from_value(json!({})).unwrap();
            assert_eq!(
                HttpProtocols::resolve(protocols, Some(&mut tls)).unwrap(),
                protocols
            );
            let names: Vec<_> = tls
                .alpn_protocols
                .iter()
                .map(|value| match value {
                    AlpnValue::Specified(name) => name.as_str(),
                    AlpnValue::None => "none",
                    AlpnValue::Any => "any",
                })
                .collect();
            assert_eq!(names, expected);
        }
        let protocols = serde_json::from_value(json!(["http2"])).unwrap();
        let mut tls: ServerTlsConfig =
            serde_json::from_value(json!({"alpn_protocols":["h2"]})).unwrap();
        HttpProtocols::resolve(protocols, Some(&mut tls)).unwrap();
        assert_eq!(
            tls.alpn_protocols.into_vec(),
            vec![AlpnValue::Specified("h2".into())]
        );
        for protocols in [
            HttpProtocols::default(),
            HttpProtocols::BOTH,
            serde_json::from_value(json!(["http1"])).unwrap(),
        ] {
            for alpn in [
                json!([]),
                json!(null),
                json!(["legacy-http", "none"]),
                json!(["any", "none"]),
                json!(["http/1.1"]),
            ] {
                let mut tls: ServerTlsConfig =
                    serde_json::from_value(json!({"alpn_protocols":alpn})).unwrap();
                let before = tls.alpn_protocols.clone().into_vec();
                HttpProtocols::resolve(protocols, Some(&mut tls)).unwrap();
                assert_eq!(tls.alpn_protocols.into_vec(), before);
            }
        }
    }

    #[test]
    fn http_tls_rejects_alpn_for_disabled_protocols() {
        for (protocols, alpn) in [
            (json!(["http1"]), json!(["h2"])),
            (json!(["http2"]), json!(["h2", "http/1.1"])),
            (json!(["http2"]), json!(["h2", "none"])),
            (json!(["http2"]), json!(["h2", "any"])),
            (json!(["http2"]), json!(["legacy-http"])),
            (json!(["http2"]), json!([])),
            (json!(["http2"]), json!(null)),
        ] {
            let protocols = serde_json::from_value(protocols).unwrap();
            let mut tls = serde_json::from_value(json!({"alpn_protocols":alpn})).unwrap();
            assert!(HttpProtocols::resolve(protocols, Some(&mut tls)).is_err());
        }
    }

    #[test]
    fn local_responses_and_ids_cannot_override_wire_framing() {
        for name in [
            "Content-Length",
            "TRANSFER-Encoding",
            "Connection",
            "Trailer",
            "Upgrade",
        ] {
            for mut action in [
                json!({"type":"serve-message", "status_code":200}),
                json!({"type":"serve-directory", "path":"."}),
            ] {
                action["response_headers"] = json!({name:"value"});
                assert!(serde_json::from_value::<HttpPathAction>(action).is_err());
            }
            for mut action in [
                json!({"type":"serve-message", "status_code":200}),
                json!({"type":"serve-directory", "path":"."}),
                json!({"type":"forward", "location":"localhost:80"}),
            ] {
                action["response_id_header_name"] = json!(name);
                assert!(serde_json::from_value::<HttpPathAction>(action).is_err());
            }
            assert!(serde_json::from_value::<HttpPathAction>(json!({
                "type":"forward", "location":"localhost:80", "request_id_header_name":name
            }))
            .is_err());
        }
        for status in [100, 101, 103, 199] {
            assert!(serde_json::from_value::<HttpPathAction>(json!({
                "type":"serve-message", "status_code":status
            }))
            .is_err());
        }
    }

    #[test]
    fn local_actions_reserve_content_type_for_response_id() {
        for name in [
            "content-type",
            "Content-Type",
            "CONTENT-TYPE",
            "cOnTeNt-TyPe",
        ] {
            for content in [None, Some("Not Found"), Some("")] {
                let result = serde_json::from_value::<HttpPathAction>(json!({
                    "type":"serve-directory", "path":".",
                    "not_found_content":content, "response_id_header_name":name
                }));
                assert!(result.is_err(), "{name}, {content:?}");
                assert!(result
                    .unwrap_err()
                    .to_string()
                    .contains("managed by the server"));
            }
            let result = serde_json::from_value::<HttpPathAction>(json!({
                "type":"serve-message", "status_code":200, "response_id_header_name":name
            }));
            assert!(result.is_err(), "{name}");
            assert!(result
                .unwrap_err()
                .to_string()
                .contains("managed by the server"));
            assert!(serde_json::from_value::<HttpPathAction>(json!({
                "type":"forward", "location":"localhost:80", "response_id_header_name":name
            }))
            .is_ok());
        }
        for action in [
            json!({"type":"serve-message", "status_code":200, "response_id_header_name":"x-request-id"}),
            json!({"type":"serve-directory", "path":".", "response_id_header_name":"x-request-id"}),
        ] {
            assert!(serde_json::from_value::<HttpPathAction>(action).is_ok());
        }
    }

    #[test]
    fn directory_typed_configs_reserve_content_type_for_response_id() {
        for name in [
            "content-type",
            "Content-Type",
            "CONTENT-TYPE",
            "x-request-id",
        ] {
            for content in [Some("Not Found"), Some(""), None] {
                let config =
                    HttpPathAction::ServeDirectory(super::super::HttpServeDirectoryConfig {
                        path: ".".into(),
                        not_found_content: content.map(str::to_owned),
                        response_headers: Default::default(),
                        response_id_header_name: Some(name.into()),
                    });
                let result = crate::tcp::TargetHttpActionData::try_from(config);
                if name.eq_ignore_ascii_case("content-type") {
                    assert!(result
                        .err()
                        .expect("content-type id header rejected")
                        .to_string()
                        .contains("managed by the server"));
                } else {
                    assert!(result.is_ok(), "{name}, {content:?}");
                }
            }
        }
    }

    #[test]
    fn passthrough_rejects_http_actions_before_accepting_connections() {
        let tls: super::super::ServerTlsConfig =
            serde_json::from_value(json!({"mode":"passthrough"})).unwrap();
        for value in [
            json!({"protocol":"http", "default_http_action":"close"}),
            json!({"protocol":"http", "default_http_action":{"type":"forward", "location":"localhost:80"}}),
        ] {
            let action = serde_json::from_value(value).unwrap();
            assert!(tls.validate_with_action(&action).is_err());
        }
        let action = serde_json::from_value(json!({"location":"localhost:443"})).unwrap();
        assert!(tls.validate_with_action(&action).is_ok());
    }

    #[test]
    fn http_route_keys_are_paths_not_request_targets() {
        for path in ["", "api", "/api?x=1", "/api#x", "/a b", "/a\r\n"] {
            let config = json!({"default_http_action":"close", "http_paths":{
                path:{"http_action":"close"}
            }});
            assert!(
                serde_json::from_value::<super::super::HttpTcpActionConfig>(config).is_err(),
                "{path:?}"
            );
        }
        for path in ["/", "/api", "/api/", "/a%20b"] {
            let config = json!({"default_http_action":"close", "http_paths":{
                path:{"http_action":"close"}
            }});
            assert!(
                serde_json::from_value::<super::super::HttpTcpActionConfig>(config).is_ok(),
                "{path:?}"
            );
        }
    }

    #[test]
    fn configured_http_metadata_cannot_inject_wire_lines() {
        for value in [
            json!({"type":"serve-message", "status_code":200, "status_message":"OK\r\nx-injected: yes"}),
            json!({"type":"serve-message", "status_code":999}),
            json!({"type":"serve-message", "status_code":200, "response_headers":{"bad name":"yes"}}),
            json!({"type":"serve-directory", "path":".", "response_headers":{"x-test":"yes\nno"}}),
            json!({"type":"serve-directory", "path":".", "response_id_header_name":"x-id\r\nx-other"}),
            json!({"type":"forward", "location":"localhost:80", "request_header_patch":{"overwrite_headers":{"host":"a\r\nX: b"}}}),
            json!({"type":"forward", "location":"localhost:80", "response_header_patch":{"remove_headers":["bad:name"]}}),
            json!({"type":"forward", "location":"localhost:80", "replacement_path":"/a HTTP/1.1\r\nX: b"}),
            json!({"type":"forward", "location":"localhost:80", "request_id_header_name":""}),
        ] {
            assert!(
                serde_json::from_value::<HttpPathAction>(value.clone()).is_err(),
                "{value}"
            );
        }
        assert!(serde_json::from_value::<HttpPathAction>(json!({
            "type":"serve-message", "status_code":200, "content":"body\r\nlines",
            "response_headers":{"X-Test":"one\ttwo"}
        }))
        .is_ok());
    }

    #[test]
    fn non_string_protocol_is_a_config_error() {
        assert!(serde_json::from_value::<super::super::TcpAction>(json!({"protocol":3})).is_err());
    }

    #[test]
    fn malformed_network_locations_do_not_fall_back_to_unix_paths() {
        for value in ["backend:abc", "backend:99999", "[::1]:invalid"] {
            assert!(
                serde_json::from_value::<super::super::TcpTargetLocation>(json!(value)).is_err()
            );
        }
        for value in [
            json!("/tmp/backend:socket"),
            json!("backend.sock"),
            json!({"path":"backend:socket"}),
        ] {
            assert!(serde_json::from_value::<super::super::TcpTargetLocation>(value).is_ok());
        }
    }

    #[test]
    fn http_timeouts_have_finite_frontend_defaults_and_explicit_opt_outs() {
        let config = |timeouts| {
            serde_json::from_value::<super::super::HttpTcpActionConfig>(json!({
                "default_http_action":"close", "http_timeouts": timeouts,
            }))
        };
        for value in [
            json!({}),
            json!({"request_header_timeout_secs":null}),
            json!({"local_body_timeout_secs":null}),
            json!({"local_body_timeout_secs":60}),
            json!({"upstream_body_progress_timeout_secs":null}),
            json!({"upstream_body_progress_timeout_secs":17}),
            json!({"request_header_timeout_secs":15, "response_header_timeout_secs":30, "keepalive_idle_timeout_secs":60}),
        ] {
            assert!(config(value).is_ok());
        }
        for value in [
            json!({"request_header_timeout_secs":0}),
            json!({"local_body_timeout_secs":0}),
            json!({"upstream_body_progress_timeout_secs":0}),
            json!({"response_header_timeout_secs":-1}),
            json!({"keepalive_idle_timeout_secs":1.5}),
            json!({"typo":1}),
        ] {
            assert!(config(value).is_err());
        }
        let config: super::super::HttpTcpActionConfig =
            serde_json::from_value(json!({"default_http_action":"close"})).unwrap();
        let defaults = config.http_timeouts;
        assert_eq!(
            defaults
                .request_header_timeout_secs
                .resolve(std::num::NonZeroU64::new(10))
                .unwrap()
                .get(),
            10
        );
        assert_eq!(defaults.keepalive_idle_timeout_secs.unwrap().get(), 60);
        assert_eq!(defaults.local_body_timeout_secs.unwrap().get(), 10);
        assert!(defaults.response_header_timeout_secs.is_none());
        assert!(defaults.upstream_body_progress_timeout_secs.is_none());
        for value in [json!({}), json!({"response_header_timeout_secs":17})] {
            let parsed: super::super::HttpTimeouts = serde_json::from_value(value).unwrap();
            assert_eq!(
                parsed
                    .request_header_timeout_secs
                    .resolve(std::num::NonZeroU64::new(23))
                    .unwrap()
                    .get(),
                23
            );
            assert_eq!(
                parsed.keepalive_idle_timeout_secs,
                defaults.keepalive_idle_timeout_secs
            );
            assert_eq!(
                parsed.local_body_timeout_secs,
                defaults.local_body_timeout_secs
            );
        }
        let disabled: super::super::HttpTimeouts = serde_json::from_value(json!({
            "request_header_timeout_secs":null, "response_header_timeout_secs":null,
            "keepalive_idle_timeout_secs":null, "local_body_timeout_secs":null
        }))
        .unwrap();
        assert!(disabled
            .request_header_timeout_secs
            .resolve(std::num::NonZeroU64::new(23))
            .is_none());
        assert!(disabled.keepalive_idle_timeout_secs.is_none());
        assert!(disabled.local_body_timeout_secs.is_none());
        let overridden: super::super::HttpTimeouts =
            serde_json::from_value(json!({"request_header_timeout_secs":7})).unwrap();
        assert_eq!(
            overridden
                .request_header_timeout_secs
                .resolve(std::num::NonZeroU64::new(23))
                .unwrap()
                .get(),
            7
        );
    }

    #[test]
    fn handshake_timeout_is_positive_and_only_applies_to_termination() {
        use super::super::ServerTlsConfig;
        assert!(
            serde_json::from_value::<ServerTlsConfig>(json!({"handshake_timeout_secs":0})).is_err()
        );
        let config: ServerTlsConfig =
            serde_json::from_value(json!({"mode":"passthrough", "handshake_timeout_secs":1}))
                .unwrap();
        assert!(config.validate().is_err());
        let config: ServerTlsConfig = serde_json::from_value(
            json!({"cert":"cert.pem", "key":"key.pem", "handshake_timeout_secs":1}),
        )
        .unwrap();
        assert!(config.validate().is_ok());
        let config: ServerTlsConfig =
            serde_json::from_value(json!({"mode":"passthrough"})).unwrap();
        assert!(config.handshake_timeout().is_none());
        assert!(config.validate().is_ok());
        for (setting, expected) in [
            (None, Some(10)),
            (Some(json!(null)), None),
            (Some(json!(4)), Some(4)),
        ] {
            let mut value = json!({"cert":"cert.pem", "key":"key.pem"});
            if let Some(setting) = setting {
                value["handshake_timeout_secs"] = setting;
            }
            let config: ServerTlsConfig = serde_json::from_value(value).unwrap();
            assert!(config.validate().is_ok());
            assert_eq!(config.handshake_timeout().map(|n| n.get()), expected);
        }
    }
    #[test]
    fn tcp_connection_admission_is_opt_in_and_requires_positive_values() {
        use super::super::TargetConfigs;
        let base = json!({"transport":"tcp", "target":{"allowlist":"127.0.0.1", "location":"127.0.0.1:80"}});
        for (value, expected) in [
            (None, None),
            (Some(json!(null)), None),
            (Some(json!(12)), Some(12)),
        ] {
            let mut config = base.clone();
            if let Some(value) = value {
                config["tcp_max_connections"] = value;
            }
            let configs: [TargetConfigs; 2] = [
                serde_json::from_value(config.clone()).unwrap(),
                serde_yaml::from_str(&serde_yaml::to_string(&config).unwrap()).unwrap(),
            ];
            for config in configs {
                let TargetConfigs::Tcp {
                    tcp_max_connections,
                    ..
                } = config
                else {
                    panic!("TCP expected")
                };
                assert_eq!(tcp_max_connections.map(|limit| limit.get()), expected);
            }
        }
        for value in [json!(0), json!(-1), json!(1.5)] {
            let mut config = base.clone();
            config["tcp_max_connections"] = value;
            assert!(serde_json::from_value::<TargetConfigs>(config).is_err());
        }
    }

    #[test]
    fn udp_limits_preserve_legacy_defaults_and_require_positive_values() {
        use super::super::TargetConfigs;
        let base = json!({"transport":"udp", "target":{"allowlist":"127.0.0.1", "location":"127.0.0.1:53"}});
        for (association_limit, expected_limit) in [
            (None, None),
            (Some(json!(null)), None),
            (Some(json!(1)), Some(1)),
            (Some(json!(4096)), Some(4096)),
        ] {
            for (queue_capacity, expected_capacity) in [
                (None, 1024),
                (Some(1), 1),
                (Some(8), 8),
                (Some(1024), 1024),
                (Some(65535), 65535),
            ] {
                let mut config = base.clone();
                if let Some(value) = &association_limit {
                    config["udp_max_associations"] = value.clone();
                }
                if let Some(value) = queue_capacity {
                    config["udp_queue_capacity"] = json!(value);
                }
                let configs: [TargetConfigs; 2] = [
                    serde_json::from_value(config.clone()).unwrap(),
                    serde_yaml::from_str(&serde_yaml::to_string(&config).unwrap()).unwrap(),
                ];
                for config in configs {
                    let TargetConfigs::Udp {
                        udp_max_associations,
                        udp_queue_capacity,
                        ..
                    } = config
                    else {
                        panic!("UDP expected");
                    };
                    assert_eq!(
                        udp_max_associations.map(|limit| limit.get()),
                        expected_limit
                    );
                    assert_eq!(udp_queue_capacity.get(), expected_capacity);
                }
            }
        }
        for value in [json!(0), json!(-1), json!(1.5)] {
            let mut config = base.clone();
            config["udp_max_associations"] = value;
            assert!(serde_json::from_value::<TargetConfigs>(config).is_err());
        }
        for value in [json!(null), json!(0), json!(-1), json!(1.5), json!(65536)] {
            let mut config = base.clone();
            config["udp_queue_capacity"] = value;
            assert!(serde_json::from_value::<TargetConfigs>(config).is_err());
        }
    }
}
