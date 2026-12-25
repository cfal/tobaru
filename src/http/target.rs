//! Holds prepared HTTP targets, routes and actions.

use crate::backend::{Backend, BackendOptions};
use crate::config::{
    HttpForwardConfig, HttpHeaderPatch, HttpPathAction, HttpProtocols, HttpServeMessageConfig,
    HttpTcpActionConfig, HttpTimeouts, HttpValueMatch, ServerTlsConfig,
};
use crate::net::destinations::Destinations;
use log::warn;
use radix_trie::Trie;
use std::collections::HashMap;
use std::sync::atomic::{AtomicUsize, Ordering};

pub(crate) struct HttpTarget {
    pub(super) http_protocols: HttpProtocols,
    pub(super) http2: crate::config::Http2Config,
    pub(super) h2_admission: crate::http::h2::Admission,
    pub(super) path_configs: Trie<String, Vec<Route>>,
    pub(super) default_http_action: Action,
    pub(super) http_timeouts: HttpTimeouts,
}

impl HttpTarget {
    pub(crate) fn prepare(
        config: HttpTcpActionConfig,
        server_tls: Option<&mut ServerTlsConfig>,
        server_address: std::net::SocketAddr,
        options: BackendOptions,
        tunnels: &crate::tunnel::Registry,
        retired: tokio::sync::watch::Receiver<()>,
    ) -> std::io::Result<Self> {
        let HttpTcpActionConfig {
            http_protocols,
            http2,
            http_timeouts,
            http_paths,
            default_http_action,
        } = config;
        let http_protocols = HttpProtocols::resolve(http_protocols, server_tls)?;
        let http2 = *http2;
        http2.validate()?;
        let disabled: Vec<_> = [
            (
                "request_header_timeout_secs",
                http_timeouts
                    .request_header_timeout_secs
                    .resolve(Some(http2.header_timeout_secs)),
            ),
            (
                "keepalive_idle_timeout_secs",
                http_timeouts.keepalive_idle_timeout_secs,
            ),
            (
                "local_body_timeout_secs",
                if http_protocols.http1 {
                    http_timeouts.local_body_timeout_secs
                } else {
                    Some(http2.body_progress_timeout_secs)
                },
            ),
        ]
        .into_iter()
        .filter_map(|(name, timeout)| timeout.is_none().then_some(name))
        .collect();
        if !disabled.is_empty() {
            warn!(
                "HTTP target on {} has disabled http_timeouts: {}",
                server_address,
                disabled.join(", ")
            );
        }
        let prepare = |action| Action::prepare(action, options, tunnels);
        let mut path_configs = Trie::new();
        for (path, path_config_vec) in http_paths {
            let path_data_vec = path_config_vec
                .into_iter()
                .map(|path_config| {
                    Ok(Route {
                        required_request_headers: path_config.required_request_headers,
                        http_action: prepare(path_config.http_action)?,
                    })
                })
                .collect::<std::io::Result<_>>()?;
            path_configs.insert(path, path_data_vec);
        }
        let target = Self {
            http_protocols,
            http2,
            h2_admission: super::h2::Admission::new(http2, Some(retired)),
            path_configs,
            default_http_action: prepare(default_http_action)?,
            http_timeouts,
        };
        if http_protocols.http2 {
            super::h2::validate_config(&target)?;
        }
        Ok(target)
    }
}

pub(super) struct Route {
    pub(super) required_request_headers: HashMap<String, HttpValueMatch>,
    pub(super) http_action: Action,
}

// TODO: preprocess some of these fields, eg status_code/status_message/content into a single
// prepared response.
pub(crate) enum Action {
    CloseConnection,
    ServeMessage {
        status_code: u16,
        status_message: Option<String>,
        content: String,
        response_headers: HashMap<String, String>,
        response_id_header_name: Option<String>,
    },
    ServeDirectory {
        path: String,
        not_found_content: Option<String>,
        response_headers: HashMap<String, String>,
        response_id_header_name: Option<String>,
    },
    Forward {
        id: usize,
        upstream_protocol: crate::config::HttpProtocol,
        destinations: Destinations<Backend>,
        // replacement paths are best effort - it's entirely possible that absolute paths are specified
        // in the returned content and it would break.
        replacement_path: Option<String>,
        request_header_patch: Option<Box<HttpHeaderPatch>>,
        response_header_patch: Option<Box<HttpHeaderPatch>>,
        request_id_header_name: Option<String>,
        response_id_header_name: Option<String>,
    },
}

impl Action {
    pub(super) fn prepare(
        http_path_action: HttpPathAction,
        options: BackendOptions,
        tunnels: &crate::tunnel::Registry,
    ) -> std::io::Result<Self> {
        Ok(match http_path_action {
            HttpPathAction::CloseConnection => Action::CloseConnection,
            HttpPathAction::ServeMessage(HttpServeMessageConfig {
                status_code,
                status_message,
                content,
                response_headers,
                response_id_header_name,
            }) => Action::ServeMessage {
                status_code,
                status_message,
                content,
                response_headers,
                response_id_header_name,
            },
            HttpPathAction::ServeDirectory(config) => {
                config
                    .validate_response_id_header()
                    .map_err(std::io::Error::other)?;
                Action::ServeDirectory {
                    path: config.path,
                    not_found_content: config.not_found_content,
                    response_headers: config.response_headers,
                    response_id_header_name: config.response_id_header_name,
                }
            }
            HttpPathAction::Forward(HttpForwardConfig {
                upstream_protocol,
                locations,
                replacement_path,
                request_header_patch,
                response_header_patch,
                request_id_header_name,
                response_id_header_name,
            }) => Action::Forward {
                id: {
                    static NEXT_ACTION: AtomicUsize = AtomicUsize::new(0);
                    NEXT_ACTION.fetch_add(1, Ordering::Relaxed)
                },
                upstream_protocol,
                destinations: Backend::prepare_all(
                    locations,
                    Some(upstream_protocol),
                    options,
                    tunnels,
                )?,
                replacement_path,
                request_header_patch,
                response_header_patch,
                request_id_header_name,
                response_id_header_name,
            },
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn prepared_http_backends_use_the_target_socket_options() {
        use serde_json::json;

        let tunnels = crate::tunnel::Registry::default();
        let forward = json!({"type": "forward", "location": "127.0.0.1:80"});
        for case in crate::backend::tests::socket_cases() {
            let target = case.target(json!({
                "default_http_action": forward,
                "http_paths": {"/route/": {"http_action": forward}}
            }));
            let options = BackendOptions::from(&target);
            let crate::config::TcpAction::Http(config) = target.action else {
                unreachable!()
            };
            let (_generation, retired) = tokio::sync::watch::channel(());
            let http = HttpTarget::prepare(
                *config,
                None,
                "127.0.0.1:0".parse().unwrap(),
                options,
                &tunnels,
                retired,
            )
            .unwrap();
            let route = &http.path_configs.get("/route/").unwrap()[0];
            for action in [&http.default_http_action, &route.http_action] {
                let Action::Forward { destinations, .. } = action else {
                    unreachable!()
                };
                case.check(destinations.next());
            }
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
                    HttpPathAction::ServeDirectory(crate::config::HttpServeDirectoryConfig {
                        path: ".".into(),
                        not_found_content: content.map(str::to_owned),
                        response_headers: Default::default(),
                        response_id_header_name: Some(name.into()),
                    });
                let result = Action::prepare(
                    config,
                    crate::backend::tests::TEST_OPTIONS,
                    &crate::tunnel::Registry::default(),
                );
                if name.eq_ignore_ascii_case("content-type") {
                    assert!(
                        result
                            .err()
                            .expect("content-type id header rejected")
                            .to_string()
                            .contains("managed by the server")
                    );
                } else {
                    assert!(result.is_ok(), "{name}, {content:?}");
                }
            }
        }
    }

    #[test]
    fn alpn_protocols_are_checked_before_http2_limits() {
        let config: HttpTcpActionConfig = serde_json::from_value(serde_json::json!({
            "http_protocols": ["http1"],
            "http2": {"max_backend_connections": 65537},
            "default_http_action": {"type": "serve-message", "status_code": 200, "content": "ok"}
        }))
        .unwrap();
        let mut server_tls: ServerTlsConfig = serde_json::from_value(serde_json::json!({
            "cert": "cert.pem",
            "key": "key.pem",
            "alpn_protocols": ["h2"]
        }))
        .unwrap();
        let (_generation, retired) = tokio::sync::watch::channel(());
        let error = HttpTarget::prepare(
            config,
            Some(&mut server_tls),
            "127.0.0.1:0".parse().unwrap(),
            crate::backend::tests::TEST_OPTIONS,
            &crate::tunnel::Registry::default(),
            retired,
        )
        .err()
        .expect("invalid ALPN accepted");
        assert_eq!(
            error.to_string(),
            "server_tls.alpn_protocols lists h2, but http_protocols does not enable http2"
        );
    }
}
