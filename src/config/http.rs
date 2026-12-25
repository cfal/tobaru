//! HTTP routes, actions, timeouts, protocols and HTTP/2 limits of a TCP target.

use std::collections::HashMap;

use serde::Deserialize;

use crate::hostname::normalize_hostname_pattern;

use super::{NoneOrOne, OneOrSome, TcpTargetLocation};

#[derive(Debug, Clone, Deserialize)]
pub struct HttpTcpActionConfig {
    #[serde(default)]
    pub http_protocols: HttpProtocols,
    #[serde(default)]
    pub http2: Box<Http2Config>,
    #[serde(default)]
    pub http_timeouts: HttpTimeouts,
    #[serde(default, deserialize_with = "deserialize_http_paths")]
    pub http_paths: HashMap<String, OneOrSome<HttpPathConfig>>,
    pub default_http_action: HttpPathAction,
}

fn deserialize_http_paths<'de, D>(
    deserializer: D,
) -> Result<HashMap<String, OneOrSome<HttpPathConfig>>, D::Error>
where
    D: serde::Deserializer<'de>,
{
    let paths = HashMap::<String, OneOrSome<HttpPathConfig>>::deserialize(deserializer)?;
    for path in paths.keys() {
        if !path.starts_with('/')
            || path.contains(['?', '#'])
            || path.chars().any(|c| c.is_whitespace() || c.is_control())
        {
            return Err(serde::de::Error::custom(format!(
                "http_paths key must be an absolute path without a query, fragment, whitespace or control characters: {path:?}"
            )));
        }
    }
    Ok(paths)
}

#[derive(Debug, Clone, Copy, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct HttpTimeouts {
    pub request_header_timeout_secs: NoneOrOne<std::num::NonZeroU64>,
    pub response_header_timeout_secs: Option<std::num::NonZeroU64>,
    pub upstream_body_progress_timeout_secs: Option<std::num::NonZeroU64>,
    pub keepalive_idle_timeout_secs: Option<std::num::NonZeroU64>,
    pub local_body_timeout_secs: Option<std::num::NonZeroU64>,
}

impl Default for HttpTimeouts {
    fn default() -> Self {
        Self {
            request_header_timeout_secs: NoneOrOne::Unspecified,
            response_header_timeout_secs: None,
            upstream_body_progress_timeout_secs: None,
            keepalive_idle_timeout_secs: std::num::NonZeroU64::new(60),
            local_body_timeout_secs: std::num::NonZeroU64::new(10),
        }
    }
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum HttpProtocol {
    #[default]
    Http1,
    Http2,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(try_from = "Vec<HttpProtocol>")]
pub struct HttpProtocols {
    pub http1: bool,
    pub http2: bool,
    /// An omitted list leaves ALPN alone, while explicit `[http1]` derives HTTP/1.1 ALPN.
    pub explicit: bool,
}

impl HttpProtocols {
    pub const BOTH: Self = Self {
        http1: true,
        http2: true,
        explicit: true,
    };
}

impl Default for HttpProtocols {
    fn default() -> Self {
        Self {
            http1: true,
            http2: false,
            explicit: false,
        }
    }
}

impl TryFrom<Vec<HttpProtocol>> for HttpProtocols {
    type Error = &'static str;

    fn try_from(protocols: Vec<HttpProtocol>) -> Result<Self, Self::Error> {
        if protocols.is_empty() {
            return Err("http_protocols must enable at least one protocol");
        }
        let mut result = Self {
            http1: false,
            http2: false,
            explicit: true,
        };
        for protocol in protocols {
            let enabled = match protocol {
                HttpProtocol::Http1 => &mut result.http1,
                HttpProtocol::Http2 => &mut result.http2,
            };
            if *enabled {
                return Err("http_protocols must not contain duplicates");
            }
            *enabled = true;
        }
        Ok(result)
    }
}

#[derive(Debug, Clone, Copy, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct Http2Config {
    pub max_concurrent_streams: std::num::NonZeroU32,
    pub max_connections: std::num::NonZeroUsize,
    pub max_backend_connections: std::num::NonZeroUsize,
    pub max_header_list_size: std::num::NonZeroU32,
    pub header_timeout_secs: std::num::NonZeroU64,
    pub connect_timeout_secs: std::num::NonZeroU64,
    pub body_progress_timeout_secs: std::num::NonZeroU64,
    pub drain_timeout_secs: std::num::NonZeroU64,
}

impl Default for Http2Config {
    fn default() -> Self {
        Self {
            max_concurrent_streams: std::num::NonZeroU32::new(64).unwrap(),
            max_connections: std::num::NonZeroUsize::new(256).unwrap(),
            max_backend_connections: std::num::NonZeroUsize::new(256).unwrap(),
            max_header_list_size: std::num::NonZeroU32::new(65536).unwrap(),
            header_timeout_secs: std::num::NonZeroU64::new(10).unwrap(),
            connect_timeout_secs: std::num::NonZeroU64::new(10).unwrap(),
            body_progress_timeout_secs: std::num::NonZeroU64::new(30).unwrap(),
            drain_timeout_secs: std::num::NonZeroU64::new(5).unwrap(),
        }
    }
}

impl Http2Config {
    pub fn validate(&self) -> std::io::Result<()> {
        if self.max_concurrent_streams.get() > 4096
            || self.max_connections.get() > 65536
            || self.max_backend_connections.get() > 65536
            || !(1024..=1048576).contains(&self.max_header_list_size.get())
            || [
                self.header_timeout_secs,
                self.connect_timeout_secs,
                self.body_progress_timeout_secs,
                self.drain_timeout_secs,
            ]
            .iter()
            .any(|seconds| seconds.get() > 86400)
        {
            return Err(std::io::Error::other(
                "HTTP/2 limits exceed supported bounds",
            ));
        }
        Ok(())
    }
}

#[derive(Debug, Clone, Deserialize)]
pub struct HttpPathConfig {
    #[serde(default, deserialize_with = "deserialize_required_headers")]
    pub required_request_headers: HashMap<String, HttpValueMatch>,
    pub http_action: HttpPathAction,
}

/// Lowercases header keys and promotes "host" values to `Hostnames` variant
/// for wildcard and dot-shorthand matching with automatic port stripping.
/// Validates hostname patterns at config load time.
fn deserialize_required_headers<'de, D>(
    deserializer: D,
) -> Result<HashMap<String, HttpValueMatch>, D::Error>
where
    D: serde::Deserializer<'de>,
{
    let raw = HashMap::<String, HttpValueMatch>::deserialize(deserializer)?;
    raw.into_iter()
        .map(|(key, value)| {
            let key = key.to_ascii_lowercase();
            let value = if key == "host" {
                match value {
                    HttpValueMatch::Single(s) => {
                        let normalized =
                            normalize_hostname_pattern(&s).map_err(serde::de::Error::custom)?;
                        HttpValueMatch::Hostnames(vec![normalized])
                    }
                    HttpValueMatch::Multiple(patterns) => {
                        let normalized = patterns
                            .into_iter()
                            .map(|s| normalize_hostname_pattern(&s))
                            .collect::<Result<_, _>>()
                            .map_err(serde::de::Error::custom)?;
                        HttpValueMatch::Hostnames(normalized)
                    }
                    other => other,
                }
            } else {
                value
            };
            Ok((key, value))
        })
        .collect()
}

#[derive(Default, Debug, Clone)]
pub enum HttpValueMatch {
    #[default]
    Any,
    Single(String),
    Multiple(Vec<String>),
    /// Hostname patterns with wildcard support (e.g. "*.example.com", ".example.com").
    /// Strips port from the header value before matching.
    Hostnames(Vec<String>),
}

impl<'de> Deserialize<'de> for HttpValueMatch {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: serde::Deserializer<'de>,
    {
        struct HttpValueMatchVisitor;

        impl<'de> serde::de::Visitor<'de> for HttpValueMatchVisitor {
            type Value = HttpValueMatch;

            fn expecting(&self, formatter: &mut std::fmt::Formatter) -> std::fmt::Result {
                formatter.write_str("a string, an array of strings, or null")
            }

            fn visit_str<E>(self, value: &str) -> Result<Self::Value, E>
            where
                E: serde::de::Error,
            {
                Ok(HttpValueMatch::Single(value.to_string()))
            }

            fn visit_string<E>(self, value: String) -> Result<Self::Value, E>
            where
                E: serde::de::Error,
            {
                Ok(HttpValueMatch::Single(value))
            }

            fn visit_seq<A>(self, mut seq: A) -> Result<Self::Value, A::Error>
            where
                A: serde::de::SeqAccess<'de>,
            {
                let mut values = Vec::new();
                while let Some(value) = seq.next_element()? {
                    values.push(value);
                }
                Ok(HttpValueMatch::Multiple(values))
            }

            fn visit_unit<E>(self) -> Result<Self::Value, E>
            where
                E: serde::de::Error,
            {
                Ok(HttpValueMatch::Any)
            }

            fn visit_none<E>(self) -> Result<Self::Value, E>
            where
                E: serde::de::Error,
            {
                Ok(HttpValueMatch::Any)
            }
        }

        deserializer.deserialize_any(HttpValueMatchVisitor)
    }
}

#[derive(Debug, Clone)]
pub enum HttpPathAction {
    CloseConnection,
    ServeMessage(HttpServeMessageConfig),
    ServeDirectory(HttpServeDirectoryConfig),
    Forward(HttpForwardConfig),
}

#[derive(Debug, Clone, Deserialize)]
pub struct HttpServeMessageConfig {
    pub status_code: u16,
    #[serde(default)]
    pub status_message: Option<String>,
    #[serde(default)]
    pub content: String,
    #[serde(default)]
    pub response_headers: HashMap<String, String>,
    #[serde(default)]
    pub response_id_header_name: Option<String>,
}

#[derive(Debug, Clone, Deserialize)]
pub struct HttpServeDirectoryConfig {
    pub path: String,
    #[serde(default)]
    pub not_found_content: Option<String>,
    #[serde(default)]
    pub response_headers: HashMap<String, String>,
    #[serde(default)]
    pub response_id_header_name: Option<String>,
}

#[derive(Debug, Clone, Deserialize)]
pub struct HttpForwardConfig {
    #[serde(default)]
    pub upstream_protocol: HttpProtocol,
    #[serde(alias = "location", alias = "addresses", alias = "address")]
    pub locations: OneOrSome<TcpTargetLocation>,
    #[serde(default)]
    pub replacement_path: Option<String>,
    #[serde(default)]
    pub request_header_patch: Option<Box<HttpHeaderPatch>>,
    #[serde(default)]
    pub response_header_patch: Option<Box<HttpHeaderPatch>>,
    #[serde(default)]
    pub request_id_header_name: Option<String>,
    #[serde(default)]
    pub response_id_header_name: Option<String>,
}

impl<'de> Deserialize<'de> for HttpPathAction {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: serde::Deserializer<'de>,
    {
        struct HttpPathActionVisitor;

        impl<'de> serde::de::Visitor<'de> for HttpPathActionVisitor {
            type Value = HttpPathAction;

            fn expecting(&self, formatter: &mut std::fmt::Formatter) -> std::fmt::Result {
                formatter.write_str("a string 'close' or a map with 'type' field")
            }

            fn visit_str<E>(self, value: &str) -> Result<Self::Value, E>
            where
                E: serde::de::Error,
            {
                if value == "close" {
                    Ok(HttpPathAction::CloseConnection)
                } else {
                    Err(E::invalid_value(serde::de::Unexpected::Str(value), &self))
                }
            }

            fn visit_map<M>(self, mut map: M) -> Result<Self::Value, M::Error>
            where
                M: serde::de::MapAccess<'de>,
            {
                let mut json_map = serde_json::Map::new();
                while let Some((key, value)) = map.next_entry::<String, serde_json::Value>()? {
                    json_map.insert(key, value);
                }

                let action_type = json_map
                    .get("type")
                    .and_then(serde_json::Value::as_str)
                    .ok_or_else(|| serde::de::Error::missing_field("type"))?;

                match action_type {
                    "close" => Ok(HttpPathAction::CloseConnection),
                    "serve-message" => {
                        let config = HttpServeMessageConfig::deserialize(
                            serde_json::Value::Object(json_map),
                        )
                        .map_err(serde::de::Error::custom)?;
                        let action = HttpPathAction::ServeMessage(config);
                        action.validate().map_err(serde::de::Error::custom)?;
                        Ok(action)
                    }
                    "serve-directory" => {
                        let config = HttpServeDirectoryConfig::deserialize(
                            serde_json::Value::Object(json_map),
                        )
                        .map_err(serde::de::Error::custom)?;
                        let action = HttpPathAction::ServeDirectory(config);
                        action.validate().map_err(serde::de::Error::custom)?;
                        Ok(action)
                    }
                    "forward" => {
                        let config =
                            HttpForwardConfig::deserialize(serde_json::Value::Object(json_map))
                                .map_err(serde::de::Error::custom)?;
                        let action = HttpPathAction::Forward(config);
                        action.validate().map_err(serde::de::Error::custom)?;
                        Ok(action)
                    }
                    _ => Err(serde::de::Error::unknown_variant(
                        action_type,
                        &["close", "serve-message", "serve-directory", "forward"],
                    )),
                }
            }
        }

        deserializer.deserialize_any(HttpPathActionVisitor)
    }
}

#[derive(Debug, Clone, Deserialize)]
pub struct HttpHeaderPatch {
    #[serde(default)]
    pub default_headers: HashMap<String, String>,
    #[serde(default)]
    pub overwrite_headers: HashMap<String, String>,
    #[serde(default)]
    pub remove_headers: Vec<String>,
}

#[cfg(test)]
mod tests {
    use super::*;

    fn deser_path_config(yaml: &str) -> HttpPathConfig {
        serde_yaml::from_str(yaml).unwrap()
    }

    fn get_header<'a>(config: &'a HttpPathConfig, key: &str) -> &'a HttpValueMatch {
        config.required_request_headers.get(key).unwrap()
    }

    fn host_yaml(host_value: &str) -> String {
        format!(
            "required_request_headers:\n  host: {}\nhttp_action:\n  type: close\n",
            host_value
        )
    }

    /// Deserializes a config with a single host header value and returns the match.
    fn deser_host(host_value: &str) -> HttpValueMatch {
        let c: HttpPathConfig = serde_yaml::from_str(&host_yaml(host_value)).unwrap();
        c.required_request_headers.get("host").unwrap().clone()
    }

    /// Asserts that a host header value is rejected during deserialization.
    fn assert_host_rejected(host_value: &str) {
        assert!(
            serde_yaml::from_str::<HttpPathConfig>(&host_yaml(host_value)).is_err(),
            "expected rejection for host: {}",
            host_value
        );
    }

    #[test]
    fn host_string_becomes_hostnames() {
        let m = deser_host("example.com");
        assert!(matches!(m, HttpValueMatch::Hostnames(v) if v == ["example.com"]));
    }

    #[test]
    fn host_list_becomes_hostnames() {
        let c = deser_path_config(
            r#"
            required_request_headers:
              host:
                - a.com
                - "*.b.com"
            http_action:
              type: close
            "#,
        );
        let m = get_header(&c, "host");
        assert!(matches!(m, HttpValueMatch::Hostnames(v) if v == &["a.com", "*.b.com"]));
    }

    #[test]
    fn host_null_stays_any() {
        let m = deser_host("~");
        assert!(matches!(m, HttpValueMatch::Any));
    }

    #[test]
    fn host_key_is_case_insensitive() {
        let c = deser_path_config(
            r#"
            required_request_headers:
              Host: example.com
            http_action:
              type: close
            "#,
        );
        // Key should be lowercased
        assert!(c.required_request_headers.contains_key("host"));
        assert!(!c.required_request_headers.contains_key("Host"));
        let m = get_header(&c, "host");
        assert!(matches!(m, HttpValueMatch::Hostnames(v) if v == &["example.com"]));
    }

    #[test]
    fn non_host_key_stays_single() {
        let c = deser_path_config(
            r#"
            required_request_headers:
              x-custom: foo
            http_action:
              type: close
            "#,
        );
        let m = get_header(&c, "x-custom");
        assert!(matches!(m, HttpValueMatch::Single(v) if v == "foo"));
    }

    #[test]
    fn non_host_key_stays_multiple() {
        let c = deser_path_config(
            r#"
            required_request_headers:
              x-custom:
                - foo
                - bar
            http_action:
              type: close
            "#,
        );
        let m = get_header(&c, "x-custom");
        assert!(matches!(m, HttpValueMatch::Multiple(v) if v == &["foo", "bar"]));
    }

    #[test]
    fn all_keys_lowercased() {
        let c = deser_path_config(
            r#"
            required_request_headers:
              X-Custom: foo
              Accept-Language: en
            http_action:
              type: close
            "#,
        );
        assert!(c.required_request_headers.contains_key("x-custom"));
        assert!(c.required_request_headers.contains_key("accept-language"));
        assert!(!c.required_request_headers.contains_key("X-Custom"));
        assert!(!c.required_request_headers.contains_key("Accept-Language"));
    }

    #[test]
    fn missing_headers_is_empty() {
        let c = deser_path_config(
            r#"
            http_action:
              type: close
            "#,
        );
        assert!(c.required_request_headers.is_empty());
    }

    // Hostname pattern validation in deserialize_required_headers

    #[test]
    fn host_trailing_dot_normalized() {
        let m = deser_host("\"example.com.\"");
        assert!(matches!(m, HttpValueMatch::Hostnames(v) if v == ["example.com"]));
    }

    #[test]
    fn host_empty_string_rejected() {
        assert_host_rejected("\"\"");
    }

    #[test]
    fn host_consecutive_dots_rejected() {
        assert_host_rejected("\"example..com\"");
    }

    #[test]
    fn host_star_dot_rejected() {
        assert_host_rejected("\"*.\"");
    }

    #[test]
    fn host_bare_dot_rejected() {
        assert_host_rejected("\".\"");
    }

    #[test]
    fn host_control_char_rejected() {
        assert_host_rejected(&format!("\"example{}.com\"", '\x01'));
    }

    #[test]
    fn host_list_with_bad_entry_rejected() {
        assert_host_rejected("\n    - good.com\n    - \"bad..com\"");
    }

    #[test]
    fn host_wildcard_trailing_dot_normalized() {
        let m = deser_host("\"*.example.com.\"");
        assert!(matches!(m, HttpValueMatch::Hostnames(v) if v == ["*.example.com"]));
    }

    #[test]
    fn host_valid_patterns_still_accepted() {
        let c = deser_path_config(
            r#"
            required_request_headers:
              host:
                - example.com
                - "*.example.com"
                - ".example.com"
                - "*"
            http_action:
              type: close
            "#,
        );
        let m = get_header(&c, "host");
        assert!(matches!(m, HttpValueMatch::Hostnames(v) if v.len() == 4));
    }
}
