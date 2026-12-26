use super::header_map::HeaderMap;
use super::http_parser;
use super::string_util::path_prefix_matches;
use crate::config::HttpValueMatch;
use crate::hostname::{matches_host_header, strip_host_port, validate_host_header};
use crate::http::target::{Action, HttpTarget};
use radix_trie::TrieCommon;
use std::collections::HashMap;

pub(super) fn find_matching_action<'a>(
    http: &'a HttpTarget,
    request_path: &str,
    request_data: &http_parser::ParsedHttpData,
) -> std::io::Result<(&'a str, &'a Action)> {
    find_matching_headers(http, request_path, |key| {
        single_required_header(
            key,
            request_data
                .headers()
                .fields()
                .filter(|(name, _)| name.eq_ignore_ascii_case(key))
                .map(|(_, value)| Ok(value)),
        )
    })
}

pub(super) fn find_matching_headers<'a, 'h>(
    http: &'a HttpTarget,
    request_path: &str,
    header: impl Fn(&str) -> std::io::Result<Option<&'h str>>,
) -> std::io::Result<(&'a str, &'a Action)> {
    let request_path = request_path
        .split_once('?')
        .map_or(request_path, |(path, _)| path);
    let lookup_path;
    let mut lookup = if request_path.ends_with('/') {
        request_path
    } else {
        lookup_path = format!("{request_path}/");
        &lookup_path
    };
    while let Some(candidate) = http.path_configs.get_ancestor(lookup) {
        let route_path = candidate.key().unwrap();
        if !path_prefix_matches(request_path, route_path) {
            // A byte-prefix sibling must not hide a valid parent route.
            lookup = &route_path[..=route_path.rfind('/').unwrap()];
            continue;
        }
        for route in candidate.value().unwrap() {
            if has_required_headers(&header, &route.required_request_headers)? {
                return Ok((route_path, &route.http_action));
            }
        }
        break;
    }

    Ok(("/", &http.default_http_action))
}

pub(super) fn single_required_header<'h>(
    key: &str,
    mut values: impl Iterator<Item = std::io::Result<&'h str>>,
) -> std::io::Result<Option<&'h str>> {
    let value = values.next().transpose()?;
    if values.next().is_some() {
        return Err(std::io::Error::other(format!(
            "Multiple fields for required request header: {key}"
        )));
    }
    Ok(value)
}

fn has_required_headers<'h>(
    header: impl Fn(&str) -> std::io::Result<Option<&'h str>>,
    required: &HashMap<String, HttpValueMatch>,
) -> std::io::Result<bool> {
    let mut matches = true;
    for (key, rule) in required.iter() {
        // Keep checking after a mismatch so every predicate rejects duplicate fields.
        if !matches_http_value(rule, header(key)?)? {
            matches = false;
        }
    }
    Ok(matches)
}

/// Checks whether a header value matches an `HttpValueMatch` rule.
/// For `Hostnames`, validates and strips the port before matching.
fn matches_http_value(rule: &HttpValueMatch, value: Option<&str>) -> std::io::Result<bool> {
    match rule {
        HttpValueMatch::Any => Ok(value.is_some()),
        HttpValueMatch::Single(allowed) => Ok(value.is_some_and(|v| v == allowed)),
        HttpValueMatch::Multiple(allowed) => {
            Ok(value.is_some_and(|v| allowed.iter().any(|a| a == v)))
        }
        HttpValueMatch::Hostnames(patterns) => match value {
            Some(v) => {
                let hostname = strip_host_port(v)?;
                validate_host_header(hostname)?;
                Ok(patterns.iter().any(|p| matches_host_header(hostname, p)))
            }
            None => Ok(false),
        },
    }
}

#[cfg(test)]
mod tests {
    use super::matches_http_value;
    use crate::config::HttpValueMatch;

    #[test]
    fn required_headers_reject_duplicates_in_either_order() {
        use super::*;
        use crate::http::header_map::Headers;
        let required = HashMap::from([
            ("x-key".into(), HttpValueMatch::Single("secret".into())),
            ("x-other".into(), HttpValueMatch::Any),
        ]);
        let matches = |headers: &Headers| {
            has_required_headers(
                |key| {
                    single_required_header(
                        key,
                        headers
                            .fields()
                            .filter(|(name, _)| name.eq_ignore_ascii_case(key))
                            .map(|(_, value)| Ok(value)),
                    )
                },
                &required,
            )
        };
        for values in [
            ["wrong", "secret"],
            ["secret", "wrong"],
            ["secret", "secret"],
        ] {
            let mut headers = Headers::default();
            for value in values {
                headers.append("X-Key".into(), value.into());
            }
            assert!(matches(&headers).is_err());
        }
        let mut headers = Headers::default();
        headers.append("x-key".into(), "secret".into());
        assert!(!matches(&headers).unwrap());
        headers.append("x-other".into(), "present".into());
        assert!(matches(&headers).unwrap());
        headers.append("unrelated".into(), "one".into());
        headers.append("unrelated".into(), "two".into());
        assert!(matches(&headers).unwrap());
    }

    #[test]
    fn header_rules_match_missing_and_present_values() {
        let single = HttpValueMatch::Single("exact-value".into());
        let multiple = HttpValueMatch::Multiple(vec!["a".into(), "b".into()]);
        for (rule, value, expected) in [
            (&HttpValueMatch::Any, Some("anything"), true),
            (&HttpValueMatch::Any, None, false),
            (&single, Some("exact-value"), true),
            (&single, Some("other"), false),
            (&single, None, false),
            (&multiple, Some("a"), true),
            (&multiple, Some("b"), true),
            (&multiple, Some("c"), false),
            (&multiple, None, false),
        ] {
            assert_eq!(
                matches_http_value(rule, value).unwrap(),
                expected,
                "{rule:?} {value:?}"
            );
        }
    }

    #[test]
    fn host_rules_strip_ports_and_refuse_malformed_authorities() {
        let two = &["api.example.com", "*.internal.example.com"][..];
        // None stands for a refused Host value.
        for (patterns, host, expected) in [
            (&["example.com"][..], "example.com", Some(true)),
            (&["example.com"], "example.com:8080", Some(true)),
            (&["example.com"], "other.com", Some(false)),
            (&["example.com"], "EXAMPLE.COM", Some(true)),
            (&["example.com"], "EXAMPLE.COM:8080", Some(true)),
            (&["example.com"], "Example.Com:443", Some(true)),
            (&["example.com"], "example.com.", None),
            (&["example.com"], "example.com.:8080", None),
            (&["example.com"], "", None),
            (&["example.com"], "[::1]", Some(false)),
            (&["example.com"], "[::1]:8080", Some(false)),
            (&["*.example.com"], "foo.example.com", Some(true)),
            (&["*.example.com"], "foo.example.com:443", Some(true)),
            (&["*.example.com"], "example.com", Some(false)),
            (&["*.example.com"], "FOO.EXAMPLE.COM", Some(true)),
            (&["*.example.com"], "foo.example.com.", None),
            (&["*.example.com"], "FOO.EXAMPLE.COM.:443", None),
            (two, "api.example.com", Some(true)),
            (two, "foo.internal.example.com", Some(true)),
            (two, "other.example.com", Some(false)),
            (&["192.168.1.1"], "192.168.1.1", Some(true)),
            (&["192.168.1.1"], "192.168.1.1:8080", Some(true)),
            (&["192.168.1.1"], "10.0.0.1", Some(false)),
            (&["*"], "::1", None),
            (&["*"], "[::1", None),
            (&["*"], "[::1]:abc", None),
            (&["*"], "[::1]suffix:443", None),
            (&["*"], "host:65536", None),
            (&["*"], "host:abc", None),
            (&["*"], "[::1]", Some(true)),
            (&["*"], "[::1]:443", Some(true)),
            (&["*"], "example.com", Some(true)),
            (&["*"], "example.com:443", Some(true)),
            (&[], "example.com", Some(false)),
        ] {
            let rule = HttpValueMatch::Hostnames(patterns.iter().map(|&p| p.into()).collect());
            assert_eq!(
                matches_http_value(&rule, Some(host)).ok(),
                expected,
                "{patterns:?} {host}"
            );
            assert!(!matches_http_value(&rule, None).unwrap());
        }
    }

    #[test]
    fn host_patterns_survive_deserialization() {
        for (pattern, matching, other) in [
            (
                "*.example.com",
                &["foo.example.com", "foo.example.com:8080"][..],
                &["example.com", "other.com"][..],
            ),
            (
                ".example.com",
                &["example.com", "foo.example.com"],
                &["other.com"],
            ),
            ("*", &["anything.example.com", "localhost"], &[]),
        ] {
            let rule = deser_host(&format!("\"{pattern}\""));
            assert!(matches!(&rule, HttpValueMatch::Hostnames(v) if v == &[pattern]));
            for host in matching {
                assert!(
                    matches_http_value(&rule, Some(host)).unwrap(),
                    "{pattern} {host}"
                );
            }
            for host in other {
                assert!(
                    !matches_http_value(&rule, Some(host)).unwrap(),
                    "{pattern} {host}"
                );
            }
        }
    }

    /// Deserializes a host header value through the config pipeline.
    fn deser_host(host_yaml: &str) -> HttpValueMatch {
        let yaml = format!(
            "required_request_headers:\n  host: {}\nhttp_action:\n  type: close\n",
            host_yaml
        );
        let c: crate::config::HttpPathConfig = serde_yaml::from_str(&yaml).unwrap();
        c.required_request_headers.get("host").unwrap().clone()
    }
}
