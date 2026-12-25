use std::collections::HashMap;

use serde::de::{DeserializeSeed, MapAccess, SeqAccess, Visitor};
use serde::{Deserialize, Deserializer};
use serde_json::{Map, Value};

type Keys = &'static [&'static [&'static str]];

const TCP_LISTENER: Keys = &[
    &["address", "bindAddress"],
    &["transport"],
    &["use_iptables", "iptables"],
    &["targets", "target"],
    &["tcp_max_connections"],
    &["tcp_nodelay"],
    &["tcp_keepalive"],
];
const UDP_LISTENER: Keys = &[
    &["address", "bindAddress"],
    &["transport"],
    &["use_iptables", "iptables"],
    &["targets", "target"],
    &["udp_max_associations"],
    &["udp_queue_capacity"],
];
const GROUP: Keys = &[&["group"], &["ip_masks", "ip_mask"]];
const RAW_TARGET: Keys = &[
    &["allowlist"],
    &["server_tls", "serverTls"],
    &["tcp_nodelay"],
    &["tcp_keepalive"],
    &["protocol"],
    &["locations", "location", "addresses", "address"],
];
const HTTP_TARGET: Keys = &[
    &["allowlist"],
    &["server_tls", "serverTls"],
    &["tcp_nodelay"],
    &["tcp_keepalive"],
    &["protocol"],
    &["http_protocols"],
    &["http2"],
    &["http_timeouts"],
    &["http_paths"],
    &["default_http_action"],
];
const HTTP_TARGET_WITHOUT_HTTP2: Keys = &[
    &["allowlist"],
    &["server_tls", "serverTls"],
    &["tcp_nodelay"],
    &["tcp_keepalive"],
    &["protocol"],
    &["http_protocols"],
    &["http_timeouts"],
    &["http_paths"],
    &["default_http_action"],
];
const UDP_TARGET: Keys = &[
    &["addresses", "address", "location", "locations"],
    &["allowlist"],
    &["association_timeout_secs"],
];
const KEEPALIVE: Keys = &[&["idle_secs"], &["interval_secs"]];
const SERVER_TLS: Keys = &[
    &["mode"],
    &["handshake_timeout_secs"],
    &["sni_hostnames", "sni_hostname"],
    &["alpn_protocols", "alpn_protocol"],
    &["cert"],
    &["key"],
    &["optional"],
    &["client_ca_certs", "client_ca_cert"],
    &["client_fingerprints", "client_fingerprint"],
];
const PASSTHROUGH_TLS: Keys = &[
    &["mode"],
    &["handshake_timeout_secs"],
    &["sni_hostnames", "sni_hostname"],
    &["alpn_protocols", "alpn_protocol"],
    &["optional"],
    &["client_ca_certs", "client_ca_cert"],
    &["client_fingerprints", "client_fingerprint"],
];
const LOCATION: Keys = &[&["address"], &["path"], &["tunnel"], &["client_tls"]];
const CLIENT_TLS: Keys = &[
    &["cert"],
    &["key"],
    &["verify"],
    &["sni_hostname", "sni"],
    &["alpn_protocols", "alpn_protocol", "alpn"],
    &["server_fingerprints", "server_fingerprint"],
];
const TUNNEL_REFERENCE: Keys = &[&["server"], &["peer"], &["service"]];
const HTTP_TIMEOUTS: Keys = &[
    &["request_header_timeout_secs"],
    &["response_header_timeout_secs"],
    &["upstream_body_progress_timeout_secs"],
    &["keepalive_idle_timeout_secs"],
    &["local_body_timeout_secs"],
];
const HTTP2: Keys = &[
    &["max_concurrent_streams"],
    &["max_connections"],
    &["max_backend_connections"],
    &["max_header_list_size"],
    &["header_timeout_secs"],
    &["connect_timeout_secs"],
    &["body_progress_timeout_secs"],
    &["drain_timeout_secs"],
];
const HTTP_PATH: Keys = &[&["required_request_headers"], &["http_action"]];
const CLOSE_ACTION: Keys = &[&["type"]];
const MESSAGE_ACTION: Keys = &[
    &["type"],
    &["status_code"],
    &["status_message"],
    &["content"],
    &["response_headers"],
    &["response_id_header_name"],
];
const DIRECTORY_ACTION: Keys = &[
    &["type"],
    &["path"],
    &["not_found_content"],
    &["response_headers"],
    &["response_id_header_name"],
];
const FORWARD_ACTION: Keys = &[
    &["type"],
    &["upstream_protocol"],
    &["locations", "location", "addresses", "address"],
    &["replacement_path"],
    &["request_header_patch"],
    &["response_header_patch"],
    &["request_id_header_name"],
    &["response_id_header_name"],
];
const HEADER_PATCH: Keys = &[
    &["default_headers"],
    &["overwrite_headers"],
    &["remove_headers"],
];
const TUNNEL_SERVER: Keys = &[
    &["tunnel_server"],
    &["address"],
    &["server_tls"],
    &["peers"],
    &["max_connections"],
    &["max_handshakes"],
];
const TUNNEL_SERVER_TLS: Keys = &[&["cert"], &["key"]];
const TUNNEL_PEER: Keys = &[
    &["client_fingerprints"],
    &["services"],
    &["max_active_connections"],
    &["max_pending_opens"],
    &["open_timeout_secs"],
];
const TUNNEL_CLIENT: Keys = &[
    &["tunnel_client"],
    &["server"],
    &["client_tls"],
    &["services"],
    &["max_active_connections"],
    &["max_data_connections"],
    &["max_concurrent_local_dials"],
];
const TUNNEL_CLIENT_TLS: Keys = &[
    &["cert"],
    &["key"],
    &["verify"],
    &["server_fingerprints"],
    &["sni_hostname"],
];
const TUNNEL_EXPORT: Keys = &[&["location"]];

fn one_or_many(value: &Value) -> &[Value] {
    value
        .as_array()
        .map_or_else(|| std::slice::from_ref(value), Vec::as_slice)
}

fn place(path: &str, context: &str) -> String {
    if path.is_empty() {
        context.to_owned()
    } else {
        format!("{path} of {context}")
    }
}

fn expected(keys: Keys) -> String {
    keys.iter()
        .map(|names| {
            let aliases = if names.len() > 1 {
                format!(
                    " (also {})",
                    names[1..]
                        .iter()
                        .map(|name| format!("`{name}`"))
                        .collect::<Vec<_>>()
                        .join(", ")
                )
            } else {
                String::new()
            };
            format!("`{}`{aliases}", names[0])
        })
        .collect::<Vec<_>>()
        .join(", ")
}

fn setting<'a>(map: &'a Map<String, Value>, names: &[&str]) -> Option<&'a Value> {
    setting_entry(map, names).map(|(_, value)| value)
}

fn setting_entry<'a>(map: &'a Map<String, Value>, names: &[&str]) -> Option<(&'a str, &'a Value)> {
    names.iter().find_map(|name| {
        map.get_key_value(*name)
            .map(|(key, value)| (key.as_str(), value))
    })
}

pub(super) fn context(config: &Map<String, Value>) -> String {
    for (key, role) in [
        ("group", "group"),
        ("tunnel_server", "tunnel server"),
        ("tunnel_client", "tunnel client"),
    ] {
        if let Some(value) = config.get(key) {
            return match value.as_str() {
                Some(name) => format!("{role} {name}"),
                None => role.to_owned(),
            };
        }
    }
    setting(config, &["address", "bindAddress"])
        .and_then(Value::as_str)
        .unwrap_or("listener without an address")
        .to_owned()
}

pub(super) fn protocol(target: &Map<String, Value>) -> Option<&str> {
    match target.get("protocol") {
        Some(value) => value.as_str(),
        None if target.contains_key("default_http_action") || target.contains_key("http_paths") => {
            Some("http")
        }
        None => Some("raw"),
    }
}

fn action_uses_http2(action: &Value) -> Result<bool, serde_json::Error> {
    if action.get("type").and_then(Value::as_str) != Some("forward") {
        return Ok(false);
    }
    let protocol = action
        .get("upstream_protocol")
        .map(super::HttpProtocol::deserialize)
        .transpose()?;
    Ok(protocol == Some(super::HttpProtocol::Http2))
}

fn target_uses_http2(target: &Map<String, Value>) -> Result<bool, String> {
    let protocols = target
        .get("http_protocols")
        .map(super::HttpProtocols::deserialize)
        .transpose()
        .map_err(|error| format!("http_protocols: {error}"))?
        .unwrap_or_default();
    let mut uses_http2 = protocols.http2;
    if let Some(action) = target.get("default_http_action") {
        uses_http2 |= action_uses_http2(action)
            .map_err(|error| format!("default_http_action.upstream_protocol: {error}"))?;
    }
    if let Some(paths) = target.get("http_paths").and_then(Value::as_object) {
        for (route, entries) in paths {
            for (index, entry) in one_or_many(entries).iter().enumerate() {
                if let Some(action) = entry.get("http_action") {
                    uses_http2 |= action_uses_http2(action).map_err(|error| {
                        let suffix = if entries.is_array() {
                            format!("[{index}]")
                        } else {
                            String::new()
                        };
                        format!(
                            "http_paths[{route:?}]{suffix}.http_action.upstream_protocol: {error}"
                        )
                    })?;
                }
            }
        }
    }
    Ok(uses_http2)
}

pub(super) fn check(config: &Map<String, Value>, context: &str) -> Result<(), String> {
    let mut checker = Checker {
        context,
        problems: Vec::new(),
        omitted: 0,
    };
    if config.contains_key("group") {
        checker.check_map(config, "", GROUP);
    } else if config.contains_key("tunnel_server") {
        checker.check_tunnel_server(config);
    } else if config.contains_key("tunnel_client") {
        checker.check_tunnel_client(config);
    } else {
        checker.check_listener(config);
    }
    if checker.problems.is_empty() {
        Ok(())
    } else {
        if checker.omitted > 0 {
            checker
                .problems
                .push(format!("and {} more", checker.omitted));
        }
        Err(checker.problems.join("; "))
    }
}

struct Checker<'a> {
    context: &'a str,
    problems: Vec<String>,
    omitted: usize,
}

impl Checker<'_> {
    fn report(&mut self, problem: String) {
        if self.problems.len() < 20 {
            self.problems.push(problem);
        } else {
            self.omitted += 1;
        }
    }

    // Struct deserialization also accepts positional sequences, bypassing key checks.
    fn mapping<'a>(&mut self, value: &'a Value, path: &str) -> Option<&'a Map<String, Value>> {
        if value.is_array() {
            self.report(format!(
                "invalid list in {}; expected a mapping",
                place(path, self.context)
            ));
        }
        value.as_object()
    }

    fn field<'a>(
        &mut self,
        map: &'a Map<String, Value>,
        path: &str,
        key: &str,
    ) -> Option<&'a Map<String, Value>> {
        let value = map.get(key)?;
        if value.is_array() && !path.is_empty() {
            return self.mapping(value, &format!("{path}.{key}"));
        }
        self.mapping(value, key)
    }

    fn check_map(&mut self, map: &Map<String, Value>, path: &str, keys: Keys) {
        let place = place(path, self.context);
        for names in keys {
            let mut present = names.iter().filter(|name| map.contains_key(**name));
            let Some(first) = present.next() else {
                continue;
            };
            for repeated in present {
                self.report(format!(
                    "`{repeated}` in {place} repeats `{first}`; they name the same setting, keep one"
                ));
            }
        }
        for key in map.keys() {
            if keys.iter().any(|names| names.contains(&key.as_str())) {
                continue;
            }
            let problem = match key.as_str() {
                "http2" if keys == HTTP_TARGET_WITHOUT_HTTP2 => format!(
                    "`http2` in {place} is not accepted because this target uses HTTP/2 nowhere: add `http2` to `http_protocols` or `upstream_protocol: http2` to a forward action; expected one of {}",
                    expected(keys)
                ),
                "cert" | "key" if keys == PASSTHROUGH_TLS => format!(
                    "`{key}` in {place} is not accepted with `mode: passthrough`; expected one of {}",
                    expected(keys)
                ),
                _ => format!(
                    "unknown key `{key}` in {place}; expected one of {}",
                    expected(keys)
                ),
            };
            self.report(problem);
        }
    }

    fn check_listener(&mut self, config: &Map<String, Value>) {
        let udp = match config.get("transport") {
            None => false,
            Some(value) => match value.as_str() {
                Some("tcp") => false,
                Some("udp") => true,
                _ => {
                    self.report(format!(
                        "invalid `transport` in {}; expected `tcp` or `udp`",
                        self.context
                    ));
                    return;
                }
            },
        };
        self.check_map(config, "", if udp { UDP_LISTENER } else { TCP_LISTENER });
        if !udp {
            if let Some(keepalive) = self.field(config, "", "tcp_keepalive") {
                self.check_map(keepalive, "tcp_keepalive", KEEPALIVE);
            }
        }
        let Some((target_name, targets)) = setting_entry(config, &["targets", "target"]) else {
            return;
        };
        let multiple = targets.is_array();
        for (index, target) in one_or_many(targets).iter().enumerate() {
            let path = if multiple {
                format!("{target_name}[{index}]")
            } else {
                target_name.to_owned()
            };
            let Some(target) = self.mapping(target, &path) else {
                continue;
            };
            if udp {
                self.check_map(target, &path, UDP_TARGET);
            } else {
                self.check_tcp_target(target, &path);
            }
        }
    }

    fn check_tcp_target(&mut self, target: &Map<String, Value>, path: &str) {
        let http = match protocol(target) {
            Some("raw") => false,
            Some("http") => true,
            _ => {
                self.report(format!(
                    "invalid `protocol` in {}; expected `raw` or `http`",
                    place(path, self.context)
                ));
                return;
            }
        };
        let keys = if !http {
            RAW_TARGET
        } else {
            match target_uses_http2(target) {
                Ok(true) => HTTP_TARGET,
                Ok(false) => HTTP_TARGET_WITHOUT_HTTP2,
                Err(error) => {
                    self.report(format!("{}: {error}", place(path, self.context)));
                    return;
                }
            }
        };
        self.check_map(target, path, keys);
        if let Some(keepalive) = self.field(target, path, "tcp_keepalive") {
            self.check_map(keepalive, &format!("{path}.tcp_keepalive"), KEEPALIVE);
        }
        if let Some((name, tls)) = setting_entry(target, &["server_tls", "serverTls"]) {
            let path = format!("{path}.{name}");
            if let Some(tls) = self.mapping(tls, &path) {
                self.check_server_tls(tls, &path);
            }
        }
        if !http {
            if let Some((name, locations)) =
                setting_entry(target, &["locations", "location", "addresses", "address"])
            {
                self.check_locations(locations, &format!("{path}.{name}"));
            }
            return;
        }
        for (field, keys) in [("http_timeouts", HTTP_TIMEOUTS), ("http2", HTTP2)] {
            if let Some(value) = self.field(target, path, field) {
                self.check_map(value, &format!("{path}.{field}"), keys);
            }
        }
        if let Some(action) = target.get("default_http_action") {
            self.check_action(action, &format!("{path}.default_http_action"));
        }
        if let Some(paths) = self.field(target, path, "http_paths") {
            for (route, entries) in paths {
                let route_path = format!("{path}.http_paths[{route:?}]");
                let multiple = entries.is_array();
                for (index, entry) in one_or_many(entries).iter().enumerate() {
                    let entry_path = if multiple {
                        format!("{route_path}[{index}]")
                    } else {
                        route_path.clone()
                    };
                    let Some(entry) = self.mapping(entry, &entry_path) else {
                        continue;
                    };
                    self.check_map(entry, &entry_path, HTTP_PATH);
                    if let Some(headers) =
                        self.field(entry, &entry_path, "required_request_headers")
                    {
                        self.check_headers(
                            headers,
                            &format!("{entry_path}.required_request_headers"),
                        );
                    }
                    if let Some(action) = entry.get("http_action") {
                        self.check_action(action, &format!("{entry_path}.http_action"));
                    }
                }
            }
        }
    }

    fn check_server_tls(&mut self, tls: &Map<String, Value>, path: &str) {
        let passthrough = tls
            .get("mode")
            .and_then(Value::as_str)
            .is_some_and(|mode| mode.eq_ignore_ascii_case("passthrough"));
        self.check_map(
            tls,
            path,
            if passthrough {
                PASSTHROUGH_TLS
            } else {
                SERVER_TLS
            },
        );
    }

    fn check_locations(&mut self, value: &Value, path: &str) {
        let multiple = value.is_array();
        for (index, location) in one_or_many(value).iter().enumerate() {
            let path = if multiple {
                format!("{path}[{index}]")
            } else {
                path.to_owned()
            };
            let Some(location) = self.mapping(location, &path) else {
                continue;
            };
            self.check_location(location, &path);
        }
    }

    fn check_location(&mut self, location: &Map<String, Value>, path: &str) {
        self.check_map(location, path, LOCATION);
        let destinations: Vec<_> = ["address", "path", "tunnel"]
            .into_iter()
            .filter(|key| location.contains_key(*key))
            .collect();
        if let Some(first) = destinations.first() {
            for key in &destinations[1..] {
                self.report(format!(
                    "`{key}` in {} is a second destination next to `{first}`; expected one of {}",
                    place(path, self.context),
                    expected(LOCATION)
                ));
            }
        }
        if let Some(tunnel) = self.field(location, path, "tunnel") {
            self.check_map(tunnel, &format!("{path}.tunnel"), TUNNEL_REFERENCE);
        }
        if let Some(tls) = self.field(location, path, "client_tls") {
            let path = format!("{path}.client_tls");
            self.check_map(tls, &path, CLIENT_TLS);
            self.require_cert_key(tls, &path);
        }
    }

    fn require_cert_key(&mut self, tls: &Map<String, Value>, path: &str) {
        for (key, other) in [("cert", "key"), ("key", "cert")] {
            if tls.contains_key(key) && !tls.contains_key(other) {
                self.report(format!(
                    "`{key}` in {} needs `{other}`; a client certificate needs both files",
                    place(path, self.context)
                ));
            }
        }
    }

    fn check_action(&mut self, value: &Value, path: &str) {
        let Some(action) = self.mapping(value, path) else {
            return;
        };
        let Some(kind) = action.get("type").and_then(Value::as_str) else {
            return;
        };
        let keys = match kind {
            "close" => CLOSE_ACTION,
            "serve-message" => MESSAGE_ACTION,
            "serve-directory" => DIRECTORY_ACTION,
            "forward" => FORWARD_ACTION,
            _ => return,
        };
        self.check_map(action, path, keys);
        match kind {
            "serve-message" | "serve-directory" => {
                if let Some(headers) = self.field(action, path, "response_headers") {
                    self.check_headers(headers, &format!("{path}.response_headers"));
                }
            }
            "forward" => {
                if let Some((name, locations)) =
                    setting_entry(action, &["locations", "location", "addresses", "address"])
                {
                    self.check_locations(locations, &format!("{path}.{name}"));
                }
                for field in ["request_header_patch", "response_header_patch"] {
                    if let Some(patch) = self.field(action, path, field) {
                        let path = format!("{path}.{field}");
                        self.check_map(patch, &path, HEADER_PATCH);
                        for field in ["default_headers", "overwrite_headers"] {
                            if let Some(headers) = self.field(patch, &path, field) {
                                self.check_headers(headers, &format!("{path}.{field}"));
                            }
                        }
                    }
                }
            }
            _ => {}
        }
    }

    fn check_headers(&mut self, headers: &Map<String, Value>, path: &str) {
        let mut names = HashMap::<String, &str>::new();
        for name in headers.keys() {
            let lowercase = name.to_ascii_lowercase();
            if let Some(first) = names.insert(lowercase, name) {
                self.report(format!(
                "`{name}` in {} differs from `{first}` only in case; header names are case-insensitive, keep one",
                place(path, self.context)
            ));
            }
        }
    }

    fn check_tunnel_server(&mut self, config: &Map<String, Value>) {
        self.check_map(config, "", TUNNEL_SERVER);
        if let Some(tls) = self.field(config, "", "server_tls") {
            self.check_map(tls, "server_tls", TUNNEL_SERVER_TLS);
        }
        if let Some(peers) = self.field(config, "", "peers") {
            for (name, peer) in peers {
                if let Some(peer) = self.mapping(peer, &format!("peers[{name:?}]")) {
                    self.check_map(peer, &format!("peers[{name:?}]"), TUNNEL_PEER);
                }
            }
        }
    }

    fn check_tunnel_client(&mut self, config: &Map<String, Value>) {
        self.check_map(config, "", TUNNEL_CLIENT);
        if let Some(tls) = self.field(config, "", "client_tls") {
            self.check_map(tls, "client_tls", TUNNEL_CLIENT_TLS);
            self.require_cert_key(tls, "client_tls");
        }
        if let Some(services) = self.field(config, "", "services") {
            for (name, export) in services {
                let Some(export) = self.mapping(export, &format!("services[{name:?}]")) else {
                    continue;
                };
                let path = format!("services[{name:?}]");
                self.check_map(export, &path, TUNNEL_EXPORT);
                if let Some(location) = self.field(export, &path, "location") {
                    self.check_location(location, &format!("{path}.location"));
                }
            }
        }
    }
}

struct MapKey<'a>(&'a Map<String, Value>);

impl<'de> DeserializeSeed<'de> for MapKey<'_> {
    type Value = String;

    fn deserialize<D: Deserializer<'de>>(self, deserializer: D) -> Result<String, D::Error> {
        deserializer.deserialize_string(self)
    }
}

impl Visitor<'_> for MapKey<'_> {
    type Value = String;

    fn expecting(&self, formatter: &mut std::fmt::Formatter) -> std::fmt::Result {
        formatter.write_str("a unique mapping key")
    }

    fn visit_str<E: serde::de::Error>(self, key: &str) -> Result<String, E> {
        self.visit_string(key.to_owned())
    }

    fn visit_string<E: serde::de::Error>(self, key: String) -> Result<String, E> {
        if key == "<<" {
            return Err(E::custom(
                "YAML merge keys are not supported (`<<`); write the merged settings out in each entry",
            ));
        }
        if self.0.contains_key(&key) {
            return Err(E::custom(format!("duplicate key `{key}`")));
        }
        Ok(key)
    }
}

struct RawValue(Value);

impl<'de> Deserialize<'de> for RawValue {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        struct RawVisitor;

        impl<'de> Visitor<'de> for RawVisitor {
            type Value = RawValue;

            fn expecting(&self, formatter: &mut std::fmt::Formatter) -> std::fmt::Result {
                formatter.write_str("a JSON or YAML value with unique mapping keys")
            }

            fn visit_bool<E>(self, value: bool) -> Result<Self::Value, E> {
                Ok(RawValue(Value::Bool(value)))
            }

            fn visit_i64<E>(self, value: i64) -> Result<Self::Value, E> {
                Ok(RawValue(Value::Number(value.into())))
            }

            fn visit_u64<E>(self, value: u64) -> Result<Self::Value, E> {
                Ok(RawValue(Value::Number(value.into())))
            }

            fn visit_f64<E>(self, value: f64) -> Result<Self::Value, E>
            where
                E: serde::de::Error,
            {
                serde_json::Number::from_f64(value)
                    .map(|number| RawValue(Value::Number(number)))
                    .ok_or_else(|| E::custom("non-finite numbers are not supported"))
            }

            fn visit_str<E>(self, value: &str) -> Result<Self::Value, E> {
                Ok(RawValue(Value::String(value.to_owned())))
            }

            fn visit_string<E>(self, value: String) -> Result<Self::Value, E> {
                Ok(RawValue(Value::String(value)))
            }

            fn visit_none<E>(self) -> Result<Self::Value, E> {
                Ok(RawValue(Value::Null))
            }

            fn visit_unit<E>(self) -> Result<Self::Value, E> {
                Ok(RawValue(Value::Null))
            }

            fn visit_some<D>(self, deserializer: D) -> Result<Self::Value, D::Error>
            where
                D: Deserializer<'de>,
            {
                RawValue::deserialize(deserializer)
            }

            fn visit_seq<A>(self, mut sequence: A) -> Result<Self::Value, A::Error>
            where
                A: SeqAccess<'de>,
            {
                let mut values = Vec::new();
                while let Some(RawValue(value)) = sequence.next_element::<RawValue>()? {
                    values.push(value);
                }
                Ok(RawValue(Value::Array(values)))
            }

            fn visit_map<A>(self, mut input: A) -> Result<Self::Value, A::Error>
            where
                A: MapAccess<'de>,
            {
                let mut map = Map::new();
                while let Some(key) = input.next_key_seed(MapKey(&map))? {
                    map.insert(key, input.next_value::<RawValue>()?.0);
                }
                Ok(RawValue(Value::Object(map)))
            }
        }

        deserializer.deserialize_any(RawVisitor)
    }
}

pub(super) fn parse_json(input: &str) -> Result<Value, serde_json::Error> {
    serde_json::from_str::<RawValue>(input).map(|value| value.0)
}

pub(super) fn parse_yaml(input: &str) -> Result<Value, serde_yaml::Error> {
    serde_yaml::from_str::<RawValue>(input).map(|value| value.0)
}

#[cfg(test)]
mod tests {
    use super::super::load::deserialize_configs;
    use super::super::{Config, TargetConfigs, TcpAction};

    const TCP_LISTENER: &str = "`address` (also `bindAddress`), `transport`, `use_iptables` (also `iptables`), \
        `targets` (also `target`), `tcp_max_connections`, `tcp_nodelay`, `tcp_keepalive`";
    const UDP_LISTENER: &str = "`address` (also `bindAddress`), `transport`, `use_iptables` (also `iptables`), \
        `targets` (also `target`), `udp_max_associations`, `udp_queue_capacity`";
    const RAW_TARGET: &str = "`allowlist`, `server_tls` (also `serverTls`), `tcp_nodelay`, `tcp_keepalive`, \
        `protocol`, `locations` (also `location`, `addresses`, `address`)";
    const HTTP_TARGET_WITHOUT_HTTP2: &str = "`allowlist`, `server_tls` (also `serverTls`), `tcp_nodelay`, \
        `tcp_keepalive`, `protocol`, `http_protocols`, `http_timeouts`, `http_paths`, `default_http_action`";
    const SERVER_TLS_KEYS: &str = "`mode`, `handshake_timeout_secs`, `sni_hostnames` (also `sni_hostname`), \
        `alpn_protocols` (also `alpn_protocol`), `cert`, `key`, `optional`, \
        `client_ca_certs` (also `client_ca_cert`), `client_fingerprints` (also `client_fingerprint`)";
    const PASSTHROUGH_TLS: &str = "`mode`, `handshake_timeout_secs`, `sni_hostnames` (also `sni_hostname`), \
        `alpn_protocols` (also `alpn_protocol`), `optional`, \
        `client_ca_certs` (also `client_ca_cert`), `client_fingerprints` (also `client_fingerprint`)";

    fn problems(config: &str) -> String {
        let error =
            deserialize_configs(config.to_owned(), "config.yml").expect_err("config was accepted");
        let message = error.to_string();
        message
            .strip_prefix("invalid configuration in config.yml: ")
            .unwrap_or_else(|| panic!("unexpected error: {message}"))
            .to_owned()
    }

    fn accepted(config: &str) {
        let error = deserialize_configs(config.to_owned(), "config.yml")
            .err()
            .map(|error| error.to_string());
        assert_eq!(error, None);
    }

    #[test]
    fn invalid_names_keep_the_role_in_the_error() {
        for (field, role) in [
            ("group", "group"),
            ("tunnel_server", "tunnel server"),
            ("tunnel_client", "tunnel client"),
        ] {
            assert_eq!(
                problems(&format!("- {field}: 1")),
                format!("{role}: invalid type: integer `1`, expected a string")
            );
        }
    }

    #[test]
    fn unknown_and_misplaced_keys_name_the_key_place_and_accepted_keys() {
        let cases: Vec<(&str, Vec<String>)> = vec![
            (
                "- address: 0.0.0.0:53
  transport: udp
  tcp_keepalive: {foo: 1}
  target: {allowlist: all, address: 127.0.0.1:5353}
",
                vec![format!("unknown key `tcp_keepalive` in 0.0.0.0:53; expected one of {UDP_LISTENER}")],
            ),
            (
                "- address: 127.0.0.1:8080
  target: {allowlist: all, protocol: https, http_timeouts: {}}
",
                vec!["invalid `protocol` in target of 127.0.0.1:8080; expected `raw` or `http`".to_owned()],
            ),
            (
                "- address: 127.0.0.1:8080
  targets: [{allowlist: all, protocol: 0, location: backend:80}]
",
                vec!["invalid `protocol` in targets[0] of 127.0.0.1:8080; expected `raw` or `http`".to_owned()],
            ),
            (
                "- address: 0.0.0.0:443
  iptable: true
  tcp_max_conections: 5
  targets:
    - allowlist: all
      server_tls:
        client_fingerprnts: [aa]
      location: backend:443
",
                vec![
                    format!("unknown key `iptable` in 0.0.0.0:443; expected one of {TCP_LISTENER}"),
                    format!("unknown key `tcp_max_conections` in 0.0.0.0:443; expected one of {TCP_LISTENER}"),
                    format!("unknown key `client_fingerprnts` in targets[0].server_tls of 0.0.0.0:443; expected one of {SERVER_TLS_KEYS}"),
                ],
            ),
            (
                "- bindAddress: 127.0.0.1:8080
  too: 1
  target: {allowlist: all, location: backend:443}
",
                vec![format!("unknown key `too` in 127.0.0.1:8080; expected one of {TCP_LISTENER}")],
            ),
            (
                "- target: {allowlist: all, location: backend:443, too: 1}
",
                vec![format!("unknown key `too` in target of listener without an address; expected one of {RAW_TARGET}")],
            ),
            (
                "- address: 127.0.0.1:8080
  target:
    allowlist: all
    http_timeouts: {}
    location: backend:443
",
                vec![format!("unknown key `http_timeouts` in target of 127.0.0.1:8080; expected one of {RAW_TARGET}")],
            ),
            (
                "- address: 127.0.0.1:8080
  targets:
    - allowlist: all
      protocol: raw
      http_paths: {}
      locations: backend:443
",
                vec![format!("unknown key `http_paths` in targets[0] of 127.0.0.1:8080; expected one of {RAW_TARGET}")],
            ),
            (
                "- address: 127.0.0.1:8080
  targets:
    - allowlist: all
      default_http_action: close
      location: backend:443
",
                vec![format!("unknown key `location` in targets[0] of 127.0.0.1:8080; expected one of {HTTP_TARGET_WITHOUT_HTTP2}")],
            ),
            (
                "- address: 127.0.0.1:8080
  targets:
    - allowlist: all
      protocol: http
      default_http_action: close
      locations: backend:443
",
                vec![format!("unknown key `locations` in targets[0] of 127.0.0.1:8080; expected one of {HTTP_TARGET_WITHOUT_HTTP2}")],
            ),
            (
                "- address: 0.0.0.0:53
  transport: udp
  tcp_max_connections: 5
  target: {allowlist: all, address: 127.0.0.1:5353}
",
                vec![format!("unknown key `tcp_max_connections` in 0.0.0.0:53; expected one of {UDP_LISTENER}")],
            ),
            (
                "- address: 0.0.0.0:53
  udp_queue_capacity: 5
  target: {allowlist: all, address: 127.0.0.1:5353}
",
                vec![format!("unknown key `udp_queue_capacity` in 0.0.0.0:53; expected one of {TCP_LISTENER}")],
            ),
            (
                "- address: 0.0.0.0:53
  transport: udp
  targets:
    - allowlist: all
      server_tls: {}
      tcp_nodelay: false
      address: 127.0.0.1:5353
",
                vec![
                    "unknown key `server_tls` in targets[0] of 0.0.0.0:53; expected one of `addresses` (also `address`, `location`, `locations`), `allowlist`, `association_timeout_secs`".to_owned(),
                    "unknown key `tcp_nodelay` in targets[0] of 0.0.0.0:53; expected one of `addresses` (also `address`, `location`, `locations`), `allowlist`, `association_timeout_secs`".to_owned(),
                ],
            ),
            (
                "- address: 0.0.0.0:443
  targets:
    - allowlist: all
      server_tls:
        mode: PASSTHROUGH
        cert: /cert.pem
        key: /key.pem
      location: backend:443
",
                vec![
                    format!("`cert` in targets[0].server_tls of 0.0.0.0:443 is not accepted with `mode: passthrough`; expected one of {PASSTHROUGH_TLS}"),
                    format!("`key` in targets[0].server_tls of 0.0.0.0:443 is not accepted with `mode: passthrough`; expected one of {PASSTHROUGH_TLS}"),
                ],
            ),
            (
                "- address: 127.0.0.1:8080
  targets:
    - allowlist: all
      http_protocols: [http1]
      http2: {}
      default_http_action: close
",
                vec![format!("`http2` in targets[0] of 127.0.0.1:8080 is not accepted because this target uses HTTP/2 nowhere: add `http2` to `http_protocols` or `upstream_protocol: http2` to a forward action; expected one of {HTTP_TARGET_WITHOUT_HTTP2}")],
            ),
            (
                "- address: 127.0.0.1:8080
  targets:
    - allowlist: all
      locations:
        - backend:443
        - address: other:443
          path: /run/other.sock
",
                vec!["`path` in targets[0].locations[1] of 127.0.0.1:8080 is a second destination next to `address`; expected one of `address`, `path`, `tunnel`, `client_tls`".to_owned()],
            ),
            (
                "- address: 127.0.0.1:8080
  target:
    allowlist: all
    default_http_action:
      type: forward
      location:
        tunnel: {server: edge, peer: home, service: web}
        address: origin:443
",
                vec!["`tunnel` in target.default_http_action.location of 127.0.0.1:8080 is a second destination next to `address`; expected one of `address`, `path`, `tunnel`, `client_tls`".to_owned()],
            ),
            (
                "- address: 127.0.0.1:8080
  targets:
    - allowlist: all
      location:
        address: backend:443
        client_tls: {cert: /client.pem}
",
                vec!["`cert` in targets[0].location.client_tls of 127.0.0.1:8080 needs `key`; a client certificate needs both files".to_owned()],
            ),
            (
                "- address: 127.0.0.1:8080
  targets:
    - allowlist: all
      default_http_action:
        type: forward
        location: {address: backend:443, client_tls: {key: /client.key}}
",
                vec!["`key` in targets[0].default_http_action.location.client_tls of 127.0.0.1:8080 needs `cert`; a client certificate needs both files".to_owned()],
            ),
            (
                "- address: 127.0.0.1:8080
  targets:
    - allowlist: all
      http_paths:
        /:
          - http_action: {type: close, status_code: 200}
          - http_action:
              type: serve-message
              status_code: 200
              timeout: 5
",
                vec![
                    "unknown key `status_code` in targets[0].http_paths[\"/\"][0].http_action of 127.0.0.1:8080; expected one of `type`".to_owned(),
                    "unknown key `timeout` in targets[0].http_paths[\"/\"][1].http_action of 127.0.0.1:8080; expected one of `type`, `status_code`, `status_message`, `content`, `response_headers`, `response_id_header_name`".to_owned(),
                ],
            ),
            (
                "- address: 127.0.0.1:8080
  targets: [{allowlist: all, tcp_keepalive: {idle_secs: 1, interval_secs: 2, typo: 3}, location: backend:443}]
",
                vec!["unknown key `typo` in targets[0].tcp_keepalive of 127.0.0.1:8080; expected one of `idle_secs`, `interval_secs`".to_owned()],
            ),
            (
                "- address: 127.0.0.1:8080
  target:
    allowlist: all
    default_http_action:
      type: forward
      location: backend:443
      request_header_patch: {overwrite_headers: {host: a}, remove_headers: [x], add: 1}
",
                vec!["unknown key `add` in target.default_http_action.request_header_patch of 127.0.0.1:8080; expected one of `default_headers`, `overwrite_headers`, `remove_headers`".to_owned()],
            ),
            (
                "- address: 127.0.0.1:8080
  targets:
    - allowlist: all
      http_protocols: [http2]
      http2: {max_connections: 4, prior_knowledge: true}
      default_http_action: close
",
                vec!["unknown key `prior_knowledge` in targets[0].http2 of 127.0.0.1:8080; expected one of `max_concurrent_streams`, `max_connections`, `max_backend_connections`, `max_header_list_size`, `header_timeout_secs`, `connect_timeout_secs`, `body_progress_timeout_secs`, `drain_timeout_secs`".to_owned()],
            ),
            (
                "- address: 127.0.0.1:8080
  target:
    allowlist: all
    http_timeouts: {request_header_timeout_secs: null, keepalive_idle_timeout_secz: 1}
    default_http_action: close
",
                vec!["unknown key `keepalive_idle_timeout_secz` in target.http_timeouts of 127.0.0.1:8080; expected one of `request_header_timeout_secs`, `response_header_timeout_secs`, `upstream_body_progress_timeout_secs`, `keepalive_idle_timeout_secs`, `local_body_timeout_secs`".to_owned()],
            ),
            (
                "- address: 127.0.0.1:8080
  target:
    allowlist: all
    location:
      tunnel: {server: edge, peer: home, service: web, prot: tcp}
",
                vec!["unknown key `prot` in target.location.tunnel of 127.0.0.1:8080; expected one of `server`, `peer`, `service`".to_owned()],
            ),
            (
                "- group: clients
  ip_masks: [all]
  ip_mask: [all]
  targets: []
",
                vec![
                    "`ip_mask` in group clients repeats `ip_masks`; they name the same setting, keep one".to_owned(),
                    "unknown key `targets` in group clients; expected one of `group`, `ip_masks` (also `ip_mask`)".to_owned(),
                ],
            ),
            (
                "- tunnel_server: edge
  address: 0.0.0.0:7443
  server_tls: {cert: /cert.pem, key: /key.pem}
  peers:
    home: {client_fingerprints: [aa], services: [web], idle_connections: 0}
  use_iptables: true
",
                vec![
                    "unknown key `use_iptables` in tunnel server edge; expected one of `tunnel_server`, `address`, `server_tls`, `peers`, `max_connections`, `max_handshakes`".to_owned(),
                    "unknown key `idle_connections` in peers[\"home\"] of tunnel server edge; expected one of `client_fingerprints`, `services`, `max_active_connections`, `max_pending_opens`, `open_timeout_secs`".to_owned(),
                ],
            ),
            (
                "- tunnel_client: home
  server: public.example:7443
  client_tls: {cert: /client.pem, key: /client.key, alpn_protocols: [h2]}
  services:
    web: {location: {address: 127.0.0.1:8080, client_tls: true, path: /x}}
",
                vec![
                    "unknown key `alpn_protocols` in client_tls of tunnel client home; expected one of `cert`, `key`, `verify`, `server_fingerprints`, `sni_hostname`".to_owned(),
                    "`path` in services[\"web\"].location of tunnel client home is a second destination next to `address`; expected one of `address`, `path`, `tunnel`, `client_tls`".to_owned(),
                ],
            ),
        ];
        for (config, expected) in cases {
            assert_eq!(problems(config), expected.join("; "), "{config}");
        }
    }

    #[test]
    fn yaml_merge_keys_are_rejected_with_an_explanation() {
        for entry in [
            "<<: {address: localhost:80}",
            "target: {default_http_action: {<<: {type: close}}}",
            "target: {default_http_action: {type: serve-message, response_headers: {<<: {X: hi}}}}",
            "target: {http_paths: {<<: {}}}",
            "tunnel_server: edge, peers: {<<: {}}",
        ] {
            let error = deserialize_configs(format!("- {{{entry}}}"), "config.yml")
                .unwrap_err()
                .to_string();
            assert!(
                error.contains("YAML merge keys are not supported"),
                "{error}"
            );
        }
    }

    #[test]
    fn header_names_that_differ_only_in_case_are_rejected() {
        for (action, place, first, second) in [
            (
                "default_http_action:
      type: serve-message
      status_code: 200
      response_headers: {Content-Type: text/plain, content-type: text/html}
",
                "targets[0].default_http_action.response_headers",
                "Content-Type",
                "content-type",
            ),
            (
                "default_http_action:
      type: serve-directory
      path: /var/www
      response_headers: {Content-Type: text/plain, content-type: text/html}
",
                "targets[0].default_http_action.response_headers",
                "Content-Type",
                "content-type",
            ),
            (
                "http_paths:
      /:
        required_request_headers: {X-Key: a, x-key: b}
        http_action: close
",
                "targets[0].http_paths[\"/\"].required_request_headers",
                "X-Key",
                "x-key",
            ),
            (
                "default_http_action:
      type: forward
      location: backend:443
      request_header_patch: {default_headers: {X-A: '1', x-a: '2'}, overwrite_headers: {X-B: '1'}}
",
                "targets[0].default_http_action.request_header_patch.default_headers",
                "X-A",
                "x-a",
            ),
        ] {
            let action = action
                .lines()
                .enumerate()
                .map(|(index, line)| {
                    if index == 0 {
                        line.to_owned()
                    } else {
                        format!("  {line}")
                    }
                })
                .collect::<Vec<_>>()
                .join("\n");
            let config = format!(
                "- address: 127.0.0.1:8080
  targets:
    - allowlist: all
      {action}"
            );
            assert_eq!(
                problems(&config),
                format!(
                    "`{second}` in {place} of 127.0.0.1:8080 differs from `{first}` only in case; header names are case-insensitive, keep one"
                ),
                "{config}"
            );
        }
        // Lists take several spellings, and a header map tolerates unrelated names.
        accepted(
            "- address: 127.0.0.1:8080
  targets:
    - allowlist: all
      default_http_action:
        type: forward
        location: backend:443
        response_header_patch: {remove_headers: [X-Debug, x-debug]}
        request_header_patch: {overwrite_headers: {X-Other: a, Content-Type: b, X-A: c}}
",
        );
    }

    #[test]
    fn aliases_are_accepted() {
        let config = "
- bindAddress: 127.0.0.1:8080
  iptables: false
  target:
    allowlist: all
    serverTls:
      sni_hostname: example.com
      alpn_protocol: h2
      client_ca_cert: /ca.pem
      client_fingerprint: aa
      cert: /cert.pem
      key: /key.pem
    location: backend:443
- bindAddress: 127.0.0.1:8081
  targets:
    - allowlist: all
      addresses: [backend:443]
- address: 127.0.0.1:8082
  target:
    allowlist: all
    default_http_action: {type: forward, address: backend:80}
- address: 127.0.0.1:8083
  target:
    allowlist: all
    http_paths:
      /api:
        http_action: {type: forward, addresses: [backend:80]}
    default_http_action: close
- address: 127.0.0.1:53
  transport: udp
  target: {allowlist: all, address: 127.0.0.1:5353}
- address: 127.0.0.1:54
  transport: udp
  target: {allowlist: all, location: 127.0.0.1:5353}
- address: 127.0.0.1:55
  transport: udp
  target: {allowlist: all, locations: 127.0.0.1:5353}
- group: clients
  ip_mask: [127.0.0.1]
- address: 127.0.0.1:8084
  target:
    allowlist: all
    location:
      address: backend:443
      client_tls:
        sni: example.com
        alpn: [h2]
        server_fingerprint: aa
";
        accepted(config);
    }

    #[test]
    fn alias_pairs_in_one_place_are_rejected() {
        for (config, expected) in [
            (
                "- address: 127.0.0.1:8080
  target: {allowlist: all, location: backend:443}
  targets: [{allowlist: all, location: backend:443}]
",
                "`target` in 127.0.0.1:8080 repeats `targets`; they name the same setting, keep one",
            ),
            (
                "- address: 127.0.0.1:8080
  targets:
    - allowlist: all
      server_tls: {sni_hostname: a, sni_hostnames: [b]}
      location: backend:443
      addresses: [backend:443]
",
                "`addresses` in targets[0] of 127.0.0.1:8080 repeats `location`; they name the same setting, keep one; `sni_hostname` in targets[0].server_tls of 127.0.0.1:8080 repeats `sni_hostnames`; they name the same setting, keep one",
            ),
            (
                "- address: 127.0.0.1:8080
  targets:
    - allowlist: all
      serverTls: {}
      server_tls: {}
      location: backend:443
",
                "`serverTls` in targets[0] of 127.0.0.1:8080 repeats `server_tls`; they name the same setting, keep one",
            ),
            (
                "- bindAddress: 127.0.0.1:8080
  address: 127.0.0.1:8080
  target: {allowlist: all, location: backend:443}
",
                "`bindAddress` in 127.0.0.1:8080 repeats `address`; they name the same setting, keep one",
            ),
            (
                "- address: 127.0.0.1:8080
  target: {allowlist: all, location: {address: backend:443, client_tls: {sni: a, sni_hostname: b}}}
",
                "`sni` in target.location.client_tls of 127.0.0.1:8080 repeats `sni_hostname`; they name the same setting, keep one",
            ),
        ] {
            assert_eq!(problems(config), expected, "{config}");
        }
    }

    #[test]
    fn conflicting_roles_keep_their_error() {
        assert_eq!(
            problems("- group: a\n  tunnel_server: b\n"),
            "Conflicting configuration roles"
        );
    }

    #[test]
    fn http2_block_needs_a_user_of_http2() {
        for action in [
            "default_http_action: {type: forward, upstream_protocol: http2, location: backend:443}",
            "http_paths:
        /:
          http_action: {type: forward, upstream_protocol: http2, location: backend:443}
      default_http_action: close",
        ] {
            accepted(&format!(
                "- address: 127.0.0.1:8080
  targets:
    - allowlist: all
      http_protocols: [http1]
      http2: {{max_connections: 4}}
      {action}"
            ));
        }
        accepted(
            "- address: 127.0.0.1:8080
  targets:
    - allowlist: all
      http_protocols: [http1, http2]
      http2: {max_connections: 4}
      default_http_action: close
",
        );
        // A setting inside an accepted block stays valid when it does not apply.
        accepted(
            "- address: 127.0.0.1:8080
  targets:
    - allowlist: all
      http_protocols: [http2]
      default_http_action: {type: serve-message, status_code: 200, status_message: Custom}
",
        );
    }

    #[test]
    fn typed_errors_name_the_entry_and_keep_their_cause() {
        let listener = |target: &str| format!("- address: 127.0.0.1:8080\n  targets: [{target}]\n");
        for (target, expected) in [
            (
                "{allowlist: all, default_http_action: {type: proxy}}",
                "127.0.0.1:8080: unknown variant `proxy`, expected one of `close`, `serve-message`, `serve-directory`, `forward`",
            ),
            (
                "{allowlist: all, default_http_action: {type: serve-message, status_code: 999}}",
                "127.0.0.1:8080: serve-message requires a final HTTP status code between 200 and 599",
            ),
            (
                "{allowlist: all, default_http_action: {type: forward, location: a:notaport}}",
                "127.0.0.1:8080: Invalid net address: a:notaport; expected host:port or [IPv6]:port",
            ),
            (
                "{allowlist: all, location: [backend:443, 7]}",
                "127.0.0.1:8080: invalid type: integer `7`, expected a host:port or socket path string, or a mapping with address, path or tunnel",
            ),
            (
                "{allowlist: 5, location: backend:443}",
                "127.0.0.1:8080: invalid type: integer `5`, expected an IP mask or a group name",
            ),
        ] {
            let config = listener(target);
            assert_eq!(problems(&config), expected, "{config}");
        }
        assert_eq!(
            problems("- group: clients\n  ip_masks: 5\n"),
            "group clients: invalid type: integer `5`, expected an IP mask or a group name"
        );
        assert_eq!(
            problems(
                "- tunnel_server: edge
  address: 0.0.0.0:7443
  server_tls: {cert: /cert.pem, key: /key.pem}
  peers:
    home: {client_fingerprints: [aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa], services: [web]}
  max_connections: 0
"
            ),
            "tunnel server edge: Invalid tunnel max_connections: expected 1..=65536"
        );
    }

    #[test]
    fn http_paths_alone_make_a_target_http() {
        let listener = |target: &str| {
            format!(
                "- address: 127.0.0.1:8080
  target:
    allowlist: all
{target}"
            )
        };
        let config = listener(
            "    http_paths:\n      /:\n        http_action: close\n    default_http_action: close\n",
        );
        accepted(&config);
        let Config::ServerConfig(server) = deserialize_configs(config, "config.yml")
            .unwrap()
            .pop()
            .unwrap()
        else {
            panic!("listener expected")
        };
        let TargetConfigs::Tcp { targets, .. } = server.target_configs else {
            panic!("TCP expected")
        };
        assert!(matches!(
            targets.iter().next().unwrap().action,
            TcpAction::Http(_)
        ));
        // The parser reaches the HTTP action, so `http_paths` is no longer ignored.
        assert_eq!(
            problems(&listener("    http_paths: {}\n")),
            "127.0.0.1:8080: missing field `default_http_action`"
        );
        assert_eq!(
            problems(&listener("    http_paths: {}\n    location: backend:443\n")),
            format!(
                "unknown key `location` in target of 127.0.0.1:8080; expected one of {HTTP_TARGET_WITHOUT_HTTP2}"
            )
        );
        assert_eq!(
            problems(&listener("    http_paths: {}\n    protocol: raw\n")),
            format!(
                "unknown key `http_paths` in target of 127.0.0.1:8080; expected one of {RAW_TARGET}"
            )
        );
    }
}
