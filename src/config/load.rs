//! Reads configuration files, detects their format, and expands IP groups and `optional: true` targets.

use std::collections::HashMap;

use log::warn;

use super::keys;
use super::shortcut::load_url;
use super::{
    Config, IpMask, IpMaskGroupConfig, IpMaskSelection, OneOrSome, RuntimeConfig, TargetConfigs,
};

pub(super) fn deserialize_configs(
    mut config_str: String,
    filename: &str,
) -> std::io::Result<Vec<Config>> {
    let path = std::path::Path::new(filename);
    let extension = path.extension().and_then(std::ffi::OsStr::to_str);

    let is_json = match extension {
        Some("json") => true,
        Some("yaml") | Some("yml") => false,
        _ => {
            let trimmed_str = config_str.trim();
            if trimmed_str.starts_with("//")
                || (trimmed_str.starts_with('{') && trimmed_str.ends_with('}'))
            {
                true
            } else if trimmed_str.starts_with('-') {
                // yaml item in array
                false
            } else {
                warn!("Could not detect config format, assuming YAML.");
                false
            }
        }
    };

    if is_json {
        config_str = config_str
            .split('\n')
            .map(|line| {
                if line.trim_start().starts_with("//") {
                    ""
                } else {
                    line
                }
            })
            .collect::<Vec<_>>()
            .join("\n");
    }

    let value = if is_json {
        if config_str.trim_start().starts_with('{') {
            config_str = format!("[{config_str}]");
        }
        keys::parse_json(&config_str).map_err(|error| {
            std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                format!("failed to parse config JSON file {filename}: {error}"),
            )
        })?
    } else {
        keys::parse_yaml(&config_str).map_err(|error| {
            std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                format!("failed to parse config YAML file {filename}: {error}"),
            )
        })?
    };
    if !is_json && value.is_null() {
        return Ok(Vec::new());
    }
    serde_json::from_value(value).map_err(|error| {
        std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            format!("invalid configuration in {filename}: {error}"),
        )
    })
}

pub async fn load_runtime_config(
    config_paths: Vec<String>,
    config_urls: Vec<String>,
) -> std::io::Result<RuntimeConfig> {
    let mut groups: HashMap<String, Vec<IpMask>> = HashMap::new();

    // add the default 'all' ip group.
    groups.insert(String::from("all"), vec![IpMask::all()]);

    let mut runtime = RuntimeConfig::default();

    for config_path in config_paths {
        let config_str = tokio::fs::read_to_string(&config_path)
            .await
            .map_err(|error| {
                std::io::Error::new(
                    error.kind(),
                    format!("cannot read config file {config_path}: {error}"),
                )
            })?;
        let configs =
            tokio::task::spawn_blocking(move || deserialize_configs(config_str, &config_path))
                .await
                .map_err(std::io::Error::other)??;
        for config in configs {
            match config {
                Config::TunnelServer(server) => runtime.tunnel_servers.push(server),
                Config::TunnelClient(client) => runtime.tunnel_clients.push(client),
                Config::ServerConfig(server_config) => {
                    runtime.servers.push(server_config);
                }
                Config::IpMaskGroup(IpMaskGroupConfig {
                    group,
                    mut ip_masks,
                }) => {
                    if group.parse::<IpMask>().is_ok() {
                        return Err(std::io::Error::new(
                            std::io::ErrorKind::InvalidInput,
                            format!("invalid IP group name, looks like an IP mask: {}", group),
                        ));
                    }
                    IpMaskSelection::replace_groups(&mut ip_masks, &groups)?;
                    let ip_masks = ip_masks
                        .into_iter()
                        .map(IpMaskSelection::unwrap_literal)
                        .collect::<Vec<_>>();
                    if groups.insert(group.clone(), ip_masks).is_some() {
                        return Err(std::io::Error::new(
                            std::io::ErrorKind::InvalidInput,
                            format!("duplicate IP group name: {}", group),
                        ));
                    }
                }
            }
        }
    }

    // Expand targets with optional: true into two separate targets
    // and replace IP groups
    for server_config in runtime.servers.iter_mut() {
        match server_config.target_configs {
            TargetConfigs::Tcp {
                ref mut targets, ..
            } => {
                // First, expand optional: true targets
                let mut expanded_targets = Vec::new();
                for target in targets.iter() {
                    if let Some(ref server_tls) = target.server_tls {
                        if server_tls.optional {
                            warn!(
                                "Auto-migrating 'optional: true' at {} - creating two explicit targets",
                                server_config.address
                            );

                            // Create TLS target (without optional flag)
                            let mut tls_target = target.clone();
                            if let Some(ref mut tls_config) = tls_target.server_tls {
                                tls_config.optional = false;
                            }
                            expanded_targets.push(tls_target);

                            // Create non-TLS target
                            let mut non_tls_target = target.clone();
                            non_tls_target.server_tls = None;
                            expanded_targets.push(non_tls_target);
                        } else {
                            expanded_targets.push(target.clone());
                        }
                    } else {
                        expanded_targets.push(target.clone());
                    }
                }

                // Replace targets with expanded version
                **targets = OneOrSome::Some(expanded_targets);

                // Then replace IP groups
                for target in targets.iter_mut() {
                    IpMaskSelection::replace_groups(&mut target.allowlist, &groups)?;
                }
            }
            TargetConfigs::Udp {
                ref mut targets, ..
            } => {
                for target in targets.iter_mut() {
                    IpMaskSelection::replace_groups(&mut target.allowlist, &groups)?;
                }
            }
        }
    }

    for config_url in config_urls {
        runtime.servers.push(load_url(&config_url).await?);
    }

    Ok(runtime)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn tcp_target_forms_deserialize_from_json_and_yaml() {
        let target = serde_json::json!({
            "allowlist": "127.0.0.1/32",
            "location": "127.0.0.1:9001"
        });
        for (field, targets, expected_count) in [
            ("target", target.clone(), 1),
            ("targets", serde_json::json!([target.clone(), target]), 2),
            ("targets", serde_json::json!([]), 0),
        ] {
            let config = serde_json::json!([{
                "address": "0.0.0.0:9000",
                "transport": "tcp",
                field: targets
            }]);
            for (filename, contents) in [
                ("config.json", serde_json::to_string(&config).unwrap()),
                ("config.yaml", serde_yaml::to_string(&config).unwrap()),
            ] {
                let result = deserialize_configs(contents, filename);
                if expected_count == 0 {
                    assert!(result.is_err(), "{filename} accepted empty targets");
                    continue;
                }
                let Config::ServerConfig(server) = result.unwrap().pop().unwrap() else {
                    panic!("expected server config");
                };
                let TargetConfigs::Tcp { targets, .. } = server.target_configs else {
                    panic!("expected TCP targets");
                };
                assert_eq!(targets.into_vec().len(), expected_count);
            }
        }
    }
}
