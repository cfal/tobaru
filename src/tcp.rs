use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;

use ip_network_table_deps_treebitmap::IpLookupTable;
use log::{debug, error, warn};
use tokio::net::TcpListener;
use tokio::time::Duration;

use crate::backend::{Backend, BackendFailure, BackendOptions};
use crate::config::{
    parse_fingerprints, IpMask, IpMaskSelection, RawTcpActionConfig, TcpAction, TcpKeepaliveOption,
    TcpTargetConfig,
};
use crate::firewall::{configure_iptables, Protocol};
use crate::http::target::HttpTarget;
use crate::http::Transport;
use crate::net::accept_retry;
use crate::net::counter::Counter;
use crate::net::destinations::Destinations;
use crate::net::failure::{is_reported, log_detail};
use crate::tls::files::{tls_error, tls_pair_error};
use crate::tls::{load_certs, load_private_key};

mod connection;
mod routing;
mod tls;

use connection::{process_tls_stream, run_stream_action};
use routing::RoutingTable;
use tls::{build_rustls_configs, parse_alpn_config, TlsMode, TlsTarget};

enum Target {
    Raw { destinations: Destinations<Backend> },
    Http(Arc<HttpTarget>),
}

#[allow(clippy::too_many_arguments)]
pub async fn prepare_tcp_server(
    server_address: SocketAddr,
    use_iptables: bool,
    tcp_nodelay: bool,
    tcp_keepalive: TcpKeepaliveOption,
    target_configs: Vec<TcpTargetConfig>,
    max_connections: Option<std::num::NonZeroUsize>,
    admission: Arc<Counter>,
    tunnels: &crate::tunnel::Registry,
) -> std::io::Result<impl std::future::Future<Output = std::io::Result<()>> + Send> {
    let (generation, retired) = tokio::sync::watch::channel(());
    let mut routes = RoutingTable::default();

    let mut iptable_masks = vec![];

    for (config_order, target_config) in target_configs.into_iter().enumerate() {
        let options = BackendOptions::from(&target_config);
        let TcpTargetConfig {
            allowlist,
            mut server_tls,
            action,
            ..
        } = target_config;

        let allowlist = allowlist
            .into_iter()
            .map(IpMaskSelection::unwrap_literal)
            .collect::<Vec<_>>();

        // Validate passthrough + client_tls combination BEFORE moving action
        if let Some(ref tls_config) = server_tls {
            tls_config
                .validate_with_action(&action)
                .map_err(std::io::Error::other)?;
        }

        let target_data = Arc::new(match action {
            TcpAction::Raw(RawTcpActionConfig { locations }) => Target::Raw {
                destinations: Backend::prepare_all(locations, None, options, tunnels)?,
            },
            TcpAction::Http(config) => Target::Http(Arc::new(HttpTarget::prepare(
                *config,
                server_tls.as_mut(),
                server_address,
                options,
                tunnels,
                retired.clone(),
            )?)),
        });

        match server_tls {
            Some(ref tls_config) => {
                // Validate the config
                if let Err(e) = tls_config.validate() {
                    return Err(std::io::Error::new(
                        std::io::ErrorKind::InvalidInput,
                        format!("Invalid server_tls config: {}", e),
                    ));
                }

                // Parse ALPN configuration (common for both modes)
                let (allow_no_alpn, allow_any_alpn, alpn_protocols) =
                    parse_alpn_config(&tls_config.alpn_protocols);

                // Build mode-specific TLS configuration
                let tls_mode = if tls_config.is_passthrough() {
                    TlsMode::Passthrough
                } else {
                    if tls_config.handshake_timeout().is_none() {
                        warn!(
                            "TLS target on {} has no handshake_timeout_secs",
                            server_address
                        );
                    }
                    // Terminate mode: load certs and build rustls configs
                    let cert = tls_config.cert.as_ref().unwrap();
                    let key = tls_config.key.as_ref().unwrap();

                    let cert_bytes = tokio::fs::read(cert)
                        .await
                        .map_err(tls_error("server_tls.cert", cert))?;
                    let certs =
                        load_certs(&cert_bytes).map_err(tls_error("server_tls.cert", cert))?;
                    let key_bytes = tokio::fs::read(key)
                        .await
                        .map_err(tls_error("server_tls.key", key))?;
                    let private_key =
                        load_private_key(&key_bytes).map_err(tls_error("server_tls.key", key))?;
                    let mut ca_cert_bytes_vec = vec![];
                    for (index, path) in tls_config.client_ca_certs.iter().enumerate() {
                        let setting = format!("server_tls.client_ca_certs[{index}]");
                        let bytes = tokio::fs::read(path)
                            .await
                            .map_err(tls_error(&setting, path))?;
                        for ca in load_certs(&bytes).map_err(tls_error(&setting, path))? {
                            rustls::RootCertStore::empty()
                                .add(ca)
                                .map_err(std::io::Error::other)
                                .map_err(tls_error(&setting, path))?;
                        }
                        ca_cert_bytes_vec.push(bytes);
                    }

                    let (alpn_tls_config, no_alpn_tls_config) = build_rustls_configs(
                        certs,
                        &private_key,
                        &tls_config.alpn_protocols,
                        &tls_config.client_fingerprints,
                        &ca_cert_bytes_vec,
                    )
                    .or_else(|error| {
                        parse_fingerprints(
                            "server_tls.client_fingerprints",
                            &tls_config.client_fingerprints.clone().into_vec(),
                        )?;
                        Err(tls_pair_error("server_tls", cert, key)(error))
                    })?;

                    TlsMode::Terminate {
                        alpn_tls_config,
                        no_alpn_tls_config,
                    }
                };

                // Build IP lookup table (common for both modes)
                let mut config_lookup_table = IpLookupTable::new();
                for IpMask(addr, masklen) in allowlist.iter() {
                    if config_lookup_table.insert(*addr, *masklen, true).is_some() {
                        return Err(std::io::Error::other(format!(
                            "Address {}/{} is duplicated in the TLS config.",
                            addr, masklen
                        )));
                    }
                }

                // Create unified TlsTarget
                let tls_target_data = Arc::new(TlsTarget {
                    config_order,
                    handshake_timeout_secs: tls_config.handshake_timeout(),
                    allow_no_alpn,
                    allow_any_alpn,
                    alpn_protocols,
                    ip_lookup_table: config_lookup_table,
                    tls_mode,
                    target_data,
                });

                routes.insert_tls(&tls_config.sni_hostnames, tls_target_data);
            }
            None => routes.insert_non_tls(&allowlist, target_data)?,
        }

        iptable_masks.extend(allowlist);
    }

    let routes = Arc::new(routes);

    Ok(async move {
        let _generation = generation;
        let listener = TcpListener::bind(server_address).await?;
        if use_iptables {
            configure_iptables(Protocol::Tcp, server_address, &iptable_masks).await?;
        }
        println!("Listening (TCP): {}", listener.local_addr()?);

        // Without a limit the open connections still count, for a reload that sets one.
        let limit = max_connections.map_or(usize::MAX, |limit| limit.get());
        loop {
            let (stream, addr) =
                accept_retry(|| listener.accept(), server_address, ("tobaru::tcp", "TCP")).await;

            let ip = match addr.ip() {
                IpAddr::V4(a) => a.to_ipv6_mapped(),
                IpAddr::V6(a) => a,
            };

            let ip_targets = routes.ip_targets(ip);
            if ip_targets.is_empty() {
                debug!("Unknown address, not allowing: {}", addr.ip());
                continue;
            }

            let Some(permit) = admission.acquire(limit) else {
                debug!("TCP connection limit reached on {}", server_address);
                continue;
            };

            if tcp_nodelay {
                if let Err(e) = stream.set_nodelay(true) {
                    error!("Failed to set tcp_nodelay on server stream: {}", e);
                }
            }

            // Apply TCP keepalive on server-side (client-facing) connection
            if let Some(keepalive_config) = tcp_keepalive.resolve_for_server() {
                if let Err(e) = crate::net::socket::set_tcp_keepalive(
                    &stream,
                    Duration::from_secs(keepalive_config.idle_secs),
                    Duration::from_secs(keepalive_config.interval_secs),
                ) {
                    error!("Failed to set tcp_keepalive on server stream: {}", e);
                }
            }

            let routes = routes.clone();
            tokio::spawn(async move {
                let _permit = permit;
                let result = if let Some(target) = ip_targets.direct_target() {
                    run_stream_action(Box::new(stream), &addr, target, None, Transport::Plain).await
                } else {
                    process_tls_stream(stream, &addr, ip, ip_targets, &routes).await
                };
                if let Err(e) = result {
                    if let Some(backend) = BackendFailure::get(&e) {
                        warn!("{addr} {backend}");
                    } else if !is_reported(&e) {
                        log::info!("{addr} connection ended: {}", log_detail(&e));
                    }
                } else {
                    debug!("{} finished successfully", addr);
                }
            });
        }
    })
}

#[cfg(test)]
pub(crate) use connection::destinations_tests;
#[cfg(test)]
mod preparation_tests;
#[cfg(test)]
mod routing_tests;
#[cfg(test)]
mod tests {
    use super::*;

    use crate::config::TcpTargetLocation;
    use crate::net::counter::Counters;
    use crate::test_util::{identity, Files};

    #[tokio::test]
    async fn tls_file_errors_name_the_setting_and_path() {
        let files = Files::new();
        let unparsable = files.0.join("unparsable.pem");
        std::fs::write(&unparsable, "not a PEM file").unwrap();
        let first = identity("localhost");
        let cert = files.0.join("cert.pem");
        let key = files.0.join("key.pem");
        std::fs::write(&cert, first.cert.pem()).unwrap();
        std::fs::write(&key, first.signing_key.serialize_pem()).unwrap();
        let address: SocketAddr = "127.0.0.1:0".parse().unwrap();
        let mut counters = Counters::default();
        let admission = counters.get(address);
        let prepare = |targets: Vec<TcpTargetConfig>| {
            let admission = admission.clone();
            async move {
                prepare_tcp_server(
                    address,
                    false,
                    true,
                    TcpKeepaliveOption::default(),
                    targets,
                    None,
                    admission,
                    &crate::tunnel::Registry::default(),
                )
                .await
            }
        };
        let target = |server_tls: serde_json::Value| {
            serde_json::from_value::<TcpTargetConfig>(serde_json::json!({
                "allowlist": "all", "server_tls": server_tls, "location": "127.0.0.1:9"
            }))
            .unwrap()
        };
        let missing = "/does/not/exist.pem";
        for path in [missing, unparsable.to_str().unwrap()] {
            for (setting, tls) in [
                ("cert", serde_json::json!({"cert":path,"key":key})),
                ("key", serde_json::json!({"cert":cert,"key":path})),
                (
                    "client_ca_certs[0]",
                    serde_json::json!({"cert":cert,"key":key,"client_ca_certs":[path]}),
                ),
            ] {
                let error = prepare(vec![target(tls.clone())])
                    .await
                    .err()
                    .expect("accepted")
                    .to_string();
                assert!(
                    error.contains(&format!("server_tls.{setting}")) && error.contains(path),
                    "{error}"
                );
                if setting != "client_ca_certs[0]" {
                    let location = serde_json::from_value::<TcpTargetLocation>(
                        serde_json::json!({"address":"backend:443","client_tls":tls}),
                    )
                    .unwrap();
                    let error = Backend::prepare(
                        location,
                        None,
                        crate::backend::tests::TEST_OPTIONS,
                        &crate::tunnel::Registry::default(),
                    )
                    .err()
                    .expect("accepted")
                    .to_string();
                    assert!(
                        error.contains(&format!("client_tls.{setting}"))
                            && error.contains(path)
                            && !error.contains(if setting == "cert" {
                                "client_tls.key"
                            } else {
                                "client_tls.cert"
                            }),
                        "{error}"
                    );
                }
            }
        }
    }
}
