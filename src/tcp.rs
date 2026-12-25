use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;

use log::{debug, error, warn};
use tokio::net::TcpListener;
use tokio::time::Duration;

use crate::backend::{Backend, BackendFailure, BackendOptions};
use crate::config::{
    IpMask, IpMaskSelection, RawTcpActionConfig, TcpAction, TcpKeepaliveOption, TcpTargetConfig,
};
use crate::firewall::{configure_iptables, Protocol};
use crate::http::target::HttpTarget;
use crate::http::Transport;
use crate::net::accept_retry;
use crate::net::counter::Counter;
use crate::net::destinations::Destinations;
use crate::net::failure::{is_reported, log_detail};

mod connection;
mod routing;
mod tls;

use connection::{process_tls_stream, run_stream_action};
use routing::RoutingTable;
use tls::TlsTarget;

enum Target {
    Raw { destinations: Destinations<Backend> },
    Http(Arc<HttpTarget>),
}

pub(crate) struct ListenerSettings {
    pub(crate) address: SocketAddr,
    pub(crate) use_iptables: bool,
    pub(crate) tcp_nodelay: bool,
    pub(crate) tcp_keepalive: TcpKeepaliveOption,
    pub(crate) max_connections: Option<std::num::NonZeroUsize>,
}

async fn prepare_target(
    routes: &mut RoutingTable,
    server_address: SocketAddr,
    config_order: usize,
    target_config: TcpTargetConfig,
    tunnels: &crate::tunnel::Registry,
    retired: &tokio::sync::watch::Receiver<()>,
) -> std::io::Result<Vec<IpMask>> {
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

    if let Some(tls_config) = server_tls {
        let target = TlsTarget::prepare(
            &tls_config,
            server_address,
            config_order,
            &allowlist,
            target_data,
        )
        .await?;
        routes.insert_tls(&tls_config.sni_hostnames, Arc::new(target));
    } else {
        routes.insert_non_tls(&allowlist, target_data)?;
    }
    Ok(allowlist)
}

pub(crate) async fn prepare_tcp_server(
    settings: ListenerSettings,
    target_configs: Vec<TcpTargetConfig>,
    admission: Arc<Counter>,
    tunnels: &crate::tunnel::Registry,
) -> std::io::Result<impl std::future::Future<Output = std::io::Result<()>> + Send> {
    let ListenerSettings {
        address: server_address,
        use_iptables,
        tcp_nodelay,
        tcp_keepalive,
        max_connections,
    } = settings;
    let (generation, retired) = tokio::sync::watch::channel(());
    let mut routes = RoutingTable::default();
    let mut iptable_masks = vec![];

    for (config_order, target_config) in target_configs.into_iter().enumerate() {
        let allowlist = prepare_target(
            &mut routes,
            server_address,
            config_order,
            target_config,
            tunnels,
            &retired,
        )
        .await?;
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
                    ListenerSettings {
                        address,
                        use_iptables: false,
                        tcp_nodelay: true,
                        tcp_keepalive: TcpKeepaliveOption::default(),
                        max_connections: None,
                    },
                    targets,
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
