use std::collections::{HashMap, HashSet};
use std::io;
use std::net::{IpAddr, Ipv6Addr, SocketAddr};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;

use futures::join;
use ip_network_table_deps_treebitmap::IpLookupTable;
use log::{debug, error, warn};
use radix_trie::Trie;
use rustls::pki_types::ServerName;
#[cfg(test)]
use tokio::io::AsyncReadExt;
use tokio::net::{TcpListener, TcpStream, UnixStream};
use tokio::time::{timeout, Duration};

use crate::async_stream::AsyncStream;
use crate::config::{
    parse_fingerprints, read_client_identity, tls_error, tls_pair_error, AlpnValue,
    HttpForwardConfig, HttpHeaderPatch, HttpPathAction, HttpProtocol, HttpProtocols,
    HttpServeMessageConfig, HttpTcpActionConfig, HttpTimeouts, HttpValueMatch, IpMask,
    IpMaskSelection, Location, NetLocation, NoneOrOne, RawTcpActionConfig, TcpAction,
    TcpKeepaliveConfig, TcpKeepaliveOption, TcpTargetConfig, TcpTargetLocation,
};
use crate::copy_bidirectional::copy_bidirectional;
use crate::iptables_util::{configure_iptables, Protocol};
use crate::rustls_util::{
    create_server_config, get_dummy_server_name, load_certs, load_private_key,
};
use crate::tokio_util::resolve_host;

mod admission;
pub(crate) use admission::{Admission, Admissions};
mod routing;
use routing::{AlpnMatch, RoutingTable, SelectedTarget};

#[cfg(test)]
mod protocol_tests;
#[cfg(test)]
mod routing_tests;
#[cfg(test)]
mod security_tests;

pub struct TargetLocationData {
    pub location: Location,
    pub tls_connector: Option<(tokio_rustls::TlsConnector, ServerName<'static>)>,
    pub tunnel: Option<crate::tunnel::Binding>,
}

impl TargetLocationData {
    fn prepare(
        location: TcpTargetLocation,
        tunnels: &crate::tunnel::Registry,
    ) -> std::io::Result<Self> {
        let mut target = Self::try_from(location)?;
        target.bind(tunnels)?;
        Ok(target)
    }

    fn bind(&mut self, tunnels: &crate::tunnel::Registry) -> std::io::Result<()> {
        if let Location::Tunnel(reference) = &self.location {
            self.tunnel = Some(tunnels.bind(reference)?);
        }
        Ok(())
    }
    fn for_http(
        location: TcpTargetLocation,
        protocol: crate::config::HttpProtocol,
    ) -> std::io::Result<Self> {
        let mut target = Self::try_from(location)?;
        if protocol == crate::config::HttpProtocol::Http2 {
            if let Some((connector, _)) = &mut target.tls_connector {
                let mut config = connector.config().as_ref().clone();
                if !config.alpn_protocols.is_empty() && config.alpn_protocols != [b"h2".to_vec()] {
                    return Err(std::io::Error::other(
                        "HTTP/2 backend requires ALPN h2 only",
                    ));
                }
                config.alpn_protocols = vec![b"h2".to_vec()];
                *connector = Arc::new(config).into();
            }
        }
        Ok(target)
    }
}

pub struct EstablishedStream {
    pub io: Box<dyn AsyncStream>,
    pub negotiated_alpn: Option<Vec<u8>>,
}

impl TryFrom<TcpTargetLocation> for TargetLocationData {
    type Error = std::io::Error;

    fn try_from(tcp_target_location: TcpTargetLocation) -> std::io::Result<Self> {
        let (location, client_tls) = tcp_target_location.into_components();

        let client_cert = if client_tls.has_client_cert() {
            Some(read_client_identity(
                client_tls.cert().unwrap(),
                client_tls.key().unwrap(),
            )?)
        } else {
            None
        };

        // Extract and convert ALPN protocols to bytes
        let alpn_protocols: Vec<Vec<u8>> = client_tls
            .alpn_protocols()
            .clone()
            .into_vec()
            .into_iter()
            .map(|s| s.into_bytes())
            .collect();

        let server_fingerprints: Vec<String> = client_tls.server_fingerprints().clone().into_vec();
        parse_fingerprints("client_tls.server_fingerprints", &server_fingerprints)?;

        // Determine if SNI should be enabled
        // Only disable SNI when explicitly set to None (via YAML null)
        let enable_sni = !matches!(client_tls.sni_hostname(), NoneOrOne::None);

        Ok(Self {
            tunnel: None,
            tls_connector: if client_tls.is_enabled() {
                Some((
                    crate::rustls_util::create_client_config_with_cert(
                        client_tls.should_verify(),
                        client_cert,
                        alpn_protocols,
                        enable_sni,
                        server_fingerprints,
                    )
                    .map_err(|e| match (client_tls.cert(), client_tls.key()) {
                        (Some(cert), Some(key)) => tls_pair_error("client_tls", cert, key)(e),
                        _ => e,
                    })?
                    .into(),
                    backend_server_name(&location, client_tls.sni_hostname())?,
                ))
            } else {
                None
            },
            location,
        })
    }
}

pub struct TargetData {
    pub tcp_nodelay: bool,
    pub tcp_keepalive: Option<TcpKeepaliveConfig>,
    pub action_data: TargetActionData,
}

pub enum TargetActionData {
    Raw {
        location_data: Vec<TargetLocationData>,
        next_address_index: AtomicUsize,
    },
    Http(Box<HttpTargetData>),
}

pub struct HttpTargetData {
    pub http_protocols: HttpProtocols,
    pub http2: crate::config::Http2Config,
    pub h2_admission: crate::http::h2::Admission,
    pub path_configs: Trie<String, Vec<TargetHttpPathData>>,
    pub default_http_action: TargetHttpActionData,
    pub http_timeouts: HttpTimeouts,
}

pub struct TargetHttpPathData {
    pub required_request_headers: HashMap<String, HttpValueMatch>,
    pub http_action: TargetHttpActionData,
}

// TODO: preprocess some of these fields, eg status_code/status_message/content into a single
// prepared response.
pub enum TargetHttpActionData {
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
        location_data: Vec<TargetLocationData>,
        next_address_index: AtomicUsize,
        // replacement paths are best effort - it's entirely possible that absolute paths are specified
        // in the returned content and it would break.
        replacement_path: Option<String>,
        request_header_patch: Option<Box<HttpHeaderPatch>>,
        response_header_patch: Option<Box<HttpHeaderPatch>>,
        request_id_header_name: Option<String>,
        response_id_header_name: Option<String>,
    },
}

impl TargetHttpActionData {
    fn prepare(action: HttpPathAction, tunnels: &crate::tunnel::Registry) -> std::io::Result<Self> {
        let mut prepared = Self::try_from(action)?;
        if let Self::Forward { location_data, .. } = &mut prepared {
            for location in location_data {
                location.bind(tunnels)?;
            }
        }
        Ok(prepared)
    }
}

impl TryFrom<HttpPathAction> for TargetHttpActionData {
    type Error = std::io::Error;

    fn try_from(http_path_action: HttpPathAction) -> std::io::Result<Self> {
        Ok(match http_path_action {
            HttpPathAction::CloseConnection => TargetHttpActionData::CloseConnection,
            HttpPathAction::ServeMessage(HttpServeMessageConfig {
                status_code,
                status_message,
                content,
                response_headers,
                response_id_header_name,
            }) => TargetHttpActionData::ServeMessage {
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
                TargetHttpActionData::ServeDirectory {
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
            }) => TargetHttpActionData::Forward {
                id: {
                    static NEXT_ACTION: AtomicUsize = AtomicUsize::new(0);
                    NEXT_ACTION.fetch_add(1, Ordering::Relaxed)
                },
                upstream_protocol,
                location_data: locations
                    .into_iter()
                    .map(|location| TargetLocationData::for_http(location, upstream_protocol))
                    .collect::<std::io::Result<_>>()?,
                next_address_index: AtomicUsize::new(0),
                replacement_path,
                request_header_patch,
                response_header_patch,
                request_id_header_name,
                response_id_header_name,
            },
        })
    }
}

enum TlsMode {
    Terminate {
        alpn_tls_config: Arc<rustls::ServerConfig>,
        no_alpn_tls_config: Arc<rustls::ServerConfig>,
    },
    Passthrough,
}

struct TlsTargetData {
    pub config_order: usize,
    pub handshake_timeout_secs: Option<std::num::NonZeroU64>,
    pub allow_no_alpn: bool,
    pub allow_any_alpn: bool,
    pub alpn_protocols: HashSet<Vec<u8>>,
    pub ip_lookup_table: IpLookupTable<Ipv6Addr, bool>,
    pub tls_mode: TlsMode,
    pub target_data: Arc<TargetData>,
}

/// Parse ALPN configuration into flags and exact protocol identifiers.
fn parse_alpn_config(
    alpn_protocols: &crate::config::NoneOrSome<AlpnValue>,
) -> (bool, bool, HashSet<Vec<u8>>) {
    let mut allow_no_alpn = false;
    let mut allow_any_alpn = false;
    let mut protocols = HashSet::new();

    let alpn_list = if alpn_protocols.is_empty() {
        vec![AlpnValue::Any, AlpnValue::None]
    } else {
        alpn_protocols.clone().into_vec()
    };

    for alpn_protocol in alpn_list {
        match alpn_protocol {
            AlpnValue::None => allow_no_alpn = true,
            AlpnValue::Any => allow_any_alpn = true,
            AlpnValue::Specified(s) => {
                protocols.insert(s.into_bytes());
            }
        }
    }

    (allow_no_alpn, allow_any_alpn, protocols)
}

/// Build rustls configs for terminate mode
fn build_rustls_configs(
    certs: Vec<rustls::pki_types::CertificateDer<'static>>,
    private_key: &rustls::pki_types::PrivateKeyDer<'static>,
    alpn_protocols: &crate::config::NoneOrSome<AlpnValue>,
    client_fingerprints: &crate::config::NoneOrSome<String>,
    client_ca_certs: &[Vec<u8>],
) -> std::io::Result<(Arc<rustls::ServerConfig>, Arc<rustls::ServerConfig>)> {
    let mut alpn_protocol_bytes = vec![];
    for proto in alpn_protocols.iter() {
        if let AlpnValue::Specified(s) = proto {
            alpn_protocol_bytes.push(s.as_bytes().to_vec());
        }
    }

    let client_fingerprint_vec: Vec<String> = client_fingerprints.clone().into_vec();

    if alpn_protocol_bytes.is_empty() {
        let tls_config = Arc::new(create_server_config(
            certs,
            private_key,
            alpn_protocol_bytes,
            &client_fingerprint_vec,
            client_ca_certs,
        )?);
        Ok((tls_config.clone(), tls_config))
    } else {
        let alpn_tls_config = create_server_config(
            certs,
            private_key,
            alpn_protocol_bytes.clone(),
            &client_fingerprint_vec,
            client_ca_certs,
        )?;
        let mut no_alpn_tls_config = alpn_tls_config.clone();
        no_alpn_tls_config.alpn_protocols = vec![];
        Ok((Arc::new(alpn_tls_config), Arc::new(no_alpn_tls_config)))
    }
}

#[allow(clippy::too_many_arguments)]
pub async fn prepare_tcp_server(
    server_address: SocketAddr,
    use_iptables: bool,
    tcp_nodelay: bool,
    tcp_keepalive: TcpKeepaliveOption,
    target_configs: Vec<TcpTargetConfig>,
    max_connections: Option<std::num::NonZeroUsize>,
    admission: Arc<Admission>,
    tunnels: &crate::tunnel::Registry,
) -> std::io::Result<impl std::future::Future<Output = std::io::Result<()>> + Send> {
    let (generation, retired) = tokio::sync::watch::channel(());
    let mut routes = RoutingTable::default();

    let mut iptable_masks = vec![];

    for (config_order, target_config) in target_configs.into_iter().enumerate() {
        let TcpTargetConfig {
            allowlist,
            mut server_tls,
            tcp_nodelay,
            tcp_keepalive: target_tcp_keepalive,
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

        let action_data = match action {
            TcpAction::Raw(RawTcpActionConfig { locations }) => TargetActionData::Raw {
                location_data: locations
                    .into_iter()
                    .map(|location| TargetLocationData::prepare(location, tunnels))
                    .collect::<std::io::Result<_>>()?,
                next_address_index: AtomicUsize::new(0),
            },
            TcpAction::Http(config) => {
                let HttpTcpActionConfig {
                    http_protocols,
                    http2,
                    http_timeouts,
                    http_paths,
                    default_http_action,
                } = *config;
                let http_protocols = HttpProtocols::resolve(http_protocols, server_tls.as_mut())?;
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
                let mut path_configs = Trie::new();
                for (path, path_config_vec) in http_paths {
                    let path_data_vec = path_config_vec
                        .into_iter()
                        .map(|path_config| {
                            Ok(TargetHttpPathData {
                                required_request_headers: path_config.required_request_headers,
                                http_action: TargetHttpActionData::prepare(
                                    path_config.http_action,
                                    tunnels,
                                )?,
                            })
                        })
                        .collect::<std::io::Result<_>>()?;
                    path_configs.insert(path, path_data_vec);
                }
                TargetActionData::Http(Box::new(HttpTargetData {
                    http_protocols,
                    http2,
                    h2_admission: crate::http::h2::Admission::new(http2, Some(retired.clone())),
                    path_configs,
                    default_http_action: TargetHttpActionData::prepare(
                        default_http_action,
                        tunnels,
                    )?,
                    http_timeouts,
                }))
            }
        };

        if let TargetActionData::Http(http) = &action_data {
            if http.http_protocols.http2 {
                crate::http::h2::validate_config(http)?;
            }
        }

        // Create target_data (needed for both TLS and non-TLS targets)
        // Resolve keepalive config for target-side connections
        let resolved_keepalive = target_tcp_keepalive.resolve_for_target();
        let target_data = Arc::new(TargetData {
            tcp_nodelay,
            tcp_keepalive: resolved_keepalive,
            action_data,
        });

        let is_non_tls_target = match server_tls {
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

                // Create unified TlsTargetData
                let tls_target_data = Arc::new(TlsTargetData {
                    config_order,
                    handshake_timeout_secs: tls_config.handshake_timeout(),
                    allow_no_alpn,
                    allow_any_alpn,
                    alpn_protocols,
                    ip_lookup_table: config_lookup_table,
                    tls_mode,
                    target_data: target_data.clone(),
                });

                routes.insert_tls(&tls_config.sni_hostnames, tls_target_data);

                tls_config.optional
            }
            None => true,
        };

        if is_non_tls_target {
            routes.insert_non_tls(&allowlist, target_data)?;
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

        let mut accept_failed = false;
        loop {
            let (stream, addr) = match listener.accept().await {
                Ok(accepted) => {
                    if accept_failed {
                        log::info!("TCP accept recovered on {}", server_address);
                        accept_failed = false;
                    }
                    accepted
                }
                Err(error) => {
                    if !accept_failed {
                        warn!(
                            "TCP accept failed on {}: {}; retrying",
                            server_address, error
                        );
                        accept_failed = true;
                    }
                    // Resource exhaustion and aborted connections must not kill other listeners.
                    tokio::time::sleep(Duration::from_secs(1)).await;
                    continue;
                }
            };

            let ip = match addr.ip() {
                IpAddr::V4(a) => a.to_ipv6_mapped(),
                IpAddr::V6(a) => a,
            };

            let ip_targets = routes.ip_targets(ip);
            if ip_targets.is_empty() {
                debug!("Unknown address, not allowing: {}", addr.ip());
                continue;
            }

            let Some(permit) = admission.try_acquire(max_connections) else {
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
                if let Err(e) = crate::socket_util::set_tcp_keepalive(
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
                    run_stream_action(Box::new(stream), &addr, target, None).await
                } else {
                    process_tls_stream(stream, &addr, ip, ip_targets, &routes).await
                };
                if let Err(e) = result {
                    if let Some(backend) = BackendFailure::get(&e) {
                        warn!("{addr} {backend}");
                    } else if !e.get_ref().is_some_and(|error| error.is::<Reported>()) {
                        log::info!("{addr} connection ended: {}", log_detail(&e));
                    }
                } else {
                    debug!("{} finished successfully", addr);
                }
            });
        }
    })
}

/// Feed data into rustls ServerConnection
fn feed_server_connection(
    server_conn: &mut rustls::ServerConnection,
    data: &[u8],
) -> std::io::Result<()> {
    use std::io::Cursor;

    let mut cursor = Cursor::new(data);
    let mut i = 0;
    while i < data.len() {
        let n = server_conn.read_tls(&mut cursor).map_err(|e| {
            std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                format!("Failed to feed server connection: {e}"),
            )
        })?;
        if n == 0 {
            return Err(std::io::Error::new(
                std::io::ErrorKind::UnexpectedEof,
                "TLS replay made no progress",
            ));
        }
        i += n;
        server_conn
            .process_new_packets()
            .map_err(std::io::Error::other)?;
    }
    Ok(())
}

/// Handle terminate mode with parsed ClientHello - use TlsAcceptor directly
async fn handle_terminate_with_parsed(
    stream: TcpStream,
    addr: &std::net::SocketAddr,
    client_hello_frame: Vec<u8>,
    target_data: Arc<TlsTargetData>,
    tls_config: Arc<rustls::ServerConfig>,
) -> std::io::Result<(EstablishedStream, Arc<TargetData>)> {
    use tokio_rustls::TlsAcceptor;

    debug!("Terminate TLS for {}", addr);

    // Use TlsAcceptor directly - no need for LazyConfigAcceptor since we've already
    // parsed the ClientHello and selected the correct config
    let tls_acceptor = TlsAcceptor::from(tls_config);

    let accept_future = {
        let mut accept_error: Option<std::io::Error> = None;

        let accept_future = tls_acceptor.accept_with(stream, |server_conn| {
            server_conn.set_buffer_limit(Some(32768));

            // Feed the ClientHello we already parsed for routing
            if let Err(e) = feed_server_connection(server_conn, &client_hello_frame) {
                let _ = accept_error.insert(std::io::Error::other(format!(
                    "Failed to feed ClientHello to server connection: {e}"
                )));
                return;
            }

            // Process the fed data
            if let Err(e) = server_conn.process_new_packets() {
                let _ = accept_error.insert(std::io::Error::other(format!(
                    "Failed to process new packets: {e}"
                )));
            }
        });

        // `accept_with` feeds synchronously; release the bytes before awaiting.
        drop(client_hello_frame);

        if let Some(e) = accept_error {
            return Err(e);
        }

        accept_future
    };

    let tls_stream = crate::tokio_util::with_timeout(
        target_data.handshake_timeout_secs,
        "TLS handshake",
        accept_future,
    )
    .await?;
    let negotiated_alpn = tls_stream.get_ref().1.alpn_protocol().map(<[u8]>::to_vec);

    debug!("Completed TLS handshake for {}", addr);

    Ok((
        EstablishedStream {
            io: Box::new(tls_stream),
            negotiated_alpn,
        },
        target_data.target_data.clone(),
    ))
}

/// Takes ownership so the bytes are freed on return before bidirectional copy starts.
async fn write_replay(
    target_stream: &mut (impl tokio::io::AsyncWrite + Unpin),
    data: Vec<u8>,
) -> std::io::Result<usize> {
    crate::util::write_all(target_stream, &data).await?;
    Ok(data.len())
}

/// Handle passthrough stream - forward ClientHello + remaining data without decryption
async fn handle_passthrough_stream(
    stream: TcpStream,
    addr: &std::net::SocketAddr,
    client_hello_frame: Vec<u8>,
    target_data: Arc<TlsTargetData>,
) -> std::io::Result<()> {
    debug!("Passthrough TLS for {}", addr);

    // Get target location
    let target_location = match &target_data.target_data.action_data {
        TargetActionData::Raw {
            location_data,
            next_address_index,
        } => {
            if location_data.len() > 1 {
                let idx = next_address_index.fetch_add(1, Ordering::Relaxed);
                &location_data[idx % location_data.len()]
            } else {
                &location_data[0]
            }
        }
        TargetActionData::Http(_) => {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                "HTTP action not supported with TLS passthrough mode",
            ));
        }
    };

    // Passthrough mode cannot use client_tls (would cause TLS-in-TLS)
    // This should be caught during config validation
    debug_assert!(
        target_location.tls_connector.is_none(),
        "client_tls should not be configured in passthrough mode - this should have been caught during validation"
    );

    // Connect to target
    let mut target_stream = setup_target_stream(
        addr,
        target_location,
        target_data.target_data.tcp_nodelay,
        target_data.target_data.tcp_keepalive,
    )
    .await?;

    // Forward the buffered ClientHello first
    let client_hello_len = write_replay(&mut target_stream, client_hello_frame).await?;

    debug!(
        "Forwarded ClientHello ({} bytes) from {} to {}",
        client_hello_len, addr, target_location.location,
    );

    // Flush target_stream (contains ClientHello) before starting bidirectional copy
    let copy_result = copy_bidirectional(
        &mut (Box::new(stream) as Box<dyn crate::async_stream::AsyncStream>),
        &mut target_stream,
        false,
        true,
    )
    .await;

    debug!(
        "Passthrough finished: {} to {}",
        addr, target_location.location
    );

    copy_result.map(|_| ())
}

/// Replay all wire bytes read ahead during protocol detection, including TLS.
async fn run_buffered_fallback(
    stream: TcpStream,
    addr: &std::net::SocketAddr,
    target_data: Arc<TargetData>,
    reader: crate::tls_reader::TlsReader,
) -> std::io::Result<()> {
    let buf = reader.into_replay();
    let initial_data = if buf.is_empty() { None } else { Some(buf) };
    run_stream_action(Box::new(stream), addr, target_data, initial_data).await
}

async fn process_tls_stream(
    mut stream: TcpStream,
    addr: &std::net::SocketAddr,
    ip: Ipv6Addr,
    ip_targets: routing::IpTargets,
    routes: &RoutingTable,
) -> std::io::Result<()> {
    let mut reader = crate::tls_reader::TlsReader::new();

    // Try to parse ClientHello with timeout
    let parse_timeout = timeout(
        Duration::from_secs(5),
        crate::tls_parser::parse_client_hello(&mut reader, &mut stream),
    );

    let parsed = match parse_timeout.await {
        Ok(Ok(parsed)) => parsed,
        Ok(Err(e)) => {
            if let Some(target) = ip_targets.fallback(reader.starts_with_tls()) {
                debug!(
                    "Failed to parse TLS ClientHello from {}: {}, using fallback target",
                    addr, e
                );
                return run_buffered_fallback(stream, addr, target, reader).await;
            }
            if idle_end(&e) && reader.is_empty() {
                return Ok(());
            }
            log::info!("{addr} TLS ClientHello failed: {}", log_detail(&e));
            return Err(reported(e));
        }
        Err(elapsed) => {
            if let Some(target) = ip_targets.fallback(reader.starts_with_tls()) {
                if reader.starts_with_tls() {
                    log::info!("{addr} TLS ClientHello timed out, using fallback target");
                } else {
                    debug!("{addr} idle connection, using fallback target");
                }
                return run_buffered_fallback(stream, addr, target, reader).await;
            }
            let error = io::Error::new(
                io::ErrorKind::TimedOut,
                format!("TLS ClientHello parse timed out: {elapsed}"),
            );
            if reader.is_empty() {
                debug!("{addr} idle TLS connection timed out");
                return Err(reported(error));
            }
            return Err(error);
        }
    };

    debug!(
        "Parsed ClientHello from {} - SNI: {:?}, ALPN: {:?}",
        addr, parsed.server_name, parsed.alpn_protocols
    );

    let selected = routes.select(ip, &parsed, &ip_targets);
    if let Some(SelectedTarget::Raw(target)) = selected {
        return run_buffered_fallback(stream, addr, target, reader).await;
    }

    // Selection is final: execution errors must not retry through another route.
    if let Some(SelectedTarget::Tls(target, alpn)) = selected {
        let buf = reader.into_replay();
        let tls_config = match &target.tls_mode {
            TlsMode::Passthrough => {
                return handle_passthrough_stream(stream, addr, buf, target).await;
            }
            TlsMode::Terminate {
                alpn_tls_config,
                no_alpn_tls_config,
            } => match alpn {
                AlpnMatch::Exact => alpn_tls_config.clone(),
                AlpnMatch::Any | AlpnMatch::Absent => no_alpn_tls_config.clone(),
            },
        };
        let (tls_stream, target_data) =
            handle_terminate_with_parsed(stream, addr, buf, target, tls_config)
                .await
                .map_err(|error| {
                    log::info!("{addr} TLS handshake failed: {}", log_detail(&error));
                    reported(error)
                })?;
        return run_stream_action_with_protocol(
            tls_stream.io,
            addr,
            target_data,
            None,
            tls_stream.negotiated_alpn,
            true,
        )
        .await;
    }

    // No matching target found
    let mut names = format!(
        "SNI: {}, ALPN: ",
        parsed.server_name.as_deref().unwrap_or("-")
    );
    if parsed.alpn_protocols.is_empty() {
        names.push('-');
    }
    for (index, protocol) in parsed.alpn_protocols.iter().enumerate() {
        if names.chars().count() >= LOG_DETAIL_LIMIT {
            break;
        }
        if index != 0 {
            names.push_str(", ");
        }
        names.push_str(&String::from_utf8_lossy(protocol));
    }
    log::info!("{addr} no matching TLS target for {}", log_detail(names));
    Err(reported(io::Error::other("No matching TLS target")))
}

async fn run_stream_action(
    source_stream: Box<dyn AsyncStream>,
    addr: &std::net::SocketAddr,
    target_data: Arc<TargetData>,
    initial_data: Option<Vec<u8>>,
) -> std::io::Result<()> {
    run_stream_action_with_protocol(source_stream, addr, target_data, initial_data, None, false)
        .await
}

async fn run_stream_action_with_protocol(
    mut source_stream: Box<dyn AsyncStream>,
    addr: &std::net::SocketAddr,
    target_data: Arc<TargetData>,
    mut initial_data: Option<Vec<u8>>,
    alpn: Option<Vec<u8>>,
    tls: bool,
) -> std::io::Result<()> {
    match &target_data.action_data {
        TargetActionData::Raw {
            location_data,
            next_address_index,
        } => {
            let target_location = if location_data.len() > 1 {
                // fetch_add wraps around on overflow.
                let index = next_address_index.fetch_add(1, Ordering::Relaxed);
                &location_data[index % location_data.len()]
            } else {
                &location_data[0]
            };
            let mut target_stream = match setup_target_stream(
                addr,
                target_location,
                target_data.tcp_nodelay,
                target_data.tcp_keepalive,
            )
            .await
            {
                Ok(s) => s,
                Err(e) => {
                    let _ = source_stream.try_shutdown().await;
                    return Err(e);
                }
            };

            // Write initial data if present (passthrough-style approach)
            let has_initial_data = initial_data.is_some();
            if let Some(data) = initial_data {
                let len = write_replay(&mut target_stream, data).await?;
                debug!(
                    "Forwarded initial data ({} bytes) from {} to {}",
                    len, addr, target_location.location,
                );
            }

            debug!("Copying: {} to {}", addr, target_location.location,);

            let copy_result = copy_bidirectional(
                &mut source_stream,
                &mut target_stream,
                false,
                has_initial_data,
            )
            .await;

            debug!("Shutdown: {} to {}", addr, target_location.location,);

            let (_, _) = join!(source_stream.try_shutdown(), target_stream.try_shutdown());

            debug!("Done: {} to {}", addr, target_location.location,);

            copy_result?;

            Ok(())
        }
        TargetActionData::Http(http) => {
            let protocol = if tls {
                if alpn.as_deref() == Some(b"h2") {
                    HttpProtocol::Http2
                } else {
                    HttpProtocol::Http1
                }
            } else if http.http_protocols.http1 && http.http_protocols.http2 {
                let seconds = http
                    .http_timeouts
                    .request_header_timeout_secs
                    .resolve(Some(http.http2.header_timeout_secs));
                let detected = crate::http::detect::protocol(
                    &mut source_stream,
                    &mut initial_data,
                    seconds.map(|seconds| Duration::from_secs(seconds.get())),
                )
                .await;
                match detected {
                    Err(error)
                        if initial_data.as_ref().is_none_or(Vec::is_empty) && idle_end(&error) =>
                    {
                        debug!("{addr} idle HTTP connection ended");
                        return Err(reported(error));
                    }
                    Err(error) => {
                        crate::http::log_incomplete_request(addr, &error);
                        return Err(reported(error));
                    }
                    Ok(protocol) => protocol,
                }
            } else if http.http_protocols.http2 {
                HttpProtocol::Http2
            } else {
                HttpProtocol::Http1
            };
            let allowed = match protocol {
                HttpProtocol::Http1 => http.http_protocols.http1,
                HttpProtocol::Http2 => http.http_protocols.http2,
            };
            if !allowed {
                return Err(std::io::Error::other(
                    "Negotiated HTTP protocol is disabled",
                ));
            }
            if protocol == HttpProtocol::Http2 {
                return crate::http::h2::handle(source_stream, *addr, target_data, initial_data)
                    .await;
            }
            crate::http::handle_http_stream_with_tls(
                target_data.tcp_nodelay,
                target_data.tcp_keepalive,
                http,
                source_stream,
                addr,
                initial_data,
                tls,
            )
            .await
        }
    }
}

fn backend_server_name(
    location: &Location,
    sni_hostname: &NoneOrOne<String>,
) -> std::io::Result<ServerName<'static>> {
    let name = match (sni_hostname, location) {
        (NoneOrOne::One(name), _) => name,
        (_, Location::Address(addr)) => &addr.address,
        (_, Location::Path(_)) => return Ok(get_dummy_server_name()),
        (_, Location::Tunnel(_)) => {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                "Tunnel origin TLS requires an explicit valid sni_hostname",
            ));
        }
    };
    ServerName::try_from(name.clone()).map_err(|_| {
        std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            format!(
                "Invalid backend TLS server name \"{}\" for \"{}\"; configure a valid sni_hostname",
                name.escape_default(),
                location.to_string().escape_default()
            ),
        )
    })
}

/// Wraps a stream with a TLS connector if present.
async fn maybe_wrap_tls<S: AsyncStream + 'static>(
    stream: S,
    target_location: &TargetLocationData,
) -> std::io::Result<EstablishedStream> {
    if let Some((connector, server_name)) = &target_location.tls_connector {
        let tls_stream = connector
            .connect_with(server_name.clone(), stream, |server_conn| {
                server_conn.set_buffer_limit(Some(32768));
            })
            .await?;
        let negotiated_alpn = tls_stream.get_ref().1.alpn_protocol().map(<[u8]>::to_vec);
        Ok(EstablishedStream {
            io: Box::new(tls_stream),
            negotiated_alpn,
        })
    } else {
        Ok(EstablishedStream {
            io: Box::new(stream),
            negotiated_alpn: None,
        })
    }
}

pub(crate) fn idle_end(error: &io::Error) -> bool {
    matches!(
        error.kind(),
        io::ErrorKind::UnexpectedEof
            | io::ErrorKind::TimedOut
            | io::ErrorKind::ConnectionReset
            | io::ErrorKind::ConnectionAborted
            | io::ErrorKind::BrokenPipe
    )
}

const LOG_DETAIL_LIMIT: usize = 200;

pub(crate) fn log_detail(value: impl std::fmt::Display) -> String {
    value
        .to_string()
        .escape_debug()
        .take(LOG_DETAIL_LIMIT)
        .collect()
}

#[derive(Debug)]
pub(crate) struct BackendFailure {
    location: String,
    cause: io::Error,
}

impl BackendFailure {
    pub(crate) fn at(target: &TargetLocationData, cause: io::Error) -> io::Error {
        io::Error::new(
            cause.kind(),
            Self {
                location: target.location.to_string(),
                cause,
            },
        )
    }

    pub(crate) fn get(error: &io::Error) -> Option<&Self> {
        error.get_ref()?.downcast_ref()
    }
}

impl std::fmt::Display for BackendFailure {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "cannot reach {}: ", self.location.escape_debug())?;
        f.write_str(&log_detail(&self.cause))
    }
}

impl std::error::Error for BackendFailure {}

// Preserves the result for callers without logging an already reported request again.
#[derive(Debug)]
struct Reported(io::Error);

impl std::fmt::Display for Reported {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        self.0.fmt(f)
    }
}
impl std::error::Error for Reported {}

pub(crate) fn reported(error: io::Error) -> io::Error {
    io::Error::new(error.kind(), Reported(error))
}

pub async fn setup_target_stream(
    addr: &std::net::SocketAddr,
    target_location: &TargetLocationData,
    tcp_nodelay: bool,
    tcp_keepalive: Option<TcpKeepaliveConfig>,
) -> std::io::Result<Box<dyn AsyncStream>> {
    Ok(
        setup_http_target_stream(addr, target_location, tcp_nodelay, tcp_keepalive)
            .await
            .map_err(|error| BackendFailure::at(target_location, error))?
            .io,
    )
}

pub async fn setup_http_target_stream(
    addr: &std::net::SocketAddr,
    target_location: &TargetLocationData,
    tcp_nodelay: bool,
    tcp_keepalive: Option<TcpKeepaliveConfig>,
) -> std::io::Result<EstablishedStream> {
    match target_location.location {
        Location::Tunnel(_) => {
            let binding = target_location
                .tunnel
                .as_ref()
                .ok_or_else(|| std::io::Error::other("Unprepared tunnel destination"))?;
            let deadline = tokio::time::Instant::now() + binding.setup_timeout();
            tokio::time::timeout_at(deadline, async {
                let stream = binding.open(deadline).await?;
                maybe_wrap_tls(stream, target_location).await
            })
            .await
            .map_err(|_| {
                std::io::Error::new(
                    std::io::ErrorKind::TimedOut,
                    "Reverse tunnel backend setup timed out",
                )
            })?
        }
        Location::Address(NetLocation { ref address, port }) => {
            let target_addr = resolve_host((address.as_str(), port)).await?;
            let tcp_stream = TcpStream::connect(target_addr).await?;
            if tcp_nodelay {
                if let Err(e) = tcp_stream.set_nodelay(true) {
                    error!("Failed to set tcp_nodelay on target stream: {}", e);
                }
            }
            if let Some(keepalive_config) = tcp_keepalive {
                if let Err(e) = crate::socket_util::set_tcp_keepalive(
                    &tcp_stream,
                    Duration::from_secs(keepalive_config.idle_secs),
                    Duration::from_secs(keepalive_config.interval_secs),
                ) {
                    error!("Failed to set tcp_keepalive on target stream: {}", e);
                }
            }
            debug!(
                "Connected to remote: {} using local addr {:?}",
                addr,
                tcp_stream.local_addr()
            );

            maybe_wrap_tls(tcp_stream, target_location).await
        }
        Location::Path(ref path_buf) => {
            let unix_stream = UnixStream::connect(path_buf.as_path()).await?;
            debug!(
                "Connected to unix domain socket: {} using local addr {:?}",
                path_buf.as_path().display(),
                unix_stream.local_addr()
            );

            maybe_wrap_tls(unix_stream, target_location).await
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    struct Files(std::path::PathBuf);

    impl Files {
        fn new() -> Self {
            let root = std::path::PathBuf::from(std::env::var_os("HOME").unwrap())
                .join("tmp")
                .join(format!("tobaru-tls-files-{}", std::process::id()));
            std::fs::create_dir_all(root.parent().unwrap()).unwrap();
            std::fs::create_dir(&root).unwrap();
            Self(root)
        }
    }

    impl Drop for Files {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    #[tokio::test]
    async fn tls_file_errors_name_the_setting_and_path() {
        let files = Files::new();
        let unparsable = files.0.join("unparsable.pem");
        std::fs::write(&unparsable, "not a PEM file").unwrap();
        let first = rcgen::generate_simple_self_signed(vec!["localhost".into()]).unwrap();
        let cert = files.0.join("cert.pem");
        let key = files.0.join("key.pem");
        std::fs::write(&cert, first.cert.pem()).unwrap();
        std::fs::write(&key, first.signing_key.serialize_pem()).unwrap();
        let address: SocketAddr = "127.0.0.1:0".parse().unwrap();
        let mut admissions = Admissions::default();
        let admission = admissions.for_listener(address);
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
                    let error = TargetLocationData::try_from(location)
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

    #[tokio::test(start_paused = true)]
    async fn termination_times_out_when_the_peer_stops_after_client_hello() {
        let identity = rcgen::generate_simple_self_signed(vec!["localhost".into()]).unwrap();
        let tls_config = Arc::new(
            create_server_config(
                load_certs(identity.cert.pem().as_bytes()).unwrap(),
                &load_private_key(identity.signing_key.serialize_pem().as_bytes()).unwrap(),
                vec![],
                &[],
                &[],
            )
            .unwrap(),
        );
        let client_config =
            crate::rustls_util::create_client_config_with_cert(false, None, vec![], true, vec![])
                .unwrap();
        let mut client_tls = rustls::ClientConnection::new(
            client_config,
            rustls::pki_types::ServerName::try_from("localhost").unwrap(),
        )
        .unwrap();
        let mut hello = Vec::new();
        client_tls.write_tls(&mut hello).unwrap();
        let mut fragmented = Vec::new();
        for payload in hello[5..].chunks(7) {
            fragmented.extend([0x16, 3, 3]);
            fragmented.extend((payload.len() as u16).to_be_bytes());
            fragmented.extend(payload);
        }
        let listener = TcpListener::bind("0.0.0.0:0").await.unwrap();
        let address: SocketAddr = ([127, 0, 0, 1], listener.local_addr().unwrap().port()).into();
        let (client, accepted) = tokio::join!(TcpStream::connect(address), listener.accept());
        let _client = client.unwrap();
        let (server, peer) = accepted.unwrap();
        let target = Arc::new(TlsTargetData {
            config_order: 0,
            handshake_timeout_secs: std::num::NonZeroU64::new(1),
            allow_no_alpn: true,
            allow_any_alpn: true,
            alpn_protocols: HashSet::new(),
            ip_lookup_table: IpLookupTable::new(),
            tls_mode: TlsMode::Terminate {
                alpn_tls_config: tls_config.clone(),
                no_alpn_tls_config: tls_config.clone(),
            },
            target_data: Arc::new(TargetData {
                tcp_nodelay: true,
                tcp_keepalive: None,
                action_data: TargetActionData::Raw {
                    location_data: vec![],
                    next_address_index: AtomicUsize::new(0),
                },
            }),
        });
        let error = handle_terminate_with_parsed(server, &peer, fragmented, target, tls_config)
            .await
            .err()
            .unwrap();
        assert_eq!(error.kind(), std::io::ErrorKind::TimedOut);
        assert_eq!(error.to_string(), "TLS handshake timed out");
    }
}
