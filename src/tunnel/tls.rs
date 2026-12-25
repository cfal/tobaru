use std::io;
use std::sync::Arc;
use std::time::Duration;

use tokio::net::TcpStream;

use super::protocol::{invalid, ALPN};
use crate::config::tunnel::{TunnelClientConfig, TunnelServerConfig};
use crate::config::{read_client_identity, tls_error, tls_pair_error};
use crate::rustls_util::{
    create_client_config_with_cert, create_server_config, load_certs, load_private_key,
};

pub fn socket_options(stream: &TcpStream) -> io::Result<()> {
    stream.set_nodelay(true)?;
    crate::socket_util::set_tcp_keepalive(stream, Duration::from_secs(20), Duration::from_secs(10))
}

pub fn server(config: &TunnelServerConfig) -> io::Result<Arc<rustls::ServerConfig>> {
    let pins: Vec<_> = config
        .peers
        .values()
        .flat_map(|peer| &peer.client_fingerprints)
        .cloned()
        .collect();
    let tls = &config.server_tls;
    Ok(Arc::new(
        create_server_config(
            load_certs(&std::fs::read(&tls.cert).map_err(tls_error("server_tls.cert", &tls.cert))?)
                .map_err(tls_error("server_tls.cert", &tls.cert))?,
            &load_private_key(
                &std::fs::read(&tls.key).map_err(tls_error("server_tls.key", &tls.key))?,
            )
            .map_err(tls_error("server_tls.key", &tls.key))?,
            vec![ALPN.to_vec()],
            &pins,
            &[],
        )
        .map_err(tls_pair_error("server_tls", &tls.cert, &tls.key))?,
    ))
}

pub fn client(config: &TunnelClientConfig) -> io::Result<tokio_rustls::TlsConnector> {
    let tls = &config.client_tls;
    Ok(create_client_config_with_cert(
        config.client_tls.verify,
        Some(read_client_identity(&tls.cert, &tls.key)?),
        vec![ALPN.to_vec()],
        true,
        config.client_tls.server_fingerprints.clone(),
    )
    .map_err(tls_pair_error("client_tls", &tls.cert, &tls.key))?
    .into())
}

pub fn identity(connection: &rustls::ServerConnection) -> io::Result<Vec<u8>> {
    require_alpn(connection.alpn_protocol())?;
    let certificate = connection
        .peer_certificates()
        .and_then(|chain| chain.first())
        .ok_or_else(invalid)?;
    Ok(
        aws_lc_rs::digest::digest(&aws_lc_rs::digest::SHA256, certificate.as_ref())
            .as_ref()
            .to_vec(),
    )
}

pub fn require_alpn(value: Option<&[u8]>) -> io::Result<()> {
    if value == Some(ALPN) {
        Ok(())
    } else {
        Err(invalid())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn tls_file_errors_name_the_setting_and_path() {
        let missing = "/does/not/exist.pem";
        let server_config = json!({"tunnel_server": "edge", "address": "0.0.0.0:0",
                "server_tls": {"cert": missing, "key": missing}, "peers": {}});
        let client_config = json!({"tunnel_client": "home", "server": "public.example:7443",
            "services": {}, "client_tls": {"cert": missing, "key": missing}});
        for (setting, error) in [
            (
                "server_tls.cert",
                server(&serde_json::from_value(server_config).unwrap()).err(),
            ),
            (
                "client_tls.cert",
                client(&serde_json::from_value(client_config).unwrap()).err(),
            ),
        ] {
            let message = error.expect("accepted").to_string();
            assert!(
                message.contains(setting) && message.contains(missing),
                "{message}"
            );
        }
    }
}
