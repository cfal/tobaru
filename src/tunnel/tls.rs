use std::io;
use std::sync::Arc;
use std::time::Duration;

use tokio::net::TcpStream;

use super::protocol::{ALPN, invalid};
use crate::config::process_fingerprints;
use crate::config::tunnel::{TunnelClientConfig, TunnelServerConfig};
use crate::tls::files::{read_identity, tls_pair_error};
use crate::tls::{create_client_config, create_server_config, fingerprint};

pub fn socket_options(stream: &TcpStream) -> io::Result<()> {
    stream.set_nodelay(true)?;
    crate::net::socket::set_tcp_keepalive(stream, Duration::from_secs(20), Duration::from_secs(10))
}

pub fn server(config: &TunnelServerConfig) -> io::Result<Arc<rustls::ServerConfig>> {
    let pins: Vec<_> = config
        .peers
        .values()
        .flat_map(|peer| &peer.client_fingerprints)
        .cloned()
        .collect();
    let tls = &config.server_tls;
    let mut server = create_server_config(
        read_identity("server_tls", &tls.cert, &tls.key)?,
        process_fingerprints(&pins)?,
        rustls::RootCertStore::empty(),
    )
    .map_err(tls_pair_error("server_tls", &tls.cert, &tls.key))?;
    server.alpn_protocols = vec![ALPN.to_vec()];
    Ok(Arc::new(server))
}

pub fn client(config: &TunnelClientConfig) -> io::Result<tokio_rustls::TlsConnector> {
    let tls = &config.client_tls;
    let mut client = create_client_config(
        tls.verify,
        Some(read_identity("client_tls", &tls.cert, &tls.key)?),
        process_fingerprints(&tls.server_fingerprints)?,
    )
    .map_err(tls_pair_error("client_tls", &tls.cert, &tls.key))?;
    client.alpn_protocols = vec![ALPN.to_vec()];
    Ok(Arc::new(client).into())
}

pub fn identity(connection: &rustls::ServerConnection) -> io::Result<Vec<u8>> {
    require_alpn(connection.alpn_protocol())?;
    let certificate = connection
        .peer_certificates()
        .and_then(|chain| chain.first())
        .ok_or_else(invalid)?;
    Ok(fingerprint(certificate))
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
