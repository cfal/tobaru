use std::collections::BTreeSet;
use std::io;
use std::sync::Arc;
use std::time::Duration;

use tokio::net::TcpStream;

use super::protocol::{ALPN, invalid};
use crate::config::process_fingerprints;
use crate::config::tunnel::{TunnelClientConfig, TunnelServerTls};
use crate::tls::files::{read_identity, tls_pair_error};
use crate::tls::{create_client_config, create_server_config, fingerprint};

pub fn socket_options(stream: &TcpStream) -> io::Result<()> {
    stream.set_nodelay(true)?;
    crate::net::socket::set_tcp_keepalive(stream, Duration::from_secs(20), Duration::from_secs(10))
}

pub fn server(
    tls: &TunnelServerTls,
    client_fingerprints: BTreeSet<Vec<u8>>,
) -> io::Result<Arc<rustls::ServerConfig>> {
    let mut server = create_server_config(
        read_identity("server_tls", &tls.cert, &tls.key)?,
        client_fingerprints,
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
    use crate::test_util;
    use serde_json::json;

    #[tokio::test]
    async fn both_sides_refuse_a_certificate_without_a_configured_fingerprint() {
        let files = test_util::Files::new();
        let (_, cert, key) = test_util::write_test_pems(&files);
        let (certs, _) =
            read_identity("tls", cert.to_str().unwrap(), key.to_str().unwrap()).unwrap();
        let pin = test_util::fingerprint(&certs[0]);
        let other = vec![0; 32];
        for (client_pin, server_pin, accepted) in [
            (&pin, &pin, true),
            (&other, &pin, false),
            (&pin, &other, false),
        ] {
            let server_tls = serde_json::from_value(json!({"cert": cert, "key": key})).unwrap();
            let client_config = json!({"tunnel_client": "home", "server": "public.example:7443",
                "services": {}, "client_tls": {"cert": cert, "key": key, "verify": false,
                    "server_fingerprints": [test_util::hex(server_pin)]}});
            let acceptor = tokio_rustls::TlsAcceptor::from(
                server(&server_tls, BTreeSet::from([client_pin.clone()])).unwrap(),
            );
            let connector = client(&serde_json::from_value(client_config).unwrap()).unwrap();
            let (client_io, server_io) = tokio::io::duplex(65536);
            // The client finishes a TLS 1.3 handshake before the server has checked it.
            let (client, server) = tokio::join!(
                connector.connect("localhost".try_into().unwrap(), client_io),
                acceptor.accept(server_io)
            );
            assert_eq!(
                client.is_ok() && server.is_ok(),
                accepted,
                "client pin {client_pin:?}, server pin {server_pin:?}"
            );
        }
    }

    #[test]
    fn tls_file_errors_name_the_setting_and_path() {
        let missing = "/does/not/exist.pem";
        let server_tls = json!({"cert": missing, "key": missing});
        let client_config = json!({"tunnel_client": "home", "server": "public.example:7443",
            "services": {}, "client_tls": {"cert": missing, "key": missing}});
        for (setting, error) in [
            (
                "server_tls.cert",
                server(
                    &serde_json::from_value(server_tls).unwrap(),
                    BTreeSet::new(),
                )
                .err(),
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
