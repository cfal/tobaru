use super::*;
use crate::config::{HttpProtocols, IpMask};
use crate::test_util::pair;
use tokio::io::{AsyncReadExt, AsyncWriteExt};

pub(in crate::tcp) fn target(protocols: HttpProtocols) -> Arc<Target> {
    Arc::new(Target::Http(crate::http::protocol_tests::target(protocols)))
}

#[tokio::test]
async fn optional_tls_hands_off_after_four_plaintext_bytes() {
    tokio::time::timeout(Duration::from_secs(2), async {
        let (mut client, server, peer) = pair().await;
        let owner = tokio::spawn(async move {
            let mut routes = RoutingTable::default();
            routes
                .insert_non_tls(&[IpMask::all()], target(HttpProtocols::BOTH))
                .unwrap();
            let ip = std::net::Ipv4Addr::LOCALHOST.to_ipv6_mapped();
            process_tls_stream(server, &peer, ip, routes.ip_targets(ip), &routes).await
        });
        for byte in b"PRI " {
            client.write_all(&[*byte]).await.unwrap();
            tokio::task::yield_now().await;
        }
        // h2 flushes its SETTINGS before reading the rest of the client preface.
        let mut header = [0; 9];
        client.read_exact(&mut header).await.unwrap();
        assert_eq!(header[3], 4);
        drop(client);
        assert!(owner.await.unwrap().is_err());
    })
    .await
    .unwrap();
}
