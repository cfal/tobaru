//! TCP socket option helpers.

use std::time::Duration;

use socket2::SockRef;

pub fn set_tcp_keepalive(
    tcp_stream: &tokio::net::TcpStream,
    idle_time: Duration,
    send_interval: Duration,
) -> std::io::Result<()> {
    let socket2_socket = SockRef::from(tcp_stream);
    if idle_time.is_zero() && send_interval.is_zero() {
        socket2_socket.set_keepalive(false)?;
    } else {
        let keepalive = socket2::TcpKeepalive::new()
            .with_time(idle_time)
            .with_interval(send_interval);
        socket2_socket.set_tcp_keepalive(&keepalive)?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn tcp_keepalive_times_and_disable_are_applied() {
        let (_client, server, _) = crate::test_util::pair().await;
        set_tcp_keepalive(&server, Duration::from_secs(77), Duration::from_secs(33)).unwrap();
        let socket = SockRef::from(&server);
        assert!(socket.keepalive().unwrap());
        assert_eq!(
            socket.tcp_keepalive_time().unwrap(),
            Duration::from_secs(77)
        );
        assert_eq!(
            socket.tcp_keepalive_interval().unwrap(),
            Duration::from_secs(33)
        );

        set_tcp_keepalive(&server, Duration::ZERO, Duration::ZERO).unwrap();
        assert!(!socket.keepalive().unwrap());
    }
}
