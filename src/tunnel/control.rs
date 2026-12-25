use std::io;

use tokio::io::{AsyncRead, AsyncWrite};
use tokio::sync::mpsc;
use tokio::task::JoinSet;
use tokio::time::{Duration, Instant};

use super::protocol::{self, Message};
use super::state::{before, unavailable};

pub struct Pumps {
    pub incoming: mpsc::Receiver<Message>,
    pub outgoing: mpsc::Sender<Message>,
    pub tasks: JoinSet<io::Result<()>>,
}

impl Pumps {
    pub fn new<T: AsyncRead + AsyncWrite + Unpin + Send + 'static>(
        stream: T,
        receive_timeout: Option<Duration>,
    ) -> Self {
        let (mut reader, mut writer) = tokio::io::split(stream);
        let (incoming_tx, incoming) = mpsc::channel(64);
        let (outgoing, mut outgoing_rx) = mpsc::channel(64);
        let mut tasks = JoinSet::new();
        tasks.spawn(async move {
            loop {
                let message = match receive_timeout {
                    Some(duration) => {
                        before(Instant::now() + duration, protocol::read(&mut reader)).await?
                    }
                    None => protocol::read(&mut reader).await?,
                };
                incoming_tx.try_send(message).map_err(|_| unavailable())?;
            }
        });
        tasks.spawn(async move {
            while let Some(message) = outgoing_rx.recv().await {
                before(
                    Instant::now() + Duration::from_secs(10),
                    protocol::write(&mut writer, &message),
                )
                .await?;
            }
            Ok(())
        });
        Self {
            incoming,
            outgoing,
            tasks,
        }
    }

    pub fn send(&self, message: Message) -> io::Result<()> {
        self.outgoing.try_send(message).map_err(|_| unavailable())
    }

    pub async fn stop(&mut self) {
        self.incoming.close();
        self.tasks.shutdown().await;
    }
}

#[cfg(test)]
mod tests {
    use super::super::test_support::ends_at;
    use super::*;

    #[tokio::test(start_paused = true)]
    async fn blocked_control_write_expires_after_ten_seconds() {
        let (stream, _peer) = tokio::io::duplex(1);
        let mut pumps = Pumps::new(stream, None);
        tokio::time::advance(Duration::from_secs(5)).await;
        pumps.send(Message::Ping { nonce: 1 }).unwrap();
        let deadline = Instant::now() + Duration::from_secs(10);
        let ended = ends_at(deadline, pumps.tasks.join_next()).await;
        let result = ended.unwrap().unwrap();
        assert!(matches!(result, Err(error) if error.kind() == io::ErrorKind::TimedOut));
        pumps.stop().await;
    }
}
