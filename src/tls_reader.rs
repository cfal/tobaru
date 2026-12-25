use tokio::io::AsyncReadExt;
use tokio::net::TcpStream;

use crate::util::allocate_vec;

// Bound all buffered wire bytes, including headers of fragmented records.
pub const TLS_BUFFER_MAX_LEN: usize = 5 + 65535;

pub struct TlsReader {
    buf: Vec<u8>,
    pos: usize,
    end: usize,
}

impl TlsReader {
    pub fn new() -> Self {
        Self {
            buf: allocate_vec(TLS_BUFFER_MAX_LEN),
            pos: 0,
            end: 0,
        }
    }

    pub fn is_empty(&self) -> bool {
        self.end == 0
    }

    pub fn starts_with_tls(&self) -> bool {
        self.end > 0 && matches!(self.buf[0], 0x14..=0x17)
    }

    pub async fn ensure_bytes(
        &mut self,
        stream: &mut TcpStream,
        len: usize,
    ) -> std::io::Result<()> {
        let needed = self
            .pos
            .checked_add(len)
            .filter(|&n| n <= self.buf.len())
            .ok_or_else(|| {
                std::io::Error::new(
                    std::io::ErrorKind::InvalidData,
                    "TLS ClientHello exceeds buffer size",
                )
            })?;
        while self.end < needed {
            // Keep every byte for replay, even if this read is later cancelled.
            match stream.read(&mut self.buf[self.end..]).await {
                Ok(0) => {
                    return Err(std::io::Error::new(
                        std::io::ErrorKind::UnexpectedEof,
                        "EOF while reading TLS data",
                    ))
                }
                Ok(n) => self.end += n,
                Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
                Err(e) => return Err(e),
            }
        }
        Ok(())
    }

    pub fn read_slice(&mut self, len: usize) -> std::io::Result<&[u8]> {
        let end = self
            .pos
            .checked_add(len)
            .filter(|&n| n <= self.end)
            .ok_or_else(|| {
                std::io::Error::new(std::io::ErrorKind::UnexpectedEof, "buffer underflow")
            })?;
        let slice = &self.buf[self.pos..end];
        self.pos = end;
        Ok(slice)
    }

    /// Returns all bytes read so far, including read-ahead, without spare capacity.
    pub fn into_replay(mut self) -> Vec<u8> {
        self.buf.truncate(self.end);
        self.buf.shrink_to_fit();
        self.buf
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;

    async fn pair() -> (TcpStream, TcpStream) {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let (client, server) = tokio::join!(TcpStream::connect(address), listener.accept());
        (client.unwrap(), server.unwrap().0)
    }

    #[tokio::test]
    async fn into_replay_includes_bytes_after_parser_position_without_spare_capacity() {
        let (mut client, mut server) = pair().await;
        let wire: Vec<u8> = (0..100u8)
            .map(|b| b.wrapping_mul(37).wrapping_add(1))
            .collect();
        client.write_all(&wire).await.unwrap();

        let mut reader = TlsReader::new();
        reader.ensure_bytes(&mut server, 100).await.unwrap();
        assert_eq!(reader.end, wire.len());
        let consumed = reader.read_slice(30).unwrap();
        assert_eq!(consumed, &wire[..30]);
        assert_eq!(reader.pos, 30);
        assert!(reader.pos < reader.end);

        let replay = reader.into_replay();
        assert_eq!(replay, wire);
        assert_eq!(replay.capacity(), replay.len());
        assert!(replay.capacity() < TLS_BUFFER_MAX_LEN);

        client.shutdown().await.unwrap();
        let mut remaining = Vec::new();
        server.read_to_end(&mut remaining).await.unwrap();
        assert!(
            remaining.is_empty(),
            "replayed bytes must not also stay in the stream"
        );
    }

    #[tokio::test]
    async fn into_replay_after_parse_error_returns_all_read_ahead_bytes() {
        let (mut client, mut server) = pair().await;
        let mut wire = vec![0x16, 3, 3, 0, 0];
        wire.extend([0x42; 256]);
        client.write_all(&wire).await.unwrap();

        let mut reader = TlsReader::new();
        reader.ensure_bytes(&mut server, wire.len()).await.unwrap();
        let error = crate::tls_parser::parse_client_hello(&mut reader, &mut server)
            .await
            .unwrap_err();
        assert_eq!(error.kind(), std::io::ErrorKind::InvalidData);
        assert_eq!(reader.pos, 5);
        assert_eq!(reader.end, wire.len());
        assert!(reader.pos < reader.end);

        let replay = reader.into_replay();
        assert_eq!(replay, wire);
        assert_eq!(replay.capacity(), replay.len());
        assert!(replay.capacity() < TLS_BUFFER_MAX_LEN);
    }

    #[tokio::test]
    async fn into_replay_on_empty_reader_is_empty_without_allocation() {
        let reader = TlsReader::new();
        let replay = reader.into_replay();
        assert!(replay.is_empty());
        assert_eq!(replay.capacity(), 0);
    }
}
