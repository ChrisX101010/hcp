use serde::{Deserialize, Serialize};
use std::io::{Error as IoError, ErrorKind};
use std::time::Duration;
use thiserror::Error;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;

#[derive(Error, Debug)]
pub enum TransportError {
    #[error("IO error: {0}")]
    Io(#[from] std::io::Error),
    #[error("JSON error: {0}")]
    Json(#[from] serde_json::Error),
    #[error("Connection closed")]
    Closed,
    #[error("Invalid message length: {0}")]
    InvalidLength(usize),
}

pub type Result<T> = std::result::Result<T, TransportError>;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Message {
    pub id: String,
    pub from: String,
    pub to: Option<String>,
    #[serde(flatten)]
    pub payload: serde_json::Value,
    pub ttl: u8,
}

impl Message {
    pub fn new(from: &str, payload: serde_json::Value) -> Self {
        Self {
            id: uuid::Uuid::new_v4().to_string(),
            from: from.to_string(),
            to: None,
            payload,
            ttl: 5,
        }
    }
    pub fn directed(to: &str, from: &str, payload: serde_json::Value) -> Self {
        let mut m = Self::new(from, payload);
        m.to = Some(to.to_string());
        m
    }
}

pub struct PeerConnection {
    stream: TcpStream,
    peer_id: String,
}

impl PeerConnection {
    pub async fn connect(addr: &str, peer_id: &str) -> Result<Self> {
        let stream = TcpStream::connect(addr).await?;
        Ok(Self {
            stream,
            peer_id: peer_id.to_string(),
        })
    }

    // NEW: Constructor for wrapping an existing stream (for incoming connections)
    pub fn from_stream(stream: TcpStream, peer_id: &str) -> Self {
        Self {
            stream,
            peer_id: peer_id.to_string(),
        }
    }

    pub async fn send(&mut self, msg: &Message) -> Result<()> {
        let json = serde_json::to_vec(msg)?;
        let len = json.len() as u32;
        self.stream.write_all(&len.to_be_bytes()).await?;
        self.stream.write_all(&json).await?;
        self.stream.flush().await?;
        Ok(())
    }
    pub async fn recv(&mut self) -> Result<Message> {
        self.recv_frame([0; 4], 0, 10_000_000).await
    }

    /// An idle timeout consumes no bytes. After the first byte, an expired
    /// frame deadline is an error and the mesh caller must drop the connection.
    pub(crate) async fn recv_on_mesh(
        &mut self,
        deadline: Duration,
        max_len: usize,
    ) -> Result<Option<Message>> {
        let mut header = [0u8; 4];
        match tokio::time::timeout(deadline, self.stream.read(&mut header[..1])).await {
            Err(_) => return Ok(None),
            Ok(Ok(0)) => return Err(TransportError::Closed),
            Ok(Ok(_)) => {}
            Ok(Err(e)) => return Err(e.into()),
        }

        tokio::time::timeout(deadline, self.recv_frame(header, 1, max_len))
            .await
            .map_err(|_| IoError::new(ErrorKind::TimedOut, "legacy mesh frame deadline elapsed"))?
            .map(Some)
    }

    async fn recv_frame(
        &mut self,
        mut len_buf: [u8; 4],
        header_received: usize,
        max_len: usize,
    ) -> Result<Message> {
        match self
            .stream
            .read_exact(&mut len_buf[header_received..])
            .await
        {
            Ok(_) => {}
            Err(e) if e.kind() == std::io::ErrorKind::UnexpectedEof => {
                return Err(TransportError::Closed)
            }
            Err(e) => return Err(e.into()),
        }
        let len = u32::from_be_bytes(len_buf) as usize;
        if len == 0 || len > max_len {
            return Err(TransportError::InvalidLength(len));
        }
        let mut buf = vec![0u8; len];
        self.stream.read_exact(&mut buf).await?;
        Ok(serde_json::from_slice(&buf)?)
    }
    pub fn peer_id(&self) -> &str {
        &self.peer_id
    }
    pub fn into_inner(self) -> TcpStream {
        self.stream
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::net::TcpListener;

    #[tokio::test]
    async fn idle_mesh_read_preserves_the_next_valid_frame() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let mut sender =
            PeerConnection::connect(&listener.local_addr().unwrap().to_string(), "test")
                .await
                .unwrap();
        let (stream, _) = listener.accept().await.unwrap();
        let mut receiver = PeerConnection::from_stream(stream, "test");
        assert!(receiver
            .recv_on_mesh(Duration::from_millis(10), 4096)
            .await
            .unwrap()
            .is_none());

        let message = Message::new("test-peer", serde_json::json!({"type":"hello"}));
        sender.send(&message).await.unwrap();
        let received = receiver
            .recv_on_mesh(Duration::from_secs(5), 4096)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(received.id, message.id);
        assert_eq!(received.from, message.from);
    }
}
