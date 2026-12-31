use serde::{Serialize, de::DeserializeOwned};
use thiserror::Error;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};

pub const CONTROL_FRAME_LIMIT: usize = 4 * 1024 * 1024;
pub const EGRESS_FRAME_LIMIT: usize = 48 * 1024 * 1024;
pub const EXPORT_FRAME_LIMIT: usize = 16 * 1024 * 1024;

#[derive(Debug, Error)]
pub enum FrameError {
    #[error("frame of {size} bytes exceeds the {limit} byte limit")]
    TooLarge { size: usize, limit: usize },
    #[error("frame does not match the schema: {0}")]
    Schema(#[from] serde_json::Error),
    #[error("channel closed")]
    Closed,
    #[error("channel failed: {0}")]
    Io(#[from] std::io::Error),
}

pub async fn read_frame<T, R>(reader: &mut R, limit: usize) -> Result<T, FrameError>
where
    T: DeserializeOwned,
    R: AsyncRead + Unpin,
{
    let mut header = [0u8; 4];
    if let Err(error) = reader.read_exact(&mut header).await {
        return Err(match error.kind() {
            std::io::ErrorKind::UnexpectedEof => FrameError::Closed,
            _ => FrameError::Io(error),
        });
    }
    let size = u32::from_be_bytes(header) as usize;
    if size > limit {
        return Err(FrameError::TooLarge { size, limit });
    }
    let mut payload = Vec::new();
    let received = reader.take(size as u64).read_to_end(&mut payload).await?;
    if received != size {
        return Err(FrameError::Closed);
    }
    Ok(serde_json::from_slice(&payload)?)
}

pub async fn write_frame<T, W>(writer: &mut W, value: &T, limit: usize) -> Result<(), FrameError>
where
    T: Serialize,
    W: AsyncWrite + Unpin,
{
    let payload = serde_json::to_vec(value)?;
    let size = payload.len();
    if size > limit {
        return Err(FrameError::TooLarge { size, limit });
    }
    let header = u32::try_from(size).map_err(|_| FrameError::TooLarge { size, limit })?;
    writer.write_all(&header.to_be_bytes()).await?;
    writer.write_all(&payload).await?;
    writer.flush().await?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn round_trips_a_value() {
        let (mut left, mut right) = tokio::io::duplex(64);
        let send = write_frame(&mut left, &"hello", 64);
        let receive = read_frame::<String, _>(&mut right, 64);
        let (sent, received) = tokio::join!(send, receive);
        sent.unwrap();
        assert_eq!(received.unwrap(), "hello");
    }

    #[tokio::test]
    async fn rejects_an_oversized_header_before_reading_the_payload() {
        let mut wire: &[u8] = &[0xff, 0xff, 0xff, 0xff];
        let error = read_frame::<String, _>(&mut wire, 64).await.unwrap_err();
        assert!(matches!(error, FrameError::TooLarge { .. }));
    }

    #[tokio::test]
    async fn rejects_a_truncated_payload() {
        let mut wire: &[u8] = &[0, 0, 0, 9, b'"'];
        let error = read_frame::<String, _>(&mut wire, 64).await.unwrap_err();
        assert!(matches!(error, FrameError::Closed));
    }
}
