//! Async frame I/O shared by the listener and the client.

use std::io;
use std::time::Duration;

use aio_ops_proto::{encode_frame, frame_len};
use serde::Serialize;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::time::timeout;

/// Time allowed to receive a frame body once its header has arrived.
pub(crate) const FRAME_TIMEOUT: Duration = Duration::from_secs(5);

fn timed_out() -> io::Error {
    io::Error::new(io::ErrorKind::TimedOut, "timed out reading frame")
}

/// Read one frame body. The header wait is bounded by `header_timeout` (or
/// unbounded for `None`); the body always by [`FRAME_TIMEOUT`].
pub(crate) async fn read_frame<R: AsyncRead + Unpin>(
    r: &mut R,
    header_timeout: Option<Duration>,
) -> io::Result<Vec<u8>> {
    let mut header = [0u8; 4];
    match header_timeout {
        Some(t) => timeout(t, r.read_exact(&mut header))
            .await
            .map_err(|_| timed_out())??,
        None => r.read_exact(&mut header).await?,
    };
    let len = frame_len(header).map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))?;
    let mut body = vec![0u8; len];
    timeout(FRAME_TIMEOUT, r.read_exact(&mut body))
        .await
        .map_err(|_| timed_out())??;
    Ok(body)
}

pub(crate) async fn write_frame<W: AsyncWrite + Unpin, T: Serialize>(
    w: &mut W,
    v: &T,
) -> io::Result<()> {
    timeout(FRAME_TIMEOUT, async {
        w.write_all(&encode_frame(v)).await?;
        w.flush().await
    })
    .await
    .map_err(|_| timed_out())?
}
