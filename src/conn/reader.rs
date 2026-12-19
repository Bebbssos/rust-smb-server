//! Per-connection frame reader: pulls bytes off the socket, frames them,
//! hands each frame to the dispatcher.

use std::io;
use std::sync::Arc;

use crate::proto::framing::{FRAME_HEADER_LEN, MAX_FRAME_PAYLOAD, decode_frame_header};
use tokio::io::{AsyncReadExt, ReadHalf};
use tokio::net::TcpStream;
use tokio::time::{Instant, timeout_at};
use tracing::{debug, error, warn};

use crate::conn::state::Connection;
use crate::server::{ConnectionSlot, ServerState};

/// Read one frame's payload (without the 4-byte length prefix).
///
/// Returns `Ok(None)` on a clean EOF, `Ok(Some(bytes))` on a complete frame,
/// `Err` on partial/garbled data or a length prefix above `max_len` — which
/// is checked before the body is read or allocated.
pub async fn read_one_frame(
    reader: &mut ReadHalf<TcpStream>,
    max_len: u32,
) -> io::Result<Option<Vec<u8>>> {
    let mut hdr = [0u8; FRAME_HEADER_LEN];
    match reader.read_exact(&mut hdr).await {
        Ok(_) => {}
        Err(e) if e.kind() == io::ErrorKind::UnexpectedEof => return Ok(None),
        Err(e) => return Err(e),
    }
    let len = match decode_frame_header(&hdr) {
        Ok(n) => n,
        Err(e) => {
            return Err(io::Error::new(io::ErrorKind::InvalidData, e.to_string()));
        }
    };
    check_frame_len(len, max_len)?;
    let mut payload = vec![0u8; len as usize];
    reader.read_exact(&mut payload).await?;
    Ok(Some(payload))
}

fn check_frame_len(len: u32, max_len: u32) -> io::Result<()> {
    if len > max_len {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!("frame of {len} bytes exceeds the {max_len}-byte limit"),
        ));
    }
    Ok(())
}

/// Continuously read frames; for each, await `dispatch_one`'s response and
/// route it to the writer.
///
/// Sequential dispatch keeps v1 simple and matches the spec's "single writer
/// task / per-frame dispatch" pattern. We process one frame at a time per
/// connection in v1 — a follow-up can spawn dispatch tasks if a workload
/// proves to need credit-window concurrency.
pub async fn reader_task(
    mut reader: ReadHalf<TcpStream>,
    server: Arc<ServerState>,
    conn: Arc<Connection>,
    tx: tokio::sync::mpsc::Sender<crate::conn::writer::FramePayload>,
    slot: &mut ConnectionSlot,
) -> io::Result<()> {
    let limits = &server.config.limits;
    let handshake_deadline = Instant::now() + limits.handshake_timeout;
    loop {
        // Register for the shutdown notification before checking the flag,
        // so a `shutdown()` between the two is not missed.
        let shutdown = server.shutdown.notified();
        tokio::pin!(shutdown);
        shutdown.as_mut().enable();
        if server
            .shutting_down
            .load(std::sync::atomic::Ordering::Acquire)
        {
            debug!("server shutting down; dropping connection");
            return Ok(());
        }
        // Until a session exists the peer is unknown: small frames only, and
        // the whole handshake must finish before the deadline (this also
        // bounds a slow drip of a single frame).
        let unauthenticated = slot.is_unauthenticated();
        let frame_read = async {
            if unauthenticated {
                timeout_at(
                    handshake_deadline,
                    read_one_frame(&mut reader, limits.max_preauth_frame_size),
                )
                .await
                .ok()
            } else {
                Some(read_one_frame(&mut reader, MAX_FRAME_PAYLOAD).await)
            }
        };
        // Shutdown wakes a connection parked in its frame read. Dropping the
        // read mid-frame loses the partial frame, which is fine: the
        // connection is being torn down anyway.
        let read = tokio::select! {
            biased;
            _ = &mut shutdown => {
                debug!("server shutting down; dropping connection");
                return Ok(());
            }
            r = frame_read => r,
        };
        let Some(read) = read else {
            warn!("no session established within the handshake timeout; dropping");
            return Ok(());
        };
        let frame = match read {
            Ok(Some(b)) => b,
            Ok(None) => {
                debug!("client closed connection");
                return Ok(());
            }
            Err(e) => {
                error!(error = %e, "frame read error");
                return Err(e);
            }
        };
        // The dispatcher is async but we await it inline — order-preserving and
        // good enough for v1. An in-flight request is allowed to finish even
        // if shutdown is requested meanwhile (cancelling a backend call midway
        // is worse); the loop then stops before the next read.
        let response = crate::dispatch::dispatch_frame(&server, &conn, &frame).await;
        if conn.disconnect_requested() {
            debug!("dropping connection at the handler's request");
            return Ok(());
        }
        if slot.is_unauthenticated() && !conn.sessions.read().await.is_empty() {
            slot.mark_authenticated();
        }
        if let Some(bytes) = response
            && tx.send(bytes).await.is_err()
        {
            debug!("writer channel closed; reader exiting");
            return Ok(());
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn frame_limit_is_inclusive() {
        assert!(check_frame_len(64 * 1024, 64 * 1024).is_ok());
        let err = check_frame_len(64 * 1024 + 1, 64 * 1024).unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::InvalidData);
        assert!(check_frame_len(MAX_FRAME_PAYLOAD, MAX_FRAME_PAYLOAD).is_ok());
    }
}
