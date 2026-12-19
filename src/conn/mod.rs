//! Per-connection task layout.

pub mod reader;
pub mod state;
pub mod writer;

use std::io;
use std::sync::Arc;

use tokio::net::TcpStream;
use tokio::sync::mpsc;
use tracing::{debug, info};

use crate::server::{ConnectionSlot, ServerState};
use state::Connection;

/// Runs the reader and writer tasks for a single accepted connection until
/// either side hangs up. Returns once both halves are done.
pub async fn connection_loop(
    stream: TcpStream,
    server: Arc<ServerState>,
    mut slot: ConnectionSlot,
) -> io::Result<()> {
    let (read_half, write_half) = tokio::io::split(stream);
    let conn = Arc::new(Connection::new(
        server.config.server_guid,
        server.config.max_read_size,
        server.config.max_write_size,
    ));
    let conn_id = server.active_connections.register(&conn).await;
    let (tx, rx) = mpsc::channel::<writer::FramePayload>(writer::WRITER_CHANNEL);

    let writer_handle = tokio::spawn(writer::writer_task(write_half, rx));

    info!("connection accepted");
    let reader_result =
        reader::reader_task(read_half, server.clone(), conn.clone(), tx, &mut slot).await;
    debug!(?reader_result, "reader exited");
    // Wait for writer to drain.
    let _ = writer_handle.await;
    // Release whatever the client left open through
    // `Handle::close_on_disconnect` (by default a plain drop, which never
    // commits a write the client may not have finished), and run any
    // pending delete-on-close.
    let sessions = conn.close_all_sessions().await;
    if sessions > 0 {
        debug!(sessions, "released sessions left by the client");
    }
    server.active_connections.unregister(conn_id).await;
    info!("connection closed");
    reader_result
}
