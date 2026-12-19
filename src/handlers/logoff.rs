//! LOGOFF handler.

use std::sync::Arc;

use crate::proto::header::Smb2Header;
use crate::proto::messages::LogoffResponse;

use crate::conn::state::{CloseKind, Connection};
use crate::dispatch::HandlerResponse;
use crate::ntstatus;
use crate::server::ServerState;

pub async fn handle(
    _server: &Arc<ServerState>,
    conn: &Arc<Connection>,
    hdr: &Smb2Header,
    _body: &[u8],
) -> HandlerResponse {
    if hdr.session_id == 0 {
        return HandlerResponse::err(ntstatus::STATUS_USER_SESSION_DELETED);
    }
    // The session and all its handles are released whatever happens; a
    // failed close (e.g. a commit) is reported like it would be on CLOSE.
    if let Some(Err(e)) = conn.close_session(hdr.session_id, CloseKind::Client).await {
        return HandlerResponse::err(e.to_nt_status());
    }
    let mut buf = Vec::new();
    LogoffResponse::default()
        .write_to(&mut buf)
        .expect("encode");
    HandlerResponse::ok(buf)
}
