//! Connection / session / tree / open state held during a single TCP
//! connection's lifetime.

use std::collections::HashMap;
use std::sync::atomic::{AtomicBool, AtomicU32, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};

use crate::proto::auth::ntlm::{Identity, NtlmServer};
use crate::proto::crypto::{PreauthIntegrity, SigningAlgo};
use crate::proto::messages::{Dialect, FileId};
use tokio::sync::RwLock;
use tracing::{error, info, warn};
use uuid::Uuid;

use crate::backend::{Handle, ShareBackend};
use crate::builder::Access;
use crate::error::SmbResult;
use crate::path::SmbPath;
use crate::server::ShareBindings;

/// In-flight NTLM acceptor between the two SESSION_SETUP legs.
pub struct PendingAuthState {
    pub acceptor: NtlmServer,
    /// True = raw NTLMSSP, false = SPNEGO-wrapped. The handler hands the
    /// second-round response back in the same form the client opened with.
    pub raw_ntlmssp: bool,
    /// The client's SPNEGO `mechTypes` as sent, for the mechListMIC.
    pub mech_types_der: Option<Vec<u8>>,
}

pub type PendingAuth = Arc<Mutex<PendingAuthState>>;

/// Cap on concurrent incomplete (first-round-only) SESSION_SETUP exchanges
/// per connection. Without this, a client that repeatedly starts but never
/// finishes SESSION_SETUP accumulates an unbounded number of entries in
/// `Connection::pending_auths` for the life of the TCP connection — a
/// low-severity but real memory-growth DoS. A handful of legitimate
/// concurrent auth attempts (e.g. retries, multiple users) is normal; dozens
/// on one connection is not.
pub const MAX_PENDING_AUTHS_PER_CONNECTION: usize = 16;

// ---------------------------------------------------------------------------
// Connection
// ---------------------------------------------------------------------------

/// One connection's negotiated state and its session/tree/open tables.
pub struct Connection {
    pub server_guid: Uuid,
    pub client_guid: tokio::sync::RwLock<Uuid>,
    pub dialect: tokio::sync::RwLock<Option<Dialect>>,
    pub signing_algo: tokio::sync::RwLock<SigningAlgo>,
    /// The client's NEGOTIATE SecurityMode had SIGNING_REQUIRED
    /// (MS-SMB2 Connection.ShouldSign): its sessions must be signed.
    pub client_requires_signing: AtomicBool,
    /// Connection.PreauthIntegrityHashValue after NEGOTIATE. SMB 3.1.1
    /// SESSION_SETUP exchanges fork this into `session_preauth`.
    pub preauth: Mutex<PreauthIntegrity>,
    /// Granted at NEGOTIATE: large MTU support flag etc.
    pub max_read_size: tokio::sync::RwLock<u32>,
    pub max_write_size: tokio::sync::RwLock<u32>,

    /// Sessions keyed by SessionId.
    pub sessions: RwLock<HashMap<u64, Arc<RwLock<Session>>>>,

    /// In-flight NTLM acceptors keyed by SessionId. We keep them out of
    /// `Session` because a session is created only after a successful first
    /// SESSION_SETUP round — between rounds the entry lives here. The
    /// `bool` records whether the client sent raw NTLMSSP (true) or
    /// SPNEGO-wrapped (false) so the second-round response matches form.
    pub pending_auths: RwLock<HashMap<u64, PendingAuth>>,

    /// In-flight SMB 3.1.1 preauth state keyed by SessionId during
    /// multi-leg SESSION_SETUP.
    pub session_preauth: RwLock<HashMap<u64, PreauthIntegrity>>,

    /// Monotonic SessionId allocator.
    next_session_id: AtomicU64,

    /// A handler decided the connection must be dropped without a reply
    /// (e.g. a repeated NEGOTIATE, MS-SMB2 3.3.5.4); the reader stops after
    /// the current frame and runs the teardown.
    disconnect: AtomicBool,
}

impl Connection {
    pub fn new(server_guid: Uuid, max_read_size: u32, max_write_size: u32) -> Self {
        Self {
            server_guid,
            client_guid: tokio::sync::RwLock::new(Uuid::nil()),
            dialect: tokio::sync::RwLock::new(None),
            signing_algo: tokio::sync::RwLock::new(SigningAlgo::HmacSha256),
            client_requires_signing: AtomicBool::new(false),
            preauth: Mutex::new(PreauthIntegrity::new()),
            max_read_size: tokio::sync::RwLock::new(max_read_size),
            max_write_size: tokio::sync::RwLock::new(max_write_size),
            sessions: RwLock::new(HashMap::new()),
            pending_auths: RwLock::new(HashMap::new()),
            session_preauth: RwLock::new(HashMap::new()),
            next_session_id: AtomicU64::new(1),
            disconnect: AtomicBool::new(false),
        }
    }

    /// Ask the reader to drop the connection after the current frame,
    /// without sending its response.
    pub fn request_disconnect(&self) {
        self.disconnect.store(true, Ordering::Release);
    }

    pub fn disconnect_requested(&self) -> bool {
        self.disconnect.load(Ordering::Acquire)
    }

    pub fn alloc_session_id(&self) -> u64 {
        self.next_session_id.fetch_add(1, Ordering::Relaxed)
    }

    /// Remove a session, releasing its trees and opens (LOGOFF uses
    /// [`CloseKind::Client`]). `None` if there was no such session;
    /// otherwise the outcome of closing its handles (see [`Released`]).
    pub async fn close_session(&self, session_id: u64, kind: CloseKind) -> Option<Released> {
        let removed = {
            let mut sessions = self.sessions.write().await;
            sessions.remove(&session_id)
        };
        match removed {
            Some(sess_arc) => Some(close_session_state(&sess_arc, kind).await),
            None => None,
        }
    }

    /// TREE_DISCONNECT: remove a tree, closing its opens with
    /// [`CloseKind::Client`]. `None` if there was no such session or tree.
    pub async fn close_tree(&self, session_id: u64, tree_id: u32) -> Option<Released> {
        let sess_arc = {
            let sessions = self.sessions.read().await;
            sessions.get(&session_id).cloned()
        };
        remove_tree_from_session(&sess_arc?, tree_id, CloseKind::Client).await
    }

    /// Connection teardown: release every session, tree and open still
    /// held, closing handles with [`CloseKind::Disconnect`]. Returns the
    /// number of sessions closed.
    pub async fn close_all_sessions(&self) -> usize {
        let ids: Vec<u64> = self.sessions.read().await.keys().copied().collect();
        let mut removed = 0;
        for session_id in ids {
            if self
                .close_session(session_id, CloseKind::Disconnect)
                .await
                .is_some()
            {
                removed += 1;
            }
        }
        removed
    }

    pub async fn close_sessions_for_user(&self, user: &str) -> usize {
        let to_remove = {
            let sessions = self.sessions.read().await;
            let mut ids = Vec::new();
            for (session_id, sess_arc) in sessions.iter() {
                let sess = sess_arc.read().await;
                if matches!(&sess.identity, Identity::User { user: session_user, .. } if session_user == user)
                {
                    ids.push(*session_id);
                }
            }
            ids
        };

        let mut removed = 0;
        for session_id in to_remove {
            if self
                .close_session(session_id, CloseKind::Disconnect)
                .await
                .is_some()
            {
                removed += 1;
            }
        }
        removed
    }

    pub async fn close_trees_for_share(&self, share_name: &str) -> usize {
        self.close_matching_trees(|_, tree| tree.share.name.eq_ignore_ascii_case(share_name))
            .await
    }

    pub async fn close_trees_for_user_share(&self, user: &str, share_name: &str) -> usize {
        self.close_matching_trees(|sess, tree| {
            matches!(&sess.identity, Identity::User { user: session_user, .. } if session_user == user)
                && tree.share.name.eq_ignore_ascii_case(share_name)
        })
        .await
    }

    async fn close_matching_trees(
        &self,
        matches_tree: impl Fn(&Session, &TreeConnect) -> bool,
    ) -> usize {
        let sessions: Vec<_> = {
            let sessions = self.sessions.read().await;
            sessions.values().cloned().collect()
        };

        let mut removed = 0;
        for sess_arc in sessions {
            let tree_ids = {
                let sess = sess_arc.read().await;
                let trees = sess.trees.read().await;
                let mut ids = Vec::new();
                for (tree_id, tree_arc) in trees.iter() {
                    let tree = tree_arc.read().await;
                    if matches_tree(&sess, &tree) {
                        ids.push(*tree_id);
                    }
                }
                ids
            };

            for tree_id in tree_ids {
                if remove_tree_from_session(&sess_arc, tree_id, CloseKind::Disconnect)
                    .await
                    .is_some()
                {
                    removed += 1;
                }
            }
        }
        removed
    }
}

/// Outcome of releasing a tree's or session's opens: every handle is
/// released either way; `Err` carries the first failure, which LOGOFF /
/// TREE_DISCONNECT report to the client.
pub type Released = SmbResult<()>;

async fn close_session_state(sess_arc: &Arc<RwLock<Session>>, kind: CloseKind) -> Released {
    let sess = sess_arc.write().await;
    let trees: Vec<_> = sess.trees.write().await.drain().collect();
    let mut outcome = Ok(());
    for (_tree_id, tree_arc) in trees {
        let r = close_tree_state(&tree_arc, kind).await;
        if outcome.is_ok() {
            outcome = r;
        }
    }
    outcome
}

async fn remove_tree_from_session(
    sess_arc: &Arc<RwLock<Session>>,
    tree_id: u32,
    kind: CloseKind,
) -> Option<Released> {
    let removed = {
        let sess = sess_arc.read().await;
        let mut trees = sess.trees.write().await;
        trees.remove(&tree_id)
    };
    match removed {
        Some(tree_arc) => Some(close_tree_state(&tree_arc, kind).await),
        None => None,
    }
}

/// Mark the tree closed and release every open in it. The flag is set under
/// the tree's write lock, the same lock CREATE takes to insert a new open,
/// so an open created concurrently either lands before the drain (and is
/// released here) or sees the flag and releases itself.
async fn close_tree_state(tree_arc: &Arc<RwLock<TreeConnect>>, kind: CloseKind) -> Released {
    let mut tree = tree_arc.write().await;
    tree.closed = true;
    let backend = tree.share.backend.clone();
    let opens: Vec<_> = tree.opens.write().await.drain().collect();
    drop(tree);
    let mut outcome = Ok(());
    for (_fid, open_arc) in opens {
        let mut open = open_arc.write().await;
        if open.handle.is_none() {
            continue;
        }
        let path = open.last_path.clone();
        if kind == CloseKind::Disconnect {
            info!(path = %path, "releasing handle left open by a disconnected client");
        }
        if let Err(e) = release_open(&backend, &mut open, kind).await {
            match kind {
                // The client asked (LOGOFF / TREE_DISCONNECT): it is told
                // through the response status, but a failed commit is
                // still worth an error in the server log.
                CloseKind::Client => {
                    error!(path = %path, error = %e, "closing handle failed");
                }
                CloseKind::Disconnect => {
                    warn!(path = %path, error = %e, ?kind, "releasing handle failed");
                }
            }
            if outcome.is_ok() {
                outcome = Err(e);
            }
        }
    }
    outcome
}

/// Why an open is being released.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CloseKind {
    /// The client asked: CLOSE, or LOGOFF / TREE_DISCONNECT closing its
    /// remaining opens. Uses [`Handle::close`].
    Client,
    /// The connection went away or the server revoked access; the client may
    /// have been cut off mid-write. Uses [`Handle::close_on_disconnect`].
    Disconnect,
}

/// Release an open's backend handle and, when delete-on-close is pending,
/// unlink its path — the single path shared by CLOSE and every teardown.
///
/// Returns the error the client should see. With delete-on-close pending
/// that is the unlink's outcome (a close error on content that is being
/// deleted anyway is only logged); otherwise it is the close error.
pub async fn release_open(
    backend: &Arc<dyn ShareBackend>,
    open: &mut Open,
    kind: CloseKind,
) -> SmbResult<()> {
    let closed = match open.handle.take() {
        Some(h) => match kind {
            CloseKind::Client => h.close().await,
            CloseKind::Disconnect => h.close_on_disconnect().await,
        },
        None => Ok(()),
    };
    if !open.delete_on_close {
        return closed;
    }
    open.delete_on_close = false;
    if let Err(e) = &closed {
        warn!(path = %open.last_path, error = %e, "close failed on a delete-on-close handle");
    }
    backend.unlink(&open.last_path).await
}

// ---------------------------------------------------------------------------
// Session
// ---------------------------------------------------------------------------

pub struct Session {
    pub id: u64,
    pub identity: Identity,
    pub session_base_key: [u8; 16],
    pub signing_key: [u8; 16],
    /// Session.SigningRequired: unsigned requests (bar the exempt commands)
    /// are refused and every response is signed.
    pub signing_required: bool,
    pub trees: RwLock<HashMap<u32, Arc<RwLock<TreeConnect>>>>,
    /// 3.1.1: snapshot taken at SESSION_SETUP completion (after the request
    /// hash but before the response is hashed). Used as KDF context.
    pub preauth_snapshot: Option<[u8; 64]>,

    next_tree_id: AtomicU32,
}

impl Session {
    pub fn new(
        id: u64,
        identity: Identity,
        session_base_key: [u8; 16],
        signing_key: [u8; 16],
        signing_required: bool,
        preauth_snapshot: Option<[u8; 64]>,
    ) -> Self {
        Self {
            id,
            identity,
            session_base_key,
            signing_key,
            signing_required,
            trees: RwLock::new(HashMap::new()),
            preauth_snapshot,
            next_tree_id: AtomicU32::new(1),
        }
    }

    pub fn alloc_tree_id(&self) -> u32 {
        self.next_tree_id.fetch_add(1, Ordering::Relaxed)
    }

    pub fn is_anonymous(&self) -> bool {
        matches!(self.identity, Identity::Anonymous)
    }
}

// ---------------------------------------------------------------------------
// TreeConnect
// ---------------------------------------------------------------------------

pub struct TreeConnect {
    pub id: u32,
    pub share: Arc<ShareBindings>,
    pub granted_access: Access,
    pub opens: RwLock<HashMap<FileId, Arc<RwLock<Open>>>>,
    /// Set (under the tree's write lock) when the tree is torn down; no
    /// open may be added afterwards.
    pub closed: bool,
    next_volatile: AtomicU64,
}

impl TreeConnect {
    pub fn new(id: u32, share: Arc<ShareBindings>, granted_access: Access) -> Self {
        Self {
            id,
            share,
            granted_access,
            opens: RwLock::new(HashMap::new()),
            closed: false,
            next_volatile: AtomicU64::new(1),
        }
    }

    pub fn alloc_file_id(&self) -> FileId {
        let v = self.next_volatile.fetch_add(1, Ordering::Relaxed);
        FileId::new(v, v)
    }
}

// ---------------------------------------------------------------------------
// Open / DirCursor
// ---------------------------------------------------------------------------

pub struct Open {
    pub file_id: FileId,
    pub handle: Option<Box<dyn Handle>>,
    pub granted_access: Access,
    pub last_path: SmbPath,
    pub is_directory: bool,
    pub delete_on_close: bool,
    pub search_state: Option<DirCursor>,
}

impl Open {
    pub fn new(
        file_id: FileId,
        handle: Box<dyn Handle>,
        granted_access: Access,
        last_path: SmbPath,
        is_directory: bool,
        delete_on_close: bool,
    ) -> Self {
        Self {
            file_id,
            handle: Some(handle),
            granted_access,
            last_path,
            is_directory,
            delete_on_close,
            search_state: None,
        }
    }
}

/// Iterator state for a directory listing across multiple QUERY_DIRECTORY
/// calls. We snapshot the entries once and consume them in order; subsequent
/// calls advance `next` until exhaustion.
pub struct DirCursor {
    pub entries: Vec<crate::backend::DirEntry>,
    pub next: usize,
    /// The pattern fixed on the first scan; `RESTART_SCANS` resets `next`.
    pub pattern: Option<String>,
}
