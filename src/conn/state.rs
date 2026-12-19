//! Connection / session / tree / open state held during a single TCP
//! connection's lifetime.

use std::collections::HashMap;
use std::sync::atomic::{AtomicBool, AtomicU32, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};

use crate::proto::auth::ntlm::{Identity, NtlmServer};
use crate::proto::crypto::{PreauthIntegrity, SigningAlgo};
use crate::proto::messages::{Dialect, FileId};
use tokio::sync::RwLock;
use tracing::{info, warn};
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
        }
    }

    pub fn alloc_session_id(&self) -> u64 {
        self.next_session_id.fetch_add(1, Ordering::Relaxed)
    }

    /// Remove a session, releasing its trees and opens (LOGOFF uses
    /// [`CloseKind::Client`]).
    pub async fn close_session(&self, session_id: u64, kind: CloseKind) -> bool {
        let removed = {
            let mut sessions = self.sessions.write().await;
            sessions.remove(&session_id)
        };
        if let Some(sess_arc) = removed {
            close_session_state(&sess_arc, kind).await;
            true
        } else {
            false
        }
    }

    pub async fn close_tree(&self, session_id: u64, tree_id: u32) -> bool {
        let sess_arc = {
            let sessions = self.sessions.read().await;
            sessions.get(&session_id).cloned()
        };
        let Some(sess_arc) = sess_arc else {
            return false;
        };
        remove_tree_from_session(&sess_arc, tree_id, CloseKind::Client).await
    }

    /// Connection teardown: release every session, tree and open still
    /// held, closing handles with [`CloseKind::Disconnect`]. Returns the
    /// number of sessions closed.
    pub async fn close_all_sessions(&self) -> usize {
        let ids: Vec<u64> = self.sessions.read().await.keys().copied().collect();
        let mut removed = 0;
        for session_id in ids {
            if self.close_session(session_id, CloseKind::Disconnect).await {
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
            if self.close_session(session_id, CloseKind::Disconnect).await {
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
                if remove_tree_from_session(&sess_arc, tree_id, CloseKind::Disconnect).await {
                    removed += 1;
                }
            }
        }
        removed
    }
}

async fn close_session_state(sess_arc: &Arc<RwLock<Session>>, kind: CloseKind) {
    let sess = sess_arc.write().await;
    let trees: Vec<_> = sess.trees.write().await.drain().collect();
    for (_tree_id, tree_arc) in trees {
        close_tree_state(&tree_arc, kind).await;
    }
}

async fn remove_tree_from_session(
    sess_arc: &Arc<RwLock<Session>>,
    tree_id: u32,
    kind: CloseKind,
) -> bool {
    let removed = {
        let sess = sess_arc.read().await;
        let mut trees = sess.trees.write().await;
        trees.remove(&tree_id)
    };
    if let Some(tree_arc) = removed {
        close_tree_state(&tree_arc, kind).await;
        true
    } else {
        false
    }
}

async fn close_tree_state(tree_arc: &Arc<RwLock<TreeConnect>>, kind: CloseKind) {
    let tree = tree_arc.write().await;
    let backend = tree.share.backend.clone();
    let opens: Vec<_> = tree.opens.write().await.drain().collect();
    for (_fid, open_arc) in opens {
        let mut open = open_arc.write().await;
        if open.handle.is_none() {
            continue;
        }
        let path = open.last_path.clone();
        if kind == CloseKind::Disconnect {
            info!(path = %path, "closing handle left open by a disconnected client");
        }
        if let Err(e) = release_open(&backend, &mut open, kind).await {
            warn!(path = %path, error = %e, ?kind, "closing handle failed");
        }
    }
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
    next_volatile: AtomicU64,
}

impl TreeConnect {
    pub fn new(id: u32, share: Arc<ShareBindings>, granted_access: Access) -> Self {
        Self {
            id,
            share,
            granted_access,
            opens: RwLock::new(HashMap::new()),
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
