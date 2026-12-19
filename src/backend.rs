//! `ShareBackend` and `Handle` traits — the storage abstraction.
//!
//! Implementors of these traits plug into `Share::new(name, backend)`. The
//! protocol layer never exposes raw FS types to backends; everything goes
//! through validated `SmbPath`s and the small structs below.

use async_trait::async_trait;
use std::time::SystemTime;

use crate::error::{SmbError, SmbResult};
use crate::path::SmbPath;

// ---------------------------------------------------------------------------
// OpenOptions
// ---------------------------------------------------------------------------

/// Translated SMB CREATE intent — the small set of cases v1 cares about.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum OpenIntent {
    /// `FILE_OPEN` — open existing only; fail if missing.
    Open,
    /// `FILE_CREATE` — create new only; fail if exists.
    Create,
    /// `FILE_OPEN_IF` — open existing or create new.
    OpenOrCreate,
    /// `FILE_OVERWRITE_IF` — open existing (truncating) or create new.
    OverwriteOrCreate,
    /// `FILE_OVERWRITE` — open existing and truncate; fail if missing.
    Truncate,
}

/// Options passed to `ShareBackend::open`. v1 keeps this tight on purpose;
/// extra knobs become methods later if a backend genuinely needs them.
#[derive(Debug, Clone, Copy)]
pub struct OpenOptions {
    /// Read access requested.
    pub read: bool,
    /// Write access requested.
    pub write: bool,
    /// CREATE disposition.
    pub intent: OpenIntent,
    /// `FILE_DIRECTORY_FILE` was set on CREATE — open or create a directory.
    pub directory: bool,
    /// `FILE_NON_DIRECTORY_FILE` was set on CREATE — fail if the target is a directory.
    pub non_directory: bool,
    /// `FILE_DELETE_ON_CLOSE` was set on CREATE.
    pub delete_on_close: bool,
}

impl Default for OpenOptions {
    fn default() -> Self {
        Self {
            read: true,
            write: false,
            intent: OpenIntent::Open,
            directory: false,
            non_directory: false,
            delete_on_close: false,
        }
    }
}

// ---------------------------------------------------------------------------
// FileInfo / DirEntry / FileTimes
// ---------------------------------------------------------------------------

/// Filesystem-style metadata for a single file or directory.
#[derive(Debug, Clone)]
pub struct FileInfo {
    /// Display name (last component). For QUERY_INFO at the share root this
    /// is the share name.
    pub name: String,
    /// File size in bytes.
    pub end_of_file: u64,
    /// Allocation size — typically `end_of_file` rounded up to a cluster size.
    /// v1 backends may safely return the same value as `end_of_file`.
    pub allocation_size: u64,
    /// FILETIME (100ns ticks since 1601).
    pub creation_time: u64,
    pub last_access_time: u64,
    pub last_write_time: u64,
    pub change_time: u64,
    /// True if this is a directory.
    pub is_directory: bool,
    /// Optional 64-bit unique file id (for `FileInternalInformation`). v1 may
    /// return `0` if unavailable; the dispatcher will substitute the FileId.
    pub file_index: u64,
}

impl FileInfo {
    /// SMB2 file attributes (MS-FSCC §2.6) for this file. v1 returns
    /// `FILE_ATTRIBUTE_DIRECTORY` for dirs, `FILE_ATTRIBUTE_NORMAL` (0x80) for
    /// regular files. (`FILE_ATTRIBUTE_NORMAL` MUST be the only attribute set
    /// when used.)
    pub fn attributes(&self) -> u32 {
        const FILE_ATTRIBUTE_DIRECTORY: u32 = 0x0000_0010;
        const FILE_ATTRIBUTE_NORMAL: u32 = 0x0000_0080;
        if self.is_directory {
            FILE_ATTRIBUTE_DIRECTORY
        } else {
            FILE_ATTRIBUTE_NORMAL
        }
    }
}

/// One entry of a directory listing.
#[derive(Debug, Clone)]
pub struct DirEntry {
    pub info: FileInfo,
}

/// Optional FILETIME values for `set_times`. `None` means "leave unchanged".
#[derive(Debug, Clone, Copy, Default)]
pub struct FileTimes {
    pub creation_time: Option<u64>,
    pub last_access_time: Option<u64>,
    pub last_write_time: Option<u64>,
    pub change_time: Option<u64>,
}

impl FileTimes {
    /// Convenience: convert `SystemTime` into a `FileTimes` setting all four
    /// fields to the same instant.
    pub fn all(t: SystemTime) -> Self {
        let ft = crate::utils::system_time_to_filetime(t);
        Self {
            creation_time: Some(ft),
            last_access_time: Some(ft),
            last_write_time: Some(ft),
            change_time: Some(ft),
        }
    }
}

// ---------------------------------------------------------------------------
// BackendCapabilities
// ---------------------------------------------------------------------------

/// Static, advertised capabilities of a backend.
///
/// Kept small intentionally — extending requires discussing with the maintainer.
#[derive(Debug, Clone, Copy, Default)]
pub struct BackendCapabilities {
    /// If true, all write-class operations are denied at the protocol layer
    /// before reaching the backend (matches `LocalFsBackend::read_only()`).
    pub is_read_only: bool,
    /// True iff the backend treats names case-sensitively.
    pub case_sensitive: bool,
}

// ---------------------------------------------------------------------------
// Traits
// ---------------------------------------------------------------------------

/// Pluggable storage backend mounted as a share.
///
/// Implementors must be `Send + Sync + 'static` so the server can spawn
/// per-request handlers freely.
#[async_trait]
pub trait ShareBackend: Send + Sync + 'static {
    /// Open or create a file or directory. Returns a fresh handle.
    async fn open(&self, path: &SmbPath, opts: OpenOptions) -> SmbResult<Box<dyn Handle>>;

    /// Unlink (delete) a file. Directories: must be empty. v1 does not
    /// recursively delete.
    async fn unlink(&self, path: &SmbPath) -> SmbResult<()>;

    /// Rename `from` to `to`. The backend must reject if `to` already exists.
    async fn rename(&self, from: &SmbPath, to: &SmbPath) -> SmbResult<()>;

    /// Rename `from` to `to`, replacing an existing *file* at `to` — SET_INFO
    /// `FileRenameInformation` with `ReplaceIfExists` set (`mv -f`, editors'
    /// save-via-rename, Explorer "replace").
    ///
    /// Required semantics (MS-FSA), whichever implementation is used:
    ///
    /// - `from` missing → the source's `NotFound`, with `to` untouched;
    /// - `to` is a directory, or `from` is a directory and `to` exists →
    ///   `AccessDenied` (a directory is never replaced, nor replaces a file);
    /// - `from` and `to` name the same entry under the backend's case rule
    ///   ([`BackendCapabilities::case_sensitive`]) → a successful no-op that
    ///   never unlinks anything.
    ///
    /// **The default is emulated and not atomic.** It probes `from` (fails
    /// as above if it is gone), tries [`rename`](Self::rename), and on
    /// `Exists` probes `to`, [`unlink`](Self::unlink)s it and renames again.
    /// The probes are not a lock: if the second rename fails (I/O error, or
    /// `from` removed concurrently between the probe and the rename), `to`
    /// has already been deleted and its old content is lost, while `from`
    /// stays where it was. Backends that can replace in one step — a
    /// `rename(2)`, a server-side move with an overwrite flag — should
    /// override this (the bundled `LocalFsBackend` does).
    async fn rename_replace(&self, from: &SmbPath, to: &SmbPath) -> SmbResult<()> {
        // The source must exist before anything is unlinked: a stale path
        // (renamed/deleted through another handle) must not cost the target.
        let from_is_dir = probe_is_dir(self, from).await?;
        // Same name (or a case-only variant on a case-insensitive backend):
        // the "existing target" is the source itself — never unlink it.
        if same_name(from, to, self.capabilities().case_sensitive) {
            return Ok(());
        }
        match self.rename(from, to).await {
            Err(SmbError::Exists) => {}
            other => return other,
        }
        match probe_is_dir(self, to).await {
            Ok(true) => return Err(SmbError::AccessDenied),
            Ok(false) => {}
            // The target vanished since the collision: nothing to replace.
            Err(SmbError::NotFound) => return self.rename(from, to).await,
            Err(e) => return Err(e),
        }
        if from_is_dir {
            return Err(SmbError::AccessDenied);
        }
        self.unlink(to).await?;
        self.rename(from, to).await
    }

    /// Static capabilities. The dispatcher consults these at TREE_CONNECT and
    /// uses `is_read_only` to clamp authz.
    fn capabilities(&self) -> BackendCapabilities;
}

/// A live open file or directory handle.
///
/// One handle per `CREATE`. The server consumes every handle through exactly
/// one of:
///
/// - [`close`](Handle::close) — the client asked for the release: CLOSE, or
///   LOGOFF / TREE_DISCONNECT closing its remaining opens; or
/// - [`close_on_disconnect`](Handle::close_on_disconnect) — the client did
///   not: its connection dropped, the server is shutting down, or access was
///   revoked through `ConfigHandle` (share/user removed, mode changed).
///
/// The server never calls both, and never calls either twice.
#[async_trait]
pub trait Handle: Send + Sync {
    /// Read up to `len` bytes at `offset`. May return fewer.
    async fn read(&self, offset: u64, len: u32) -> SmbResult<bytes::Bytes>;

    /// Write `data` at `offset`. Returns bytes written.
    async fn write(&self, offset: u64, data: &[u8]) -> SmbResult<u32>;

    /// Write owned `data` at `offset`. Backends that need ownership across a
    /// blocking boundary can override this to avoid an extra copy.
    async fn write_owned(&self, offset: u64, data: Vec<u8>) -> SmbResult<u32> {
        self.write(offset, &data).await
    }

    /// Flush buffered writes. May be a no-op on backends that always flush.
    async fn flush(&self) -> SmbResult<()>;

    /// Stat: current file info.
    async fn stat(&self) -> SmbResult<FileInfo>;

    /// Set timestamps. `None` fields leave the corresponding field alone.
    async fn set_times(&self, times: FileTimes) -> SmbResult<()>;

    /// Truncate (or extend) to `len` bytes. For directories: the protocol
    /// layer rejects this before reaching the backend.
    async fn truncate(&self, len: u64) -> SmbResult<()>;

    /// List directory entries matching the optional pattern. v1 ignores
    /// `pattern` if the backend doesn't implement matching — the dispatcher
    /// post-filters as needed for QUERY_DIRECTORY.
    async fn list_dir(&self, pattern: Option<&str>) -> SmbResult<Vec<DirEntry>>;

    /// `FSCTL_PIPE_TRANSCEIVE`: write then read in one round trip. Only
    /// meaningful for named-pipe-style handles (e.g. the `srvsvc` RPC
    /// pipe on `IPC$`); the default implementation composes `write_owned`
    /// and `read` so ordinary file backends don't need to think about it.
    async fn transceive(
        &self,
        offset: u64,
        data: Vec<u8>,
        max_out: u32,
    ) -> SmbResult<bytes::Bytes> {
        self.write_owned(offset, data).await?;
        self.read(0, max_out).await
    }

    /// Close the handle on a client CLOSE (and on LOGOFF / TREE_DISCONNECT,
    /// which close the client's remaining opens per MS-SMB2). Boxed self lets
    /// implementors consume internal state.
    ///
    /// An error is reported to the client (via [`SmbError::to_nt_status`])
    /// as the CLOSE status — or, for LOGOFF / TREE_DISCONNECT, as that
    /// response's status (the first failure if several handles fail). So a
    /// backend that commits buffered writes here (e.g. uploads the whole
    /// file) should return the commit failure rather than swallow it. The
    /// handle is released either way.
    async fn close(self: Box<Self>) -> SmbResult<()>;

    /// Release the handle without the client asking for it: its
    /// connection dropped, the server is shutting down, or access was
    /// revoked through `ConfigHandle`. The client may have been cut off in
    /// the middle of writing, so the content can be incomplete.
    ///
    /// **The default does not commit**: it drops the handle (running its
    /// `Drop`) without calling [`close`](Self::close), and returns `Ok`.
    /// That is right for write-through backends, where dropping is
    /// equivalent to closing, and the safe choice for backends that stage
    /// writes and commit in `close` — a client killed mid-copy must not
    /// publish a truncated file over the good one. Such a backend only needs
    /// its staged state's `Drop` to discard it.
    ///
    /// Override this when the backend must do async cleanup (e.g. abort a
    /// remote multipart upload), or deliberately wants to commit what was
    /// written on an abrupt disconnect (call `self.close()` then). A pending
    /// delete-on-close is still honoured afterwards: the server unlinks the
    /// path whichever way the handle was released. Nobody receives the
    /// result: the server logs an error at warn level.
    async fn close_on_disconnect(self: Box<Self>) -> SmbResult<()> {
        drop(self);
        Ok(())
    }
}

/// Whether `path` is a directory, probing it with a read-only open.
async fn probe_is_dir<B: ShareBackend + ?Sized>(backend: &B, path: &SmbPath) -> SmbResult<bool> {
    let probe = OpenOptions {
        read: true,
        ..OpenOptions::default()
    };
    let handle = match backend.open(path, probe).await {
        Err(SmbError::IsDirectory) => return Ok(true),
        other => other?,
    };
    let info = handle.stat().await;
    let _ = handle.close().await;
    Ok(info?.is_directory)
}

/// True when `a` and `b` name the same entry under the backend's case rules.
pub(crate) fn same_name(a: &SmbPath, b: &SmbPath, case_sensitive: bool) -> bool {
    let (a, b) = (a.components(), b.components());
    a.len() == b.len()
        && a.iter().zip(b).all(|(x, y)| {
            if case_sensitive {
                x == y
            } else {
                x.to_lowercase() == y.to_lowercase()
            }
        })
}
