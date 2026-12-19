//! Integration tests for handle lifecycle semantics over a real TCP loopback:
//! CLOSE surfacing backend errors, delete-on-close of non-empty directories,
//! rename with `ReplaceIfExists`, zero-length WRITE, handles closed on
//! connection teardown, and pre-authentication limits.
//!
//! The share is a `LocalFsBackend` wrapped in a probe that records every
//! handle close and can be told to fail one (any file whose name ends with
//! `.failclose`), mimicking a backend that commits (uploads) on close.

mod common;

use std::sync::{Arc, Mutex};
use std::time::Duration;

use async_trait::async_trait;
use bytes::Bytes;
use common::{
    STATUS_SUCCESS, anonymous_session_setup, build_header, negotiate, parse_response_header,
    read_frame, tree_connect, utf16le, write_frame,
};
use smb_server::wire::header::Command;
use smb_server::wire::messages::{
    CloseRequest, CreateRequest, CreateResponse, FileId, SetInfoRequest, WriteRequest,
    WriteResponse,
};
use smb_server::{
    BackendCapabilities, DirEntry, FileInfo, FileTimes, Handle, LocalFsBackend, OpenOptions, Share,
    ShareBackend, SmbError, SmbPath, SmbResult, SmbServer,
};
use tempfile::{TempDir, tempdir};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;

const STATUS_UNEXPECTED_IO_ERROR: u32 = 0xC000_009C;
const STATUS_FILE_CLOSED: u32 = 0xC000_0128;
const STATUS_DIRECTORY_NOT_EMPTY: u32 = 0xC000_0101;
const STATUS_OBJECT_NAME_COLLISION: u32 = 0xC000_0035;
const STATUS_ACCESS_DENIED: u32 = 0xC000_0022;

// CreateOptions / disposition / access bits used below.
const FILE_DIRECTORY_FILE: u32 = 0x0000_0001;
const FILE_DELETE_ON_CLOSE: u32 = 0x0000_1000;
const FILE_OPEN: u32 = 1;
const FILE_OVERWRITE_IF: u32 = 5;
const RW_DELETE_ACCESS: u32 = 0x0012_0089 | 0x0012_0116 | 0x0001_0000;
const DIR_DELETE_ACCESS: u32 = 0x0000_0080 | 0x0010_0000 | 0x0001_0000;

const FILE_RENAME_INFORMATION: u8 = 0x0A;
const FILE_DISPOSITION_INFORMATION: u8 = 0x0D;

// ---------------------------------------------------------------------------
// Probe backend
// ---------------------------------------------------------------------------

type Events = Arc<Mutex<Vec<String>>>;

struct ProbeBackend {
    inner: LocalFsBackend,
    events: Events,
}

struct ProbeHandle {
    inner: Box<dyn Handle>,
    path: String,
    events: Events,
}

#[async_trait]
impl ShareBackend for ProbeBackend {
    async fn open(&self, path: &SmbPath, opts: OpenOptions) -> SmbResult<Box<dyn Handle>> {
        let inner = self.inner.open(path, opts).await?;
        Ok(Box::new(ProbeHandle {
            inner,
            path: path.display_backslash(),
            events: self.events.clone(),
        }))
    }
    async fn unlink(&self, path: &SmbPath) -> SmbResult<()> {
        self.inner.unlink(path).await
    }
    async fn rename(&self, from: &SmbPath, to: &SmbPath) -> SmbResult<()> {
        self.inner.rename(from, to).await
    }
    fn capabilities(&self) -> BackendCapabilities {
        self.inner.capabilities()
    }
}

#[async_trait]
impl Handle for ProbeHandle {
    async fn read(&self, offset: u64, len: u32) -> SmbResult<Bytes> {
        self.inner.read(offset, len).await
    }
    async fn write(&self, offset: u64, data: &[u8]) -> SmbResult<u32> {
        self.inner.write(offset, data).await
    }
    async fn flush(&self) -> SmbResult<()> {
        self.inner.flush().await
    }
    async fn stat(&self) -> SmbResult<FileInfo> {
        self.inner.stat().await
    }
    async fn set_times(&self, times: FileTimes) -> SmbResult<()> {
        self.inner.set_times(times).await
    }
    async fn truncate(&self, len: u64) -> SmbResult<()> {
        self.inner.truncate(len).await
    }
    async fn list_dir(&self, pattern: Option<&str>) -> SmbResult<Vec<DirEntry>> {
        self.inner.list_dir(pattern).await
    }
    async fn close_on_disconnect(self: Box<Self>) -> SmbResult<()> {
        self.events
            .lock()
            .unwrap()
            .push(format!("disconnect:{}", self.path));
        self.inner.close_on_disconnect().await
    }
    async fn close(self: Box<Self>) -> SmbResult<()> {
        self.events
            .lock()
            .unwrap()
            .push(format!("close:{}", self.path));
        self.inner.close().await?;
        if self.path.ends_with(".failclose") {
            return Err(SmbError::Io(std::io::Error::other("commit failed")));
        }
        Ok(())
    }
}

// ---------------------------------------------------------------------------
// Harness
// ---------------------------------------------------------------------------

struct Client {
    s: TcpStream,
    sid: u64,
    tid: u32,
    mid: u64,
}

type Started = (
    TempDir,
    Events,
    std::net::SocketAddr,
    tokio::task::JoinHandle<()>,
);

async fn start() -> Started {
    start_with(|b| b).await
}

async fn start_with(
    configure: impl FnOnce(smb_server::SmbServerBuilder) -> smb_server::SmbServerBuilder,
) -> Started {
    let td = tempdir().expect("tempdir");
    let events: Events = Arc::new(Mutex::new(Vec::new()));
    let backend = ProbeBackend {
        inner: LocalFsBackend::new(td.path()).expect("root"),
        events: events.clone(),
    };
    let builder = SmbServer::builder()
        .listen("127.0.0.1:0".parse().unwrap())
        .share(Share::new("share", backend).public())
        .netbios_name("TESTSERVER");
    let server = configure(builder).build().expect("build");
    server.bind().await.expect("bind");
    let addr = server.local_addr().await.expect("addr");
    let handle = tokio::spawn(async move {
        let _ = server.serve().await;
    });
    tokio::task::yield_now().await;
    (td, events, addr, handle)
}

async fn connect(addr: std::net::SocketAddr) -> Client {
    let mut s = TcpStream::connect(addr).await.expect("connect");
    let _ = negotiate(&mut s).await;
    let sid = anonymous_session_setup(&mut s).await;
    let tid = tree_connect(&mut s, "\\\\127.0.0.1\\share", sid, 3).await;
    Client {
        s,
        sid,
        tid,
        mid: 4,
    }
}

impl Client {
    async fn call(&mut self, cmd: Command, body: &[u8]) -> (u32, Vec<u8>) {
        let hdr = build_header(cmd, self.mid, self.sid, self.tid);
        self.mid += 1;
        write_frame(&mut self.s, &hdr, body).await;
        let resp = read_frame(&mut self.s).await;
        let (rh, rb) = parse_response_header(&resp);
        (rh.channel_sequence_status, rb.to_vec())
    }

    async fn create(
        &mut self,
        name: &str,
        access: u32,
        disposition: u32,
        options: u32,
    ) -> (u32, FileId) {
        let name_u16 = utf16le(name);
        let req = CreateRequest {
            structure_size: 57,
            security_flags: 0,
            requested_oplock_level: 0,
            impersonation_level: 2,
            smb_create_flags: 0,
            reserved: 0,
            desired_access: access,
            file_attributes: 0,
            share_access: 0x0000_0007,
            create_disposition: disposition,
            create_options: options,
            name_offset: 0x78,
            name_length: name_u16.len() as u16,
            create_contexts_offset: 0,
            create_contexts_length: 0,
            name: name_u16,
            create_contexts: vec![],
        };
        let mut body = Vec::new();
        req.write_to(&mut body).unwrap();
        let (st, rb) = self.call(Command::Create, &body).await;
        let fid = if st == STATUS_SUCCESS {
            CreateResponse::parse(&rb).unwrap().file_id
        } else {
            FileId::new(0, 0)
        };
        (st, fid)
    }

    async fn write(&mut self, fid: FileId, offset: u64, data: &[u8]) -> (u32, u32) {
        let req = WriteRequest {
            structure_size: 49,
            data_offset: WriteRequest::STANDARD_DATA_OFFSET,
            length: data.len() as u32,
            offset,
            file_id: fid,
            channel: 0,
            remaining_bytes: 0,
            write_channel_info_offset: 0,
            write_channel_info_length: 0,
            flags: 0,
            // Clients send one padding byte on a zero-length write.
            data: if data.is_empty() {
                vec![0]
            } else {
                data.to_vec()
            },
        };
        let mut body = Vec::new();
        req.write_to(&mut body).unwrap();
        let (st, rb) = self.call(Command::Write, &body).await;
        let count = if st == STATUS_SUCCESS {
            WriteResponse::parse(&rb).unwrap().count
        } else {
            0
        };
        (st, count)
    }

    async fn close(&mut self, fid: FileId) -> u32 {
        let req = CloseRequest {
            structure_size: 24,
            flags: 0,
            reserved: 0,
            file_id: fid,
        };
        let mut body = Vec::new();
        req.write_to(&mut body).unwrap();
        self.call(Command::Close, &body).await.0
    }

    async fn set_info(&mut self, fid: FileId, class: u8, buffer: Vec<u8>) -> u32 {
        let req = SetInfoRequest {
            structure_size: 33,
            info_type: 1,
            file_information_class: class,
            buffer_length: buffer.len() as u32,
            buffer_offset: 64 + 32,
            reserved: 0,
            additional_information: 0,
            file_id: fid,
            buffer,
        };
        let mut body = Vec::new();
        req.write_to(&mut body).unwrap();
        self.call(Command::SetInfo, &body).await.0
    }

    async fn rename(&mut self, fid: FileId, to: &str, replace: bool) -> u32 {
        let name = utf16le(to);
        let mut buf = vec![0u8; 20];
        buf[0] = replace as u8;
        buf[16..20].copy_from_slice(&(name.len() as u32).to_le_bytes());
        buf.extend_from_slice(&name);
        self.set_info(fid, FILE_RENAME_INFORMATION, buf).await
    }
}

async fn wait_for_event(events: &Events, want: &str) -> bool {
    for _ in 0..100 {
        if events.lock().unwrap().iter().any(|e| e == want) {
            return true;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    false
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

/// A failing backend `close` (e.g. the upload that commits the file) must
/// reach the client as an error status, and the handle must still be gone.
#[tokio::test]
async fn close_surfaces_backend_close_error() {
    let (_td, events, addr, server) = start().await;
    let mut c = connect(addr).await;

    let (st, fid) = c
        .create("x.failclose", RW_DELETE_ACCESS, FILE_OVERWRITE_IF, 0)
        .await;
    assert_eq!(st, STATUS_SUCCESS);
    assert_eq!(c.write(fid, 0, b"abc").await.0, STATUS_SUCCESS);
    assert_eq!(c.close(fid).await, STATUS_UNEXPECTED_IO_ERROR);
    assert!(
        events
            .lock()
            .unwrap()
            .iter()
            .any(|e| e == "close:x.failclose")
    );
    // Released server-side regardless of the error.
    assert_eq!(c.close(fid).await, STATUS_FILE_CLOSED);

    // A normal close still succeeds.
    let (st, fid) = c
        .create("ok.txt", RW_DELETE_ACCESS, FILE_OVERWRITE_IF, 0)
        .await;
    assert_eq!(st, STATUS_SUCCESS);
    assert_eq!(c.close(fid).await, STATUS_SUCCESS);
    server.abort();
}

/// Setting delete disposition on a non-empty directory fails up front with
/// STATUS_DIRECTORY_NOT_EMPTY (both via SET_INFO and FILE_DELETE_ON_CLOSE at
/// CREATE); the directory survives. An empty directory is removed.
#[tokio::test]
async fn delete_of_non_empty_directory_is_refused() {
    let (td, _events, addr, server) = start().await;
    std::fs::create_dir(td.path().join("full")).unwrap();
    std::fs::write(td.path().join("full").join("f.txt"), b"keep").unwrap();
    std::fs::create_dir(td.path().join("empty")).unwrap();
    let mut c = connect(addr).await;

    // SET_INFO FileDispositionInformation path.
    let (st, fid) = c
        .create("full", DIR_DELETE_ACCESS, FILE_OPEN, FILE_DIRECTORY_FILE)
        .await;
    assert_eq!(st, STATUS_SUCCESS);
    assert_eq!(
        c.set_info(fid, FILE_DISPOSITION_INFORMATION, vec![1]).await,
        STATUS_DIRECTORY_NOT_EMPTY
    );
    assert_eq!(c.close(fid).await, STATUS_SUCCESS);
    assert!(td.path().join("full").join("f.txt").exists());

    // FILE_DELETE_ON_CLOSE at CREATE path.
    let (st, _fid) = c
        .create(
            "full",
            DIR_DELETE_ACCESS,
            FILE_OPEN,
            FILE_DIRECTORY_FILE | FILE_DELETE_ON_CLOSE,
        )
        .await;
    assert_eq!(st, STATUS_DIRECTORY_NOT_EMPTY);
    assert!(td.path().join("full").join("f.txt").exists());

    // Empty directory: removed on close.
    let (st, fid) = c
        .create("empty", DIR_DELETE_ACCESS, FILE_OPEN, FILE_DIRECTORY_FILE)
        .await;
    assert_eq!(st, STATUS_SUCCESS);
    assert_eq!(
        c.set_info(fid, FILE_DISPOSITION_INFORMATION, vec![1]).await,
        STATUS_SUCCESS
    );
    assert_eq!(c.close(fid).await, STATUS_SUCCESS);
    assert!(!td.path().join("empty").exists());
    server.abort();
}

/// When the unlink performed at CLOSE fails (the directory gained an entry
/// after the disposition was set), CLOSE reports it.
#[tokio::test]
async fn close_surfaces_delete_on_close_failure() {
    let (td, _events, addr, server) = start().await;
    std::fs::create_dir(td.path().join("d")).unwrap();
    let mut c = connect(addr).await;

    let (st, fid) = c
        .create("d", DIR_DELETE_ACCESS, FILE_OPEN, FILE_DIRECTORY_FILE)
        .await;
    assert_eq!(st, STATUS_SUCCESS);
    assert_eq!(
        c.set_info(fid, FILE_DISPOSITION_INFORMATION, vec![1]).await,
        STATUS_SUCCESS
    );
    std::fs::write(td.path().join("d").join("late.txt"), b"x").unwrap();
    assert_eq!(c.close(fid).await, STATUS_DIRECTORY_NOT_EMPTY);
    assert!(td.path().join("d").join("late.txt").exists());
    server.abort();
}

/// FileRenameInformation honours ReplaceIfExists: replaces an existing file
/// when set, collides when clear, and never replaces a directory.
#[tokio::test]
async fn rename_honours_replace_if_exists() {
    let (td, _events, addr, server) = start().await;
    std::fs::write(td.path().join("a.txt"), b"AAA").unwrap();
    std::fs::write(td.path().join("b.txt"), b"BBB").unwrap();
    std::fs::create_dir(td.path().join("dir")).unwrap();
    let mut c = connect(addr).await;

    let (st, fid) = c.create("a.txt", RW_DELETE_ACCESS, FILE_OPEN, 0).await;
    assert_eq!(st, STATUS_SUCCESS);
    assert_eq!(
        c.rename(fid, "b.txt", false).await,
        STATUS_OBJECT_NAME_COLLISION
    );
    assert_eq!(c.rename(fid, "dir", true).await, STATUS_ACCESS_DENIED);
    assert!(td.path().join("dir").is_dir());
    assert_eq!(c.rename(fid, "b.txt", true).await, STATUS_SUCCESS);
    assert_eq!(c.close(fid).await, STATUS_SUCCESS);
    assert_eq!(std::fs::read(td.path().join("b.txt")).unwrap(), b"AAA");
    assert!(!td.path().join("a.txt").exists());
    server.abort();
}

/// A zero-length WRITE is a successful no-op.
#[tokio::test]
async fn zero_length_write_is_a_noop() {
    let (td, _events, addr, server) = start().await;
    let mut c = connect(addr).await;
    let (st, fid) = c
        .create("z.txt", RW_DELETE_ACCESS, FILE_OVERWRITE_IF, 0)
        .await;
    assert_eq!(st, STATUS_SUCCESS);
    assert_eq!(c.write(fid, 0, b"abc").await, (STATUS_SUCCESS, 3));
    assert_eq!(c.write(fid, 3, b"").await, (STATUS_SUCCESS, 0));
    assert_eq!(c.write(fid, 0, b"").await, (STATUS_SUCCESS, 0));
    assert_eq!(c.close(fid).await, STATUS_SUCCESS);
    assert_eq!(std::fs::read(td.path().join("z.txt")).unwrap(), b"abc");
    server.abort();
}

/// Handles still open when the TCP connection drops are released through
/// the backend's `close_on_disconnect` (not `close`, which would commit a
/// possibly truncated write) rather than silently dropped.
#[tokio::test]
async fn open_handles_are_closed_on_disconnect() {
    let (_td, events, addr, server) = start().await;
    let mut c = connect(addr).await;
    let (st, fid) = c
        .create("partial.bin", RW_DELETE_ACCESS, FILE_OVERWRITE_IF, 0)
        .await;
    assert_eq!(st, STATUS_SUCCESS);
    assert_eq!(c.write(fid, 0, b"half").await.0, STATUS_SUCCESS);
    drop(c);
    assert!(
        wait_for_event(&events, "disconnect:partial.bin").await,
        "handle not closed on disconnect: {:?}",
        events.lock().unwrap()
    );
    assert!(
        !events
            .lock()
            .unwrap()
            .iter()
            .any(|e| e == "close:partial.bin")
    );
    server.abort();
}

/// An unauthenticated client announcing a frame far larger than any
/// pre-authentication message is disconnected without the server waiting
/// for (or allocating) the body.
#[tokio::test]
async fn oversized_frame_before_auth_is_rejected() {
    let (_td, _events, addr, server) = start().await;
    let mut s = TcpStream::connect(addr).await.expect("connect");
    // 0x00 | 0x100000 — a 1 MiB frame, only the header is sent.
    s.write_all(&[0x00, 0x10, 0x00, 0x00]).await.unwrap();
    let mut buf = [0u8; 16];
    let r = tokio::time::timeout(Duration::from_secs(3), s.read(&mut buf)).await;
    match r {
        Ok(Ok(0)) | Ok(Err(_)) => {}
        other => panic!("expected the server to hang up, got {other:?}"),
    }
    server.abort();
}

/// A connection that never establishes a session is dropped after the
/// handshake timeout.
#[tokio::test]
async fn unauthenticated_connection_times_out() {
    let (_td, _events, addr, server) =
        start_with(|b| b.handshake_timeout(Duration::from_millis(200))).await;
    let mut s = TcpStream::connect(addr).await.expect("connect");
    let _ = negotiate(&mut s).await;
    let mut buf = [0u8; 16];
    let r = tokio::time::timeout(Duration::from_secs(3), s.read(&mut buf)).await;
    match r {
        Ok(Ok(0)) | Ok(Err(_)) => {}
        other => panic!("expected the server to hang up, got {other:?}"),
    }

    // An authenticated connection is not subject to it.
    let mut c = connect(addr).await;
    tokio::time::sleep(Duration::from_millis(400)).await;
    let (st, fid) = c
        .create("late.txt", RW_DELETE_ACCESS, FILE_OVERWRITE_IF, 0)
        .await;
    assert_eq!(st, STATUS_SUCCESS);
    assert_eq!(c.close(fid).await, STATUS_SUCCESS);
    server.abort();
}

/// Open handles per session are capped; closing one frees a slot.
#[tokio::test]
async fn open_handles_per_session_are_capped() {
    const STATUS_TOO_MANY_OPENED_FILES: u32 = 0xC000_011F;
    let (_td, _events, addr, server) = start_with(|b| b.max_opens_per_session(2)).await;
    let mut c = connect(addr).await;
    let (st, a) = c.create("a", RW_DELETE_ACCESS, FILE_OVERWRITE_IF, 0).await;
    assert_eq!(st, STATUS_SUCCESS);
    let (st, _b) = c.create("b", RW_DELETE_ACCESS, FILE_OVERWRITE_IF, 0).await;
    assert_eq!(st, STATUS_SUCCESS);
    let (st, _) = c.create("c", RW_DELETE_ACCESS, FILE_OVERWRITE_IF, 0).await;
    assert_eq!(st, STATUS_TOO_MANY_OPENED_FILES);
    assert_eq!(c.close(a).await, STATUS_SUCCESS);
    let (st, _) = c.create("c", RW_DELETE_ACCESS, FILE_OVERWRITE_IF, 0).await;
    assert_eq!(st, STATUS_SUCCESS);
    server.abort();
}
