//! Integration tests for handle lifecycle semantics over a real TCP loopback:
//! CLOSE surfacing backend errors, delete-on-close of non-empty directories,
//! rename with `ReplaceIfExists`, zero-length WRITE, handles closed on
//! connection teardown, and pre-authentication limits.
//!
//! The share is a `LocalFsBackend` wrapped in a probe that records every
//! handle close and drop and can be told to fail one (any file whose name
//! ends with `.failclose`), mimicking a backend that commits (uploads) on
//! close. Its handles keep the default `close_on_disconnect` unless the test
//! asks for ones that override it; its `open` of a `*.slow` file parks until
//! the test releases it.

mod common;

use std::sync::{Arc, Mutex};
use std::time::Duration;

use async_trait::async_trait;
use bytes::Bytes;
use common::{
    NTLMSSP_SIGNATURE, STATUS_MORE_PROCESSING_REQUIRED, STATUS_SUCCESS, anonymous_session_setup,
    build_header, build_spnego_init, encode_frame, negotiate, parse_response_header, read_frame,
    tree_connect, utf16le, write_frame,
};
use smb_server::wire::header::Command;
use smb_server::wire::messages::{
    CloseRequest, CreateRequest, CreateResponse, FileId, SessionSetupRequest, SetInfoRequest,
    WriteRequest, WriteResponse,
};
use smb_server::{
    BackendCapabilities, ConfigHandle, DirEntry, FileInfo, FileTimes, Handle, LocalFsBackend,
    OpenOptions, Share, ShareBackend, ShutdownHandle, SmbError, SmbPath, SmbResult, SmbServer,
};
use tempfile::{TempDir, tempdir};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio::sync::Notify;

const STATUS_UNEXPECTED_IO_ERROR: u32 = 0xC000_009C;
const STATUS_FILE_CLOSED: u32 = 0xC000_0128;
const STATUS_DIRECTORY_NOT_EMPTY: u32 = 0xC000_0101;
const STATUS_OBJECT_NAME_COLLISION: u32 = 0xC000_0035;
const STATUS_ACCESS_DENIED: u32 = 0xC000_0022;
// What the server maps `SmbError::NotFound` to.
const STATUS_OBJECT_NAME_NOT_FOUND: u32 = smb_server::ntstatus::STATUS_OBJECT_NAME_NOT_FOUND;
const STATUS_NETWORK_NAME_DELETED: u32 = 0xC000_00C9;
const STATUS_INSUFFICIENT_RESOURCES: u32 = 0xC000_009A;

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

fn record(events: &Events, event: String) {
    events.lock().unwrap().push(event);
}

/// Parks `open` of a `*.slow` file: signals `entered`, waits for `release`.
#[derive(Clone, Default)]
struct Gate {
    entered: Arc<Notify>,
    release: Arc<Notify>,
}

struct ProbeBackend {
    inner: LocalFsBackend,
    events: Events,
    /// Hand out handles that override `close_on_disconnect`.
    override_disconnect: bool,
    gate: Gate,
}

/// Keeps the default `close_on_disconnect`.
struct ProbeHandle {
    inner: Option<Box<dyn Handle>>,
    path: String,
    events: Events,
}

/// Overrides `close_on_disconnect` (recording it, then dropping).
struct OverridingHandle(ProbeHandle);

#[async_trait]
impl ShareBackend for ProbeBackend {
    async fn open(&self, path: &SmbPath, opts: OpenOptions) -> SmbResult<Box<dyn Handle>> {
        let name = path.display_backslash();
        if name.ends_with(".slow") {
            self.gate.entered.notify_one();
            self.gate.release.notified().await;
        }
        let inner = self.inner.open(path, opts).await?;
        record(&self.events, format!("open:{name}"));
        let handle = ProbeHandle {
            inner: Some(inner),
            path: name,
            events: self.events.clone(),
        };
        Ok(if self.override_disconnect {
            Box::new(OverridingHandle(handle))
        } else {
            Box::new(handle)
        })
    }
    async fn unlink(&self, path: &SmbPath) -> SmbResult<()> {
        self.inner.unlink(path).await
    }
    async fn rename(&self, from: &SmbPath, to: &SmbPath) -> SmbResult<()> {
        self.inner.rename(from, to).await
    }
    // `rename_replace` deliberately not forwarded: the trait's emulated
    // default is what is exercised over the wire here.
    fn capabilities(&self) -> BackendCapabilities {
        self.inner.capabilities()
    }
}

impl ProbeHandle {
    fn h(&self) -> &dyn Handle {
        self.inner.as_deref().expect("live handle")
    }
}

impl Drop for ProbeHandle {
    fn drop(&mut self) {
        record(&self.events, format!("drop:{}", self.path));
    }
}

#[async_trait]
impl Handle for ProbeHandle {
    async fn read(&self, offset: u64, len: u32) -> SmbResult<Bytes> {
        self.h().read(offset, len).await
    }
    async fn write(&self, offset: u64, data: &[u8]) -> SmbResult<u32> {
        self.h().write(offset, data).await
    }
    async fn flush(&self) -> SmbResult<()> {
        self.h().flush().await
    }
    async fn stat(&self) -> SmbResult<FileInfo> {
        self.h().stat().await
    }
    async fn set_times(&self, times: FileTimes) -> SmbResult<()> {
        self.h().set_times(times).await
    }
    async fn truncate(&self, len: u64) -> SmbResult<()> {
        self.h().truncate(len).await
    }
    async fn list_dir(&self, pattern: Option<&str>) -> SmbResult<Vec<DirEntry>> {
        self.h().list_dir(pattern).await
    }
    async fn close(mut self: Box<Self>) -> SmbResult<()> {
        record(&self.events, format!("close:{}", self.path));
        self.inner.take().expect("live handle").close().await?;
        if self.path.ends_with(".failclose") {
            return Err(SmbError::Io(std::io::Error::other("commit failed")));
        }
        Ok(())
    }
}

#[async_trait]
impl Handle for OverridingHandle {
    async fn read(&self, offset: u64, len: u32) -> SmbResult<Bytes> {
        self.0.read(offset, len).await
    }
    async fn write(&self, offset: u64, data: &[u8]) -> SmbResult<u32> {
        self.0.write(offset, data).await
    }
    async fn flush(&self) -> SmbResult<()> {
        self.0.flush().await
    }
    async fn stat(&self) -> SmbResult<FileInfo> {
        self.0.stat().await
    }
    async fn set_times(&self, times: FileTimes) -> SmbResult<()> {
        self.0.set_times(times).await
    }
    async fn truncate(&self, len: u64) -> SmbResult<()> {
        self.0.truncate(len).await
    }
    async fn list_dir(&self, pattern: Option<&str>) -> SmbResult<Vec<DirEntry>> {
        self.0.list_dir(pattern).await
    }
    async fn close(self: Box<Self>) -> SmbResult<()> {
        Box::new(self.0).close().await
    }
    async fn close_on_disconnect(self: Box<Self>) -> SmbResult<()> {
        record(&self.0.events, format!("disconnect:{}", self.0.path));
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
    let f = start_full(false, configure).await;
    (f.td, f.events, f.addr, f.server)
}

struct Full {
    td: TempDir,
    events: Events,
    addr: std::net::SocketAddr,
    server: tokio::task::JoinHandle<()>,
    config: ConfigHandle,
    shutdown: ShutdownHandle,
    gate: Gate,
}

async fn start_full(
    override_disconnect: bool,
    configure: impl FnOnce(smb_server::SmbServerBuilder) -> smb_server::SmbServerBuilder,
) -> Full {
    let td = tempdir().expect("tempdir");
    let events: Events = Arc::new(Mutex::new(Vec::new()));
    let gate = Gate::default();
    let backend = ProbeBackend {
        inner: LocalFsBackend::new(td.path()).expect("root"),
        events: events.clone(),
        override_disconnect,
        gate: gate.clone(),
    };
    let builder = SmbServer::builder()
        .listen("127.0.0.1:0".parse().unwrap())
        .share(Share::new("share", backend).public())
        .netbios_name("TESTSERVER");
    let server = configure(builder).build().expect("build");
    server.bind().await.expect("bind");
    let addr = server.local_addr().await.expect("addr");
    let config = server.config_handle();
    let shutdown = server.shutdown_handle();
    let server = tokio::spawn(async move {
        let _ = server.serve().await;
    });
    tokio::task::yield_now().await;
    Full {
        td,
        events,
        addr,
        server,
        config,
        shutdown,
        gate,
    }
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
        self.send(cmd, body).await;
        self.recv().await
    }

    async fn send(&mut self, cmd: Command, body: &[u8]) {
        let hdr = build_header(cmd, self.mid, self.sid, self.tid);
        self.mid += 1;
        write_frame(&mut self.s, &hdr, body).await;
    }

    async fn recv(&mut self) -> (u32, Vec<u8>) {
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
        let body = create_body(name, access, disposition, options);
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

fn create_body(name: &str, access: u32, disposition: u32, options: u32) -> Vec<u8> {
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
    body
}

fn count_events(events: &Events, want: &str) -> usize {
    events.lock().unwrap().iter().filter(|e| *e == want).count()
}

/// The server hung up: EOF or a reset within a few seconds.
async fn assert_hung_up(s: &mut TcpStream) {
    let mut buf = [0u8; 16];
    let r = tokio::time::timeout(Duration::from_secs(5), s.read(&mut buf)).await;
    match r {
        Ok(Ok(0)) | Ok(Err(_)) => {}
        other => panic!("expected the server to hang up, got {other:?}"),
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

/// With the default `close_on_disconnect`, a handle still open when the TCP
/// connection drops is dropped — not `close`d, which would commit a
/// possibly truncated write — and dropped exactly once.
#[tokio::test]
async fn default_disconnect_drops_handle_without_committing() {
    let (_td, events, addr, server) = start().await;
    let mut c = connect(addr).await;
    let (st, fid) = c
        .create("partial.bin", RW_DELETE_ACCESS, FILE_OVERWRITE_IF, 0)
        .await;
    assert_eq!(st, STATUS_SUCCESS);
    assert_eq!(c.write(fid, 0, b"half").await.0, STATUS_SUCCESS);
    drop(c);
    assert!(
        wait_for_event(&events, "drop:partial.bin").await,
        "handle not released on disconnect: {:?}",
        events.lock().unwrap()
    );
    tokio::time::sleep(Duration::from_millis(100)).await;
    assert_eq!(count_events(&events, "close:partial.bin"), 0, "{events:?}");
    assert_eq!(count_events(&events, "drop:partial.bin"), 1, "{events:?}");
    server.abort();
}

/// A backend that overrides `close_on_disconnect` gets it called on a TCP
/// drop (and not `close`).
#[tokio::test]
async fn overriding_backend_gets_close_on_disconnect() {
    let f = start_full(true, |b| b).await;
    let mut c = connect(f.addr).await;
    let (st, fid) = c
        .create("partial.bin", RW_DELETE_ACCESS, FILE_OVERWRITE_IF, 0)
        .await;
    assert_eq!(st, STATUS_SUCCESS);
    assert_eq!(c.write(fid, 0, b"half").await.0, STATUS_SUCCESS);
    drop(c);
    assert!(
        wait_for_event(&f.events, "disconnect:partial.bin").await,
        "override not called: {:?}",
        f.events.lock().unwrap()
    );
    assert!(wait_for_event(&f.events, "drop:partial.bin").await);
    assert_eq!(count_events(&f.events, "close:partial.bin"), 0);
    f.server.abort();
}

/// Delete-on-close pending at an abrupt disconnect is still honoured, without
/// committing the content first.
#[tokio::test]
async fn disconnect_honours_delete_on_close_without_commit() {
    let (td, events, addr, server) = start().await;
    let mut c = connect(addr).await;
    let (st, fid) = c
        .create(
            "temp.bin",
            RW_DELETE_ACCESS,
            FILE_OVERWRITE_IF,
            FILE_DELETE_ON_CLOSE,
        )
        .await;
    assert_eq!(st, STATUS_SUCCESS);
    assert_eq!(c.write(fid, 0, b"scratch").await.0, STATUS_SUCCESS);
    drop(c);
    assert!(wait_for_event(&events, "drop:temp.bin").await);
    for _ in 0..100 {
        if !td.path().join("temp.bin").exists() {
            break;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    assert!(!td.path().join("temp.bin").exists());
    assert_eq!(count_events(&events, "close:temp.bin"), 0, "{events:?}");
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
/// handshake timeout. The timeout is generous enough for a full login to fit
/// inside it on a loaded machine.
#[tokio::test]
async fn unauthenticated_connection_times_out() {
    let timeout = Duration::from_secs(2);
    let (_td, _events, addr, server) = start_with(|b| b.handshake_timeout(timeout)).await;
    let mut s = TcpStream::connect(addr).await.expect("connect");
    let _ = negotiate(&mut s).await;
    let mut buf = [0u8; 16];
    let r = tokio::time::timeout(timeout * 5, s.read(&mut buf)).await;
    match r {
        Ok(Ok(0)) | Ok(Err(_)) => {}
        other => panic!("expected the server to hang up, got {other:?}"),
    }

    // An authenticated connection is not subject to it.
    let mut c = connect(addr).await;
    tokio::time::sleep(timeout + Duration::from_millis(500)).await;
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

/// SET_INFO rename with ReplaceIfExists uses the path the open was made
/// with; if that went stale (the file was deleted or renamed elsewhere), the
/// client gets the source's NOT_FOUND and the target survives. Exercises the
/// trait's emulated default (the probe does not forward `rename_replace`).
#[tokio::test]
async fn replace_rename_with_stale_source_keeps_target() {
    let (td, _events, addr, server) = start().await;
    std::fs::write(td.path().join("a.txt"), b"AAA").unwrap();
    std::fs::write(td.path().join("b.txt"), b"precious").unwrap();
    let mut c = connect(addr).await;
    let (st, fid) = c.create("a.txt", RW_DELETE_ACCESS, FILE_OPEN, 0).await;
    assert_eq!(st, STATUS_SUCCESS);
    std::fs::rename(td.path().join("a.txt"), td.path().join("moved.txt")).unwrap();
    assert_eq!(
        c.rename(fid, "b.txt", true).await,
        STATUS_OBJECT_NAME_NOT_FOUND
    );
    assert_eq!(std::fs::read(td.path().join("b.txt")).unwrap(), b"precious");
    // Renaming onto its own name is a no-op success.
    let (st, fid2) = c.create("b.txt", RW_DELETE_ACCESS, FILE_OPEN, 0).await;
    assert_eq!(st, STATUS_SUCCESS);
    assert_eq!(c.rename(fid2, "b.txt", true).await, STATUS_SUCCESS);
    assert_eq!(std::fs::read(td.path().join("b.txt")).unwrap(), b"precious");
    server.abort();
}

/// `shutdown()` wakes connections parked waiting for a frame: each runs its
/// teardown (releasing open handles) and `serve()` returns only after that.
#[tokio::test]
async fn shutdown_tears_down_idle_connections() {
    let f = start_full(false, |b| b).await;
    let mut c = connect(f.addr).await;
    let (st, fid) = c
        .create("idle.bin", RW_DELETE_ACCESS, FILE_OVERWRITE_IF, 0)
        .await;
    assert_eq!(st, STATUS_SUCCESS);
    assert_eq!(c.write(fid, 0, b"x").await.0, STATUS_SUCCESS);
    // The connection is idle: the server sits in its frame read.
    f.shutdown.shutdown();
    tokio::time::timeout(Duration::from_secs(5), f.server)
        .await
        .expect("serve() did not return after shutdown")
        .unwrap();
    // serve() returned, so teardown already ran.
    assert_eq!(
        count_events(&f.events, "drop:idle.bin"),
        1,
        "{:?}",
        f.events
    );
    assert_eq!(count_events(&f.events, "close:idle.bin"), 0);
    assert_hung_up(&mut c.s).await;
}

/// A CREATE whose backend `open` is still running when the share is removed
/// must not land in the drained tree: the fresh handle is released through
/// the teardown path and the client gets the revoked-tree status.
#[tokio::test]
async fn create_racing_share_removal_releases_the_handle() {
    let f = start_full(false, |b| b).await;
    let mut c = connect(f.addr).await;
    c.send(
        Command::Create,
        &create_body("x.slow", RW_DELETE_ACCESS, FILE_OVERWRITE_IF, 0),
    )
    .await;
    tokio::time::timeout(Duration::from_secs(5), f.gate.entered.notified())
        .await
        .expect("open not reached");
    f.config.remove_share("share").await.unwrap();
    f.gate.release.notify_one();
    let (st, _) = c.recv().await;
    assert_eq!(st, STATUS_NETWORK_NAME_DELETED);
    assert!(
        wait_for_event(&f.events, "drop:x.slow").await,
        "{:?}",
        f.events
    );
    assert_eq!(count_events(&f.events, "close:x.slow"), 0);
    drop(f.td);
    f.server.abort();
}

/// TREE_DISCONNECT and LOGOFF close the remaining opens with `close`; a
/// failing one (a failed commit) is reported in the response, and the tree /
/// session is released anyway.
#[tokio::test]
async fn tree_disconnect_and_logoff_report_close_failure() {
    let (_td, events, addr, server) = start().await;
    let disconnect_body = [4u8, 0, 0, 0];

    let mut c = connect(addr).await;
    let (st, fid) = c
        .create("t.failclose", RW_DELETE_ACCESS, FILE_OVERWRITE_IF, 0)
        .await;
    assert_eq!(st, STATUS_SUCCESS);
    assert_eq!(c.write(fid, 0, b"abc").await.0, STATUS_SUCCESS);
    let (st, _) = c.call(Command::TreeDisconnect, &disconnect_body).await;
    assert_eq!(st, STATUS_UNEXPECTED_IO_ERROR);
    assert_eq!(count_events(&events, "close:t.failclose"), 1);
    let (st, _) = c.call(Command::TreeDisconnect, &disconnect_body).await;
    assert_eq!(st, STATUS_NETWORK_NAME_DELETED, "tree released");

    let mut c = connect(addr).await;
    let (st, fid) = c
        .create("l.failclose", RW_DELETE_ACCESS, FILE_OVERWRITE_IF, 0)
        .await;
    assert_eq!(st, STATUS_SUCCESS);
    assert_eq!(c.write(fid, 0, b"abc").await.0, STATUS_SUCCESS);
    let (st, _) = c.call(Command::Logoff, &disconnect_body).await;
    assert_eq!(st, STATUS_UNEXPECTED_IO_ERROR);
    assert_eq!(count_events(&events, "close:l.failclose"), 1);

    // Success stays success.
    let mut c = connect(addr).await;
    let (st, _) = c
        .create("ok.txt", RW_DELETE_ACCESS, FILE_OVERWRITE_IF, 0)
        .await;
    assert_eq!(st, STATUS_SUCCESS);
    let (st, _) = c.call(Command::Logoff, &disconnect_body).await;
    assert_eq!(st, STATUS_SUCCESS);
    server.abort();
}

/// MS-SMB2 3.3.5.4: a NEGOTIATE on a connection whose negotiate already
/// completed is answered by disconnecting.
#[tokio::test]
async fn second_negotiate_disconnects() {
    let (_td, _events, addr, server) = start().await;
    let mut c = connect(addr).await;
    let neg = smb_server::wire::messages::NegotiateRequest {
        structure_size: 36,
        dialect_count: 1,
        security_mode: 0x0001,
        reserved: 0,
        capabilities: 0,
        client_guid: [0xEE; 16],
        negotiate_context_offset_or_client_start_time: 0,
        dialects: vec![0x0202],
    };
    let mut body = Vec::new();
    neg.write_to(&mut body).unwrap();
    c.send(Command::Negotiate, &body).await;
    assert_hung_up(&mut c.s).await;
    server.abort();
}

/// The SMB1 multi-protocol bootstrap followed by one SMB2 NEGOTIATE is
/// still accepted; a further NEGOTIATE (SMB1 or SMB2) disconnects.
#[tokio::test]
async fn smb1_bootstrap_then_one_smb2_negotiate() {
    let (_td, _events, addr, server) = start().await;

    let smb1_negotiate = || {
        let dialects = b"\x02NT LM 0.12\0\x02SMB 2.002\0\x02SMB 2.???\0";
        let mut f = vec![0xFF, b'S', b'M', b'B', 0x72];
        f.resize(32, 0);
        f.push(0); // WordCount
        f.extend_from_slice(&(dialects.len() as u16).to_le_bytes());
        f.extend_from_slice(dialects);
        let mut out = Vec::new();
        encode_frame(&f, &mut out);
        out
    };

    let mut s = TcpStream::connect(addr).await.expect("connect");
    s.write_all(&smb1_negotiate()).await.unwrap();
    let resp = read_frame(&mut s).await;
    let (rh, _) = parse_response_header(&resp);
    assert_eq!(rh.channel_sequence_status, STATUS_SUCCESS);
    let _ = negotiate(&mut s).await;
    let sid = anonymous_session_setup(&mut s).await;
    assert_ne!(sid, 0);
    s.write_all(&smb1_negotiate()).await.unwrap();
    assert_hung_up(&mut s).await;
    server.abort();
}

/// First SESSION_SETUP leg only (anonymous NTLM NEGOTIATE in SPNEGO).
async fn session_setup_first_leg(s: &mut TcpStream, mid: u64) -> u32 {
    let mut ntlm_negotiate = Vec::new();
    ntlm_negotiate.extend_from_slice(NTLMSSP_SIGNATURE);
    ntlm_negotiate.extend_from_slice(&1u32.to_le_bytes());
    ntlm_negotiate.extend_from_slice(&0x6209_8215u32.to_le_bytes());
    ntlm_negotiate.extend_from_slice(&[0u8; 24]);
    let blob = build_spnego_init(&ntlm_negotiate);
    let req = SessionSetupRequest {
        structure_size: 25,
        flags: 0,
        security_mode: 0x01,
        capabilities: 0,
        channel: 0,
        security_buffer_offset: 88,
        security_buffer_length: blob.len() as u16,
        previous_session_id: 0,
        security_buffer: blob,
    };
    let mut body = Vec::new();
    req.write_to(&mut body).unwrap();
    write_frame(s, &build_header(Command::SessionSetup, mid, 0, 0), &body).await;
    let resp = read_frame(s).await;
    parse_response_header(&resp).0.channel_sequence_status
}

/// `max_sessions_per_connection` counts authentications still in progress,
/// not only established sessions.
#[tokio::test]
async fn session_cap_counts_pending_authentications() {
    let (_td, _events, addr, server) = start_with(|b| b.max_sessions_per_connection(1)).await;
    let mut s = TcpStream::connect(addr).await.expect("connect");
    let _ = negotiate(&mut s).await;
    assert_eq!(
        session_setup_first_leg(&mut s, 1).await,
        STATUS_MORE_PROCESSING_REQUIRED
    );
    assert_eq!(
        session_setup_first_leg(&mut s, 2).await,
        STATUS_INSUFFICIENT_RESOURCES
    );
    server.abort();
}
