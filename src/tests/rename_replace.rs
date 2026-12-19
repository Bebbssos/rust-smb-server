//! `ShareBackend::rename_replace` default (emulated replace-if-exists).

use super::memfs::MemFsBackend;
use crate::backend::{OpenIntent, OpenOptions, ShareBackend};
use crate::error::SmbError;
use crate::path::SmbPath;

fn p(s: &str) -> SmbPath {
    s.parse().unwrap()
}

async fn contents(b: &MemFsBackend, path: &str) -> Option<Vec<u8>> {
    let h = b.open(&p(path), OpenOptions::default()).await.ok()?;
    let data = h.read(0, 1024).await.unwrap().to_vec();
    h.close().await.unwrap();
    Some(data)
}

#[tokio::test]
async fn replaces_an_existing_file() {
    let b = MemFsBackend::new()
        .with_file("a.txt", b"new")
        .with_file("b.txt", b"old");
    b.rename_replace(&p("a.txt"), &p("b.txt")).await.unwrap();
    assert_eq!(contents(&b, "b.txt").await.as_deref(), Some(&b"new"[..]));
    assert!(contents(&b, "a.txt").await.is_none());
}

#[tokio::test]
async fn plain_rename_when_target_is_free() {
    let b = MemFsBackend::new().with_file("a.txt", b"x");
    b.rename_replace(&p("a.txt"), &p("c.txt")).await.unwrap();
    assert_eq!(contents(&b, "c.txt").await.as_deref(), Some(&b"x"[..]));
}

#[tokio::test]
async fn never_replaces_a_directory() {
    let b = MemFsBackend::new().with_file("a.txt", b"x");
    let dir = OpenOptions {
        directory: true,
        intent: OpenIntent::Create,
        ..OpenOptions::default()
    };
    b.open(&p("d"), dir).await.unwrap().close().await.unwrap();
    let err = b.rename_replace(&p("a.txt"), &p("d")).await.unwrap_err();
    assert!(matches!(err, SmbError::AccessDenied), "{err:?}");
    assert_eq!(contents(&b, "a.txt").await.as_deref(), Some(&b"x"[..]));
}

/// Renaming onto its own name (or a case variant on a case-insensitive
/// backend) is a successful no-op — and must never unlink the "existing
/// target", which is the source itself.
#[tokio::test]
async fn same_name_is_a_noop_that_never_unlinks() {
    let b = MemFsBackend::new().with_file("a.txt", b"keep");
    b.rename_replace(&p("a.txt"), &p("a.txt")).await.unwrap();
    assert_eq!(contents(&b, "a.txt").await.as_deref(), Some(&b"keep"[..]));
    // MemFs is case-insensitive by its capabilities.
    b.rename_replace(&p("a.txt"), &p("A.TXT")).await.unwrap();
    assert_eq!(contents(&b, "a.txt").await.as_deref(), Some(&b"keep"[..]));
}

/// A source that no longer exists (e.g. renamed or deleted through another
/// handle, so SET_INFO's remembered path is stale) fails with the source's
/// NotFound and leaves the target alone.
#[tokio::test]
async fn missing_source_leaves_target_untouched() {
    let b = MemFsBackend::new().with_file("b.txt", b"precious");
    let err = b
        .rename_replace(&p("gone.txt"), &p("b.txt"))
        .await
        .unwrap_err();
    assert!(matches!(err, SmbError::NotFound), "{err:?}");
    assert_eq!(
        contents(&b, "b.txt").await.as_deref(),
        Some(&b"precious"[..])
    );
}

/// A directory never replaces an existing file (MS-FSA: access denied).
#[tokio::test]
async fn directory_source_never_replaces_a_file() {
    let b = MemFsBackend::new().with_file("b.txt", b"precious");
    let dir = OpenOptions {
        directory: true,
        intent: OpenIntent::Create,
        ..OpenOptions::default()
    };
    b.open(&p("d"), dir).await.unwrap().close().await.unwrap();
    let err = b.rename_replace(&p("d"), &p("b.txt")).await.unwrap_err();
    assert!(matches!(err, SmbError::AccessDenied), "{err:?}");
    assert_eq!(
        contents(&b, "b.txt").await.as_deref(),
        Some(&b"precious"[..])
    );
    assert!(b.open(&p("d"), dir).await.is_ok(), "source dir kept");
}
