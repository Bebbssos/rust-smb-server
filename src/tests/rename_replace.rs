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
/// backend) must not unlink the "existing target" — it is the source.
#[tokio::test]
async fn never_unlinks_the_source_itself() {
    let b = MemFsBackend::new().with_file("a.txt", b"keep");
    let err = b
        .rename_replace(&p("a.txt"), &p("a.txt"))
        .await
        .unwrap_err();
    assert!(matches!(err, SmbError::Exists), "{err:?}");
    assert_eq!(contents(&b, "a.txt").await.as_deref(), Some(&b"keep"[..]));
}
