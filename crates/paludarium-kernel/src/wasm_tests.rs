use crate::files::Files;
use paludarium_types::Errno;
use paludarium_vfs::{HostFs, MemFs};
use std::sync::Arc;
fn fixture() -> Files {
    let fs = MemFs::new();
    fs.mkdir(b"/app", 0o755).unwrap();
    fs.open(b"/file", 66, 0o644).unwrap();
    let mut files = Files::default();
    files.set_file_system(Arc::new(fs));
    files
}
#[test]
fn cwd_existing_directory() {
    assert!(fixture().set_current_directory(b"/app").is_ok());
}
#[test]
fn cwd_root() {
    assert!(fixture().set_current_directory(b"/").is_ok());
}
#[test]
fn cwd_missing() {
    assert_eq!(
        fixture().set_current_directory(b"/missing"),
        Err(Errno::ENOENT)
    );
}
#[test]
fn cwd_file() {
    assert_eq!(
        fixture().set_current_directory(b"/file"),
        Err(Errno::ENOTDIR)
    );
}
#[test]
fn cwd_nul() {
    assert!(fixture().set_current_directory(b"/app\0").is_err());
}
#[test]
fn cwd_dot_components() {
    assert!(fixture().set_current_directory(b"/app/../app/.").is_ok());
}
#[test]
fn cwd_symlink_directory() {
    let mut files = fixture();
    files.fs().whole().symlink(b"/app", b"/link").unwrap();
    assert!(files.set_current_directory(b"/link").is_ok());
}
