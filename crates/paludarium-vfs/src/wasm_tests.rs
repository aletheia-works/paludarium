use crate::*;
#[test]
fn mtime_preserves_unsigned_clock_maximum() {
    let fs = MemFs::with_clock(Arc::new(|| Ok(u64::MAX)));
    let file = fs.open(b"/maximum", 0o100 | 2, 0o644).unwrap();
    assert_eq!(file.stat().unwrap().mtime_ns, i128::from(u64::MAX));
    file.write(b"maximum").unwrap();
    assert_eq!(
        fs.metadata(b"/maximum", false).unwrap().mtime_ns,
        i128::from(u64::MAX)
    );
}
use std::sync::atomic::{AtomicU64, Ordering};
fn fixture() -> (MemFs, Arc<AtomicU64>) {
    let time = Arc::new(AtomicU64::new(1_000_000_001));
    let clock = time.clone();
    (
        MemFs::with_clock(Arc::new(move || Ok(clock.load(Ordering::SeqCst)))),
        time,
    )
}
#[test]
fn mtime_initial_epoch_and_created_clock() {
    let (mut fs, _) = fixture();
    fs.add_file(GuestFile::new(b"/input".to_vec(), vec![1]))
        .unwrap();
    assert_eq!(fs.metadata(b"/input", false).unwrap().mtime_ns, 0);
    assert_eq!(
        fs.open(b"/new", 66, 0o644)
            .unwrap()
            .stat()
            .unwrap()
            .mtime_ns,
        1_000_000_001
    );
}
#[test]
fn mtime_write_truncate_and_hardlink_share_time() {
    let (fs, time) = fixture();
    let file = fs.open(b"/a", 66, 0o644).unwrap();
    fs.link(b"/a", b"/b").unwrap();
    time.store(2_999_999_999, Ordering::SeqCst);
    file.write(b"bytes").unwrap();
    assert_eq!(fs.metadata(b"/b", false).unwrap().mtime_ns, 2_999_999_999);
    time.store(3_000_000_000, Ordering::SeqCst);
    file.truncate(1).unwrap();
    assert_eq!(file.stat().unwrap().mtime_ns, 3_000_000_000);
}
#[test]
fn mtime_realtime_can_move_backwards() {
    let (fs, time) = fixture();
    let file = fs.open(b"/a", 66, 0o644).unwrap();
    time.store(42, Ordering::SeqCst);
    file.write(b"x").unwrap();
    assert_eq!(file.stat().unwrap().mtime_ns, 42);
    time.store(99, Ordering::SeqCst);
    file.write(b"").unwrap();
    assert_eq!(file.stat().unwrap().mtime_ns, 42);
}
#[test]
fn mtime_clock_failure_does_not_create_file() {
    let fs = MemFs::with_clock(Arc::new(|| Err(Errno::EIO)));
    assert!(matches!(fs.open(b"/a", 66, 0o644), Err(Errno::EIO)));
    assert_eq!(fs.metadata(b"/a", false), Err(Errno::ENOENT));
}
#[test]
fn mtime_open_truncate_updates_clock() {
    let (fs, time) = fixture();
    fs.open(b"/a", 66, 0o644).unwrap().write(b"abc").unwrap();
    time.store(700, Ordering::SeqCst);
    let file = fs.open(b"/a", 514, 0o644).unwrap();
    assert_eq!(file.stat().unwrap().mtime_ns, 700);
    assert_eq!(file.stat().unwrap().size, 0);
}
#[test]
fn mtime_default_preserves_epoch() {
    let fs = MemFs::new();
    let file = fs.open(b"/a", 66, 0o644).unwrap();
    file.write(b"bytes").unwrap();
    file.truncate(1).unwrap();
    assert_eq!(file.stat().unwrap().mtime_ns, 0);
}
#[test]
fn mtime_failed_write_keeps_bytes_and_time() {
    let time = Arc::new(AtomicU64::new(9));
    let clock = time.clone();
    let fs = MemFs::with_clock(Arc::new(move || {
        let value = clock.load(Ordering::SeqCst);
        if value == u64::MAX {
            Err(Errno::EIO)
        } else {
            Ok(value)
        }
    }));
    let file = fs.open(b"/a", 66, 0o644).unwrap();
    file.write(b"old").unwrap();
    time.store(u64::MAX, Ordering::SeqCst);
    assert_eq!(file.write(b"new"), Err(Errno::EIO));
    assert_eq!(file.stat().unwrap().mtime_ns, 9);
    assert_eq!(&*fs.read_file(b"/a").unwrap(), b"old");
}
#[test]
fn mtime_of_a_directory_changes_with_its_names() {
    let (mut fs, time) = fixture();
    // What is there from the start modifies no directory.
    fs.add_file(GuestFile::new(b"/made/on/the/way".to_vec(), vec![1]))
        .unwrap();
    fs.add_entries(&[GuestEntry {
        path: b"/first".to_vec(),
        kind: EntryKind::Directory,
        mode: 0o755,
        mtime_ns: 5,
    }])
    .unwrap();
    let of = |fs: &MemFs, path: &[u8]| fs.metadata(path, false).unwrap().mtime_ns;
    assert_eq!((of(&fs, b"/"), of(&fs, b"/first")), (0, 5));
    fs.mkdir(b"/a", 0o755).unwrap();
    fs.mkdir(b"/b", 0o755).unwrap();
    assert_eq!(of(&fs, b"/"), 1_000_000_001);
    let mut now = 0;
    // Whether each call changed the time of `/a` and of `/b`.
    let mut changed = |call: &dyn Fn(&MemFs) -> Result<(), Errno>| {
        now += 1;
        time.store(now, Ordering::SeqCst);
        call(&fs).unwrap();
        (
            of(&fs, b"/a") == i128::from(now),
            of(&fs, b"/b") == i128::from(now),
        )
    };
    let first = (true, false);
    let second = (false, true);
    let both = (true, true);
    let neither = (false, false);
    assert_eq!(changed(&|fs| fs.open(b"/a/x", 66, 0o644).map(drop)), first);
    assert_eq!(
        changed(&|fs| fs.open(b"/a/x", 66 | 512, 0o644).map(drop)),
        neither
    );
    assert_eq!(changed(&|fs| fs.link(b"/a/x", b"/b/x")), second);
    assert_eq!(
        changed(&|fs| fs.link_file(&*fs.open(b"/a/x", 0, 0)?, b"/b/y")),
        second
    );
    assert_eq!(changed(&|fs| fs.rename(b"/a/x", b"/b/x")), neither);
    assert_eq!(changed(&|fs| fs.symlink(b"x", b"/a/l")), first);
    assert_eq!(changed(&|fs| fs.rename_with(b"/a/l", b"/b/y", 2)), both);
    assert_eq!(changed(&|fs| fs.rename(b"/a/x", b"/a/z")), first);
    assert_eq!(changed(&|fs| fs.rename(b"/a/z", b"/b/z")), both);
    assert_eq!(changed(&|fs| fs.unlink(b"/b/z", false)), second);
    assert_eq!(changed(&|fs| fs.mkdir(b"/a/d", 0o755)), first);
    assert_eq!(changed(&|fs| fs.unlink(b"/a/d", true)), first);
}
#[test]
fn mtime_changes_with_an_allocation() {
    let (fs, time) = fixture();
    let file = fs.open(b"/a", 66, 0o644).unwrap();
    for now in [7, 8] {
        time.store(now, Ordering::SeqCst);
        file.allocate(0, 1).unwrap();
        assert_eq!(file.stat().unwrap().mtime_ns, i128::from(now));
    }
}
