//! Whose a new file is: its maker's, and with the group of its directory where
//! that is set-group-ID.
#![allow(clippy::unwrap_used, clippy::panic)]
use crate::nosymfollow_tests::Env;
use paludarium_host::{DirectoryEntry, FileHandle, FileStat, HostFs, New};
use paludarium_types::Errno;
use std::sync::{Arc, Mutex};

const OPEN: u64 = 2;
const BIND: u64 = 49;
const MKDIR: u64 = 83;
const SYMLINK: u64 = 88;
const CHMOD: u64 = 90;
const CHOWN: u64 = 92;
const MKNOD: u64 = 133;
const O_TMPFILE: u64 = 0o20_200_000;

/// Files that note the status each is made with, and may then exchange names.
struct Watched {
    files: paludarium_vfs::MemFs,
    seen: Mutex<Vec<(u32, u32, u32)>>,
    replaces: Mutex<bool>,
}
fn at(path: &[u8]) -> Vec<u8> {
    match path {
        b"." => b"/".to_vec(),
        path => [b"/", path].concat(),
    }
}
impl Watched {
    fn look(&self, path: &[u8]) {
        let stat = self.files.metadata(&at(path), false).unwrap();
        self.seen
            .lock()
            .unwrap()
            .push((stat.mode, stat.uid, stat.gid));
        if *self.replaces.lock().unwrap() {
            self.files.rename(&at(path), b"/made").unwrap();
            self.files.rename(b"/roots", &at(path)).unwrap();
        }
    }
}
impl HostFs for Watched {
    fn open_as(&self, path: &[u8], flags: u32, new: New) -> Result<Arc<dyn FileHandle>, Errno> {
        let there = self.files.metadata(&at(path), true).is_ok();
        let file = self.files.open_as(&at(path), flags, new)?;
        if !there {
            self.look(path);
        }
        Ok(file)
    }
    fn metadata(&self, path: &[u8], follow: bool) -> Result<FileStat, Errno> {
        self.files.metadata(&at(path), follow)
    }
    fn statfs(&self, path: &[u8]) -> Result<paludarium_host::FsStats, Errno> {
        self.files.statfs(&at(path))
    }
    fn mkdir_as(&self, path: &[u8], new: New) -> Result<(), Errno> {
        self.files.mkdir_as(&at(path), new)?;
        self.look(path);
        Ok(())
    }
    fn symlink_as(&self, target: &[u8], path: &[u8], new: New) -> Result<(), Errno> {
        self.files.symlink_as(target, &at(path), new)?;
        self.look(path);
        Ok(())
    }
    fn make_fifo(&self, path: &[u8], new: New) -> Result<FileStat, Errno> {
        let stat = self.files.make_fifo(&at(path), new)?;
        self.look(path);
        Ok(stat)
    }
    fn make_socket(&self, path: &[u8], new: New) -> Result<FileStat, Errno> {
        let stat = self.files.make_socket(&at(path), new)?;
        self.look(path);
        Ok(stat)
    }
    fn tmpfile(&self, dir: &[u8], flags: u32, new: New) -> Result<Arc<dyn FileHandle>, Errno> {
        let file = self.files.tmpfile(&at(dir), flags, new)?;
        let stat = file.stat()?;
        self.seen
            .lock()
            .unwrap()
            .push((stat.mode, stat.uid, stat.gid));
        Ok(file)
    }
    fn unlink(&self, path: &[u8], directory: bool) -> Result<(), Errno> {
        self.files.unlink(&at(path), directory)
    }
    fn link(&self, old: &[u8], new: &[u8]) -> Result<(), Errno> {
        self.files.link(&at(old), &at(new))
    }
    fn readlink(&self, path: &[u8]) -> Result<Vec<u8>, Errno> {
        self.files.readlink(&at(path))
    }
    fn rename(&self, old: &[u8], new: &[u8]) -> Result<(), Errno> {
        self.files.rename(&at(old), &at(new))
    }
    fn read_dir(&self, path: &[u8]) -> Result<Vec<DirectoryEntry>, Errno> {
        self.files.read_dir(&at(path))
    }
    fn set_mode(&self, path: &[u8], mode: u32) -> Result<(), Errno> {
        self.files.set_mode(&at(path), mode)
    }
    fn set_owner(
        &self,
        path: &[u8],
        follow: bool,
        uid: Option<u32>,
        gid: Option<u32>,
    ) -> Result<(), Errno> {
        self.files.set_owner(&at(path), follow, uid, gid)
    }
}

/// Each call that makes a file, and the mode it has, but for `O_TMPFILE`.
const CALLS: [(&str, u32); 8] = [
    ("open", 0o104_755),
    ("openat2", 0o100_110),
    ("file", 0o104_711),
    ("fifo", 0o010_640),
    ("socket", 0o140_640),
    ("mkdir", 0o040_750),
    ("symlink", 0o120_777),
    ("bind", 0o140_755),
];
fn made(e: &mut Env, call: &str) -> i64 {
    match call {
        "open" => e.on(OPEN, "/data/d/new", [0o101, 0o4755]),
        "openat2" => {
            let how: [u64; 3] = [0o101, 0o110, 0];
            let how = how.map(u64::to_le_bytes).concat();
            // Its bytes are all of ASCII.
            let how = e.put(2, std::str::from_utf8(&how).unwrap());
            let path = e.put(1, "/data/d/new");
            e.call(437, [-100_i64 as u64, path, how, 24, 0])
        }
        "file" => e.on(MKNOD, "/data/d/new", [0o104_711, 0]),
        "fifo" => e.on(MKNOD, "/data/d/new", [0o010_640, 0]),
        "socket" => e.on(MKNOD, "/data/d/new", [0o140_640, 0]),
        "mkdir" => e.on(MKDIR, "/data/d/new", [0o750, 0]),
        "symlink" => {
            let (to, name) = (e.put(1, "to"), e.put(2, "/data/d/new"));
            e.call(SYMLINK, [to, name, 0, 0, 0])
        }
        "bind" => {
            let socket = e.call(41, [1, 1, 0, 0, 0]);
            let path = "/data/d/new";
            let at = e.put(1, &format!("\u{1}\0{path}"));
            e.call(BIND, [socket as u64, at, path.len() as u64 + 3, 0, 0])
        }
        _ => e.on(OPEN, "/data/d", [O_TMPFILE | 2, 0o4640]),
    }
}
fn watched(directory: u64) -> (Env, Arc<Watched>) {
    let mut e = Env::new();
    let files = Arc::new(Watched {
        files: paludarium_vfs::MemFs::new(),
        seen: Mutex::default(),
        replaces: Mutex::new(false),
    });
    let mut mounted = paludarium_vfs::MountedFs::new(paludarium_vfs::MemFs::new());
    mounted
        .mount(b"/data".to_vec(), Arc::clone(&files) as _)
        .unwrap();
    e.k.files.set_file_system(Arc::new(mounted));
    assert_eq!(e.on(MKDIR, "/data/d", [0o755, 0]), 0);
    assert_eq!(e.on(CHOWN, "/data/d", [7, 70]), 0);
    assert_eq!(e.on(CHMOD, "/data/d", [directory, 0]), 0);
    assert!(e.on(OPEN, "/data/roots", [0o101, 0o600]) >= 0);
    e.t.state.credentials = (e.t.state.credentials.setresgid(1000, 1000, 1000))
        .unwrap()
        .setresuid(1000, 1000, 1000)
        .unwrap();
    files.seen.lock().unwrap().clear();
    (e, files)
}

#[test]
fn a_file_is_made_with_its_owner() {
    let unnamed = ("unnamed", 0o104_640);
    for (directory, group) in [(0o777, 1000), (0o2777, 70)] {
        for (call, mode) in CALLS.into_iter().chain([unnamed]) {
            let (mut e, files) = watched(directory);
            assert!(made(&mut e, call) >= 0, "{call}");
            let inherited = group == 70 && call == "mkdir";
            let mode = mode | if inherited { 0o2000 } else { 0 };
            let seen = files.seen.lock().unwrap().clone();
            assert_eq!(seen, [(mode, 1000, group)], "{call} in {directory:o}");
        }
    }
}

#[test]
fn an_owner_belongs_to_the_file_not_the_name() {
    for (call, _) in CALLS {
        let (mut e, files) = watched(0o777);
        *files.replaces.lock().unwrap() = true;
        assert!(made(&mut e, call) >= 0, "{call}");
        let whose = |path: &[u8]| {
            let stat = files.files.metadata(path, false).unwrap();
            (stat.uid, stat.gid)
        };
        assert_eq!(whose(b"/d/new"), (0, 0), "{call}");
        assert_eq!(whose(b"/made"), (1000, 1000), "{call}");
    }
}
