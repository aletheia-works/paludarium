//! The key calls ([`crate::keys`]) through the kernel's dispatch.
use super::*;
use paludarium_host::testing::RecordingHost;
use paludarium_host::{ClockId, Host};
use paludarium_mmu::{MappingKind, Prot};
use paludarium_types::{Errno, GuestAddr};

const DATA: u64 = 0x10_0000;
const ADD_KEY: u64 = 248;
const REQUEST_KEY: u64 = 249;
const KEYCTL: u64 = 250;
/// Where the cases put strings and read results.
const STRINGS: u64 = DATA;
const BUF: u64 = DATA + 0x4000;

const THREAD: u64 = -1i64 as u64;
const PROCESS: u64 = -2i64 as u64;
const SESSION: u64 = -3i64 as u64;
const USER: u64 = -4i64 as u64;
const USER_SESSION: u64 = -5i64 as u64;

const ENOKEY: Errno = Errno(126);
const EKEYEXPIRED: Errno = Errno(127);
const EKEYREVOKED: Errno = Errno(128);
const EDQUOT: Errno = Errno(122);
const EDEADLK: Errno = Errno(35);

struct Fixture {
    host: Arc<RecordingHost>,
    kernel: Kernel,
    thread: Thread,
    mem: AddressSpace,
    /// The next free byte at `STRINGS`.
    next: u64,
}

fn fixture() -> Fixture {
    let host = Arc::new(RecordingHost::new());
    let kernel = Kernel::new(host.clone());
    let mut mem = AddressSpace::new();
    mem.map(
        Some(GuestAddr(DATA)),
        0x10000,
        Prot::READ_WRITE,
        MappingKind::Anonymous,
    )
    .unwrap();
    mem.set_initial_break(GuestAddr(0x20_0000));
    let thread = Thread {
        tid: 1,
        state: ThreadState {
            pid: 1,
            ..ThreadState::default()
        },
        cpu: CpuState::default(),
    };
    Fixture {
        host,
        kernel,
        thread,
        mem,
        next: STRINGS,
    }
}

fn errno(e: Errno) -> u64 {
    e.to_syscall_return()
}

impl Fixture {
    fn ret(&mut self, number: u64, args: &[u64]) -> u64 {
        self.thread.cpu.gpr[reg::RAX] = number;
        let regs = [reg::RDI, reg::RSI, reg::RDX, reg::R10, reg::R8, reg::R9];
        for (r, v) in regs.iter().zip(args) {
            self.thread.cpu.gpr[*r] = *v;
        }
        let reason = ExitReason::Syscall {
            rip: GuestAddr(0x1000),
        };
        assert_eq!(
            self.kernel.handle(&mut self.thread, &self.mem, reason),
            Next::Resume
        );
        self.thread.cpu.gpr[reg::RAX]
    }

    /// `bytes`, NUL-terminated, in guest memory.
    fn put(&mut self, bytes: &[u8]) -> u64 {
        let at = self.next;
        self.mem.write(GuestAddr(at), bytes).unwrap();
        self.mem
            .write(GuestAddr(at + bytes.len() as u64), &[0])
            .unwrap();
        self.next = (at + bytes.len() as u64 + 16) & !7;
        at
    }

    fn add(&mut self, kind: &str, description: &str, payload: &[u8], keyring: u64) -> u64 {
        let kind = self.put(kind.as_bytes());
        let description = self.put(description.as_bytes());
        let len = payload.len() as u64;
        let payload = self.put(payload);
        self.ret(ADD_KEY, &[kind, description, payload, len, keyring])
    }

    fn keyctl(&mut self, args: &[u64]) -> u64 {
        self.ret(KEYCTL, args)
    }

    fn join(&mut self, name: Option<&str>) -> u64 {
        let name = name.map_or(0, |n| self.put(n.as_bytes()));
        self.keyctl(&[1, name])
    }

    fn describe(&mut self, id: u64) -> String {
        let len = self.keyctl(&[6, id, BUF, 512]);
        assert!(len < 512, "describe {id:#x}: {len:#x}");
        let mut text = vec![0; len as usize - 1];
        self.mem.read(GuestAddr(BUF), &mut text).unwrap();
        String::from_utf8(text).unwrap()
    }

    fn read(&mut self, id: u64) -> Vec<u8> {
        let len = self.keyctl(&[11, id, BUF, 4096]);
        assert!(len <= 4096, "read {id:#x}: {len:#x}");
        let mut data = vec![0; len as usize];
        self.mem.read(GuestAddr(BUF), &mut data).unwrap();
        data
    }

    /// The serials keyring `id` links.
    fn links(&mut self, id: u64) -> Vec<u64> {
        self.read(id)
            .chunks(4)
            .map(|c| u64::from(u32::from_le_bytes(c.try_into().unwrap())))
            .collect()
    }

    fn search(&mut self, keyring: u64, kind: &str, description: &str, dest: u64) -> u64 {
        let kind = self.put(kind.as_bytes());
        let description = self.put(description.as_bytes());
        self.keyctl(&[10, keyring, kind, description, dest])
    }

    fn request(&mut self, kind: &str, description: &str, callout: Option<&str>, dest: u64) -> u64 {
        let kind = self.put(kind.as_bytes());
        let description = self.put(description.as_bytes());
        let callout = callout.map_or(0, |c| self.put(c.as_bytes()));
        self.ret(REQUEST_KEY, &[kind, description, callout, dest])
    }

    fn become_user(&mut self, uid: u64) {
        // setresgid, then setresuid.
        assert_eq!(self.ret(119, &[uid, uid, uid]), 0);
        assert_eq!(self.ret(117, &[uid, uid, uid]), 0);
    }

    /// Moves the kernel's clock on by `seconds`.
    fn advance(&mut self, seconds: i64) {
        let now = self.host.clock(ClockId::Realtime).unwrap();
        let step = u64::try_from(seconds).unwrap() * 1_000_000_000;
        self.host.set_clock(ClockId::Realtime, now + step);
    }
}

fn serial(r: u64) -> bool {
    (r as i64) > 0
}

#[test]
fn user_keys_add_read_update_and_describe() {
    let mut f = fixture();
    let session = f.join(None);
    assert!(serial(session));
    assert_eq!(f.describe(session), "keyring;0;0;3f030000;_ses");
    let k = f.add("user", "k1", b"hello", SESSION);
    assert!(serial(k));
    assert_eq!(f.describe(k), "user;0;0;3f010000;k1");
    assert_eq!(f.read(k), b"hello");
    assert_eq!(f.keyctl(&[11, k, 0, 0]), 5);
    // A short buffer gets nothing, but the length.
    assert_eq!(f.keyctl(&[11, k, BUF, 2]), 5);
    // Adding again updates the same key.
    assert_eq!(f.add("user", "k1", b"world!", SESSION), k);
    assert_eq!(f.read(k), b"world!");
    let abc = f.put(b"abc");
    assert_eq!(f.keyctl(&[2, k, abc, 3]), 0);
    assert_eq!(f.read(k), b"abc");
    assert_eq!(f.keyctl(&[2, k, 0, 0]), errno(Errno::EINVAL));
    assert_eq!(f.keyctl(&[2, k, abc, 32768]), errno(Errno::EINVAL));
    assert_eq!(f.keyctl(&[2, session, abc, 1]), errno(Errno::EOPNOTSUPP));
    assert_eq!(f.links(session), [k]);
    // A logon key cannot be read; its description needs a prefix.
    assert_eq!(
        f.add("logon", "nocolon", b"x", SESSION),
        errno(Errno::EINVAL)
    );
    let logon = f.add("logon", "svc:name", b"secret", SESSION);
    assert!(serial(logon));
    assert_eq!(f.keyctl(&[11, logon, BUF, 100]), errno(Errno::EOPNOTSUPP));
    // Errors in the arguments.
    assert_eq!(f.add("nope", "x", b"x", SESSION), errno(Errno::ENODEV));
    assert_eq!(f.add(".x", "x", b"x", SESSION), errno(Errno::EPERM));
    assert_eq!(f.add("user", "", b"x", SESSION), errno(Errno::EINVAL));
    assert_eq!(f.add("user", "x", b"", SESSION), errno(Errno::EINVAL));
    assert_eq!(f.add("keyring", "r", b"x", SESSION), errno(Errno::EINVAL));
    assert_eq!(f.add("user", "x", b"x", 0), errno(Errno::EINVAL));
    assert_eq!(f.add("user", "x", b"x", -6i64 as u64), errno(Errno::EINVAL));
    assert_eq!(f.add("user", "x", b"x", -7i64 as u64), errno(ENOKEY));
    assert_eq!(f.add("user", "x", b"x", 12345), errno(ENOKEY));
    assert_eq!(f.add("user", "x", b"x", k), errno(Errno::ENOTDIR));
    assert_eq!(f.ret(ADD_KEY, &[0, 0, 0, 0, SESSION]), errno(Errno::EFAULT));
    // Unknown options.
    assert_eq!(f.keyctl(&[99]), errno(Errno::EOPNOTSUPP));
    for option in [23, 25, 26, 27, 28, 32] {
        assert_eq!(f.keyctl(&[option, k, 0, 0, 0]), errno(Errno::EOPNOTSUPP));
    }
    assert_eq!(f.keyctl(&[24, k, 1, 0, 0]), errno(Errno::EINVAL));
    let mut caps = [9u8; 4];
    assert_eq!(f.keyctl(&[31, BUF, 4]), 2);
    f.mem.read(GuestAddr(BUF), &mut caps).unwrap();
    // The rest of the buffer is cleared.
    assert_eq!(caps, [0xe3, 0x03, 0, 0]);
    assert_eq!(f.keyctl(&[31, 0, 0]), 2);
}

#[test]
fn revoke_clear_invalidate_and_unlink() {
    let mut f = fixture();
    let session = f.join(None);
    let k1 = f.add("user", "k1", b"1", SESSION);
    let k2 = f.add("user", "k2", b"2", SESSION);
    let ring = f.add("keyring", "ring", b"", SESSION);
    assert!(serial(ring));
    assert_eq!(f.links(ring), Vec::<u64>::new());
    // Link k1 into ring as well, then unlink it from the session.
    assert_eq!(f.keyctl(&[8, k1, ring]), 0);
    assert_eq!(f.keyctl(&[8, k1, ring]), 0);
    assert_eq!(f.links(ring), [k1]);
    assert_eq!(f.keyctl(&[9, k1, SESSION]), 0);
    assert_eq!(f.keyctl(&[9, k1, SESSION]), errno(Errno::ENOENT));
    assert_eq!(f.search(SESSION, "user", "k1", 0), k1);
    // A cycle is refused.
    assert_eq!(f.keyctl(&[8, session, ring]), errno(EDEADLK));
    assert_eq!(f.keyctl(&[8, k1, k2]), errno(Errno::ENOTDIR));
    // Revoked keys are found but cannot be read.
    assert_eq!(f.keyctl(&[3, k2]), 0);
    assert_eq!(f.keyctl(&[11, k2, BUF, 10]), errno(EKEYREVOKED));
    assert_eq!(f.search(SESSION, "user", "k2", 0), errno(EKEYREVOKED));
    assert_eq!(f.keyctl(&[3, k2]), errno(EKEYREVOKED));
    // Clearing a keyring drops its links.
    assert_eq!(f.keyctl(&[7, ring]), 0);
    assert_eq!(f.links(ring), Vec::<u64>::new());
    assert_eq!(f.keyctl(&[7, k1]), errno(ENOKEY));
    assert_eq!(f.keyctl(&[11, k1, BUF, 10]), errno(ENOKEY));
    // An invalidated key goes at once.
    let k3 = f.add("user", "k3", b"3", SESSION);
    assert_eq!(f.keyctl(&[21, k3]), 0);
    assert_eq!(f.keyctl(&[11, k3, BUF, 10]), errno(ENOKEY));
    assert_eq!(f.search(SESSION, "user", "k3", 0), errno(ENOKEY));
    // Its number is not given again, though the host's bytes never change.
    let k4 = f.add("user", "k4", b"4", SESSION);
    assert!(serial(k4) && k4 != k3);
    assert_eq!(f.keyctl(&[11, k3, BUF, 10]), errno(ENOKEY));
}

#[test]
fn timeouts_expire_keys_and_garbage_collect_them() {
    let mut f = fixture();
    f.join(None);
    let k = f.add("user", "k", b"x", SESSION);
    assert_eq!(f.keyctl(&[15, k, 10]), 0);
    assert_eq!(f.read(k), b"x");
    f.advance(11);
    assert_eq!(f.keyctl(&[11, k, BUF, 10]), errno(EKEYEXPIRED));
    assert_eq!(f.search(SESSION, "user", "k", 0), errno(EKEYEXPIRED));
    assert_eq!(f.keyctl(&[15, k, 0]), errno(EKEYEXPIRED));
    f.advance(300);
    assert_eq!(f.keyctl(&[11, k, BUF, 10]), errno(ENOKEY));
    // Adding one again after expiry makes a new key.
    let again = f.add("user", "k", b"y", SESSION);
    assert!(serial(again));
    // A zero timeout clears the expiry.
    assert_eq!(f.keyctl(&[15, again, 5]), 0);
    assert_eq!(f.keyctl(&[15, again, 0]), 0);
    f.advance(100);
    assert_eq!(f.read(again), b"y");
}

#[test]
fn setperm_and_chown_check_the_owner() {
    let mut f = fixture();
    f.join(None);
    let k = f.add("user", "k", b"x", SESSION);
    assert_eq!(f.keyctl(&[5, k, 0x3f00_0000]), 0);
    assert_eq!(f.describe(k), "user;0;0;3f000000;k");
    assert_eq!(f.keyctl(&[5, k, 0x4000_0000]), errno(Errno::EINVAL));
    // Possession still gives what the possessor bits say.
    assert_eq!(f.read(k), b"x");
    assert_eq!(f.keyctl(&[5, k, 0x0100_0000]), 0);
    assert_eq!(f.keyctl(&[11, k, BUF, 10]), errno(Errno::EACCES));
    assert_eq!(f.keyctl(&[5, k, 0x3f00_0000]), errno(Errno::EACCES));
    let k2 = f.add("user", "k2", b"x", SESSION);
    assert_eq!(f.keyctl(&[4, k2, 1000, 1000]), 0);
    assert_eq!(f.describe(k2), "user;1000;1000;3f010000;k2");
    assert_eq!(f.keyctl(&[4, k2, u64::from(u32::MAX), 5]), 0);
    assert_eq!(f.describe(k2), "user;1000;5;3f010000;k2");
    // A key of another user's is not readable without possession.
    let ring = f.add("keyring", "r", b"", SESSION);
    assert_eq!(f.keyctl(&[4, ring, 1000, 1000]), 0);
    f.become_user(1000);
    assert_eq!(f.keyctl(&[4, k2, 0, 0]), errno(Errno::EACCES));
    assert_eq!(f.keyctl(&[4, k2, 1000, 1000]), 0);
}

#[test]
fn search_and_request_key_find_keys_in_nested_keyrings() {
    let mut f = fixture();
    f.join(None);
    let ring = f.add("keyring", "ring", b"", SESSION);
    let inner = f.add("keyring", "inner", b"", ring);
    let k = f.add("user", "deep", b"d", inner);
    assert_eq!(f.search(SESSION, "user", "deep", 0), k);
    assert_eq!(f.search(ring, "user", "deep", 0), k);
    assert_eq!(f.search(SESSION, "keyring", "inner", 0), inner);
    assert_eq!(f.search(SESSION, "user", "none", 0), errno(ENOKEY));
    assert_eq!(f.search(SESSION, "nope", "x", 0), errno(ENOKEY));
    assert_eq!(f.search(k, "user", "x", 0), errno(Errno::ENOTDIR));
    // The search links what it finds into the destination.
    let dest = f.add("keyring", "dest", b"", SESSION);
    assert_eq!(f.search(SESSION, "user", "deep", dest), k);
    assert_eq!(f.links(dest), [k]);
    assert_eq!(f.request("user", "deep", None, 0), k);
    assert_eq!(f.request("user", "none", None, 0), errno(ENOKEY));
    assert_eq!(f.request("keyring", "dest", None, 0), dest);
    // With a callout and no helper, a negative key is left behind.
    assert_eq!(
        f.request("user", "made", Some("info"), dest),
        errno(Errno::ENOENT)
    );
    assert_eq!(f.request("user", "made", None, 0), errno(ENOKEY));
    assert_eq!(f.links(dest).len(), 2);
    // Once it expires, the search skips it.
    f.advance(61);
    assert_eq!(f.request("user", "made", None, 0), errno(ENOKEY));
    // Instantiating needs authority the thread never holds.
    let x = f.put(b"x");
    assert_eq!(f.keyctl(&[12, k, x, 1, 0]), errno(Errno::EPERM));
    assert_eq!(f.keyctl(&[13, k, 10, 0]), errno(Errno::EPERM));
    assert_eq!(f.keyctl(&[19, k, 10, 128, 0]), errno(Errno::EPERM));
    assert_eq!(f.keyctl(&[20, k, BUF, 0, 0]), errno(Errno::EPERM));
    assert_eq!(f.keyctl(&[16, 0]), 0);
    assert_eq!(f.keyctl(&[16, k]), errno(ENOKEY));
    assert_eq!(
        f.request(".request_key_auth", "x", None, 0),
        errno(Errno::EPERM)
    );
}

#[test]
fn special_keyrings_are_made_when_asked() {
    let mut f = fixture();
    // Without a session keyring the user session keyring stands in.
    let user = f.keyctl(&[0, USER, 1]);
    let user_session = f.keyctl(&[0, USER_SESSION, 1]);
    assert!(serial(user) && serial(user_session) && user != user_session);
    assert_eq!(f.describe(user), "keyring;0;65534;1f3f0000;_uid.0");
    assert_eq!(
        f.describe(user_session),
        "keyring;0;65534;1f3f0000;_uid_ses.0"
    );
    assert_eq!(f.keyctl(&[0, SESSION, 0]), user_session);
    assert_eq!(f.keyctl(&[0, THREAD, 0]), errno(ENOKEY));
    assert_eq!(f.keyctl(&[0, PROCESS, 0]), errno(ENOKEY));
    let thread = f.keyctl(&[0, THREAD, 1]);
    let process = f.keyctl(&[0, PROCESS, 1]);
    assert!(serial(thread) && serial(process) && thread != process);
    assert_eq!(f.keyctl(&[0, THREAD, 1]), thread);
    assert_eq!(f.describe(thread), "keyring;0;0;3f010000;_tid");
    assert_eq!(f.describe(process), "keyring;0;0;3f010000;_pid");
    // Creating a session keyring replaces the user session one.
    let session = f.keyctl(&[0, SESSION, 1]);
    assert!(serial(session) && session != user_session);
    assert_eq!(f.keyctl(&[0, -6i64 as u64, 0]), errno(Errno::EINVAL));
    for id in -11..=-7 {
        assert_eq!(f.keyctl(&[0, id as u64, 0]), errno(ENOKEY));
    }
    // A named session keyring its user cannot search is not found by its
    // name, so joining the name again makes another.
    let unsearchable = f.join(Some("named"));
    assert!(serial(unsearchable));
    let named = f.join(Some("named"));
    assert!(serial(named) && named != unsearchable);
    assert_eq!(f.keyctl(&[5, named, 0x3f1b_0000]), 0);
    // Joining the session keyring the thread has gives 0.
    assert_eq!(f.join(Some("named")), 0);
    // Found again by name while something holds it; once nothing does, it
    // is gone and the name makes another.
    assert_eq!(f.keyctl(&[8, named, PROCESS]), 0);
    f.join(None);
    assert_eq!(f.join(Some("named")), named);
    assert_eq!(f.keyctl(&[9, named, PROCESS]), 0);
    f.join(None);
    let again = f.join(Some("named"));
    assert!(serial(again) && again != named);
    assert_eq!(f.join(Some("")), errno(Errno::EINVAL));
    // The default keyring for request_key.
    assert_eq!(f.keyctl(&[14, -1i64 as u64]), 0);
    for (default, old) in [(1, 0), (2, 1), (3, 2), (4, 3), (5, 4), (7, 5), (0, 7)] {
        assert_eq!(f.keyctl(&[14, default]), old);
    }
    for bad in [6, 8] {
        assert_eq!(f.keyctl(&[14, bad]), errno(Errno::EINVAL));
    }
    assert_eq!(f.keyctl(&[14, 1]), 0);
    assert_eq!(f.keyctl(&[14, -1i64 as u64]), 1);
    let k = f.request("user", "made", Some("x"), 0);
    assert_eq!(k, errno(Errno::ENOENT));
    assert_eq!(f.search(THREAD, "user", "made", 0), errno(ENOKEY));
    // The persistent keyring, linked into the destination.
    let persistent = f.keyctl(&[22, u64::from(u32::MAX), SESSION]);
    assert!(serial(persistent));
    assert_eq!(
        f.describe(persistent),
        "keyring;0;65534;1f030000;_persistent.0"
    );
    assert_eq!(f.keyctl(&[22, u64::from(u32::MAX), SESSION]), persistent);
    assert!(serial(f.keyctl(&[22, 1234, SESSION])));
    let u = f.add("user", "u", b"x", SESSION);
    assert_eq!(
        f.keyctl(&[22, u64::from(u32::MAX), u]),
        errno(Errno::ENOTDIR)
    );
    // A security label, empty without an LSM.
    let now = f.keyctl(&[0, SESSION, 0]);
    assert_eq!(f.keyctl(&[17, now, BUF, 10]), 1);
    // The first session keyring went when it was replaced.
    assert_eq!(f.keyctl(&[17, session, BUF, 10]), errno(ENOKEY));
    // A session for the parent, which the first process has none of.
    assert_eq!(f.keyctl(&[18]), errno(Errno::EPERM));
}

#[test]
fn restrict_and_move() {
    let mut f = fixture();
    f.join(None);
    let a = f.add("keyring", "a", b"", SESSION);
    let b = f.add("keyring", "b", b"", SESSION);
    let k = f.add("user", "k", b"x", a);
    assert_eq!(f.keyctl(&[30, k, a, b, 2]), errno(Errno::EINVAL));
    assert_eq!(f.keyctl(&[30, k, a, a, 0]), 0);
    assert_eq!(f.keyctl(&[30, k, a, b, 0]), 0);
    assert_eq!(f.links(a), Vec::<u64>::new());
    assert_eq!(f.links(b), [k]);
    assert_eq!(f.keyctl(&[30, k, a, b, 0]), errno(Errno::ENOENT));
    // An exclusive move refuses to displace a key of the same name.
    let k2 = f.add("user", "k", b"y", a);
    assert_eq!(f.keyctl(&[30, k2, a, b, 1]), errno(Errno::EEXIST));
    assert_eq!(f.keyctl(&[30, k2, a, b, 0]), 0);
    assert_eq!(f.links(b), [k2]);
    assert_eq!(f.keyctl(&[30, a, SESSION, a, 0]), errno(EDEADLK));
    // A restricted keyring takes no new links.
    assert_eq!(f.keyctl(&[29, b, 0, 0]), 0);
    assert_eq!(f.keyctl(&[29, b, 0, 0]), errno(Errno::EEXIST));
    assert_eq!(f.add("user", "n", b"x", b), errno(Errno::EPERM));
    let user = f.put(b"user");
    let zzz = f.put(b"zzz");
    let x = f.put(b"x");
    // The user type has no restrictions to look up.
    assert_eq!(f.keyctl(&[29, a, user, x]), errno(Errno::ENOENT));
    assert_eq!(f.keyctl(&[29, a, zzz, x]), errno(ENOKEY));
    assert_eq!(f.keyctl(&[29, a, user, 0]), errno(Errno::EINVAL));
    assert_eq!(f.keyctl(&[29, k2, 0, 0]), errno(Errno::ENOTDIR));
}

#[test]
fn quotas_stop_an_ordinary_user() {
    let mut f = fixture();
    f.join(None);
    f.become_user(1000);
    f.join(None);
    let mut count = 0;
    let result = loop {
        let r = f.add("user", &format!("q{count}"), b"x", SESSION);
        if !serial(r) {
            break r;
        }
        count += 1;
        assert!(count < 1000);
    };
    assert_eq!(result, errno(EDQUOT));
    assert!(count > 100);
    // Big payloads run into the byte limit sooner.
    let mut g = fixture();
    g.become_user(1001);
    g.join(None);
    let big = vec![b'b'; 4000];
    let mut bytes = 0;
    let result = loop {
        let r = g.add("user", &format!("b{bytes}"), &big, SESSION);
        if !serial(r) {
            break r;
        }
        bytes += 1;
        assert!(bytes < 10);
    };
    assert_eq!(result, errno(EDQUOT));
    assert_eq!(bytes, 4);
    // An ordinary user cannot see another's persistent keyring.
    assert_eq!(g.keyctl(&[22, 0, SESSION]), errno(Errno::EPERM));
    assert!(serial(g.keyctl(&[22, 1001, SESSION])));
    // Nor change a key's owner.
    let k = g.search(SESSION, "user", "b0", 0);
    assert_eq!(
        g.keyctl(&[4, k, 0, u64::from(u32::MAX)]),
        errno(Errno::EACCES)
    );
}

/// READ, DESCRIBE and CAPABILITIES into a buffer that runs into an
/// unmapped page: each copy_to_user (and CAPABILITIES' clear_user) writes
/// the bytes before the page, and the call is EFAULT.
#[test]
fn reads_descriptions_and_capabilities_copy_out_up_to_the_page_that_faults() {
    let mut f = fixture();
    let end = DATA + 0x10000;
    let read = |f: &Fixture, at: u64, n: usize| {
        let mut b = vec![0; n];
        f.mem.read(GuestAddr(at), &mut b).unwrap();
        b
    };
    assert!(serial(f.join(None)));
    let k = f.add("user", "copy", b"0123456789abcdef", SESSION);
    assert!(serial(k));
    f.mem.write(GuestAddr(end - 8), &[0xee; 8]).unwrap();
    assert_eq!(f.keyctl(&[11, k, end - 8, 16]), errno(Errno::EFAULT));
    assert_eq!(read(&f, end - 8, 8), b"01234567");
    f.mem.write(GuestAddr(end - 6), &[0xee; 6]).unwrap();
    assert_eq!(f.keyctl(&[6, k, end - 6, 64]), errno(Errno::EFAULT));
    assert_eq!(read(&f, end - 6, 6), b"user;0");
    f.mem.write(GuestAddr(end - 4), &[0xee; 4]).unwrap();
    assert_eq!(f.keyctl(&[31, end - 4, 8]), errno(Errno::EFAULT));
    let caps = crate::keys::CAPABILITIES;
    assert_eq!(read(&f, end - 4, 4), [caps[0], caps[1], 0, 0]);
    f.mem.write(GuestAddr(end - 1), &[0xee]).unwrap();
    assert_eq!(f.keyctl(&[31, end - 1, 4]), errno(Errno::EFAULT));
    assert_eq!(read(&f, end - 1, 1), [caps[0]]);
}

impl Fixture {
    /// `open(path, flags)`.
    fn open(&mut self, path: &str, flags: u64) -> u64 {
        let path = self.put(path.as_bytes());
        self.ret(2, &[path, flags, 0])
    }
    /// Writes `text` to `path`: what `open`, or else `write`, returned.
    fn write_file(&mut self, path: &str, text: &str) -> u64 {
        let fd = self.open(path, 1);
        if !serial(fd + 1) {
            return fd;
        }
        let at = self.put(text.as_bytes());
        let written = self.ret(1, &[fd, at, text.len() as u64]);
        assert_eq!(self.ret(3, &[fd]), 0);
        written
    }
    /// What `path` reads.
    fn read_file(&mut self, path: &str) -> String {
        let fd = self.open(path, 0);
        assert!(serial(fd + 1), "open {path}: {fd:#x}");
        let n = self.ret(0, &[fd, BUF, 4096]);
        assert!(n <= 4096, "read {path}: {n:#x}");
        assert_eq!(self.ret(3, &[fd]), 0);
        let mut text = vec![0; n as usize];
        self.mem.read(GuestAddr(BUF), &mut text).unwrap();
        String::from_utf8(text).unwrap()
    }
}

/// `/proc/sys/kernel/keys` starts at Linux's defaults, takes what root
/// writes within each file's bounds, and what it holds is what the key
/// calls enforce: a user's quota of keys and how long an expired key stays
/// linked.
#[test]
fn key_sysctls_bound_and_drive_the_quotas_and_the_garbage_collector() {
    const KEYS: &str = "/proc/sys/kernel/keys/";
    let mut f = fixture();
    for (name, value) in [
        ("gc_delay", "300\n"),
        ("maxbytes", "20000\n"),
        ("maxkeys", "200\n"),
        ("persistent_keyring_expiry", "259200\n"),
        ("root_maxbytes", "25000000\n"),
        ("root_maxkeys", "1000000\n"),
    ] {
        assert_eq!(f.read_file(&format!("{KEYS}{name}")), value, "{name}");
    }
    // The quotas take 1 and up, the times 0 and up.
    assert_eq!(
        f.write_file(&format!("{KEYS}maxkeys"), "0"),
        errno(Errno::EINVAL)
    );
    assert_eq!(
        f.write_file(&format!("{KEYS}gc_delay"), "-1"),
        errno(Errno::EINVAL)
    );
    assert_eq!(f.write_file(&format!("{KEYS}maxkeys"), "3"), 1);
    assert_eq!(f.write_file(&format!("{KEYS}gc_delay"), "0"), 1);
    assert_eq!(f.read_file(&format!("{KEYS}maxkeys")), "3\n");
    f.join(None);
    f.become_user(1000);
    // Only root opens them to write.
    assert_eq!(
        f.write_file(&format!("{KEYS}maxkeys"), "9"),
        errno(Errno::EACCES)
    );
    // The session keyring and two keys fill a quota of three.
    f.join(None);
    let k = f.add("user", "a", b"x", SESSION);
    assert!(serial(f.add("user", "b", b"x", SESSION)));
    assert_eq!(f.add("user", "c", b"x", SESSION), errno(EDQUOT));
    // With no delay an expired key is gone at once.
    assert_eq!(f.keyctl(&[15, k, 10]), 0);
    f.advance(11);
    assert_eq!(f.keyctl(&[11, k, BUF, 10]), errno(ENOKEY));
}

/// `/proc/key-users` has a line for each user with keys: its keys, those
/// in its quota and their bytes, and the quota as the sysctls have it.
#[test]
fn key_users_shows_each_user_s_keys_and_quota() {
    let mut f = fixture();
    f.join(None);
    f.become_user(1000);
    f.join(None);
    assert!(serial(f.add("user", "a", b"xyz", SESSION)));
    let text = f.read_file("/proc/key-users");
    let line = text
        .lines()
        .find(|line| line.trim_start().starts_with("1000:"))
        .unwrap_or_else(|| panic!("no line for 1000 in {text:?}"));
    // The session keyring ("_ses" and its NUL, 4 bytes for its link) and
    // the key ("a" and its NUL, 3 bytes of payload).
    assert_eq!(line, " 1000:     2 2/2 2/200 14/20000", "{text}");
}

/// A persistent keyring lives `persistent_keyring_expiry` seconds after
/// its last use, as root last wrote it.
#[test]
fn persistent_keyrings_live_as_long_as_the_sysctl_says() {
    let mut f = fixture();
    f.join(None);
    assert_eq!(
        f.write_file("/proc/sys/kernel/keys/persistent_keyring_expiry", "5"),
        1
    );
    let keyring = f.keyctl(&[22, u64::from(u32::MAX), SESSION]);
    assert!(serial(keyring));
    f.advance(4);
    assert_eq!(f.links(keyring), Vec::<u64>::new());
    f.advance(2);
    assert_eq!(f.keyctl(&[11, keyring, BUF, 10]), errno(EKEYEXPIRED));
}

/// `/proc/keys` has a line for each key the reader may view, in serial
/// order: its flags, usage, time left, permissions, owner and type, and
/// what the type says of it.
#[test]
fn proc_keys_lists_the_keys_the_reader_may_view() {
    let mut f = fixture();
    let session = f.join(Some("s"));
    let a = f.add("user", "a", b"xyz", SESSION);
    assert_eq!(f.keyctl(&[15, a, 90]), 0);
    // Root's user keyring outlives the session, and so does what it links.
    let b = f.add("user", "b", b"q", SESSION);
    assert_eq!(f.keyctl(&[5, b, 0x3f01_0001]), 0);
    assert_eq!(f.keyctl(&[8, b, USER]), 0);
    let text = f.read_file("/proc/keys");
    let reg = b + 1;
    assert_eq!(
        text.lines().collect::<Vec<_>>(),
        [
            format!("{session:08x} I--Q---     1 perm 3f130000     0     0 keyring   s: 2"),
            format!("{a:08x} I--Q---     1   1m 3f010000     0     0 user      a: 3"),
            format!("{b:08x} I--Q---     2 perm 3f010001     0     0 user      b: 1"),
            format!("{reg:08x} I--Q---     1 perm 0c030000     0 65534 keyring   .user_reg: 2"),
            format!(
                "{:08x} I--Q---     2 perm 1f3f0000     0 65534 keyring   _uid.0: 1",
                reg + 1
            ),
            format!(
                "{:08x} I--Q---     1 perm 1f3f0000     0 65534 keyring   _uid_ses.0: 1",
                reg + 2
            ),
        ],
        "{text}"
    );
    // A user outside the session sees only what others may view; a revoked
    // user key has no payload left.
    assert_eq!(f.keyctl(&[3, b]), 0);
    f.become_user(1000);
    let own = f.join(None);
    let text = f.read_file("/proc/keys");
    assert_eq!(
        text.lines().collect::<Vec<_>>(),
        [
            format!("{b:08x} IR-Q---     1 expd 3f010001     0     0 user      b: 0"),
            format!("{own:08x} I--Q---     1 perm 3f030000  1000  1000 keyring   _ses: empty"),
        ],
        "{text}"
    );
}

#[test]
fn threads_that_share_credentials_hold_a_keyring_once() {
    let mut f = fixture();
    let session = f.join(Some("s"));
    let usage = |f: &mut Fixture| {
        let text = f.read_file("/proc/keys");
        let line = text
            .lines()
            .find(|line| line.starts_with(&format!("{session:08x} ")))
            .unwrap_or_else(|| panic!("{text}"))
            .to_owned();
        line[17..22].trim().parse::<u32>().unwrap()
    };
    assert_eq!(usage(&mut f), 1);
    // A new thread shares its maker's credentials...
    let group = &f.kernel.group;
    group.set_keyrings(2, group.keyrings(1).for_thread(|| None));
    assert_eq!(usage(&mut f), 1);
    // ...through a setresuid that changes nothing...
    let none = u64::from(u32::MAX);
    assert_eq!(f.ret(117, &[none, none, none]), 0);
    assert_eq!(usage(&mut f), 1);
    // ...until either changes them.
    f.kernel.group.own_keyrings(2);
    assert_eq!(usage(&mut f), 2);
    // A thread with a thread keyring gives each new thread credentials of
    // its own.
    let thread = f.keyctl(&[0, THREAD, 1]);
    assert!(serial(thread), "{thread:#x}");
    assert_eq!(usage(&mut f), 2);
    let group = &f.kernel.group;
    group.set_keyrings(3, group.keyrings(1).for_thread(|| None));
    assert_eq!(usage(&mut f), 3);
    // A thread's credentials go with it.
    f.kernel
        .group
        .set_keyrings(2, crate::keys::Keyrings::default());
    assert_eq!(usage(&mut f), 2);
}

#[test]
fn a_landlock_tsync_gives_the_callers_sharers_its_new_credentials() {
    let mut f = fixture();
    let session = f.join(Some("s"));
    let usage = |f: &mut Fixture| {
        let text = f.read_file("/proc/keys");
        let line = text
            .lines()
            .find(|line| line.starts_with(&format!("{session:08x} ")))
            .unwrap_or_else(|| panic!("{text}"))
            .to_owned();
        line[17..22].trim().parse::<u32>().unwrap()
    };
    // Thread 2 shares the caller's credentials, thread 3 has its own.
    let group = &f.kernel.group;
    group.set_keyrings(2, group.keyrings(1).for_thread(|| None));
    group.set_keyrings(3, group.keyrings(1).for_thread(|| None));
    group.own_keyrings(3);
    assert_eq!(usage(&mut f), 2);
    let group = &f.kernel.group;
    let before = (group.keyrings(1), group.keyrings(3));
    group.sync_landlock(1, &crate::landlock::Landlock::default());
    let (one, two, three) = (group.keyrings(1), group.keyrings(2), group.keyrings(3));
    // The caller and thread 2 share new credentials; thread 3 has new ones
    // of its own.
    assert!(one.same(&two));
    assert!(!one.same(&before.0) && !one.same(&three) && !three.same(&before.1));
    drop((one, two, three, before));
    assert_eq!(usage(&mut f), 2);
}

/// An open file keeps the credentials that opened it, and with them their
/// keyrings, until its last close, as Linux's `f_cred` does: a copy of its
/// descriptor shares them, and a file opened after a change takes the new
/// ones.
#[test]
fn an_open_file_keeps_its_openers_keyrings_until_its_last_close() {
    let mut f = fixture();
    let session = f.join(Some("s"));
    let usage = |f: &mut Fixture| f.usage(session);
    let fd = f.open("/proc/keys", 0);
    let copy = f.ret(32, &[fd]);
    assert!(serial(fd + 1) && serial(copy + 1), "{fd:#x} {copy:#x}");
    assert_eq!(usage(&mut f), 1);
    f.kernel.group.own_keyrings(1);
    assert_eq!(usage(&mut f), 2);
    let later = f.open("/proc/keys", 0);
    assert_eq!(usage(&mut f), 2);
    assert_eq!(f.ret(3, &[fd]), 0);
    assert_eq!(usage(&mut f), 2);
    assert_eq!(f.ret(3, &[copy]), 0);
    assert_eq!(usage(&mut f), 1);
    assert_eq!(f.ret(3, &[later]), 0);
    assert_eq!(usage(&mut f), 1);
}

impl Fixture {
    /// The usage `/proc/keys` gives key `serial`.
    fn usage(&mut self, serial: u64) -> u32 {
        let text = self.read_file("/proc/keys");
        let line = text
            .lines()
            .find(|line| line.starts_with(&format!("{serial:08x} ")))
            .unwrap_or_else(|| panic!("{text}"));
        line[17..22].trim().parse().unwrap()
    }
    /// `mmap` of four pages of `fd`.
    fn map_file(&mut self, fd: u64, flags: u64) -> u64 {
        let at = self.ret(9, &[0, 0x4000, 3, flags, fd, 0]);
        assert_eq!(at & 0xfff, 0, "mmap: {at:#x}");
        at
    }
}

/// A mapping of a file keeps the credentials that opened it, and so their
/// keyrings, after its descriptor is closed and until the last page of it
/// goes, by `munmap` or under another mapping, as Linux's `vm_file` does.
#[test]
fn a_mapping_keeps_its_files_openers_keyrings_until_its_last_page_goes() {
    let mut f = fixture();
    let session = f.join(Some("s"));
    let name = f.put(b"m");
    // MAP_SHARED and MAP_PRIVATE.
    for flags in [1, 2] {
        let fd = f.ret(319, &[name, 0]);
        assert_eq!(f.ret(77, &[fd, 0x4000]), 0);
        let at = f.map_file(fd, flags);
        f.kernel.group.own_keyrings(1);
        assert_eq!(f.usage(session), 2);
        assert_eq!(f.ret(3, &[fd]), 0);
        assert_eq!(f.usage(session), 2, "closed, flags {flags}");
        // A page in the middle goes, then the first, then the rest under
        // private anonymous memory.
        assert_eq!(f.ret(11, &[at + 0x1000, 0x1000]), 0);
        assert_eq!(f.ret(11, &[at, 0x1000]), 0);
        assert_eq!(f.usage(session), 2, "two pages left, flags {flags}");
        let over = f.ret(9, &[at + 0x2000, 0x2000, 3, 0x32, u64::MAX, 0]);
        assert_eq!(over, at + 0x2000);
        assert_eq!(f.usage(session), 1, "mapped over, flags {flags}");
    }
}

/// A mapping of a ring of `io_uring` keeps the credentials that made the
/// ring after its descriptor is closed.
#[test]
fn a_mapping_of_a_ring_keeps_its_makers_keyrings() {
    let mut f = fixture();
    let session = f.join(Some("s"));
    f.mem.write(GuestAddr(BUF), &[0; 120]).unwrap();
    let ring = f.ret(425, &[4, BUF]);
    assert!(serial(ring + 1), "{ring:#x}");
    let at = f.map_file(ring, 1);
    f.kernel.group.own_keyrings(1);
    assert_eq!(f.usage(session), 2);
    assert_eq!(f.ret(3, &[ring]), 0);
    assert_eq!(f.usage(session), 2);
    assert_eq!(f.ret(11, &[at, 0x4000]), 0);
    assert_eq!(f.usage(session), 1);
}

/// So does a mapping of a BPF map and of a perf event's buffer.
#[test]
fn a_mapping_of_a_bpf_map_or_a_perf_buffer_keeps_its_openers_keyrings() {
    let mut f = fixture();
    let session = f.join(Some("s"));
    // An array of one page with BPF_F_MMAPABLE, and PERF_COUNT_SW_DUMMY of
    // the caller, whose buffer is the user page and one of data.
    let map: (&[u32], _) = (&[2, 4, 4096, 1, 1 << 10], 0x1000);
    let event: (&[u32], _) = (&[1, 64, 9], 0x2000);
    for (what, (words, size)) in [("map", map), ("event", event)] {
        let mut attr: Vec<u8> = words.iter().flat_map(|w| w.to_le_bytes()).collect();
        attr.resize(128, 0);
        f.mem.write(GuestAddr(BUF), &attr).unwrap();
        let fd = if what == "map" {
            f.ret(321, &[0, BUF, 128])
        } else {
            f.ret(298, &[BUF, 0, u64::MAX, u64::MAX, 0])
        };
        assert!(serial(fd + 1), "{what}: {fd:#x}");
        let at = f.ret(9, &[0, size, 3, 1, fd, 0]);
        assert_eq!(at & 0xfff, 0, "mmap of {what}: {at:#x}");
        f.kernel.group.own_keyrings(1);
        assert_eq!(f.usage(session), 2, "{what}");
        assert_eq!(f.ret(3, &[fd]), 0);
        assert_eq!(f.usage(session), 2, "{what} closed");
        assert_eq!(f.ret(11, &[at, size]), 0);
        assert_eq!(f.usage(session), 1, "{what} unmapped");
    }
}

/// An aio context keeps the credentials of the thread that set it up,
/// which opened its ring's file, and a poll that waits those that opened
/// its file, until the context is destroyed.
#[test]
fn an_aio_context_and_its_polls_keep_keyrings_until_it_is_destroyed() {
    let mut f = fixture();
    let session = f.join(Some("s"));
    let ctxp = BUF + 0x1000;
    f.mem.write_u64(GuestAddr(ctxp), 0).unwrap();
    assert_eq!(f.ret(206, &[4, ctxp]), 0);
    let ctx = f.mem.read_u64(GuestAddr(ctxp)).unwrap();
    f.kernel.group.own_keyrings(1);
    assert_eq!(f.usage(session), 2);
    let event = f.ret(290, &[0, 0]);
    // IOCB_CMD_POLL (5) of the eventfd for POLLIN.
    let iocb = BUF + 0x1100;
    let mut bytes = [0; 64];
    bytes[16] = 5;
    bytes[20] = event as u8;
    bytes[24] = 1;
    f.mem.write(GuestAddr(iocb), &bytes).unwrap();
    f.mem.write_u64(GuestAddr(ctxp + 8), iocb).unwrap();
    assert_eq!(f.ret(209, &[ctx, 1, ctxp + 8]), 1);
    f.kernel.group.own_keyrings(1);
    assert_eq!(f.usage(session), 3);
    assert_eq!(f.ret(3, &[event]), 0);
    assert_eq!(f.usage(session), 3);
    assert_eq!(f.ret(207, &[ctx]), 0);
    assert_eq!(f.usage(session), 1);
}

/// A ring of `io_uring`, its two mappings and its parameters.
struct TestRing {
    fd: u64,
    rings: u64,
    sqes: u64,
    params: [u8; 120],
}
impl Fixture {
    fn ring(&mut self) -> TestRing {
        self.mem.write(GuestAddr(BUF), &[0; 120]).unwrap();
        let fd = self.ret(425, &[4, BUF]);
        assert!(serial(fd + 1), "{fd:#x}");
        let mut params = [0; 120];
        self.mem.read(GuestAddr(BUF), &mut params).unwrap();
        let rings = self.ret(9, &[0, 0x1000, 3, 1, fd, 0]);
        let sqes = self.ret(9, &[0, 0x1000, 3, 1, fd, 0x1000_0000]);
        assert_eq!((rings | sqes) & 0xfff, 0, "{rings:#x} {sqes:#x}");
        TestRing {
            fd,
            rings,
            sqes,
            params,
        }
    }
    /// Submits `sqe` as the ring's entry `nth` from its start.
    fn submit(&mut self, ring: &TestRing, nth: u32, sqe: &[u8; 64]) {
        let field = |at: usize| {
            let offset = u32::from_le_bytes(ring.params[at..at + 4].try_into().unwrap());
            GuestAddr(ring.rings + u64::from(offset))
        };
        let (tail, array) = (field(44), field(64));
        let slot = nth % 4;
        let at = GuestAddr(ring.sqes + 64 * u64::from(slot));
        self.mem.write(at, sqe).unwrap();
        let entry = GuestAddr(array.0 + 4 * u64::from(slot));
        self.mem.write(entry, &slot.to_le_bytes()).unwrap();
        self.mem.write(tail, &(nth + 1).to_le_bytes()).unwrap();
        assert_eq!(self.ret(426, &[ring.fd, 1, 0, 0, 0, 0]), 1);
    }
    /// The result of the ring's completion `nth`.
    fn completed(&mut self, ring: &TestRing, nth: u64) -> i32 {
        let cqes = u32::from_le_bytes(ring.params[100..104].try_into().unwrap());
        let mut res = [0; 4];
        let at = ring.rings + u64::from(cqes) + 16 * nth + 8;
        self.mem.read(GuestAddr(at), &mut res).unwrap();
        i32::from_le_bytes(res)
    }
    fn close_ring(&mut self, ring: &TestRing) {
        assert_eq!(self.ret(3, &[ring.fd]), 0);
        assert_eq!(self.ret(11, &[ring.rings, 0x1000]), 0);
        assert_eq!(self.ret(11, &[ring.sqes, 0x1000]), 0);
    }
}

/// A personality keeps the credentials it was registered with, and so
/// their keyrings, until it is unregistered or its ring goes, and a file
/// that a request opens with it takes them.
#[test]
fn a_personality_keeps_and_lends_its_keyrings() {
    let mut f = fixture();
    let session = f.join(Some("s"));
    let ring = f.ring();
    f.kernel.group.own_keyrings(1);
    assert_eq!(f.usage(session), 2);
    // IORING_REGISTER_PERSONALITY.
    let id = f.ret(427, &[ring.fd, 9, 0, 0]);
    assert_eq!(id, 1);
    f.kernel.group.own_keyrings(1);
    assert_eq!(f.usage(session), 3);
    // IORING_OP_SOCKET of an AF_UNIX stream socket.
    let mut sqe = [0; 64];
    (sqe[0], sqe[4], sqe[8], sqe[42]) = (45, 1, 1, id as u8);
    f.submit(&ring, 0, &sqe);
    let fd = f.completed(&ring, 0);
    assert!(fd > 0, "{fd}");
    // IORING_UNREGISTER_PERSONALITY: the socket keeps them still.
    assert_eq!(f.ret(427, &[ring.fd, 10, 0, id]), 0);
    assert_eq!(f.usage(session), 3);
    assert_eq!(f.ret(3, &[fd as u64]), 0);
    assert_eq!(f.usage(session), 2);
    // A file opened after the request takes the thread's own again.
    let own = f.ret(290, &[0, 0]);
    assert_eq!(f.usage(session), 2);
    assert_eq!(f.ret(3, &[own]), 0);
    assert_eq!(f.ret(427, &[ring.fd, 9, 0, 0]), 2);
    f.kernel.group.own_keyrings(1);
    assert_eq!(f.usage(session), 3);
    f.close_ring(&ring);
    assert_eq!(f.usage(session), 1);
}

/// A request handed to an io-wq worker keeps the credentials it was
/// submitted with while it waits.
#[test]
fn an_async_request_keeps_its_submitters_keyrings() {
    let mut f = fixture();
    let session = f.join(Some("s"));
    let ring = f.ring();
    let event = f.ret(290, &[0, 0]);
    f.kernel.group.own_keyrings(1);
    assert_eq!(f.usage(session), 2);
    // IORING_OP_READ of the eventfd with IOSQE_ASYNC.
    let mut sqe = [0; 64];
    (sqe[0], sqe[1], sqe[4], sqe[24], sqe[32]) = (22, 1 << 4, event as u8, 8, 1);
    sqe[16..24].copy_from_slice(&(BUF + 0x2000).to_le_bytes());
    f.submit(&ring, 0, &sqe);
    f.kernel.group.own_keyrings(1);
    assert_eq!(f.usage(session), 3);
    // IORING_OP_ASYNC_CANCEL of it.
    let mut cancel = [0; 64];
    (cancel[0], cancel[16]) = (14, 1);
    f.submit(&ring, 1, &cancel);
    assert_eq!(f.usage(session), 2);
    f.close_ring(&ring);
    assert_eq!(f.ret(3, &[event]), 0);
    assert_eq!(f.usage(session), 1);
}

/// An `AF_UNIX` socket keeps the credentials it records of its peer, and
/// so their keyrings: a listener those it last listened with, the socket
/// connected to it the same, and the one it accepts, or has yet to,
/// those that connected, until both ends are gone.
#[test]
fn a_unix_socket_keeps_its_peers_keyrings() {
    let mut f = fixture();
    let session = f.join(Some("s"));
    let own = |f: &mut Fixture| f.kernel.group.own_keyrings(1);
    let name = f.put(b"\x01\0\0peer");
    let listener = f.ret(41, &[1, 1, 0]);
    let client = f.ret(41, &[1, 1, 0]);
    assert_eq!(f.ret(49, &[listener, name, 7]), 0);
    own(&mut f);
    assert_eq!(f.ret(50, &[listener, 1]), 0);
    own(&mut f);
    assert_eq!(f.usage(session), 3);
    // Listening again records the credentials of now, and lets go of the
    // ones it had.
    assert_eq!(f.ret(50, &[listener, 1]), 0);
    assert_eq!(f.usage(session), 2);
    own(&mut f);
    assert_eq!(f.usage(session), 3);
    assert_eq!(f.ret(42, &[client, name, 7]), 0);
    own(&mut f);
    assert_eq!(f.usage(session), 4);
    let accepted = f.ret(43, &[listener, 0, 0]);
    assert!(serial(accepted + 1), "{accepted:#x}");
    own(&mut f);
    // The accepted socket's file is a fifth.
    assert_eq!(f.usage(session), 5);
    assert_eq!(f.ret(3, &[listener]), 0);
    assert_eq!(f.usage(session), 5);
    assert_eq!(f.ret(3, &[accepted]), 0);
    assert_eq!(f.usage(session), 4);
    assert_eq!(f.ret(3, &[client]), 0);
    assert_eq!(f.usage(session), 1);
}
