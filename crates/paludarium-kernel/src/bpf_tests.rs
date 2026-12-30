//! `bpf(2)`'s map commands through the system call interface: the checks
//! `BPF_MAP_CREATE` makes, queues, stacks and bloom filters, maps of maps,
//! map IDs, the access a descriptor gives, and `BPF_OBJ_GET_INFO_BY_FD`.
//! The expected values are Linux's (`kernel/bpf/syscall.c` and the map
//! types' files); most are cases of `tests/guests/processes/bpf.c`, which
//! the differential tests compare with Linux.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
use super::*;
use paludarium_mmu::{MappingKind, Prot};
use paludarium_types::{Errno, Error, GuestAddr, PAGE_SIZE};

mod batches;
mod btf;
mod making;
mod options;

const DATA: u64 = 0x600000;
/// Where the tests put a `union bpf_attr`.
const ATTR: u64 = DATA;
/// A key, and a value or what a command gives back.
const KEY: u64 = DATA + 0x200;
const VALUE: u64 = DATA + 0x300;
/// Where `BPF_OBJ_GET_INFO_BY_FD` puts a `struct bpf_map_info`.
const INFO: u64 = DATA + 0x800;
/// Where the tests put a `struct bpf_common_attr`, and the log it names.
const COMMON: u64 = DATA + 0x400;
const LOG: u64 = DATA + 0x500;
/// An address no mapping covers.
const UNMAPPED: u64 = 0x10;
/// No descriptor.
const NO_FD: u64 = 999;

const BPF: u64 = 321;
const CLOSE: u64 = 3;
const FCNTL: u64 = 72;
const FTRUNCATE: u64 = 77;
const F_SETFL: u64 = 4;
const O_NONBLOCK: u64 = 0o4000;

const MAP_CREATE: u64 = 0;
const MAP_LOOKUP_ELEM: u64 = 1;
const MAP_UPDATE_ELEM: u64 = 2;
const MAP_DELETE_ELEM: u64 = 3;
const MAP_GET_NEXT_KEY: u64 = 4;
const MAP_GET_NEXT_ID: u64 = 12;
const MAP_GET_FD_BY_ID: u64 = 14;
const OBJ_GET_INFO_BY_FD: u64 = 15;
const MAP_LOOKUP_AND_DELETE_ELEM: u64 = 21;
const MAP_FREEZE: u64 = 22;
const MAP_LOOKUP_BATCH: u64 = 24;
const MAP_LOOKUP_AND_DELETE_BATCH: u64 = 25;
const MAP_UPDATE_BATCH: u64 = 26;
const MAP_DELETE_BATCH: u64 = 27;

const HASH: u32 = 1;
const ARRAY: u32 = 2;
const ARRAY_OF_MAPS: u32 = 12;
const HASH_OF_MAPS: u32 = 13;
const LRU_HASH: u32 = 9;
const LPM_TRIE: u32 = 11;
const QUEUE: u32 = 22;
const STACK: u32 = 23;
const BLOOM_FILTER: u32 = 30;

const F_NO_PREALLOC: u32 = 1;
const F_NO_COMMON_LRU: u32 = 1 << 1;
const F_NUMA_NODE: u32 = 1 << 2;
const F_RDONLY: u32 = 1 << 3;
const F_WRONLY: u32 = 1 << 4;
const F_ZERO_SEED: u32 = 1 << 6;
const F_RDONLY_PROG: u32 = 1 << 7;
const F_WRONLY_PROG: u32 = 1 << 8;
const F_MMAPABLE: u32 = 1 << 10;
const F_PRESERVE_ELEMS: u32 = 1 << 11;
const F_TOKEN_FD: u32 = 1 << 16;
const NOEXIST: u64 = 1;
const EXIST: u64 = 2;

const E2BIG: Errno = Errno(7);
const EEXIST: Errno = Errno(17);
/// `EBADFD`, which `BPF_OBJ_GET_INFO_BY_FD` gives for no descriptor.
const EBADFD: Errno = Errno(77);
/// The kernel's own `ENOTSUPP`, which `bpf(2)` lets out.
const ENOTSUPP: Errno = Errno(524);

fn setup() -> (Kernel, Thread, AddressSpace) {
    on(Arc::new(paludarium_host::testing::RecordingHost::new()))
}

/// A host of a fixed number of CPUs, which an LRU hash's lists depend on.
struct Cpus(usize);
impl Host for Cpus {
    fn read_stdin(&self, _: &mut [u8]) -> Result<usize, Errno> {
        Ok(0)
    }
    fn write_stdout(&self, buf: &[u8]) -> Result<usize, Errno> {
        Ok(buf.len())
    }
    fn write_stderr(&self, buf: &[u8]) -> Result<usize, Errno> {
        Ok(buf.len())
    }
    fn random_bytes(&self, _: &mut [u8]) -> Result<(), Error> {
        Ok(())
    }
    fn cpu_count(&self) -> usize {
        self.0
    }
}

fn on(host: Arc<dyn Host>) -> (Kernel, Thread, AddressSpace) {
    let kernel = Kernel::new(host);
    let thread = Thread::new(
        1,
        CpuState::new(GuestAddr(0x400000), GuestAddr(DATA + PAGE_SIZE)),
    );
    let mem = AddressSpace::new();
    mem.map_shared(
        Some(GuestAddr(DATA)),
        PAGE_SIZE,
        Prot::READ_WRITE,
        MappingKind::Anonymous,
    )
    .unwrap();
    (kernel, thread, mem)
}

fn syscall(k: &mut Kernel, t: &mut Thread, m: &AddressSpace, n: u64, a: [u64; 6]) -> u64 {
    t.cpu.gpr[reg::RAX] = n;
    t.cpu.gpr[reg::RDI] = a[0];
    t.cpu.gpr[reg::RSI] = a[1];
    t.cpu.gpr[reg::RDX] = a[2];
    t.cpu.gpr[reg::R10] = a[3];
    t.cpu.gpr[reg::R8] = a[4];
    t.cpu.gpr[reg::R9] = a[5];
    k.handle(t, m, ExitReason::Syscall { rip: t.cpu.rip });
    t.cpu.gpr[reg::RAX]
}

fn errno(e: Errno) -> u64 {
    e.to_syscall_return()
}

/// A `union bpf_attr` of fields at their byte offsets.
#[derive(Default)]
struct Attr(Vec<(usize, Vec<u8>)>);

impl Attr {
    fn half(mut self, at: usize, v: u32) -> Self {
        self.0.push((at, v.to_le_bytes().to_vec()));
        self
    }
    fn word(mut self, at: usize, v: u64) -> Self {
        self.0.push((at, v.to_le_bytes().to_vec()));
        self
    }
    fn bytes(mut self, at: usize, v: &[u8]) -> Self {
        self.0.push((at, v.to_vec()));
        self
    }
    /// The whole `union bpf_attr`.
    fn union(&self) -> [u8; 168] {
        let mut b = [0u8; 168];
        for (at, v) in &self.0 {
            b[*at..*at + v.len()].copy_from_slice(v);
        }
        b
    }
}

/// `bpf(command, attr, sizeof(union bpf_attr))`.
fn bpf(k: &mut Kernel, t: &mut Thread, m: &AddressSpace, command: u64, attr: &Attr) -> u64 {
    m.write(GuestAddr(ATTR), &attr.union()).unwrap();
    syscall(k, t, m, BPF, [command, ATTR, 168, 0, 0, 0])
}

/// The `BPF_MAP_CREATE` attribute of a map of `kind`.
fn map(kind: u32, key: u32, value: u32, entries: u32, flags: u32) -> Attr {
    Attr::default()
        .half(0, kind)
        .half(4, key)
        .half(8, value)
        .half(12, entries)
        .half(16, flags)
}

fn create(k: &mut Kernel, t: &mut Thread, m: &AddressSpace, attr: Attr) -> u64 {
    bpf(k, t, m, MAP_CREATE, &attr)
}

/// The descriptor of a new map of `attr`.
fn make(k: &mut Kernel, t: &mut Thread, m: &AddressSpace, attr: Attr) -> u64 {
    let fd = create(k, t, m, attr);
    assert!(fd < 1024, "create: {fd:#x}");
    fd
}

/// An element command with no flags; see [`elem_with`].
fn elem(
    k: &mut Kernel,
    t: &mut Thread,
    m: &AddressSpace,
    command: u64,
    fd: u64,
    key: Option<&[u8]>,
    value: Option<&[u8]>,
) -> u64 {
    elem_with(k, t, m, command, fd, (key, value), 0)
}

/// An element command on the map of `fd` with the key and value at `KEY`
/// and `VALUE` (or none where one is `None`), which are written there
/// first, and `flags`.
fn elem_with(
    k: &mut Kernel,
    t: &mut Thread,
    m: &AddressSpace,
    command: u64,
    fd: u64,
    (key, value): (Option<&[u8]>, Option<&[u8]>),
    flags: u64,
) -> u64 {
    if let Some(key) = key {
        m.write(GuestAddr(KEY), key).unwrap();
    }
    if let Some(value) = value {
        m.write(GuestAddr(VALUE), value).unwrap();
    }
    let attr = Attr::default()
        .half(0, fd as u32)
        .word(8, key.map_or(0, |_| KEY))
        .word(16, value.map_or(0, |_| VALUE))
        .word(24, flags);
    bpf(k, t, m, command, &attr)
}

/// The eight bytes of `VALUE`, where a lookup puts what it finds.
fn value(m: &AddressSpace) -> u64 {
    let mut b = [0; 8];
    m.read(GuestAddr(VALUE), &mut b).unwrap();
    u64::from_le_bytes(b)
}

/// `BPF_OBJ_GET_INFO_BY_FD`'s `struct bpf_map_info` of `fd`, of
/// `len` bytes.
fn info(k: &mut Kernel, t: &mut Thread, m: &AddressSpace, fd: u64, len: u32) -> u64 {
    let attr = Attr::default()
        .half(0, fd as u32)
        .half(4, len)
        .word(8, INFO);
    bpf(k, t, m, OBJ_GET_INFO_BY_FD, &attr)
}

/// The map ID of `fd`, from its `struct bpf_map_info`.
fn id(k: &mut Kernel, t: &mut Thread, m: &AddressSpace, fd: u64) -> u32 {
    assert_eq!(info(k, t, m, fd, 8), 0);
    let mut b = [0; 4];
    m.read(GuestAddr(INFO + 4), &mut b).unwrap();
    u32::from_le_bytes(b)
}

/// `bpf` of `command` with `attr`, and master's `struct bpf_common_attr`:
/// `size` bytes of it at [`COMMON`], for a log of `log` bytes at [`LOG`].
fn bpf_common(
    k: &mut Kernel,
    t: &mut Thread,
    m: &AddressSpace,
    command: u64,
    attr: &Attr,
    (level, log, size): (u32, u32, u64),
) -> u64 {
    let mut common = [0u8; 24];
    common[..8].copy_from_slice(&(if log == 0 { 0 } else { LOG }).to_le_bytes());
    common[8..12].copy_from_slice(&log.to_le_bytes());
    common[12..16].copy_from_slice(&level.to_le_bytes());
    common[16..20].copy_from_slice(&[0xee; 4]);
    m.write(GuestAddr(COMMON), &common).unwrap();
    m.write(GuestAddr(LOG), &[0xee; 80]).unwrap();
    m.write(GuestAddr(ATTR), &attr.union()).unwrap();
    let args = [command | 1 << 16, ATTR, 168, COMMON, size, 0];
    syscall(k, t, m, BPF, args)
}

/// What the log holds, to its NUL, and `log_true_size`.
fn common_log(m: &AddressSpace) -> (String, u32) {
    let (mut text, mut size) = ([0; 80], [0; 4]);
    m.read(GuestAddr(LOG), &mut text).unwrap();
    m.read(GuestAddr(COMMON + 16), &mut size).unwrap();
    let end = text.iter().position(|&b| b == 0).unwrap_or(0);
    let text = String::from_utf8(text[..end].to_vec()).unwrap();
    (text, u32::from_le_bytes(size))
}

/// Master's `BPF_COMMON_ATTRS` (1 << 16), which Linux 7.0 does not have: the
/// command runs as without it, with a log. bpf-calls has only the rows where
/// 7.0's refusal of the number is the same.
#[test]
fn a_command_takes_master_s_common_attributes() {
    let (mut k, mut t, m) = setup();
    let einval = errno(Errno::EINVAL);
    let array = || map(ARRAY, 4, 8, 4, 0);
    let mut run = |attr: Attr, common| bpf_common(&mut k, &mut t, &m, MAP_CREATE, &attr, common);
    // None given, and one with no log: no word to say, so the size is 0.
    assert!(run(array(), (0, 0, 0)) < 1 << 31);
    assert_eq!(common_log(&m).1, 0xeeee_eeee);
    assert!(run(array(), (0, 0, 24)) < 1 << 31);
    assert_eq!(common_log(&m).1, 0);
    // A map that is made leaves the log as it was.
    assert!(run(array(), (1, 80, 20)) < 1 << 31);
    assert_eq!(common_log(&m), (String::new(), 0));
    // Each attribute master has a line for.
    for (attr, line) in [
        (array().word(160, 1), "Invalid attr.\n"),
        (array().half(52, 1), "Invalid btf_value_type_id.\n"),
        (array().word(64, 1), "Invalid map_extra.\n"),
        (
            map(ARRAY, 4, 8, 4, F_NUMA_NODE).half(24, 5000),
            "Invalid numa_node.\n",
        ),
        (map(1000, 4, 8, 4, 0), "Invalid map_type.\n"),
        (array().word(28, u64::from(b'-')), "Invalid map_name.\n"),
        (array().half(88, 32), "Invalid excl_prog_hash_size.\n"),
    ] {
        assert_eq!(run(attr, (1, 80, 20)), einval, "{line}");
        assert_eq!(common_log(&m), (line.into(), line.len() as u32 + 1));
    }
    // One with no line of its own.
    assert_eq!(run(map(ARRAY, 8, 8, 4, 0), (1, 80, 20)), einval);
    assert_eq!(common_log(&m), (String::new(), 0));
    // A log too short is ENOSPC in place of the map's own error, and keeps
    // the end; too short a structure is not told the size.
    let wrong = || array().word(64, 1);
    assert_eq!(run(wrong(), (1, 8, 20)), errno(Errno::ENOSPC));
    assert_eq!(common_log(&m), ("extra.\n".into(), 20));
    assert_eq!(run(wrong(), (1, 80, 16)), einval);
    assert_eq!(common_log(&m), ("Invalid map_extra.\n".into(), 0xeeee_eeee));
    // A log that is not one: a buffer without a level.
    assert_eq!(run(array(), (0, 80, 20)), einval);
    // The structure's size and its bytes past the last member, after the
    // command's own attributes.
    assert_eq!(run(array(), (0, 0, 4097)), errno(E2BIG));
    let mut raw = |args: [u64; 4]| {
        let [at, size, common, common_size] = args;
        let args = [MAP_CREATE | 1 << 16, at, size, common, common_size, 0];
        syscall(&mut k, &mut t, &m, BPF, args)
    };
    m.write(GuestAddr(COMMON + 20), &[1]).unwrap();
    assert_eq!(raw([ATTR, 168, COMMON, 24]), errno(E2BIG));
    assert_eq!(raw([ATTR, 168, 8, 20]), errno(Errno::EFAULT));
    assert_eq!(raw([ATTR, 4097, 0, 0]), errno(E2BIG));
    assert_eq!(raw([0, 168, 0, 0]), errno(Errno::EFAULT));
    // A command there is none of is still none.
    assert_eq!(
        bpf_common(&mut k, &mut t, &m, 1000, &array(), (0, 0, 0)),
        einval
    );
}

#[test]
fn map_create_refuses_each_attribute_linux_refuses() {
    let (mut k, mut t, m) = setup();
    let einval = errno(Errno::EINVAL);
    let array = || map(ARRAY, 4, 8, 4, 0);
    // The checks of map_create before the type's: map_extra for a type
    // without it, a NUMA node that is not one, and an unknown type.
    assert_eq!(create(&mut k, &mut t, &m, array().word(64, 1)), einval);
    assert_eq!(
        create(
            &mut k,
            &mut t,
            &m,
            map(ARRAY, 4, 8, 4, F_NUMA_NODE).half(24, 5000)
        ),
        einval
    );
    // Node 0, the one there is, and NUMA_NO_NODE, which is any node, so
    // that an LRU hash may have lists of each CPU's own with it.
    let on =
        |kind: u32, flags: u32, node: u32| map(kind, 4, 8, 4, flags | F_NUMA_NODE).half(24, node);
    make(&mut k, &mut t, &m, on(ARRAY, 0, 0));
    make(&mut k, &mut t, &m, on(ARRAY, 0, !0));
    make(&mut k, &mut t, &m, on(LRU_HASH, F_NO_COMMON_LRU, !0));
    for (kind, flags, node) in [(ARRAY, 0, !0 - 1), (LRU_HASH, F_NO_COMMON_LRU, 0)] {
        assert_eq!(create(&mut k, &mut t, &m, on(kind, flags, node)), einval);
    }
    assert_eq!(create(&mut k, &mut t, &m, map(1000, 4, 8, 4, 0)), einval);
    // BTF: a key's type without a value's, a vmlinux value's type for a
    // map that is no struct_ops, and a descriptor that is not BTF.
    assert_eq!(create(&mut k, &mut t, &m, array().half(52, 1)), einval);
    assert_eq!(create(&mut k, &mut t, &m, array().half(60, 1)), einval);
    let other = make(&mut k, &mut t, &m, map(ARRAY, 4, 8, 4, 0));
    let btf = |fd: u64| array().half(48, fd as u32).half(52, 1).half(56, 1);
    assert_eq!(create(&mut k, &mut t, &m, btf(other)), einval);
    assert_eq!(create(&mut k, &mut t, &m, btf(NO_FD)), errno(Errno::EBADF));
    // An array's own: kept elements are a program array's, and both
    // descriptor accesses at once are neither.
    assert_eq!(
        create(&mut k, &mut t, &m, map(ARRAY, 4, 8, 4, F_PRESERVE_ELEMS)),
        einval
    );
    assert_eq!(
        create(&mut k, &mut t, &m, map(ARRAY, 4, 8, 4, F_RDONLY | F_WRONLY)),
        einval
    );
    // A token's descriptor (bpf_token_get_from_fd): none, or a file that
    // is not a token.
    let token = |fd: u64| map(ARRAY, 4, 8, 4, F_TOKEN_FD).half(76, fd as u32);
    assert_eq!(
        create(&mut k, &mut t, &m, token(NO_FD)),
        errno(Errno::EBADF)
    );
    assert_eq!(create(&mut k, &mut t, &m, token(other)), einval);
    // The name: letters, digits, `_` and `.`, with its NUL.
    assert_eq!(
        create(&mut k, &mut t, &m, array().bytes(28, b"a-b\0")),
        einval
    );
    assert_eq!(
        create(&mut k, &mut t, &m, array().bytes(28, b"0123456789abcdef")),
        einval
    );
    let named = create(&mut k, &mut t, &m, array().bytes(28, b"map_1.x\0"));
    assert!(named < 1024);
    // A map's descriptor takes no truncate, and its status flags change.
    assert_eq!(
        syscall(&mut k, &mut t, &m, FTRUNCATE, [named, 0, 0, 0, 0, 0]),
        einval
    );
    assert_eq!(
        syscall(
            &mut k,
            &mut t,
            &m,
            FCNTL,
            [named, F_SETFL, O_NONBLOCK, 0, 0, 0]
        ),
        0
    );
}

#[test]
fn a_queue_gives_its_oldest_and_a_stack_its_newest_without_keys() {
    let (mut k, mut t, m) = setup();
    let einval = errno(Errno::EINVAL);
    assert_eq!(create(&mut k, &mut t, &m, map(QUEUE, 4, 8, 4, 0)), einval);
    assert_eq!(create(&mut k, &mut t, &m, map(STACK, 4, 8, 4, 0)), einval);
    assert_eq!(create(&mut k, &mut t, &m, map(QUEUE, 0, 0, 4, 0)), einval);
    assert_eq!(
        create(&mut k, &mut t, &m, map(QUEUE, 0, 8, 4, F_MMAPABLE)),
        einval
    );
    assert_eq!(
        create(&mut k, &mut t, &m, map(QUEUE, 0, (1 << 22) + 1, 4, 0)),
        errno(E2BIG)
    );
    for (kind, first) in [(QUEUE, 1), (STACK, 3)] {
        let fd = make(&mut k, &mut t, &m, map(kind, 0, 8, 3, 0));
        let v = |x: u64| x.to_le_bytes();
        assert_eq!(
            elem(&mut k, &mut t, &m, MAP_LOOKUP_ELEM, fd, None, Some(&v(0))),
            errno(Errno::ENOENT)
        );
        for x in 1..=3 {
            assert_eq!(
                elem(&mut k, &mut t, &m, MAP_UPDATE_ELEM, fd, None, Some(&v(x))),
                0
            );
        }
        // queue_stack_map_push_elem: full, without BPF_EXIST.
        assert_eq!(
            elem(&mut k, &mut t, &m, MAP_UPDATE_ELEM, fd, None, Some(&v(4))),
            errno(E2BIG)
        );
        // A key is refused wherever one is given.
        let key = Some(&[0u8; 4][..]);
        assert_eq!(
            elem(&mut k, &mut t, &m, MAP_UPDATE_ELEM, fd, key, Some(&v(4))),
            einval
        );
        assert_eq!(
            elem(&mut k, &mut t, &m, MAP_LOOKUP_ELEM, fd, None, Some(&v(0))),
            0
        );
        assert_eq!(value(&m), first);
        // No delete or next key of its own (queue_stack_map_delete_elem,
        // queue_stack_map_get_next_key), and no batches.
        assert_eq!(
            elem(&mut k, &mut t, &m, MAP_DELETE_ELEM, fd, None, None),
            einval
        );
        assert_eq!(
            elem(&mut k, &mut t, &m, MAP_GET_NEXT_KEY, fd, None, Some(&v(0))),
            einval
        );
        let batch = Attr::default().half(32, 2).half(36, fd as u32);
        assert_eq!(
            bpf(&mut k, &mut t, &m, MAP_LOOKUP_BATCH, &batch),
            errno(ENOTSUPP)
        );
        // A pop takes what a peek gives.
        assert_eq!(
            elem(
                &mut k,
                &mut t,
                &m,
                MAP_LOOKUP_AND_DELETE_ELEM,
                fd,
                None,
                Some(&v(0))
            ),
            0
        );
        assert_eq!(value(&m), first);
        // Read only, a push and a pop are EPERM.
        let readonly = make(&mut k, &mut t, &m, map(kind, 0, 8, 3, F_RDONLY));
        assert_eq!(
            elem(
                &mut k,
                &mut t,
                &m,
                MAP_UPDATE_ELEM,
                readonly,
                None,
                Some(&v(1))
            ),
            errno(Errno::EPERM)
        );
        assert_eq!(
            elem(
                &mut k,
                &mut t,
                &m,
                MAP_LOOKUP_AND_DELETE_ELEM,
                readonly,
                None,
                Some(&v(0))
            ),
            errno(Errno::EPERM)
        );
    }
}

#[test]
fn a_bloom_filter_takes_no_key_and_finds_what_was_pushed() {
    let (mut k, mut t, m) = setup();
    let einval = errno(Errno::EINVAL);
    assert_eq!(
        create(&mut k, &mut t, &m, map(BLOOM_FILTER, 4, 4, 10, 0)),
        einval
    );
    assert_eq!(
        create(
            &mut k,
            &mut t,
            &m,
            map(BLOOM_FILTER, 0, (1 << 22) + 1, 10, 0)
        ),
        errno(E2BIG)
    );
    // map_extra's low four bits are the number of hashes, and no more.
    assert_eq!(
        create(
            &mut k,
            &mut t,
            &m,
            map(BLOOM_FILTER, 0, 4, 10, 0).word(64, 0x10)
        ),
        einval
    );
    let fd = create(
        &mut k,
        &mut t,
        &m,
        map(BLOOM_FILTER, 0, 4, 10, 0).word(64, 3),
    );
    assert!(fd < 1024);
    let pushed = 0x1234_5678u32.to_le_bytes();
    assert_eq!(
        elem(&mut k, &mut t, &m, MAP_UPDATE_ELEM, fd, None, Some(&pushed)),
        0
    );
    // A lookup reads the value it asks about.
    assert_eq!(
        elem(&mut k, &mut t, &m, MAP_LOOKUP_ELEM, fd, None, Some(&pushed)),
        0
    );
    // map_extra comes back in the map's information.
    assert_eq!(info(&mut k, &mut t, &m, fd, 88), 0);
    let mut extra = [0; 8];
    m.read(GuestAddr(INFO + 80), &mut extra).unwrap();
    assert_eq!(u64::from_le_bytes(extra), 3);
}

#[test]
fn a_map_of_maps_holds_maps_that_fit_its_template_and_gives_their_ids() {
    let (mut k, mut t, m) = setup();
    let einval = errno(Errno::EINVAL);
    let inner = make(&mut k, &mut t, &m, map(ARRAY, 4, 8, 4, 0));
    let outer = |kind: u32, value: u32, flags: u32, inner: u64| {
        map(kind, 4, value, 3, flags).half(20, inner as u32)
    };
    // A value is a descriptor, which a program neither only reads nor
    // only writes; only an array is mapped.
    assert_eq!(
        create(&mut k, &mut t, &m, outer(ARRAY_OF_MAPS, 8, 0, inner)),
        einval
    );
    assert_eq!(
        create(&mut k, &mut t, &m, outer(HASH_OF_MAPS, 8, 0, inner)),
        einval
    );
    assert_eq!(
        create(
            &mut k,
            &mut t,
            &m,
            outer(ARRAY_OF_MAPS, 4, F_RDONLY_PROG, inner)
        ),
        einval
    );
    assert_eq!(
        create(
            &mut k,
            &mut t,
            &m,
            outer(ARRAY_OF_MAPS, 4, F_MMAPABLE, inner)
        ),
        einval
    );
    // The inner map's descriptor: none is EBADF, and a map of maps is no
    // template (one level alone).
    assert_eq!(
        create(&mut k, &mut t, &m, outer(ARRAY_OF_MAPS, 4, 0, NO_FD)),
        errno(Errno::EBADF)
    );
    let array = create(&mut k, &mut t, &m, outer(ARRAY_OF_MAPS, 4, 0, inner));
    assert!(array < 1024);
    assert_eq!(
        create(&mut k, &mut t, &m, outer(HASH_OF_MAPS, 4, 0, array)),
        einval
    );
    // bpf_fd_array_map_update_elem: BPF_ANY alone, an index in range, then
    // a map that fits the template.
    let fd = |fd: u64| (fd as u32).to_le_bytes();
    let key = |i: u32| i.to_le_bytes();
    assert_eq!(
        elem_with(
            &mut k,
            &mut t,
            &m,
            MAP_UPDATE_ELEM,
            array,
            (Some(&key(0)), Some(&fd(inner))),
            NOEXIST
        ),
        einval
    );
    assert_eq!(
        elem(
            &mut k,
            &mut t,
            &m,
            MAP_UPDATE_ELEM,
            array,
            Some(&key(3)),
            Some(&fd(inner))
        ),
        errno(E2BIG)
    );
    let hash = make(&mut k, &mut t, &m, map(HASH, 4, 8, 4, 0));
    assert_eq!(
        elem(
            &mut k,
            &mut t,
            &m,
            MAP_UPDATE_ELEM,
            array,
            Some(&key(0)),
            Some(&fd(hash))
        ),
        einval
    );
    assert_eq!(
        elem(
            &mut k,
            &mut t,
            &m,
            MAP_UPDATE_ELEM,
            array,
            Some(&key(1)),
            Some(&fd(inner))
        ),
        0
    );
    // A lookup gives the ID of the map it holds.
    let inner_id = id(&mut k, &mut t, &m, inner);
    assert_eq!(
        elem(
            &mut k,
            &mut t,
            &m,
            MAP_LOOKUP_ELEM,
            array,
            Some(&key(1)),
            Some(&[0; 4])
        ),
        0
    );
    assert_eq!(value(&m) as u32, inner_id);
    // bpf_fd_htab_map_update_elem: the descriptor, then flags past
    // BPF_EXIST.
    let by_key = create(&mut k, &mut t, &m, outer(HASH_OF_MAPS, 4, 0, inner));
    assert!(by_key < 1024);
    assert_eq!(
        elem_with(
            &mut k,
            &mut t,
            &m,
            MAP_UPDATE_ELEM,
            by_key,
            (Some(&key(7)), Some(&fd(inner))),
            3
        ),
        einval
    );
    assert_eq!(
        elem(
            &mut k,
            &mut t,
            &m,
            MAP_UPDATE_ELEM,
            by_key,
            Some(&key(7)),
            Some(&fd(inner))
        ),
        0
    );
}

#[test]
fn ids_give_descriptors_with_the_access_asked_for() {
    let (mut k, mut t, m) = setup();
    let einval = errno(Errno::EINVAL);
    let eperm = errno(Errno::EPERM);
    let map = make(&mut k, &mut t, &m, map(ARRAY, 4, 8, 4, 0));
    let id = id(&mut k, &mut t, &m, map);
    let next_id = |k: &mut Kernel, t: &mut Thread, start: u32| {
        bpf(k, t, &m, MAP_GET_NEXT_ID, &Attr::default().half(0, start))
    };
    assert_eq!(next_id(&mut k, &mut t, id - 1), 0);
    let mut next = [0; 4];
    m.read(GuestAddr(ATTR + 4), &mut next).unwrap();
    assert_eq!(u32::from_le_bytes(next), id);
    assert_eq!(next_id(&mut k, &mut t, id), errno(Errno::ENOENT));
    assert_eq!(next_id(&mut k, &mut t, 0x7fff_ffff), einval);
    let by_id = |k: &mut Kernel, t: &mut Thread, id: u32, flags: u32| {
        bpf(
            k,
            t,
            &m,
            MAP_GET_FD_BY_ID,
            &Attr::default().half(0, id).half(8, flags),
        )
    };
    assert_eq!(by_id(&mut k, &mut t, id, 1), einval);
    assert_eq!(by_id(&mut k, &mut t, id, F_RDONLY | F_WRONLY), einval);
    assert_eq!(by_id(&mut k, &mut t, 0, 0), errno(Errno::ENOENT));
    // Through a read-only descriptor, nothing is written.
    let readonly = by_id(&mut k, &mut t, id, F_RDONLY);
    assert!(readonly < 1024);
    let key = Some(&[1u8, 0, 0, 0][..]);
    let v = Some(&[7u8; 8][..]);
    assert_eq!(elem(&mut k, &mut t, &m, MAP_UPDATE_ELEM, map, key, v), 0);
    assert_eq!(
        elem(
            &mut k,
            &mut t,
            &m,
            MAP_LOOKUP_ELEM,
            readonly,
            key,
            Some(&[0; 8])
        ),
        0
    );
    assert_eq!(value(&m), u64::from_le_bytes([7; 8]));
    // Each with only the fields it takes: CHECK_ATTR is EINVAL first.
    for (command, key, v) in [
        (MAP_UPDATE_ELEM, key, v),
        (MAP_DELETE_ELEM, key, None),
        (MAP_LOOKUP_AND_DELETE_ELEM, key, v),
        (MAP_FREEZE, None, None),
    ] {
        assert_eq!(elem(&mut k, &mut t, &m, command, readonly, key, v), eperm);
    }
    let batch = Attr::default().half(32, 1).half(36, readonly as u32);
    assert_eq!(bpf(&mut k, &mut t, &m, MAP_UPDATE_BATCH, &batch), eperm);
    // Through a write-only one, nothing is read.
    let writeonly = by_id(&mut k, &mut t, id, F_WRONLY);
    assert!(writeonly < 1024);
    for command in [MAP_LOOKUP_ELEM, MAP_GET_NEXT_KEY] {
        assert_eq!(elem(&mut k, &mut t, &m, command, writeonly, key, v), eperm);
    }
    // The map stays while a descriptor has it.
    assert_eq!(syscall(&mut k, &mut t, &m, CLOSE, [map, 0, 0, 0, 0, 0]), 0);
    assert_eq!(
        elem(
            &mut k,
            &mut t,
            &m,
            MAP_LOOKUP_ELEM,
            readonly,
            key,
            Some(&[0; 8])
        ),
        0
    );
}

#[test]
fn a_frozen_map_is_written_through_no_descriptor() {
    let (mut k, mut t, m) = setup();
    let fd = make(&mut k, &mut t, &m, map(HASH, 4, 8, 4, 0));
    let key = Some(&[1u8, 0, 0, 0][..]);
    let v = Some(&[5u8; 8][..]);
    assert_eq!(elem(&mut k, &mut t, &m, MAP_UPDATE_ELEM, fd, key, v), 0);
    assert_eq!(elem(&mut k, &mut t, &m, MAP_FREEZE, fd, None, None), 0);
    // map_freeze asks for a writable map, which a frozen one is not.
    assert_eq!(
        elem(&mut k, &mut t, &m, MAP_FREEZE, fd, None, None),
        errno(Errno::EPERM)
    );
    assert_eq!(
        elem(&mut k, &mut t, &m, MAP_UPDATE_ELEM, fd, key, v),
        errno(Errno::EPERM)
    );
    assert_eq!(
        elem(&mut k, &mut t, &m, MAP_DELETE_ELEM, fd, key, None),
        errno(Errno::EPERM)
    );
    assert_eq!(
        elem(&mut k, &mut t, &m, MAP_LOOKUP_ELEM, fd, key, Some(&[0; 8])),
        0
    );
    assert_eq!(value(&m), u64::from_le_bytes([5; 8]));
}

#[test]
fn map_information_is_for_a_map_descriptor_and_a_length_linux_knows() {
    let (mut k, mut t, m) = setup();
    let fd = create(
        &mut k,
        &mut t,
        &m,
        map(HASH, 4, 8, 7, 0).bytes(28, b"named\0"),
    );
    assert!(fd < 1024);
    // Up to the length asked for, which comes back.
    assert_eq!(info(&mut k, &mut t, &m, fd, 40), 0);
    let mut got = [0; 40];
    m.read(GuestAddr(INFO), &mut got).unwrap();
    let half = |at: usize| u32::from_le_bytes(got[at..at + 4].try_into().unwrap());
    assert_eq!(
        [half(0), half(8), half(12), half(16), half(20)],
        [HASH, 4, 8, 7, 0]
    );
    assert_eq!(&got[24..30], b"named\0");
    let mut len = [0; 4];
    m.read(GuestAddr(ATTR + 4), &mut len).unwrap();
    assert_eq!(u32::from_le_bytes(len), 40);
    // No descriptor is EBADFD, a file that is no map EINVAL.
    assert_eq!(info(&mut k, &mut t, &m, NO_FD, 40), errno(EBADFD));
    let file = syscall(&mut k, &mut t, &m, 293, [ATTR, 0, 0, 0, 0, 0]); // pipe2
    assert_eq!(file, 0);
    let mut pipe = [0; 4];
    m.read(GuestAddr(ATTR), &mut pipe).unwrap();
    let pipe = u64::from(u32::from_le_bytes(pipe));
    assert_eq!(info(&mut k, &mut t, &m, pipe, 40), errno(Errno::EINVAL));
    // More than a page, or bytes past what Linux knows that are not 0
    // (bpf_check_uarg_tail_zero), are E2BIG.
    assert_eq!(info(&mut k, &mut t, &m, fd, 4097), errno(E2BIG));
    m.write(GuestAddr(INFO + 150), &[1]).unwrap();
    assert_eq!(info(&mut k, &mut t, &m, fd, 200), errno(E2BIG));
    // And a structure that cannot be read for that check is EFAULT.
    let attr = Attr::default()
        .half(0, fd as u32)
        .half(4, 200)
        .word(8, UNMAPPED);
    assert_eq!(
        bpf(&mut k, &mut t, &m, OBJ_GET_INFO_BY_FD, &attr),
        errno(Errno::EFAULT)
    );
}

/// Of the caller's `struct bpf_map_info`, only `hash` and `hash_size` are
/// read, each when the length takes it whole, as master does since
/// 458575e1f2dd. Linux 7.0, which the differential tests run on, reads all
/// of it up to the length, so `bpf.c` does not compare these.
#[test]
fn map_information_reads_only_the_hash_and_its_size_of_the_callers() {
    let (mut k, mut t, m) = setup();
    let fd = create(
        &mut k,
        &mut t,
        &m,
        map(HASH, 4, 8, 7, 0).bytes(28, b"named\0"),
    );
    let einval = errno(Errno::EINVAL);
    let efault = errno(Errno::EFAULT);
    let fill = |at: usize, bytes: &[u8]| {
        m.write(GuestAddr(INFO), &[0; 104]).unwrap();
        m.write(GuestAddr(INFO + at as u64), bytes).unwrap();
    };
    let got = || {
        let mut got = [0; 104];
        m.read(GuestAddr(INFO), &mut got).unwrap();
        got
    };
    // What the map has nothing for (no BTF, not offloaded) is 0, not what
    // the caller had there; bytes past the length are the caller's.
    fill(0, &[0x5a; 104]);
    assert_eq!(info(&mut k, &mut t, &m, fd, 88), 0);
    assert_eq!(&got()[24..30], b"named\0");
    assert_eq!(&got()[40..88], &[0; 48]);
    assert_eq!(&got()[88..], &[0x5a; 16]);
    // Part of `hash` (88 to 95) or of `hash_size` (96 to 99) is not read,
    // and what the length takes of it becomes 0.
    for (at, len) in [(88, 89), (89, 90), (94, 95), (96, 97), (98, 99)] {
        fill(at, &[1]);
        assert_eq!(info(&mut k, &mut t, &m, fd, len), 0, "{at} of {len}");
        assert_eq!(got()[at], 0, "{at} of {len}");
    }
    // The whole of either asks for a SHA-256, which a hash map has none of.
    for (at, len) in [(88, 96), (95, 96), (96, 100), (99, 100)] {
        fill(at, &[1]);
        assert_eq!(info(&mut k, &mut t, &m, fd, len), einval, "{at} of {len}");
    }
    // A structure that runs into an unmapped page gets what comes before
    // it, as nothing was read first.
    fill(0, &[]);
    assert_eq!(info(&mut k, &mut t, &m, fd, 40), 0);
    let whole = got();
    let page_end = DATA + PAGE_SIZE;
    let end = page_end - 12;
    m.write(GuestAddr(end), &[0xaa; 12]).unwrap();
    let short = |len: u32, at: u64| Attr::default().half(0, fd as u32).half(4, len).word(8, at);
    let attr = short(40, end);
    assert_eq!(bpf(&mut k, &mut t, &m, OBJ_GET_INFO_BY_FD, &attr), efault);
    let mut written = [0; 12];
    m.read(GuestAddr(end), &mut written).unwrap();
    assert_eq!(written, whole[..12]);
    // A `hash` that cannot be read is EFAULT with nothing written.
    let at = page_end - 88;
    m.write(GuestAddr(at), &[0xaa; 88]).unwrap();
    let attr = short(96, at);
    assert_eq!(bpf(&mut k, &mut t, &m, OBJ_GET_INFO_BY_FD, &attr), efault);
    let mut kept = [0; 88];
    m.read(GuestAddr(at), &mut kept).unwrap();
    assert_eq!(kept, [0xaa; 88]);
}

/// bpf-prog-map-hash's rows of the errors: the type's and the size's, then
/// the freeze's, then that of a hash that cannot be written.
#[test]
fn map_information_has_a_frozen_arrays_hash() {
    const MAP_FREEZE: u64 = 22;
    let (mut k, mut t, m) = setup();
    let array = create(&mut k, &mut t, &m, map(ARRAY, 4, 5, 3, 0));
    let hash = create(&mut k, &mut t, &m, map(HASH, 4, 8, 4, 0));
    let mut ask = |fd: u64, to: u64, size: u32| {
        m.write(GuestAddr(INFO), &[0; 104]).unwrap();
        m.write(GuestAddr(INFO + 88), &to.to_le_bytes()).unwrap();
        m.write(GuestAddr(INFO + 96), &size.to_le_bytes()).unwrap();
        info(&mut k, &mut t, &m, fd, 104)
    };
    let einval = errno(Errno::EINVAL);
    for size in [0, 31, 33] {
        assert_eq!(ask(array, UNMAPPED, size), einval, "{size}");
    }
    assert_eq!(ask(array, 0, 32), einval);
    assert_eq!(ask(array, UNMAPPED, 32), errno(Errno::EPERM));
    assert_eq!(ask(hash, UNMAPPED, 32), einval);
    for fd in [array, hash] {
        let attr = Attr::default().half(0, fd as u32);
        assert_eq!(bpf(&mut k, &mut t, &m, MAP_FREEZE, &attr), 0);
    }
    let mut ask = |fd: u64, to: u64, size: u32| {
        m.write(GuestAddr(INFO), &[0; 104]).unwrap();
        m.write(GuestAddr(INFO + 88), &to.to_le_bytes()).unwrap();
        m.write(GuestAddr(INFO + 96), &size.to_le_bytes()).unwrap();
        info(&mut k, &mut t, &m, fd, 104)
    };
    let kind = || {
        let mut kind = [0; 4];
        m.read(GuestAddr(INFO), &mut kind).unwrap();
        u32::from_le_bytes(kind)
    };
    assert_eq!(ask(hash, VALUE, 32), einval);
    assert_eq!(ask(array, UNMAPPED, 31), einval);
    // Nothing else is written where the hash cannot be, though its start is.
    assert_eq!(ask(array, UNMAPPED, 32), errno(Errno::EFAULT));
    assert_eq!(kind(), 0);
    let want = crate::sha256::sha256(&[0; 24]);
    let end = DATA + PAGE_SIZE;
    assert_eq!(ask(array, end - 10, 32), errno(Errno::EFAULT));
    let mut start = [0; 10];
    m.read(GuestAddr(end - 10), &mut start).unwrap();
    assert_eq!(start, want[..10]);
    assert_eq!(kind(), 0);
    assert_eq!(ask(array, VALUE, 32), 0);
    let mut got = [0; 32];
    m.read(GuestAddr(VALUE), &mut got).unwrap();
    assert_eq!(got, want);
    assert_eq!(u64::from(kind()), u64::from(ARRAY));
}

/// Where a batch's keys, values and `out_batch` go.
const KEYS: u64 = DATA + 0x600;
const VALUES: u64 = DATA + 0x700;
const BATCH_OUT: u64 = DATA + 0x500;
const BATCH_IN: u64 = DATA + 0x580;

/// The keys `BPF_MAP_GET_NEXT_KEY` walks to from none, of `size` bytes
/// each, and how the walk ends.
fn keys(
    k: &mut Kernel,
    t: &mut Thread,
    m: &AddressSpace,
    fd: u64,
    size: usize,
) -> (Vec<Vec<u8>>, u64) {
    let mut found = Vec::new();
    let first = Attr::default().half(0, fd as u32).word(16, VALUE);
    let mut r = bpf(k, t, m, MAP_GET_NEXT_KEY, &first);
    while r == 0 && found.len() < 32 {
        let mut key = vec![0; size];
        m.read(GuestAddr(VALUE), &mut key).unwrap();
        m.write(GuestAddr(KEY), &key).unwrap();
        found.push(key);
        let next = Attr::default()
            .half(0, fd as u32)
            .word(8, KEY)
            .word(16, VALUE);
        r = bpf(k, t, m, MAP_GET_NEXT_KEY, &next);
    }
    (found, r)
}

/// An LRU hash's keys, sorted, as `bpf.c`'s `keys` prints them.
fn lru_keys(k: &mut Kernel, t: &mut Thread, m: &AddressSpace, fd: u64) -> Vec<u32> {
    let (found, end) = keys(k, t, m, fd, 4);
    assert_eq!(end, errno(Errno::ENOENT));
    let mut keys: Vec<u32> = found
        .iter()
        .map(|key| u32::from_le_bytes(key[..4].try_into().unwrap()))
        .collect();
    keys.sort_unstable();
    keys
}

/// `BPF_MAP_UPDATE_ELEM` of a `u32` key and a `u64` value.
fn put(
    k: &mut Kernel,
    t: &mut Thread,
    m: &AddressSpace,
    fd: u64,
    key: u32,
    value: u64,
    flags: u64,
) -> u64 {
    let kv = (Some(&key.to_le_bytes()[..]), Some(&value.to_le_bytes()[..]));
    elem_with(k, t, m, MAP_UPDATE_ELEM, fd, kv, flags)
}

/// A batch's count, as the command gave it back.
fn count(m: &AddressSpace) -> u32 {
    let mut b = [0; 4];
    m.read(GuestAddr(ATTR + 32), &mut b).unwrap();
    u32::from_le_bytes(b)
}

/// `bpf.c`'s `case_lru`, on one CPU's lists as Linux's `bpf_lru_list.c`
/// keeps them: which keys a full map gives up as new ones come.
#[test]
fn a_full_lru_hash_gives_up_the_keys_linux_s_lists_give_up() {
    // Four entries take one free element at a time on any machine of two
    // CPUs or more, as the differential case says; one CPU would take two.
    for cpus in [2, 4, 8, 64] {
        lru_case(cpus);
    }
}

fn lru_case(cpus: usize) {
    let (mut k, mut t, m) = on(Arc::new(Cpus(cpus)));
    let einval = errno(Errno::EINVAL);
    let lru = |flags: u32| map(LRU_HASH, 4, 8, 4, flags);
    // An LRU hash is always preallocated (ENOTSUPP), and lists of each
    // CPU's own are on no one NUMA node.
    assert_eq!(
        create(&mut k, &mut t, &m, lru(F_NO_PREALLOC)),
        errno(ENOTSUPP)
    );
    assert_eq!(
        create(&mut k, &mut t, &m, lru(F_NO_COMMON_LRU | F_NUMA_NODE)),
        einval
    );
    assert_eq!(create(&mut k, &mut t, &m, lru(F_MMAPABLE)), einval);
    assert_eq!(
        create(&mut k, &mut t, &m, map(LRU_HASH, 0, 8, 4, 0)),
        einval
    );
    assert_eq!(
        create(&mut k, &mut t, &m, map(LRU_HASH, 4, 1 << 22, 4, 0)),
        errno(E2BIG)
    );
    let fd = make(&mut k, &mut t, &m, lru(0));
    for key in 1..=5 {
        assert_eq!(put(&mut k, &mut t, &m, fd, key, key.into(), 0), 0);
    }
    assert_eq!(lru_keys(&mut k, &mut t, &m, fd), [2, 3, 4, 5]);
    assert_eq!(put(&mut k, &mut t, &m, fd, 2, 20, 0), 0);
    assert_eq!(lru_keys(&mut k, &mut t, &m, fd), [2, 3, 4, 5]);
    // The replaced key is referenced, so the oldest other goes.
    assert_eq!(put(&mut k, &mut t, &m, fd, 6, 6, 0), 0);
    assert_eq!(lru_keys(&mut k, &mut t, &m, fd), [2, 4, 5, 6]);
    // htab_lru_map_update_elem takes an element before it checks the
    // flags: a refused update still costs a key.
    assert_eq!(put(&mut k, &mut t, &m, fd, 6, 60, NOEXIST), errno(EEXIST));
    assert_eq!(lru_keys(&mut k, &mut t, &m, fd), [2, 5, 6]);
    assert_eq!(
        put(&mut k, &mut t, &m, fd, 9, 9, EXIST),
        errno(Errno::ENOENT)
    );
    assert_eq!(lru_keys(&mut k, &mut t, &m, fd), [2, 5, 6]);
    let six = Some(&6u32.to_le_bytes()[..]);
    assert_eq!(
        elem(&mut k, &mut t, &m, MAP_LOOKUP_ELEM, fd, six, Some(&[0; 8])),
        0
    );
    assert_eq!(value(&m), 6);
    let five = Some(&5u32.to_le_bytes()[..]);
    assert_eq!(elem(&mut k, &mut t, &m, MAP_DELETE_ELEM, fd, five, None), 0);
    assert_eq!(
        elem(&mut k, &mut t, &m, MAP_DELETE_ELEM, fd, five, None),
        errno(Errno::ENOENT)
    );
    assert_eq!(lru_keys(&mut k, &mut t, &m, fd), [2, 6]);
    for key in 7..=9 {
        assert_eq!(put(&mut k, &mut t, &m, fd, key, key.into(), 0), 0);
    }
    assert_eq!(lru_keys(&mut k, &mut t, &m, fd), [6, 7, 8, 9]);
    let eight = Some(&8u32.to_le_bytes()[..]);
    assert_eq!(
        elem(
            &mut k,
            &mut t,
            &m,
            MAP_LOOKUP_AND_DELETE_ELEM,
            fd,
            eight,
            Some(&[0; 8])
        ),
        0
    );
    assert_eq!(value(&m), 8);
    assert_eq!(lru_keys(&mut k, &mut t, &m, fd), [6, 7, 9]);
    // Many more, every third replaced and so referenced: the lists rotate
    // and shrink.
    for key in 10..=30u32 {
        assert_eq!(put(&mut k, &mut t, &m, fd, key, key.into(), 0), 0);
        if key % 3 == 0 {
            assert_eq!(put(&mut k, &mut t, &m, fd, key, u64::from(key) + 100, 0), 0);
        }
    }
    assert_eq!(lru_keys(&mut k, &mut t, &m, fd), [28, 29, 30]);
    // Batches: six updated, then everything looked up and deleted.
    let batch_keys: Vec<u8> = (40u32..48).flat_map(u32::to_le_bytes).collect();
    m.write(GuestAddr(KEYS), &batch_keys).unwrap();
    m.write(GuestAddr(VALUES), &[0; 64]).unwrap();
    let update = Attr::default()
        .word(16, KEYS)
        .word(24, VALUES)
        .half(32, 6)
        .half(36, fd as u32);
    assert_eq!(bpf(&mut k, &mut t, &m, MAP_UPDATE_BATCH, &update), 0);
    assert_eq!(count(&m), 6);
    assert_eq!(lru_keys(&mut k, &mut t, &m, fd), [30, 43, 44, 45]);
    let take = Attr::default()
        .word(8, BATCH_OUT)
        .word(16, KEYS)
        .word(24, VALUES)
        .half(32, 8)
        .half(36, fd as u32);
    assert_eq!(
        bpf(&mut k, &mut t, &m, MAP_LOOKUP_AND_DELETE_BATCH, &take),
        errno(Errno::ENOENT)
    );
    assert_eq!(count(&m), 4);
    let mut taken = [0; 16];
    m.read(GuestAddr(KEYS), &mut taken).unwrap();
    let mut taken: Vec<u32> = taken
        .chunks(4)
        .map(|b| u32::from_le_bytes(b.try_into().unwrap()))
        .collect();
    taken.sort_unstable();
    assert_eq!(taken, [30, 43, 44, 45]);
    assert_eq!(lru_keys(&mut k, &mut t, &m, fd), [] as [u32; 0]);
    // Lists for each CPU: one entry is one for each, so this CPU holds
    // one key.
    let own = make(&mut k, &mut t, &m, map(LRU_HASH, 4, 8, 1, F_NO_COMMON_LRU));
    for key in 1..=3 {
        assert_eq!(put(&mut k, &mut t, &m, own, key, key.into(), 0), 0);
    }
    assert_eq!(lru_keys(&mut k, &mut t, &m, own), [3]);
}

/// An LPM trie's key: a prefix length, then an IPv4 address.
fn v4(address: [u8; 4], length: u32) -> [u8; 8] {
    let mut key = [0; 8];
    key[..4].copy_from_slice(&length.to_le_bytes());
    key[4..].copy_from_slice(&address);
    key
}

/// `bpf.c`'s `case_lpm`, of IPv4 keys: what a trie takes, the longest
/// prefix a lookup finds, the order of its next keys, and its batches.
#[test]
fn an_lpm_trie_finds_the_longest_prefix_and_walks_its_keys_in_linux_s_order() {
    let (mut k, mut t, m) = setup();
    let einval = errno(Errno::EINVAL);
    let trie =
        |key: u32, value: u32, entries: u32, flags: u32| map(LPM_TRIE, key, value, entries, flags);
    // A prefix length and 1 to 256 bytes, a value up to what one kmalloc
    // holds with the node, entries, and BPF_F_NO_PREALLOC, which it must
    // have, with its own flags alone.
    for attr in [
        trie(4, 4, 10, F_NO_PREALLOC),
        trie(261, 4, 10, F_NO_PREALLOC),
        trie(8, 0, 10, F_NO_PREALLOC),
        trie(8, (1 << 22) - 279, 10, F_NO_PREALLOC),
        trie(8, 4, 0, F_NO_PREALLOC),
        trie(8, 4, 10, 0),
        trie(8, 4, 10, F_NO_PREALLOC | F_ZERO_SEED),
        trie(8, 4, 10, F_NO_PREALLOC | F_MMAPABLE),
        trie(8, 4, 10, F_NO_PREALLOC | F_RDONLY_PROG | F_WRONLY_PROG),
    ] {
        assert_eq!(create(&mut k, &mut t, &m, attr), einval);
    }
    for key in [5, 260] {
        make(&mut k, &mut t, &m, trie(key, 4, 10, F_NO_PREALLOC));
    }
    let fd = make(&mut k, &mut t, &m, trie(8, 4, 6, F_NO_PREALLOC));
    let put = |k: &mut Kernel, t: &mut Thread, a: [u8; 4], length: u32, v: u32, flags: u64| {
        let kv = (Some(&v4(a, length)[..]), Some(&v.to_le_bytes()[..]));
        elem_with(k, t, &m, MAP_UPDATE_ELEM, fd, kv, flags)
    };
    // What a lookup finds, or its error.
    let find = |k: &mut Kernel, t: &mut Thread, a: [u8; 4], length: u32| {
        let r = elem(
            k,
            t,
            &m,
            MAP_LOOKUP_ELEM,
            fd,
            Some(&v4(a, length)),
            Some(&[0; 4]),
        );
        if r == 0 { Ok(value(&m) as u32) } else { Err(r) }
    };
    let order = |k: &mut Kernel, t: &mut Thread| {
        let (found, end) = keys(k, t, &m, fd, 8);
        assert_eq!(end, errno(Errno::ENOENT));
        found
            .iter()
            .map(|key| {
                (
                    key[4..].to_vec(),
                    u32::from_le_bytes(key[..4].try_into().unwrap()),
                )
            })
            .collect::<Vec<_>>()
    };
    let key = |a: [u8; 4], length: u32| (a.to_vec(), length);
    let enoent = Err(errno(Errno::ENOENT));
    assert_eq!(order(&mut k, &mut t), []);
    assert_eq!(put(&mut k, &mut t, [192, 168, 0, 0], 16, 1, NOEXIST), 0);
    assert_eq!(put(&mut k, &mut t, [192, 168, 0, 0], 24, 2, 0), 0);
    assert_eq!(put(&mut k, &mut t, [192, 168, 128, 0], 24, 3, 0), 0);
    assert_eq!(put(&mut k, &mut t, [192, 168, 1, 0], 24, 5, 0), 0);
    assert_eq!(find(&mut k, &mut t, [192, 168, 0, 7], 32), Ok(2));
    assert_eq!(find(&mut k, &mut t, [192, 168, 1, 7], 32), Ok(5));
    assert_eq!(find(&mut k, &mut t, [192, 168, 128, 1], 32), Ok(3));
    assert_eq!(find(&mut k, &mut t, [192, 168, 200, 1], 32), Ok(1));
    // The key's own length bounds the prefix it finds.
    assert_eq!(find(&mut k, &mut t, [192, 168, 0, 0], 23), Ok(1));
    assert_eq!(find(&mut k, &mut t, [192, 168, 0, 0], 15), enoent);
    assert_eq!(find(&mut k, &mut t, [10, 0, 0, 1], 32), enoent);
    assert_eq!(find(&mut k, &mut t, [192, 168, 0, 0], 33), enoent);
    // trie_get_next_key: the longer prefixes first, in post-order.
    let four = [
        key([192, 168, 0, 0], 24),
        key([192, 168, 1, 0], 24),
        key([192, 168, 128, 0], 24),
        key([192, 168, 0, 0], 16),
    ];
    assert_eq!(order(&mut k, &mut t), four);
    // The next key of one it does not hold, or of no prefix it could, is
    // the first.
    for (a, length) in [([192, 168, 0, 0], 23), ([0, 0, 0, 0], 40)] {
        m.write(GuestAddr(KEY), &v4(a, length)).unwrap();
        let next = Attr::default()
            .half(0, fd as u32)
            .word(8, KEY)
            .word(16, VALUE);
        assert_eq!(bpf(&mut k, &mut t, &m, MAP_GET_NEXT_KEY, &next), 0);
        let mut got = [0; 8];
        m.read(GuestAddr(VALUE), &mut got).unwrap();
        assert_eq!(got, v4([192, 168, 0, 0], 24));
    }
    assert_eq!(
        put(&mut k, &mut t, [192, 168, 0, 0], 16, 9, NOEXIST),
        errno(EEXIST)
    );
    assert_eq!(
        put(&mut k, &mut t, [192, 168, 0, 0], 23, 4, EXIST),
        errno(Errno::ENOENT)
    );
    assert_eq!(put(&mut k, &mut t, [192, 168, 0, 0], 23, 4, NOEXIST), 0);
    assert_eq!(put(&mut k, &mut t, [192, 168, 0, 0], 33, 4, 0), einval);
    // The key's bits past its prefix are kept as given.
    assert_eq!(put(&mut k, &mut t, [10, 1, 2, 3], 8, 6, 0), 0);
    // Full: a new key is ENOSPC, a key it holds is replaced.
    assert_eq!(
        put(&mut k, &mut t, [11, 0, 0, 0], 8, 7, 0),
        errno(Errno::ENOSPC)
    );
    assert_eq!(
        put(&mut k, &mut t, [11, 0, 0, 0], 8, 7, EXIST),
        errno(Errno::ENOENT)
    );
    assert_eq!(put(&mut k, &mut t, [10, 9, 9, 9], 8, 8, EXIST), 0);
    assert_eq!(
        order(&mut k, &mut t),
        [
            key([10, 9, 9, 9], 8),
            key([192, 168, 0, 0], 24),
            key([192, 168, 1, 0], 24),
            key([192, 168, 0, 0], 23),
            key([192, 168, 128, 0], 24),
            key([192, 168, 0, 0], 16),
        ]
    );
    let take = |k: &mut Kernel, t: &mut Thread, a: [u8; 4], length: u32| {
        elem(k, t, &m, MAP_DELETE_ELEM, fd, Some(&v4(a, length)), None)
    };
    assert_eq!(take(&mut k, &mut t, [192, 168, 0, 0], 23), 0);
    assert_eq!(
        take(&mut k, &mut t, [192, 168, 0, 0], 23),
        errno(Errno::ENOENT)
    );
    assert_eq!(take(&mut k, &mut t, [192, 168, 0, 0], 33), einval);
    assert_eq!(
        take(&mut k, &mut t, [192, 168, 2, 0], 24),
        errno(Errno::ENOENT)
    );
    assert_eq!(take(&mut k, &mut t, [192, 168, 0, 0], 24), 0);
    assert_eq!(take(&mut k, &mut t, [192, 168, 0, 0], 16), 0);
    assert_eq!(find(&mut k, &mut t, [192, 168, 0, 9], 32), enoent);
    assert_eq!(find(&mut k, &mut t, [192, 168, 1, 9], 32), Ok(5));
    assert_eq!(
        order(&mut k, &mut t),
        [
            key([10, 9, 9, 9], 8),
            key([192, 168, 1, 0], 24),
            key([192, 168, 128, 0], 24),
        ]
    );
    // A trie has no lookup and delete of its own.
    assert_eq!(
        elem(
            &mut k,
            &mut t,
            &m,
            MAP_LOOKUP_AND_DELETE_ELEM,
            fd,
            Some(&v4([10, 0, 0, 0], 8)),
            Some(&[0; 4])
        ),
        errno(ENOTSUPP)
    );
    // Its batches are the generic ones, which follow the next keys.
    let batch = |at: u64, count: u32| {
        Attr::default()
            .word(0, at)
            .word(8, BATCH_OUT)
            .word(16, KEYS)
            .word(24, VALUES)
            .half(32, count)
            .half(36, fd as u32)
    };
    let read = |at: u64, len: usize| {
        let mut b = vec![0; len];
        m.read(GuestAddr(at), &mut b).unwrap();
        b
    };
    assert_eq!(bpf(&mut k, &mut t, &m, MAP_LOOKUP_BATCH, &batch(0, 2)), 0);
    assert_eq!(count(&m), 2);
    assert_eq!(
        read(KEYS, 16),
        [v4([10, 9, 9, 9], 8), v4([192, 168, 1, 0], 24)].concat()
    );
    assert_eq!(
        read(VALUES, 8),
        [8u32.to_le_bytes(), 5u32.to_le_bytes()].concat()
    );
    let last = read(BATCH_OUT, 8);
    assert_eq!(last, v4([192, 168, 1, 0], 24));
    m.write(GuestAddr(BATCH_IN), &last).unwrap();
    assert_eq!(
        bpf(&mut k, &mut t, &m, MAP_LOOKUP_BATCH, &batch(BATCH_IN, 8)),
        errno(Errno::ENOENT)
    );
    assert_eq!(count(&m), 1);
    assert_eq!(read(KEYS, 8), v4([192, 168, 128, 0], 24));
    assert_eq!(read(VALUES, 4), 3u32.to_le_bytes());
    // No lookup and delete batch: the count is left as it was.
    assert_eq!(
        bpf(
            &mut k,
            &mut t,
            &m,
            MAP_LOOKUP_AND_DELETE_BATCH,
            &batch(0, 2)
        ),
        errno(ENOTSUPP)
    );
    assert_eq!(count(&m), 2);
    // An update batch stops at the key it refuses, a delete batch at the
    // one it does not hold, each with the count of those done.
    let three = [
        v4([172, 16, 0, 0], 12),
        v4([172, 16, 0, 0], 40),
        v4([172, 17, 0, 0], 16),
    ];
    m.write(GuestAddr(KEYS), &three.concat()).unwrap();
    let values: Vec<u8> = [20u32, 21, 22]
        .iter()
        .flat_map(|v| v.to_le_bytes())
        .collect();
    m.write(GuestAddr(VALUES), &values).unwrap();
    assert_eq!(
        bpf(&mut k, &mut t, &m, MAP_UPDATE_BATCH, &batch(0, 3)),
        einval
    );
    assert_eq!(count(&m), 1);
    assert_eq!(find(&mut k, &mut t, [172, 16, 5, 5], 32), Ok(20));
    m.write(GuestAddr(KEYS + 8), &v4([192, 168, 1, 0], 24))
        .unwrap();
    assert_eq!(
        bpf(&mut k, &mut t, &m, MAP_DELETE_BATCH, &batch(0, 3)),
        errno(Errno::ENOENT)
    );
    assert_eq!(count(&m), 2);
    assert_eq!(
        order(&mut k, &mut t),
        [key([10, 9, 9, 9], 8), key([192, 168, 128, 0], 24)]
    );
}

const MMAP: u64 = 9;
const MPROTECT: u64 = 10;
const MUNMAP: u64 = 11;
const MAP_SHARED: u64 = 1;
const MAP_PRIVATE: u64 = 2;
const PROT_READ: u64 = 1;
const PROT_WRITE: u64 = 2;
const PROT_EXEC: u64 = 4;

/// `mmap` of `[fd, len, prot, flags, offset]` at an address of the
/// kernel's choice.
fn mmap(
    k: &mut Kernel,
    t: &mut Thread,
    m: &AddressSpace,
    [fd, len, prot, flags, offset]: [u64; 5],
) -> u64 {
    syscall(k, t, m, MMAP, [0, len, prot, flags, fd, offset])
}

#[test]
fn a_mappable_arrays_mapping_shows_its_values() {
    let (mut k, mut t, m) = setup();
    // A VMA's open and close reach the map only from a thread the kernel
    // runs, as Linux's `current`.
    k.enter_thread(t.tid);
    // 300 values of 12 bytes, 16 apart: two pages.
    let fd = make(&mut k, &mut t, &m, map(ARRAY, 4, 12, 300, F_MMAPABLE));
    let key = Some(&[1u8, 0, 0, 0][..]);
    assert_eq!(
        elem(&mut k, &mut t, &m, MAP_UPDATE_ELEM, fd, key, Some(&[7; 12])),
        0
    );
    let at = mmap(
        &mut k,
        &mut t,
        &m,
        [fd, 2 * PAGE_SIZE, PROT_READ | PROT_WRITE, MAP_SHARED, 0],
    );
    assert!(at < u64::MAX - 4095, "mmap: {at:#x}");
    let mut seen = [0; 16];
    m.read(GuestAddr(at + 16), &mut seen).unwrap();
    assert_eq!(seen, [7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 0, 0, 0, 0]);
    // `/proc/<pid>/maps` shows the device and inode the descriptor's
    // `fstat` gives.
    let vma = m.view().vma_from(at).unwrap();
    assert_eq!(vma.start, at);
    assert_eq!(
        vma.identity,
        (
            crate::files::Internal::AnonInodes.device(),
            crate::files::anon_inode()
        )
    );
    m.write(GuestAddr(at + 299 * 16), &[3; 8]).unwrap();
    let last = Some(&299u32.to_le_bytes()[..]);
    assert_eq!(
        elem(
            &mut k,
            &mut t,
            &m,
            MAP_LOOKUP_ELEM,
            fd,
            last,
            Some(&[0; 12])
        ),
        0
    );
    assert_eq!(value(&m), u64::from_le_bytes([3; 8]));
    // And what an update writes, the mapping shows.
    let third = Some(&3u32.to_le_bytes()[..]);
    assert_eq!(
        elem(
            &mut k,
            &mut t,
            &m,
            MAP_UPDATE_ELEM,
            fd,
            third,
            Some(&[9; 12])
        ),
        0
    );
    m.read(GuestAddr(at + 48), &mut seen).unwrap();
    assert_eq!(seen[..12], [9; 12]);
    // Nothing executes it, and it never grows.
    assert_eq!(
        syscall(
            &mut k,
            &mut t,
            &m,
            MPROTECT,
            [at, PAGE_SIZE, PROT_READ | PROT_EXEC, 0, 0, 0]
        ),
        errno(Errno::EACCES)
    );
    // A mapping that writes holds a freeze off until it goes.
    assert_eq!(
        elem(&mut k, &mut t, &m, MAP_FREEZE, fd, None, None),
        errno(Errno(16))
    );
    assert_eq!(
        syscall(
            &mut k,
            &mut t,
            &m,
            MUNMAP,
            [at + PAGE_SIZE, PAGE_SIZE, 0, 0, 0, 0]
        ),
        0
    );
    assert_eq!(
        elem(&mut k, &mut t, &m, MAP_FREEZE, fd, None, None),
        errno(Errno(16))
    );
    assert_eq!(
        syscall(&mut k, &mut t, &m, MUNMAP, [at, PAGE_SIZE, 0, 0, 0, 0]),
        0
    );
    assert_eq!(elem(&mut k, &mut t, &m, MAP_FREEZE, fd, None, None), 0);
    // A frozen map maps only to be read, and that mapping never writes.
    assert_eq!(
        mmap(
            &mut k,
            &mut t,
            &m,
            [fd, PAGE_SIZE, PROT_READ | PROT_WRITE, MAP_SHARED, 0]
        ),
        errno(Errno::EPERM)
    );
    let at = mmap(
        &mut k,
        &mut t,
        &m,
        [fd, PAGE_SIZE, PROT_READ, MAP_SHARED, 0],
    );
    assert!(at < u64::MAX - 4095, "mmap: {at:#x}");
    assert_eq!(
        syscall(
            &mut k,
            &mut t,
            &m,
            MPROTECT,
            [at, PAGE_SIZE, PROT_READ | PROT_WRITE, 0, 0, 0]
        ),
        errno(Errno::EACCES)
    );
}

#[test]
fn a_map_maps_only_as_linux_s_bpf_map_mmap_lets_it() {
    let (mut k, mut t, m) = setup();
    let fd = make(&mut k, &mut t, &m, map(ARRAY, 4, 12, 300, F_MMAPABLE));
    let mut try_map = |fd, len, prot, flags, offset| {
        let r = mmap(&mut k, &mut t, &m, [fd, len, prot, flags, offset]);
        if r < u64::MAX - 4095 { 0 } else { r }
    };
    assert_eq!(try_map(fd, PAGE_SIZE, PROT_READ, MAP_SHARED, PAGE_SIZE), 0);
    assert_eq!(
        try_map(fd, PAGE_SIZE, PROT_READ, MAP_SHARED, 2 * PAGE_SIZE),
        errno(Errno::EINVAL)
    );
    assert_eq!(
        try_map(fd, 3 * PAGE_SIZE, PROT_READ, MAP_SHARED, 0),
        errno(Errno::EINVAL)
    );
    assert_eq!(
        try_map(fd, PAGE_SIZE, PROT_READ, MAP_PRIVATE, 0),
        errno(Errno::EINVAL)
    );
    // Its anonymous inode's file system runs nothing.
    assert_eq!(
        try_map(fd, PAGE_SIZE, PROT_READ | PROT_EXEC, MAP_SHARED, 0),
        errno(Errno::EPERM)
    );
    let plain = make(&mut k, &mut t, &m, map(ARRAY, 4, 8, 4, 0));
    let hash = make(&mut k, &mut t, &m, map(HASH, 4, 8, 4, 0));
    let read_only = make(
        &mut k,
        &mut t,
        &m,
        map(ARRAY, 4, 8, 4, F_MMAPABLE | F_RDONLY_PROG),
    );
    let mut try_map = |fd, prot| {
        let r = mmap(&mut k, &mut t, &m, [fd, PAGE_SIZE, prot, MAP_SHARED, 0]);
        if r < u64::MAX - 4095 { 0 } else { r }
    };
    assert_eq!(try_map(plain, PROT_READ), errno(Errno::EINVAL));
    assert_eq!(try_map(hash, PROT_READ), errno(ENOTSUPP));
    assert_eq!(
        try_map(read_only, PROT_READ | PROT_WRITE),
        errno(Errno::EACCES)
    );
    assert_eq!(try_map(read_only, PROT_READ), 0);
    // A descriptor open only for reading maps nothing shared, and one only
    // for writing nothing at all.
    let id = id(&mut k, &mut t, &m, fd);
    let by_id = |k: &mut Kernel, t: &mut Thread, flags| {
        bpf(
            k,
            t,
            &m,
            MAP_GET_FD_BY_ID,
            &Attr::default().half(0, id).half(8, flags),
        )
    };
    let ro = by_id(&mut k, &mut t, F_RDONLY);
    let wo = by_id(&mut k, &mut t, F_WRONLY);
    let mut try_map = |fd, prot| {
        let r = mmap(&mut k, &mut t, &m, [fd, PAGE_SIZE, prot, MAP_SHARED, 0]);
        if r < u64::MAX - 4095 { 0 } else { r }
    };
    assert_eq!(try_map(ro, PROT_READ), errno(Errno::EINVAL));
    assert_eq!(try_map(ro, PROT_READ | PROT_WRITE), errno(Errno::EACCES));
    assert_eq!(try_map(wo, PROT_READ), errno(Errno::EACCES));
}

/// A map's descriptor has the one anonymous inode an eventfd's and an
/// epoll's descriptors have too (`anon_inode_getfd`), on the anonymous
/// inodes' device, with its file type hidden.
#[test]
fn a_map_shares_the_anonymous_inode() {
    const FSTAT: u64 = 5;
    const STAT: u64 = DATA + 0xe00;
    let (mut k, mut t, m) = setup();
    let fd = make(&mut k, &mut t, &m, map(ARRAY, 4, 8, 4, 0));
    let eventfd = syscall(&mut k, &mut t, &m, 290, [0, 0, 0, 0, 0, 0]);
    let epoll = syscall(&mut k, &mut t, &m, 291, [0, 0, 0, 0, 0, 0]);
    let mut seen = Vec::new();
    for fd in [fd, eventfd, epoll] {
        assert_eq!(
            syscall(&mut k, &mut t, &m, FSTAT, [fd, STAT, 0, 0, 0, 0]),
            0
        );
        let device = m.read_u64(GuestAddr(STAT)).unwrap();
        let inode = m.read_u64(GuestAddr(STAT + 8)).unwrap();
        let mut mode = [0; 4];
        m.read(GuestAddr(STAT + 24), &mut mode).unwrap();
        seen.push((device, inode, u32::from_le_bytes(mode)));
    }
    let shared = (
        crate::files::Internal::AnonInodes.device(),
        crate::files::anon_inode(),
        0o600,
    );
    assert_ne!(shared.1, 0);
    assert_eq!(seen, [shared; 3]);
}

/// A mapping that replaces a writable mapping of a map (`MAP_FIXED`)
/// closes it, so only the new one holds a freeze off.
#[test]
fn a_fixed_mapping_over_a_writable_one_closes_it() {
    const MAP_FIXED: u64 = 0x10;
    let (mut k, mut t, m) = setup();
    k.enter_thread(t.tid);
    let fd = make(&mut k, &mut t, &m, map(ARRAY, 4, 8, 4, F_MMAPABLE));
    let rw = PROT_READ | PROT_WRITE;
    let at = mmap(&mut k, &mut t, &m, [fd, PAGE_SIZE, rw, MAP_SHARED, 0]);
    assert!(at < u64::MAX - 4095, "mmap: {at:#x}");
    // A writable one over it: still one.
    let fixed = syscall(
        &mut k,
        &mut t,
        &m,
        MMAP,
        [at, PAGE_SIZE, rw, MAP_SHARED | MAP_FIXED, fd, 0],
    );
    assert_eq!(fixed, at);
    assert_eq!(
        elem(&mut k, &mut t, &m, MAP_FREEZE, fd, None, None),
        errno(Errno(16))
    );
    // A read-only one over that: none.
    let fixed = syscall(
        &mut k,
        &mut t,
        &m,
        MMAP,
        [at, PAGE_SIZE, PROT_READ, MAP_SHARED | MAP_FIXED, fd, 0],
    );
    assert_eq!(fixed, at);
    assert_eq!(elem(&mut k, &mut t, &m, MAP_FREEZE, fd, None, None), 0);
}

/// What `mmap` undoes a mapping with when its `MADV_DONTDUMP` fails: an
/// unmap of the address space itself, which closes the VMA as `munmap`'s
/// does (`PageSource::closed`), so the map counts it no more.
#[test]
fn an_unmap_of_the_space_closes_a_writable_mapping() {
    let (mut k, mut t, m) = setup();
    k.enter_thread(t.tid);
    let fd = make(&mut k, &mut t, &m, map(ARRAY, 4, 8, 4, F_MMAPABLE));
    let at = mmap(
        &mut k,
        &mut t,
        &m,
        [fd, PAGE_SIZE, PROT_READ | PROT_WRITE, MAP_SHARED, 0],
    );
    assert!(at < u64::MAX - 4095, "mmap: {at:#x}");
    assert_eq!(
        elem(&mut k, &mut t, &m, MAP_FREEZE, fd, None, None),
        errno(Errno(16))
    );
    m.unmap_shared(GuestAddr(at), PAGE_SIZE).unwrap();
    assert_eq!(elem(&mut k, &mut t, &m, MAP_FREEZE, fd, None, None), 0);
}

const OBJ_PIN: u64 = 6;
const OBJ_GET: u64 = 7;
const F_PATH_FD: u32 = 1 << 14;

/// A `BPF_OBJ` attribute: the path at `path`, the descriptor and flags.
fn object(path: u64, fd: u64, flags: u32) -> Attr {
    Attr::default()
        .word(0, path)
        .half(8, fd as u32)
        .half(12, flags)
}

/// Too long a name for a pinned map is told before its mount or its file system
/// refuses one, once its directory is found.
#[test]
fn a_name_too_long_for_a_pinned_map_is_told_first() {
    let long = "x".repeat(256);
    for read_only in [false, true] {
        let (mut k, mut t, m) = setup();
        let put = |at: u64, text: &str| {
            m.write(GuestAddr(DATA + at), format!("{text}\0").as_bytes())
                .unwrap();
            DATA + at
        };
        let (dir, kind) = (put(0xa00, "/pins"), put(0xa20, "bpf"));
        assert_eq!(syscall(&mut k, &mut t, &m, 83, [dir, 0o755, 0, 0, 0, 0]), 0);
        let mut mount = |flags| syscall(&mut k, &mut t, &m, 165, [kind, dir, kind, flags, 0, 0]);
        assert_eq!(mount(0), 0);
        if read_only {
            assert_eq!(mount(1 | 32), 0);
        }
        let file = put(0xa40, "/file");
        let made = syscall(&mut k, &mut t, &m, 2, [file, 0o101, 0o600, 0, 0, 0]);
        assert!(made < 100, "{made}");
        let fd = make(&mut k, &mut t, &m, map(ARRAY, 4, 8, 4, 0));
        for (path, expected) in [
            (format!("/pins/{long}"), 36),
            (format!("/{long}"), 36),
            (format!("/pins/none/{long}"), 2),
            (format!("/pins/none/{long}/m/"), 2),
            (format!("/file/{long}"), 20),
            ("/file/m".to_string(), 20),
        ] {
            let at = put(0xc00, &path);
            let got = bpf(&mut k, &mut t, &m, OBJ_PIN, &object(at, fd, 0));
            assert_eq!(got, errno(Errno(expected)), "{read_only} {}", path.len());
        }
    }
}

#[test]
fn a_pinned_map_stays_in_a_bpf_file_system_until_its_name_goes() {
    let (mut k, mut t, m) = setup();
    let put = |at: u64, text: &str| {
        m.write(GuestAddr(DATA + at), format!("{text}\0").as_bytes())
            .unwrap();
        DATA + at
    };
    let (dir, bpf_kind, options) = (
        put(0xa00, "/pins"),
        put(0xa20, "bpf"),
        put(0xa40, "mode=0700,uid=5"),
    );
    let (pinned, dotted, plain) = (
        put(0xa80, "/pins/m"),
        put(0xaa0, "/pins/a.b"),
        put(0xac0, "/m"),
    );
    let (made, file, relative) = (
        put(0xae0, "/pins/d"),
        put(0xb00, "/pins/f"),
        put(0xb20, "m"),
    );
    assert_eq!(syscall(&mut k, &mut t, &m, 83, [dir, 0o755, 0, 0, 0, 0]), 0);
    assert_eq!(
        syscall(
            &mut k,
            &mut t,
            &m,
            165,
            [bpf_kind, dir, bpf_kind, 0, options, 0]
        ),
        0
    );
    let fd = make(&mut k, &mut t, &m, map(ARRAY, 4, 8, 4, 0));
    let pinned_id = id(&mut k, &mut t, &m, fd);
    assert_eq!(bpf(&mut k, &mut t, &m, OBJ_PIN, &object(pinned, fd, 0)), 0);
    assert_eq!(
        bpf(&mut k, &mut t, &m, OBJ_PIN, &object(pinned, fd, 0)),
        errno(Errno::EEXIST)
    );
    assert_eq!(
        bpf(&mut k, &mut t, &m, OBJ_PIN, &object(dotted, fd, 0)),
        errno(Errno::EPERM)
    );
    assert_eq!(
        bpf(&mut k, &mut t, &m, OBJ_PIN, &object(plain, fd, 0)),
        errno(Errno::EPERM)
    );
    assert_eq!(
        bpf(&mut k, &mut t, &m, OBJ_PIN, &object(file, NO_FD, 0)),
        errno(Errno::EINVAL)
    );
    assert_eq!(
        bpf(&mut k, &mut t, &m, OBJ_PIN, &object(file, fd, 1 << 3)),
        errno(Errno::EINVAL)
    );
    let past = object(file, fd, 0).half(20, 1);
    assert_eq!(
        bpf(&mut k, &mut t, &m, OBJ_PIN, &past),
        errno(Errno::EINVAL)
    );
    // A get gives the same map, with the access asked.
    let got = bpf(&mut k, &mut t, &m, OBJ_GET, &object(pinned, 0, 0));
    assert!(got < 1024, "get: {got:#x}");
    assert_eq!(id(&mut k, &mut t, &m, got), pinned_id);
    assert_eq!(
        bpf(&mut k, &mut t, &m, OBJ_GET, &object(pinned, fd, 0)),
        errno(Errno::EINVAL)
    );
    assert_eq!(
        bpf(&mut k, &mut t, &m, OBJ_GET, &object(dir, 0, 0)),
        errno(Errno::EACCES)
    );
    assert_eq!(
        bpf(&mut k, &mut t, &m, OBJ_GET, &object(dotted, 0, 0)),
        errno(Errno::EPERM)
    );
    let at = syscall(&mut k, &mut t, &m, 2, [dir, 0o200000, 0, 0, 0, 0]);
    let from = object(relative, 0, F_PATH_FD).half(16, at as u32);
    assert!(bpf(&mut k, &mut t, &m, OBJ_GET, &from) < 1024);
    // Its directories make directories but no other file.
    assert_eq!(
        syscall(&mut k, &mut t, &m, 83, [made, 0o755, 0, 0, 0, 0]),
        0
    );
    let beyond = put(0xb30, "/pins/none/f");
    for (number, name, args, error) in [
        (2, file, [0o101, 0o644], Errno::EOPNOTSUPP),
        (2, file, [0o301, 0o644], Errno::EOPNOTSUPP),
        (2, pinned, [0o101, 0o644], Errno::EIO),
        (2, pinned, [0o301, 0o644], Errno::EEXIST),
        (2, beyond, [0o101, 0o644], Errno::ENOENT),
        (133, file, [0o100644, 0], Errno::EOPNOTSUPP),
        (133, file, [0o644, 0], Errno::EOPNOTSUPP),
        (133, file, [0o010644, 0], Errno::EPERM),
    ] {
        let got = syscall(
            &mut k,
            &mut t,
            &m,
            number,
            [name, args[0], args[1], 0, 0, 0],
        );
        assert_eq!(got, errno(error), "{number} {name:#x} {args:?}");
    }
    assert_eq!(
        syscall(&mut k, &mut t, &m, 2, [pinned, 0, 0, 0, 0, 0]),
        errno(Errno::EIO)
    );
    // The map stays while its name does.
    for held in [fd, got, at] {
        assert_eq!(syscall(&mut k, &mut t, &m, CLOSE, [held, 0, 0, 0, 0, 0]), 0);
    }
    for open in 3..8 {
        let _ = syscall(&mut k, &mut t, &m, CLOSE, [open, 0, 0, 0, 0, 0]);
    }
    let by_id = Attr::default().half(0, pinned_id);
    let kept = bpf(&mut k, &mut t, &m, MAP_GET_FD_BY_ID, &by_id);
    assert!(kept < 1024, "kept: {kept:#x}");
    assert_eq!(syscall(&mut k, &mut t, &m, CLOSE, [kept, 0, 0, 0, 0, 0]), 0);
    assert_eq!(syscall(&mut k, &mut t, &m, 87, [pinned, 0, 0, 0, 0, 0]), 0);
    assert_eq!(
        bpf(&mut k, &mut t, &m, MAP_GET_FD_BY_ID, &by_id),
        errno(Errno::ENOENT)
    );
}

/// A command Linux master has but this kernel lacks is `ENOSYS`, up to
/// `BPF_PROG_STREAM_OPEN` (39); a number past `__MAX_BPF_CMD` (40) is
/// `__sys_bpf`'s `EINVAL`.
#[test]
fn commands_past_master_s_last_are_einval() {
    let (mut k, mut t, m) = setup();
    let none = Attr::default();
    assert_eq!(bpf(&mut k, &mut t, &m, 38, &none), errno(Errno::ENOSYS));
    assert_eq!(bpf(&mut k, &mut t, &m, 39, &none), errno(Errno::ENOSYS));
    assert_eq!(bpf(&mut k, &mut t, &m, 40, &none), errno(Errno::EINVAL));
    assert_eq!(bpf(&mut k, &mut t, &m, 1000, &none), errno(Errno::EINVAL));
    // A map type past `__MAX_BPF_MAP_TYPE` (36) is EINVAL, as one with no
    // ops here is.
    for kind in [35, 36, 39] {
        assert_eq!(
            create(&mut k, &mut t, &m, map(kind, 4, 8, 1, 0)),
            errno(Errno::EINVAL)
        );
    }
}

/// A missing name with a dot is a BPF file system's `EPERM` only once the
/// walk reaches its directory: one the thread may not search is `EACCES`.
#[test]
fn a_dotted_name_is_eperm_only_past_the_search() {
    let (mut k, mut t, m) = setup();
    let put = |at: u64, text: &str| {
        m.write(GuestAddr(DATA + at), format!("{text}\0").as_bytes())
            .unwrap();
        DATA + at
    };
    let (dir, kind, locked) = (
        put(0xa00, "/pins"),
        put(0xa20, "bpf"),
        put(0xa40, "/pins/locked"),
    );
    let (hidden, open_name) = (put(0xa80, "/pins/locked/a.b"), put(0xac0, "/pins/a.b"));
    assert_eq!(syscall(&mut k, &mut t, &m, 83, [dir, 0o755, 0, 0, 0, 0]), 0);
    assert_eq!(
        syscall(&mut k, &mut t, &m, 165, [kind, dir, kind, 0, 0, 0]),
        0
    );
    assert_eq!(
        syscall(&mut k, &mut t, &m, 83, [locked, 0o700, 0, 0, 0, 0]),
        0
    );
    // setuid(1000): no longer root, nor able to search `locked`.
    assert_eq!(syscall(&mut k, &mut t, &m, 105, [1000, 0, 0, 0, 0, 0]), 0);
    assert_eq!(
        syscall(&mut k, &mut t, &m, 83, [hidden, 0o755, 0, 0, 0, 0]),
        errno(Errno::EACCES)
    );
    assert_eq!(
        syscall(&mut k, &mut t, &m, 83, [open_name, 0o755, 0, 0, 0, 0]),
        errno(Errno::EPERM)
    );
}

/// A BPF file system's inodes hold `trusted.*` and `security.*`
/// attributes and no others, as Linux's from 7.2 (`bpf_fs_xattr_handlers`):
/// `security.*` up to 128 names and 128 KiB of values for each inode
/// (`simple_xattr_set_limited`), counting a new value before the one it
/// replaces goes.
#[test]
fn a_bpf_file_system_holds_trusted_and_security_attributes() {
    const SETXATTR: u64 = 188;
    const GETXATTR: u64 = 191;
    const LISTXATTR: u64 = 194;
    const REMOVEXATTR: u64 = 197;
    const XATTR_CREATE: u64 = 1;
    const BIG: u64 = 0x70_0000;
    let (mut k, mut t, m) = setup();
    m.map_shared(
        Some(GuestAddr(BIG)),
        64 << 10,
        Prot::READ_WRITE,
        MappingKind::Anonymous,
    )
    .unwrap();
    let put = |at: u64, text: &str| {
        m.write(GuestAddr(DATA + at), format!("{text}\0").as_bytes())
            .unwrap();
        DATA + at
    };
    let (dir, kind, made) = (
        put(0xa00, "/pins"),
        put(0xa20, "bpf"),
        put(0xa40, "/pins/d"),
    );
    let (user, trusted, security) = (
        put(0xa80, "user.a"),
        put(0xaa0, "trusted.a"),
        put(0xac0, "security.a"),
    );
    let (value, list) = (put(0xb00, "v"), DATA + 0xc00);
    assert_eq!(syscall(&mut k, &mut t, &m, 83, [dir, 0o755, 0, 0, 0, 0]), 0);
    assert_eq!(
        syscall(&mut k, &mut t, &m, 165, [kind, dir, kind, 0, 0, 0]),
        0
    );
    assert_eq!(
        syscall(&mut k, &mut t, &m, 83, [made, 0o755, 0, 0, 0, 0]),
        0
    );
    let set = |k: &mut Kernel, t: &mut Thread, name: u64, at: u64, size: u64, flags: u64| {
        syscall(k, t, &m, SETXATTR, [made, name, at, size, flags, 0])
    };
    assert_eq!(
        set(&mut k, &mut t, user, value, 1, 0),
        errno(Errno::EOPNOTSUPP)
    );
    assert_eq!(set(&mut k, &mut t, trusted, value, 1, 0), 0);
    assert_eq!(set(&mut k, &mut t, security, value, 1, 0), 0);
    assert_eq!(
        syscall(
            &mut k,
            &mut t,
            &m,
            GETXATTR,
            [made, trusted, list, 16, 0, 0]
        ),
        1
    );
    assert_eq!(
        syscall(&mut k, &mut t, &m, GETXATTR, [made, user, list, 16, 0, 0]),
        errno(Errno::EOPNOTSUPP)
    );
    assert_eq!(
        syscall(&mut k, &mut t, &m, LISTXATTR, [made, list, 64, 0, 0, 0]),
        21
    );
    let mut names = [0; 21];
    m.read(GuestAddr(list), &mut names).unwrap();
    assert_eq!(&names, b"security.a\0trusted.a\0");
    // 127 more `security.*` names: 128, and none past them, not even a
    // value in place of one there.
    for i in 0..127 {
        let name = put(0xd00, &format!("security.n{i}"));
        assert_eq!(set(&mut k, &mut t, name, value, 1, 0), 0, "{i}");
    }
    let more = put(0xd00, "security.more");
    assert_eq!(set(&mut k, &mut t, more, value, 1, 0), errno(Errno::ENOSPC));
    assert_eq!(
        set(&mut k, &mut t, security, value, 1, 0),
        errno(Errno::ENOSPC)
    );
    // The limit comes before `XATTR_CREATE` finds the name there.
    assert_eq!(
        set(&mut k, &mut t, security, value, 1, XATTR_CREATE),
        errno(Errno::ENOSPC)
    );
    // `trusted.*` has no such limit.
    let other = put(0xd00, "trusted.b");
    assert_eq!(set(&mut k, &mut t, other, value, 1, 0), 0);
    // Removed, a name makes room; then 128 KiB of values is all there is.
    for i in 0..127 {
        let name = put(0xd00, &format!("security.n{i}"));
        assert_eq!(
            syscall(&mut k, &mut t, &m, REMOVEXATTR, [made, name, 0, 0, 0, 0]),
            0
        );
    }
    let (first, second) = (put(0xd00, "security.x"), put(0xd40, "security.y"));
    assert_eq!(set(&mut k, &mut t, first, BIG, 64 << 10, 0), 0);
    assert_eq!(
        set(&mut k, &mut t, second, BIG, 64 << 10, 0),
        errno(Errno::ENOSPC)
    );
    assert_eq!(set(&mut k, &mut t, second, BIG, (64 << 10) - 1, 0), 0);
}

/// A missing name with a dot is `EPERM` wherever a walk looks it up in a
/// BPF file system's directory (`bpf_lookup`), not only where a call makes
/// a name: `stat`, `open`, `unlink`, and a walk past it. A directory the
/// walk may not search is `EACCES` first, one with no mode bits takes the
/// name as any other (even to make it, whoever looks: `bpf_lookup` checks
/// the directory's mode, not a search of it), and a name without a dot is
/// `ENOENT`.
#[test]
fn every_walk_to_a_missing_dotted_name_is_eperm() {
    const OPEN: u64 = 2;
    const STAT: u64 = 4;
    const CHMOD: u64 = 90;
    const UNLINK: u64 = 87;
    let (mut k, mut t, m) = setup();
    let put = |at: u64, text: &str| {
        m.write(GuestAddr(DATA + at), format!("{text}\0").as_bytes())
            .unwrap();
        DATA + at
    };
    let (dir, kind, buf) = (put(0xa00, "/pins"), put(0xa20, "bpf"), DATA + 0xe00);
    assert_eq!(syscall(&mut k, &mut t, &m, 83, [dir, 0o755, 0, 0, 0, 0]), 0);
    assert_eq!(
        syscall(&mut k, &mut t, &m, 165, [kind, dir, kind, 0, 0, 0]),
        0
    );
    let (zero, locked) = (put(0xa40, "/pins/zero"), put(0xa60, "/pins/locked"));
    for made in [zero, locked] {
        assert_eq!(
            syscall(&mut k, &mut t, &m, 83, [made, 0o700, 0, 0, 0, 0]),
            0
        );
    }
    assert_eq!(syscall(&mut k, &mut t, &m, CHMOD, [zero, 0, 0, 0, 0, 0]), 0);
    // A buffer for `stat`, and no flags for `open`.
    let walk = |k: &mut Kernel, t: &mut Thread, call: u64, path: &str| {
        let p = put(0xb00, path);
        let second = if call == OPEN { 0 } else { buf };
        syscall(k, t, &m, call, [p, second, 0, 0, 0, 0])
    };
    let eperm = errno(Errno::EPERM);
    assert_eq!(walk(&mut k, &mut t, STAT, "/pins/a.b"), eperm);
    assert_eq!(walk(&mut k, &mut t, STAT, "/pins/a.b/c"), eperm);
    assert_eq!(walk(&mut k, &mut t, OPEN, "/pins/a.b"), eperm);
    assert_eq!(walk(&mut k, &mut t, UNLINK, "/pins/a.b"), eperm);
    assert_eq!(walk(&mut k, &mut t, STAT, "/pins/ab"), errno(Errno::ENOENT));
    assert_eq!(
        walk(&mut k, &mut t, STAT, "/pins/zero/a.b"),
        errno(Errno::ENOENT)
    );
    // Not the caller's search but the directory's mode decides: root
    // makes the name there, as Linux's `bpf_mkdir` does once the lookup
    // gives none.
    let missing = put(0xb40, "/pins/none/a.b");
    assert_eq!(
        syscall(&mut k, &mut t, &m, 83, [missing, 0o755, 0, 0, 0, 0]),
        errno(Errno::ENOENT)
    );
    let dotted = put(0xb40, "/pins/zero/a.b");
    assert_eq!(
        syscall(&mut k, &mut t, &m, 83, [dotted, 0o755, 0, 0, 0, 0]),
        0
    );
    // setuid(1000): `locked` may not be searched.
    assert_eq!(syscall(&mut k, &mut t, &m, 105, [1000, 0, 0, 0, 0, 0]), 0);
    assert_eq!(
        walk(&mut k, &mut t, STAT, "/pins/locked/a.b"),
        errno(Errno::EACCES)
    );
    assert_eq!(walk(&mut k, &mut t, STAT, "/pins/a.b"), eperm);
}

/// mountinfo shows a BPF file system's root as it is now, as
/// `bpf_show_options` reads the root inode: a `chmod` or `chown` of it
/// shows, and a root back at 0777 and root's shows none.
#[test]
fn a_bpf_file_system_shows_its_root_as_it_is_now() {
    const CHMOD: u64 = 90;
    const CHOWN: u64 = 92;
    let (mut k, mut t, m) = setup();
    let put = |at: u64, text: &str| {
        m.write(GuestAddr(DATA + at), format!("{text}\0").as_bytes())
            .unwrap();
        DATA + at
    };
    let (dir, kind, options) = (
        put(0xa00, "/pins"),
        put(0xa20, "bpf"),
        put(0xa40, "mode=0700,uid=5,delegate_cmds=map_create"),
    );
    assert_eq!(syscall(&mut k, &mut t, &m, 83, [dir, 0o755, 0, 0, 0, 0]), 0);
    assert_eq!(
        syscall(&mut k, &mut t, &m, 165, [kind, dir, kind, 0, options, 0]),
        0
    );
    let shown = |k: &Kernel| {
        k.files
            .fs()
            .mounts()
            .into_iter()
            .find(|mount| mount.path == b"/pins")
            .map(|mount| mount.super_options)
            .unwrap()
    };
    assert_eq!(shown(&k), ",uid=5,mode=700,delegate_cmds=map_create");
    assert_eq!(
        syscall(&mut k, &mut t, &m, CHMOD, [dir, 0o1750, 0, 0, 0, 0]),
        0
    );
    assert_eq!(syscall(&mut k, &mut t, &m, CHOWN, [dir, 7, 8, 0, 0, 0]), 0);
    assert_eq!(shown(&k), ",uid=7,gid=8,mode=750,delegate_cmds=map_create");
    assert_eq!(
        syscall(&mut k, &mut t, &m, CHMOD, [dir, 0o777, 0, 0, 0, 0]),
        0
    );
    assert_eq!(syscall(&mut k, &mut t, &m, CHOWN, [dir, 0, 0, 0, 0, 0]), 0);
    assert_eq!(shown(&k), ",delegate_cmds=map_create");
}

/// What is made below a name that is no directory, or is not there, in the
/// file systems that make no file: the walk to it fails first.
#[test]
fn nothing_is_made_below_what_is_no_directory() {
    let (mut k, mut t, m) = setup();
    let put = |at: u64, text: &str| {
        m.write(GuestAddr(DATA + at), format!("{text}\0").as_bytes())
            .unwrap();
        DATA + at
    };
    let (dir, kind) = (put(0xa00, "/pins"), put(0xa20, "bpf"));
    assert_eq!(syscall(&mut k, &mut t, &m, 83, [dir, 0o755, 0, 0, 0, 0]), 0);
    let mount = [kind, dir, kind, 0, 0, 0];
    assert_eq!(syscall(&mut k, &mut t, &m, 165, mount), 0);
    let fd = make(&mut k, &mut t, &m, map(ARRAY, 4, 8, 4, 0));
    let pinned = put(0xa40, "/pins/m");
    assert_eq!(bpf(&mut k, &mut t, &m, OBJ_PIN, &object(pinned, fd, 0)), 0);
    let long = "x".repeat(256);
    // What each answers in its directory itself, and to too long a name,
    // which sysfs has none of (`limitations.md`).
    for (at, file, own, too_long) in [
        ("/pins", "m", [-95, -95, -95, -1, 0, 0], Some(-36)),
        (
            "/sys",
            "devices/system/cpu/online",
            [-95, -95, -95, -1, -95, -1],
            None,
        ),
        ("/dev/pts", "ptmx", [-95, -95, -95, -1, -95, -1], Some(-36)),
        ("/proc", "uptime", [-2; 6], Some(-2)),
    ] {
        let target = |k: &mut Kernel, t: &mut Thread, name: &str, to: &str| {
            let (to, name) = (put(0xb00, to), put(0xb80, name));
            assert_eq!(syscall(k, t, &m, 88, [to, name, 0, 0, 0, 0]), 0);
        };
        let link = format!("/l{}", &at[1..4]);
        target(&mut k, &mut t, &format!("{link}f"), &format!("{at}/{file}"));
        target(&mut k, &mut t, &format!("{link}d"), at);
        target(&mut k, &mut t, &format!("{link}n"), &format!("{at}/none"));
        for (parent, last, expected) in [
            (format!("{at}/{file}"), "new", [-20; 6]),
            (format!("{at}/none"), "new", [-2; 6]),
            (format!("{link}f"), "new", [-20; 6]),
            (format!("{link}d"), "new", own),
            (format!("{link}n"), "new", [-2; 6]),
            (at.to_owned(), long.as_str(), [too_long.unwrap_or(0); 6]),
        ] {
            if last == long && too_long.is_none() {
                continue;
            }
            let name = put(0xc00, &format!("{parent}/{last}"));
            let mut row = Vec::new();
            for (number, args) in [
                (2, [name, 0o101, 0o644]),
                (2, [name, 0o301, 0o644]),
                (133, [name, 0o100644, 0]),
                (133, [name, 0o010644, 0]),
                (83, [name, 0o755, 0]),
                (88, [kind, name, 0]),
            ] {
                let got = syscall(
                    &mut k,
                    &mut t,
                    &m,
                    number,
                    [args[0], args[1], args[2], 0, 0, 0],
                );
                row.push(got as i64);
                if got == 0 {
                    syscall(&mut k, &mut t, &m, 84, [name, 0, 0, 0, 0, 0]);
                    syscall(&mut k, &mut t, &m, 87, [name, 0, 0, 0, 0, 0]);
                }
            }
            assert_eq!(row, expected, "{parent} and a name of {}", last.len());
        }
    }
}

/// Whether a name is there comes before whether its directory can make it,
/// and a link last in the path is followed only as the call follows it.
#[test]
fn a_name_that_is_there_is_told_before_what_makes_none() {
    let (mut k, mut t, m) = setup();
    let put = |at: u64, text: &str| {
        m.write(GuestAddr(DATA + at), format!("{text}\0").as_bytes())
            .unwrap();
        DATA + at
    };
    let (dir, kind) = (put(0xa00, "/pins"), put(0xa20, "bpf"));
    assert_eq!(syscall(&mut k, &mut t, &m, 83, [dir, 0o755, 0, 0, 0, 0]), 0);
    let mount = [kind, dir, kind, 0, 0, 0];
    assert_eq!(syscall(&mut k, &mut t, &m, 165, mount), 0);
    let fd = make(&mut k, &mut t, &m, map(ARRAY, 4, 8, 4, 0));
    let pinned = put(0xa40, "/pins/m");
    assert_eq!(bpf(&mut k, &mut t, &m, OBJ_PIN, &object(pinned, fd, 0)), 0);
    for (name, to) in [
        ("/pins/file", "m"),
        ("/pins/none", "new"),
        ("/pins/below", "m/new"),
        ("/pins/out", "/made"),
        ("/in", "/pins/new"),
    ] {
        let (to, name) = (put(0xb00, to), put(0xb80, name));
        assert_eq!(syscall(&mut k, &mut t, &m, 88, [to, name, 0, 0, 0, 0]), 0);
    }
    let mut call = |number: u64, name: &str, a: u64, b: u64| {
        let name = put(0xc00, name);
        let args = match number {
            88 => [kind, name, 0, 0, 0, 0],
            _ => [name, a, b, 0, 0, 0],
        };
        syscall(&mut k, &mut t, &m, number, args) as i64
    };
    const CREATE: u64 = 0o101;
    const EXCL: u64 = 0o200;
    const NOFOLLOW: u64 = 0o400000;
    for name in [
        "/sys",
        "/sys/",
        "/sys/kernel",
        "/sys/kernel/",
        "/sys/kernel/.",
        "/sys/kernel/..",
        "/sys/devices/system/cpu/online",
        "/dev/pts",
        "/dev/pts/ptmx",
        "/dev/pts/.",
        "/dev/mqueue",
        "/dev/mqueue/",
        "/proc",
        "/proc/self",
        "/pins",
        "/pins/m",
        "/pins/file",
        "/pins/none",
        "/pins/below",
        "/pins/..",
    ] {
        assert_eq!(call(83, name, 0o755, 0), -17, "mkdir {name}");
        assert_eq!(call(133, name, 0o100644, 0), -17, "a file {name}");
        assert_eq!(call(133, name, 0o010644, 0), -17, "a FIFO {name}");
        assert_eq!(call(88, name, 0, 0), -17, "symlink {name}");
    }
    for (name, plain, unfollowed) in [
        ("/pins/none", -95, -40),
        ("/pins/below", -20, -40),
        ("/in", -95, -40),
        ("/pins/new", -95, -95),
    ] {
        let there = if name == "/pins/new" { -95 } else { -17 };
        assert_eq!(call(2, name, CREATE, 0o644), plain, "{name}");
        assert_eq!(
            call(2, name, CREATE | NOFOLLOW, 0o644),
            unfollowed,
            "{name}"
        );
        assert_eq!(call(2, name, CREATE | EXCL, 0o644), there, "{name}");
        let both = CREATE | EXCL | NOFOLLOW;
        assert_eq!(call(2, name, both, 0o644), there, "{name}");
    }
    // A link in it to a name elsewhere makes the file there.
    assert!(call(2, "/pins/out", CREATE, 0o644) >= 0);
    assert_eq!(call(83, "/made", 0o755, 0), -17);
}
