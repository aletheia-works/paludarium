//! `BPF_BTF_LOAD` and the BTFs it makes: descriptors, IDs and
//! `BPF_OBJ_GET_INFO_BY_FD`. The values are Linux master's, as the guest's
//! `bpf-btf-object` compares them; what a BTF must be is in `bpf_btf`.
use super::*;

const BTF_LOAD: u64 = 18;
const BTF_GET_FD_BY_ID: u64 = 19;
const BTF_GET_NEXT_ID: u64 = 23;
const E2BIG: Errno = Errno(7);
const ENOSPC: Errno = Errno(28);
const TRUE_SIZE: u64 = ATTR + 28;

/// An int of 4 bytes.
const BTF: [u32; 11] = [
    0x0001_eb9f,
    24,
    0,
    16,
    16,
    4,
    1,
    1 << 24,
    4,
    0x0100_0020,
    0x0069_6900,
];
const TEXT: &str = "magic: 0xeb9f\nversion: 1\nflags: 0x0\nhdr_len: 24\ntype_off: 0\n\
    type_len: 16\nstr_off: 16\nstr_len: 4\nbtf_total_size: 44\n\
    [1] INT ii size=4 bits_offset=0 nr_bits=32 encoding=SIGNED\n";
const TEXT_AT: u64 = LOG;

fn bytes() -> Vec<u8> {
    BTF.iter().flat_map(|w| w.to_le_bytes()).collect()
}

fn load() -> Attr {
    Attr::default().word(0, KEY).half(16, 44)
}

fn logged(room: usize) -> Attr {
    load().word(8, TEXT_AT).half(20, room as u32).half(24, 1)
}

fn number(m: &AddressSpace, at: u64) -> u32 {
    let mut b = [0; 4];
    m.read(GuestAddr(at), &mut b).unwrap();
    u32::from_le_bytes(b)
}

#[test]
fn a_btf_is_loaded_with_its_log_or_told_why_not() {
    let (mut k, mut t, m) = setup();
    m.write(GuestAddr(KEY), &bytes()).unwrap();
    let mut run = |attr: Attr| bpf(&mut k, &mut t, &m, BTF_LOAD, &attr);
    let room = TEXT.len() + 1;
    assert!(run(logged(room)) < 1 << 31);
    let mut text = vec![0; room];
    m.read(GuestAddr(TEXT_AT), &mut text).unwrap();
    assert_eq!(text, [TEXT.as_bytes(), &[0]].concat());
    assert_eq!(number(&m, TRUE_SIZE), room as u32);
    assert_eq!(run(logged(room - 1)), errno(ENOSPC));
    for (attr, error) in [
        (load().half(16, 0), Errno::EINVAL),
        (load().word(0, UNMAPPED), Errno::EFAULT),
        (load().half(16, (16 << 20) + 1), E2BIG),
        (load().half(24, 16), Errno::EINVAL),
        (load().half(32, 1), Errno::EINVAL),
        (load().half(40, 1), Errno::EINVAL),
        // A token's descriptor: none, and one of another file.
        (load().half(32, 1 << 16).half(36, 999), Errno::EBADF),
        (load().half(32, 1 << 16), Errno::EINVAL),
    ] {
        assert_eq!(run(attr), errno(error));
    }
    // One who may not load it is not told how long the log is.
    for (attr, error, size) in [
        (logged(room).word(0, UNMAPPED), Errno::EFAULT, 0),
        (logged(room).half(16, (16 << 20) + 1), E2BIG, 77),
        (logged(room).half(32, 1 << 16), Errno::EINVAL, 77),
    ] {
        assert_eq!(run(attr.half(28, 77)), errno(error));
        assert_eq!(number(&m, TRUE_SIZE), size);
    }
    // A log level that there is not comes before a token.
    let wrong = load().half(24, 16);
    let token = wrong.half(32, 1 << 16).half(36, 999);
    assert_eq!(run(token), errno(Errno::EINVAL));
    // Without the flag, there is no token.
    assert!(run(load().half(36, 999)) < 1 << 31);
    // It comes before a missing capability too.
    t.state.credentials.effective = 0;
    let mut run = |attr: Attr| bpf(&mut k, &mut t, &m, BTF_LOAD, &attr);
    assert_eq!(run(load()), errno(Errno::EPERM));
    assert_eq!(run(load().half(24, 16)), errno(Errno::EINVAL));
}

#[test]
fn a_btf_is_told_of_and_found_by_its_id_until_its_last_descriptor_closes() {
    let (mut k, mut t, m) = setup();
    m.write(GuestAddr(KEY), &bytes()).unwrap();
    let first = bpf(&mut k, &mut t, &m, BTF_LOAD, &load());
    let second = bpf(&mut k, &mut t, &m, BTF_LOAD, &load());
    let ask = |k: &mut Kernel, t: &mut Thread, struct_: Attr, len| {
        m.write(GuestAddr(INFO), &struct_.union()).unwrap();
        info(k, t, &m, first, len)
    };
    // 10 of its bytes, and a name, which is empty.
    let whole = || Attr::default().word(0, VALUE).half(8, 10);
    m.write(GuestAddr(VALUE), &[7; 20]).unwrap();
    let named = whole().word(16, VALUE + 15).half(24, 4).half(28, 1);
    assert_eq!(ask(&mut k, &mut t, named, 40), 0);
    let mut given = [0; 20];
    m.read(GuestAddr(VALUE), &mut given).unwrap();
    assert_eq!(given[..10], bytes()[..10]);
    assert_eq!(given[10..], [7, 7, 7, 7, 7, 0, 7, 7, 7, 7]);
    let told = [8, 12, 24, 28].map(|at| number(&m, INFO + at));
    assert_eq!(told, [44, 1, 0, 0]);
    assert_eq!(number(&m, ATTR + 4), 32);
    for (struct_, len, error) in [
        (whole().word(16, VALUE), 32, Errno::EINVAL),
        (whole().half(24, 4), 32, Errno::EINVAL),
        (whole().word(16, UNMAPPED).half(24, 4), 32, Errno::EFAULT),
        (whole().word(0, UNMAPPED), 32, Errno::EFAULT),
        (whole().half(32, 1), 40, E2BIG),
    ] {
        assert_eq!(ask(&mut k, &mut t, struct_, len), errno(error));
    }

    let mut run = |command, attr: Attr| bpf(&mut k, &mut t, &m, command, &attr);
    assert_eq!(run(BTF_GET_NEXT_ID, Attr::default().half(0, 1)), 0);
    assert_eq!(number(&m, ATTR + 4), 2);
    let last = Attr::default().half(0, 2);
    assert_eq!(run(BTF_GET_NEXT_ID, last), errno(Errno::ENOENT));
    let by_id = |id| Attr::default().half(0, id);
    let third = run(BTF_GET_FD_BY_ID, by_id(1));
    assert!(third < 1 << 31);
    for (attr, error) in [
        (by_id(3), Errno::ENOENT),
        (by_id(1).half(8, 1), Errno::EINVAL),
        (by_id(1).half(16, 1), Errno::EINVAL),
        (by_id(1).half(8, 1 << 16).half(12, 999), Errno::EBADF),
        (by_id(1).half(8, 1 << 16), Errno::EINVAL),
    ] {
        assert_eq!(run(BTF_GET_FD_BY_ID, attr), errno(error));
    }
    let mut close = |fd| syscall(&mut k, &mut t, &m, CLOSE, [fd, 0, 0, 0, 0, 0]);
    assert_eq!(close(first), 0);
    let again = bpf(&mut k, &mut t, &m, BTF_GET_FD_BY_ID, &by_id(1));
    assert!(again < 1 << 31);
    for fd in [third, again] {
        assert_eq!(syscall(&mut k, &mut t, &m, CLOSE, [fd, 0, 0, 0, 0, 0]), 0);
    }
    let gone = bpf(&mut k, &mut t, &m, BTF_GET_FD_BY_ID, &by_id(1));
    assert_eq!(gone, errno(Errno::ENOENT));

    // The file: nothing is read, written, sought or pinned.
    let mut call = |n, a: [u64; 6]| syscall(&mut k, &mut t, &m, n, a);
    assert_eq!(call(0, [second, VALUE, 1, 0, 0, 0]), errno(Errno::EINVAL));
    let kernel = 0u64.wrapping_sub(4096);
    assert_eq!(call(0, [second, kernel, 1, 0, 0, 0]), errno(Errno::EINVAL));
    assert_eq!(call(1, [second, VALUE, 1, 0, 0, 0]), errno(Errno::EBADF));
    assert_eq!(call(8, [second, 0, 0, 0, 0, 0]), errno(Errno(29)));
    assert_eq!(call(FCNTL, [second, 1, 0, 0, 0, 0]), 1);
    assert_eq!(call(FCNTL, [second, 3, 0, 0, 0, 0]), 0);
}
