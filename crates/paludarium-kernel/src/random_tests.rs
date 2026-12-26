//! The ioctls of `/dev/random` and `/dev/urandom` (random(4)). The expected
//! results are Linux 7.4's.
#![allow(clippy::unwrap_used)]
use crate::nosymfollow_tests::Env;
use paludarium_types::GuestAddr;

const OPEN: u64 = 2;
const IOCTL: u64 = 16;
const SETRESUID: u64 = 117;
const O_PATH: u64 = 0o10000000;
const GET_COUNT: u64 = 0x8004_5200;
const ADD_TO_COUNT: u64 = 0x4004_5201;
const ADD_ENTROPY: u64 = 0x4008_5203;
const ZAP_COUNT: u64 = 0x5204;
const CLEAR_POOL: u64 = 0x5206;
const RESEED: u64 = 0x5207;
const EPERM: i64 = -1;
const EBADF: i64 = -9;
const EFAULT: i64 = -14;
const EINVAL: i64 = -22;

#[test]
fn the_random_devices_answer_their_ioctls() {
    for path in ["/dev/random", "/dev/urandom"] {
        for mode in [0, 1] {
            let mut e = Env::new();
            let fd = u64::try_from(e.on(OPEN, path, [mode, 0])).unwrap();
            let at = e.put(0, "");
            let mut ask = |request, words: [i32; 2], to| {
                let bytes = words.map(i32::to_le_bytes).concat();
                e.m.write(GuestAddr(at), &bytes).unwrap();
                e.call(IOCTL, [fd, request, to, 0, 0])
            };
            for (request, words, to, expected) in [
                (GET_COUNT, [0, 0], at, 0),
                (GET_COUNT, [0, 0], 0, EFAULT),
                (ADD_TO_COUNT, [0, 0], at, 0),
                (ADD_TO_COUNT, [1 << 30, 0], at, 0),
                (ADD_TO_COUNT, [-1, 0], at, EINVAL),
                (ADD_TO_COUNT, [0, 0], 0, EFAULT),
                (ADD_ENTROPY, [0, 0], at, 0),
                (ADD_ENTROPY, [8, 4], at, 0),
                (ADD_ENTROPY, [-1, 4], at, EINVAL),
                // A size below 0 is one that no memory has.
                (ADD_ENTROPY, [0, -1], at, EFAULT),
                (ADD_ENTROPY, [-1, -1], at, EINVAL),
                (ADD_ENTROPY, [0, 0], 0, EFAULT),
                (ZAP_COUNT, [0, 0], 0, 0),
                (CLEAR_POOL, [0, 0], 0, 0),
                (RESEED, [0, 0], 0, 0),
                (0x5205, [0, 0], at, EINVAL),
                // A terminal's, and FIBMAP.
                (0x5401, [0, 0], at, EINVAL),
                (1, [0, 0], at, EINVAL),
            ] {
                let got = ask(request, words, to);
                assert_eq!(got, expected, "{path} {mode} {request:#x} {words:?}");
            }
            assert_eq!(ask(GET_COUNT, [0, 0], at), 0);
            let mut count = [0; 4];
            e.m.read(GuestAddr(at), &mut count).unwrap();
            assert_eq!(i32::from_le_bytes(count), 256);

            let place = u64::try_from(e.on(OPEN, path, [O_PATH, 0])).unwrap();
            assert_eq!(e.call(IOCTL, [place, GET_COUNT, at, 0, 0]), EBADF);

            // Whose it is not to change is told so before the argument is read.
            assert_eq!(e.call(SETRESUID, [1000, 1000, 1000, 0, 0]), 0);
            for request in [ADD_TO_COUNT, ADD_ENTROPY, ZAP_COUNT, CLEAR_POOL, RESEED] {
                assert_eq!(e.call(IOCTL, [fd, request, 0, 0, 0]), EPERM, "{request:#x}");
            }
            assert_eq!(e.call(IOCTL, [fd, GET_COUNT, at, 0, 0]), 0);
            assert_eq!(e.call(IOCTL, [fd, 0x5205, 0, 0, 0]), EINVAL);
        }
    }
}
