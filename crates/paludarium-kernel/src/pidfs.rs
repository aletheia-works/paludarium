//! The `ioctl` requests of a pidfd that Linux's pidfs answers
//! (`pidfd_ioctl`): `FS_IOC_GETVERSION` and `PIDFD_GET_INFO`. The
//! `PIDFD_GET_*_NAMESPACE` requests are not here (`ENOTTY`).
//!
//! `PIDFD_GET_INFO` fills Linux 7.0's `struct pidfd_info`
//! (`PIDFD_INFO_SIZE_VER2`, 80 bytes), with two fixes of later kernels: a
//! task reaped while it is looked at gives its exit, which Linux 7.0 can
//! miss (172658cf6009), and a field that does not fit the caller's struct
//! has no bit in the mask (1534c3716748).
use crate::processes::{Dumpable, PidFd};
use crate::syscalls::Context;
use paludarium_host::FileHandle;
use paludarium_types::{Errno, GuestAddr};
use std::sync::Arc;

/// `FS_IOC_GETVERSION`, `_IOR('v', 1, long)`.
const FS_IOC_GETVERSION: u32 = 0x8008_7601;
/// `PIDFD_GET_INFO`'s type and number, `_IOWR(0xFF, 11, ...)`.
const PIDFS_IOCTL_MAGIC: u32 = 0xFF;
const PIDFD_GET_INFO_NR: u32 = 11;
/// `_IOC_READ | _IOC_WRITE`.
const IOC_READ_WRITE: u32 = 3;

const PIDFD_INFO_PID: u64 = 1 << 0;
const PIDFD_INFO_CREDS: u64 = 1 << 1;
const PIDFD_INFO_CGROUPID: u64 = 1 << 2;
const PIDFD_INFO_EXIT: u64 = 1 << 3;
const PIDFD_INFO_COREDUMP: u64 = 1 << 4;
const PIDFD_INFO_SUPPORTED_MASK: u64 = 1 << 5;
const PIDFD_INFO_COREDUMP_SIGNAL: u64 = 1 << 6;
/// The bits Linux 7.0 gives.
const PIDFD_INFO_SUPPORTED: u64 = PIDFD_INFO_PID
    | PIDFD_INFO_CREDS
    | PIDFD_INFO_CGROUPID
    | PIDFD_INFO_EXIT
    | PIDFD_INFO_COREDUMP
    | PIDFD_INFO_SUPPORTED_MASK
    | PIDFD_INFO_COREDUMP_SIGNAL;

/// The sizes of the struct's versions: the first, with the core dump's
/// fields, and with the supported mask, Linux 7.0's.
const SIZE_VER0: usize = 64;
const SIZE_VER1: usize = 72;
const SIZE_VER2: usize = 80;

const PIDFD_COREDUMP_SKIP: u32 = 1 << 1;
const PIDFD_COREDUMP_USER: u32 = 1 << 2;
const PIDFD_COREDUMP_ROOT: u32 = 1 << 3;

/// `EREMOTE`: a task outside the caller's PID namespace.
const EREMOTE: Errno = Errno(66);

/// The ID of the root of the unified cgroup hierarchy, the one group every
/// task here is in.
const ROOT_CGROUP_ID: u64 = 1;

/// A pidfd's `ioctl` request `command` with argument `arg`; `None` for a
/// file that is not a pidfd, or a request pidfs does not take, which goes
/// on as any other file's.
pub(crate) fn ioctl(
    c: &Context<'_>,
    file: &Arc<dyn FileHandle>,
    command: u64,
    arg: u64,
) -> Option<Result<u64, Errno>> {
    let pidfd = file.as_any()?.downcast_ref::<PidFd>()?;
    let command = command as u32;
    if command == FS_IOC_GETVERSION {
        return Some(version(c, arg));
    }
    // `extensible_ioctl_valid`: its direction, type and number, and a size
    // of at least the first version's; anything else is not a pidfd's.
    let size = (command >> 16 & 0x3fff) as usize;
    if command >> 30 != IOC_READ_WRITE
        || command >> 8 & 0xff != PIDFS_IOCTL_MAGIC
        || command & 0xff != PIDFD_GET_INFO_NR
        || size < SIZE_VER0
    {
        return None;
    }
    Some(info(c, pidfd, size, arg))
}

/// `FS_IOC_GETVERSION`: the inode's generation, as a 32-bit value, which
/// pidfs leaves 0 on a 64-bit kernel.
fn version(c: &Context<'_>, arg: u64) -> Result<u64, Errno> {
    if arg == 0 {
        return Err(Errno::EINVAL);
    }
    c.mem
        .write(GuestAddr(arg), &0u32.to_le_bytes())
        .map_err(|_| Errno::EFAULT)?;
    Ok(0)
}

/// Linux's `struct pidfd_info`, as 7.0 lays it out.
#[derive(Default)]
struct Info {
    mask: u64,
    cgroupid: u64,
    pid: u32,
    tgid: u32,
    ppid: u32,
    /// ruid, rgid, euid, egid, suid, sgid, fsuid and fsgid.
    ids: [u32; 8],
    exit_code: i32,
    coredump_mask: u32,
    coredump_signal: u32,
    supported_mask: u64,
}
impl Info {
    fn bytes(&self) -> [u8; SIZE_VER2] {
        let mut out = [0; SIZE_VER2];
        out[..8].copy_from_slice(&self.mask.to_le_bytes());
        out[8..16].copy_from_slice(&self.cgroupid.to_le_bytes());
        let words = [self.pid, self.tgid, self.ppid]
            .into_iter()
            .chain(self.ids)
            .chain([
                self.exit_code.cast_unsigned(),
                self.coredump_mask,
                self.coredump_signal,
            ]);
        for (at, word) in (16..).step_by(4).zip(words) {
            out[at..at + 4].copy_from_slice(&word.to_le_bytes());
        }
        out[72..80].copy_from_slice(&self.supported_mask.to_le_bytes());
        out
    }
}

/// `PIDFD_GET_INFO` into the caller's struct of `size` bytes at `arg`, as
/// Linux's `pidfd_info`: the IDs and credentials of the task always while
/// it is there, its exit once it is reaped if asked for (`ESRCH`
/// otherwise), and what else its mask asks for.
fn info(c: &Context<'_>, pidfd: &PidFd, size: usize, arg: u64) -> Result<u64, Errno> {
    if arg == 0 {
        return Err(Errno::EINVAL);
    }
    let mut mask = [0; 8];
    c.mem
        .read(GuestAddr(arg), &mut mask)
        .map_err(|_| Errno::EFAULT)?;
    let mask = u64::from_le_bytes(mask);
    // Only a task the caller's PID namespace numbers (`EREMOTE`).
    let space = c.pid_space();
    if pidfd.space().is_some_and(|own| !own.is_within(&space)) {
        return Err(EREMOTE);
    }
    let mut info = Info::default();
    // The task while it is there; once it is not, its exit, which its
    // reaping kept before it let go of its ID.
    if let Some(task) = pidfd.described() {
        if mask & PIDFD_INFO_COREDUMP != 0
            && let Some(dumpable) = task.dumpable
        {
            // No core was dumped: only how one would be.
            info.coredump_mask = match dumpable {
                Dumpable::Disable => PIDFD_COREDUMP_SKIP,
                Dumpable::User => PIDFD_COREDUMP_USER,
                Dumpable::Root => PIDFD_COREDUMP_ROOT,
            };
            info.mask |= PIDFD_INFO_COREDUMP;
        }
        let reader = &c.process.credentials.user;
        let (user, group) = (crate::users::Ids::User, crate::users::Ids::Group);
        let ids = &task.credentials;
        info.ids = [
            reader.shown(user, ids.uid),
            reader.shown(group, ids.gid),
            reader.shown(user, ids.euid),
            reader.shown(group, ids.egid),
            reader.shown(user, ids.suid),
            reader.shown(group, ids.sgid),
            reader.shown(user, ids.fsuid),
            reader.shown(group, ids.fsgid),
        ];
        info.cgroupid = ROOT_CGROUP_ID;
        info.ppid = space.number(task.parent);
        info.tgid = space.number(task.pid);
        info.pid = space.number(task.tid);
        info.mask |= PIDFD_INFO_CREDS | PIDFD_INFO_CGROUPID | PIDFD_INFO_PID;
    } else if mask & PIDFD_INFO_EXIT == 0 {
        return Err(Errno(3));
    } else if let Some(code) = pidfd.exit() {
        info.cgroupid = ROOT_CGROUP_ID;
        info.exit_code = code;
        info.mask |= PIDFD_INFO_EXIT | PIDFD_INFO_CGROUPID;
    }
    if mask & PIDFD_INFO_SUPPORTED_MASK != 0 {
        info.mask |= PIDFD_INFO_SUPPORTED_MASK;
        info.supported_mask = PIDFD_INFO_SUPPORTED;
    }
    // Only the fields that fit the caller's struct.
    if size < SIZE_VER1 {
        info.mask &= !(PIDFD_INFO_COREDUMP | PIDFD_INFO_COREDUMP_SIGNAL);
    }
    if size < SIZE_VER2 {
        info.mask &= !PIDFD_INFO_SUPPORTED_MASK;
    }
    // `copy_struct_to_user`: as much as fits, and zeros past what Linux
    // 7.0 knows.
    let mut out = info.bytes().to_vec();
    out.resize(size, 0);
    c.mem
        .write(GuestAddr(arg), &out)
        .map_err(|_| Errno::EFAULT)?;
    Ok(0)
}
