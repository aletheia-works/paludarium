//! New mounts of the proc file system (`mount -t proc`, Linux's
//! `fs/proc/root.c`): the options `proc_parse_param` takes, the checks
//! before the mount is made, and the mount itself, whose files are those of
//! the kernel's own `/proc` ([`crate::files::proc_root`]).
use paludarium_host::HostFs;
use paludarium_types::Errno;
use paludarium_vfs::mount_flags as mnt;

use super::{Refused, Value, common_flag};
use crate::syscalls::Context;

/// Its type's name, as `mount` takes it and mountinfo shows it.
pub(super) const KIND: &str = "proc";
const CAP_SYS_ADMIN: u64 = 21;
const MS_RDONLY: u64 = 1;

/// What a mount was asked for: its source and the superblock flags the
/// options set and clear.
#[derive(Clone)]
pub(super) struct Procfs {
    source: Option<Vec<u8>>,
    sb_set: u64,
    sb_clear: u64,
}
impl Procfs {
    /// The options before any is parsed (`proc_init_fs_context`).
    pub(super) fn fresh(source: Option<Vec<u8>>) -> Self {
        Self {
            source,
            sb_set: 0,
            sb_clear: 0,
        }
    }
    /// One parameter (`vfs_parse_fs_param`): a common superblock flag, then
    /// proc's own (`proc_parse_param`), then the source; any other is
    /// `EINVAL` (`proc: Unknown parameter`). `hidepid`, `gid` and `subset`,
    /// which hide other processes' directories or the files that are not
    /// theirs, are not supported (`EOPNOTSUPP`).
    pub(super) fn parse(&mut self, key: &[u8], value: Value<'_>) -> Result<(), Refused> {
        if let Some((on, off)) = common_flag(key) {
            self.sb_set = (self.sb_set | on) & !off;
            self.sb_clear = (self.sb_clear | off) & !on;
            return Ok(());
        }
        match key {
            b"hidepid" | b"gid" | b"subset" => Err(Errno::EOPNOTSUPP.into()),
            // vfs_parse_fs_param_source.
            b"source" => {
                let Value::String(value) = value else {
                    return Err(Refused::plain("Non-string source".into()));
                };
                if self.source.is_some() {
                    return Err(Refused::plain("Multiple sources".into()));
                }
                self.source = Some(value.to_vec());
                Ok(())
            }
            _ => Err(Refused::plain(format!(
                "proc: Unknown parameter '{}'",
                String::from_utf8_lossy(key)
            ))),
        }
    }
    /// `do_new_mount` and `do_new_mount_fc` of the parsed options on the
    /// resolved `target`, with the superblock flags `sb_flags` and the mount
    /// flags `mount_flags`: CAP_SYS_ADMIN over the user namespace that owns
    /// the caller's PID namespace (`mount_capable`, as proc is
    /// `FS_USERNS_MOUNT`, `EPERM`); in a mount namespace that the first
    /// user namespace does not own, a proc file system already wholly
    /// there, whose locked flags the new one keeps, and whose locks it
    /// takes (`mount_too_revealing`, `EPERM`); then, as for a tmpfs, a
    /// target that takes a mount ([`super::lock_mount`]), the caller's
    /// mounts (`EINVAL`) and a directory (`ENOTDIR`). The new mount's files
    /// are the kernel's own `/proc`'s, so a read-only one, which they could
    /// not keep from being written, and one with `nosymfollow` are not
    /// supported (`EOPNOTSUPP`).
    pub(super) fn mount(
        self,
        c: &Context<'_>,
        target: &[u8],
        refused: bool,
        sb_flags: u64,
        mut mount_flags: u32,
    ) -> Result<u64, Errno> {
        let namespaces = c.group.namespaces(c.tid);
        if !Self::capable(c) {
            return Err(Errno::EPERM);
        }
        mount_flags |= self.read_only(sb_flags);
        let namespaced = c.files.namespaced();
        let locks = Self::revealing(c, mount_flags)?;
        super::lock_mount(refused)?;
        if !super::check_mnt(c, &namespaces.mnt) {
            return Err(Errno::EINVAL);
        }
        if namespaced.metadata(target, false)?.mode & 0o170000 != 0o040000 {
            return Err(Errno::ENOTDIR);
        }
        if mount_flags & (mnt::READONLY | mnt::NOSYMFOLLOW) != 0 {
            return Err(Errno::EOPNOTSUPP);
        }
        let root = crate::files::proc_root(c, mount_flags, &namespaces.pid)?;
        let source = self.source.unwrap_or_else(|| b"none".to_vec());
        namespaced.mount_generated(target, root, source, locks)?;
        Ok(0)
    }
    /// `mount_capable` of a proc file system: CAP_SYS_ADMIN over the user
    /// namespace that owns the caller's PID namespace (`fc->user_ns`).
    pub(super) fn capable(c: &Context<'_>) -> bool {
        let namespaces = c.group.namespaces(c.tid);
        c.process
            .credentials
            .capable_in(CAP_SYS_ADMIN, namespaces.pid.owner())
    }
    /// The mount flag the superblock flags `sb_flags` and the options make
    /// read-only, if they do.
    fn read_only(&self, sb_flags: u64) -> u32 {
        let sb_flags = (sb_flags | self.sb_set) & !self.sb_clear;
        if sb_flags & MS_RDONLY != 0 {
            mnt::READONLY
        } else {
            0
        }
    }
    /// `mount_too_revealing` for a new mount with the flags `mount_flags`:
    /// in a mount namespace the first user namespace does not own, the
    /// locks of a proc file system already wholly there, which the new one
    /// takes (`EPERM` for none); none else.
    fn revealing(c: &Context<'_>, mount_flags: u32) -> Result<u32, Errno> {
        let namespaces = c.group.namespaces(c.tid);
        if std::ptr::eq(namespaces.mnt.owner(), &**crate::users::first()) {
            return Ok(0);
        }
        c.files
            .namespaced()
            .fully_visible(KIND, mount_flags)
            .ok_or(Errno::EPERM)
    }
    /// `fsmount` of the context's superblock with the mount flags
    /// `mount_flags`: `mount_too_revealing` (`EPERM`), then, as for
    /// `mount`, a read-only one or one with `nosymfollow` is not supported
    /// (`EOPNOTSUPP`); the mount in a detached tree of its own, its path,
    /// the pin that keeps it and its ID.
    pub(super) fn fsmount(
        self,
        c: &Context<'_>,
        mut mount_flags: u32,
    ) -> Result<(Vec<u8>, paludarium_vfs::MountPin, u64), Errno> {
        mount_flags |= self.read_only(0);
        let locks = Self::revealing(c, mount_flags)?;
        if mount_flags & (mnt::READONLY | mnt::NOSYMFOLLOW) != 0 {
            return Err(Errno::EOPNOTSUPP);
        }
        let pid = c.group.namespaces(c.tid).pid.clone();
        let root = crate::files::proc_root(c, mount_flags, &pid)?;
        let source = self.source.unwrap_or_else(|| b"none".to_vec());
        let (point, pin, id, _) = c
            .files
            .namespaced()
            .mount_detached_generated(root, source, locks)?;
        Ok((point, pin, id))
    }
}
