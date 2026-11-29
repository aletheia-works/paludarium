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
    /// takes (`mount_too_revealing`, `EPERM`); then, as for a tmpfs, the
    /// caller's mounts (`EINVAL`) and a directory (`ENOTDIR`). The new
    /// mount's files are the kernel's own `/proc`'s, so a read-only one,
    /// which they could not keep from being written, and one with
    /// `nosymfollow` are not supported (`EOPNOTSUPP`).
    pub(super) fn mount(
        self,
        c: &Context<'_>,
        target: &[u8],
        sb_flags: u64,
        mut mount_flags: u32,
    ) -> Result<u64, Errno> {
        let namespaces = c.group.namespaces(c.tid);
        let creds = &c.process.credentials;
        if !creds.capable_in(CAP_SYS_ADMIN, namespaces.pid.owner()) {
            return Err(Errno::EPERM);
        }
        let sb_flags = (sb_flags | self.sb_set) & !self.sb_clear;
        if sb_flags & MS_RDONLY != 0 {
            mount_flags |= mnt::READONLY;
        }
        let namespaced = c.files.namespaced();
        let mut locks = 0;
        if !std::ptr::eq(namespaces.mnt.owner(), &**crate::users::first()) {
            locks = namespaced
                .fully_visible(KIND, mount_flags)
                .ok_or(Errno::EPERM)?;
        }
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
}
