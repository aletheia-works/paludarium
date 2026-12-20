//! New mounts of the proc file system (`mount -t proc`, Linux's
//! `fs/proc/root.c`): the options `proc_parse_param` takes, the checks
//! before the mount is made, and the mount itself, whose files are those of
//! the kernel's own `/proc` ([`crate::files::proc_root`]).
use paludarium_types::Errno;
use paludarium_vfs::mount_flags as mnt;

use super::{Refused, Value, common_flag};
use crate::proc_mounts::{
    HIDEPID_INVISIBLE, HIDEPID_NO_ACCESS, HIDEPID_NOT_PTRACEABLE, HIDEPID_OFF, Options,
};
use crate::syscalls::Context;

/// Its type's name, as `mount` takes it and mountinfo shows it.
pub(super) const KIND: &str = "proc";
const CAP_SYS_ADMIN: u64 = 21;
const MS_RDONLY: u64 = 1;

/// What a mount was asked for: its source, the superblock flags the
/// options set and clear, and proc's own options with those it named
/// (`proc_fs_context`'s `mask`).
#[derive(Clone)]
pub(super) struct Procfs {
    source: Option<Vec<u8>>,
    pub(super) sb_set: u64,
    pub(super) sb_clear: u64,
    asked: Options,
    named: Named,
}
/// The options of proc's own a mount or a remount named.
#[derive(Clone, Copy, Default)]
struct Named {
    gid: bool,
    hidepid: bool,
    subset: bool,
}
impl Procfs {
    /// The options before any is parsed (`proc_init_fs_context`).
    pub(super) fn fresh(source: Option<Vec<u8>>) -> Self {
        Self {
            source,
            sb_set: 0,
            sb_clear: 0,
            asked: Options::default(),
            named: Named::default(),
        }
    }
    /// One parameter (`vfs_parse_fs_param`) of a new mount, or of a
    /// remount with `reconfigure`: a common superblock flag, then proc's own
    /// (`proc_parse_param`), then the source; any other is `EINVAL`
    /// (`proc: Unknown parameter`). `gid` is a number (`fs_param_is_u32`),
    /// the group as the caller's user namespace maps it, which no mapping
    /// leaves no one's; `hidepid` a number of `0`, `1`, `2` or `4`, or the
    /// name of one; `subset` names `pid` alone; each needs a value, not
    /// empty (`Bad value`). `pidns` cannot change on a remount (`EBUSY`),
    /// and a new mount with it, which would show another PID namespace, is
    /// not supported (`EOPNOTSUPP`).
    pub(super) fn parse(
        &mut self,
        c: &Context<'_>,
        key: &[u8],
        value: Value<'_>,
        reconfigure: bool,
    ) -> Result<(), Refused> {
        if let Some((on, off)) = common_flag(key) {
            self.sb_set = (self.sb_set | on) & !off;
            self.sb_clear = (self.sb_clear | off) & !on;
            return Ok(());
        }
        let bad = || {
            Refused::plain(format!(
                "proc: Bad value for '{}'",
                String::from_utf8_lossy(key)
            ))
        };
        let string = || match value {
            Value::String(text) if !text.is_empty() => Ok(text),
            _ => Err(bad()),
        };
        match key {
            b"gid" => {
                let id = crate::kstrto::uint(string()?, 0).map_err(|_| bad())?;
                // make_kgid in the caller's user namespace, INVALID_GID for
                // an ID it does not map.
                self.asked.gid = c
                    .process
                    .credentials
                    .user
                    .kernel_of(crate::users::Ids::Group, id)
                    .unwrap_or(u32::MAX);
                self.named.gid = true;
                Ok(())
            }
            b"hidepid" => {
                let text = string()?;
                let unknown = || {
                    Refused::plain(format!(
                        "proc: unknown value of hidepid - {}",
                        String::from_utf8_lossy(text)
                    ))
                };
                self.asked.hidepid = match crate::kstrto::uint(text, 0) {
                    Ok(
                        number @ (HIDEPID_OFF
                        | HIDEPID_NO_ACCESS
                        | HIDEPID_INVISIBLE
                        | HIDEPID_NOT_PTRACEABLE),
                    ) => number,
                    Ok(_) => return Err(unknown()),
                    Err(_) => match text {
                        b"off" => HIDEPID_OFF,
                        b"noaccess" => HIDEPID_NO_ACCESS,
                        b"invisible" => HIDEPID_INVISIBLE,
                        b"ptraceable" => HIDEPID_NOT_PTRACEABLE,
                        _ => return Err(unknown()),
                    },
                };
                self.named.hidepid = true;
                Ok(())
            }
            b"subset" => {
                for name in string()?.split(|&b| b == b',').filter(|n| !n.is_empty()) {
                    if name != b"pid" {
                        return Err(Refused::plain(format!(
                            "proc: unsupported subset option - {}",
                            String::from_utf8_lossy(name)
                        )));
                    }
                    self.asked.pid_only = true;
                }
                self.named.subset = true;
                Ok(())
            }
            b"pidns" if reconfigure => Err(Refused {
                errno: Errno(16),
                message: "proc: cannot reconfigure pidns for existing procfs".into(),
            }),
            b"pidns" => Err(Errno::EOPNOTSUPP.into()),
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
    /// `proc_apply_options`: the options a file system that had `old`
    /// takes from those named, on a remount with `reconfigure`, where
    /// `subset` may not change (`EINVAL`).
    pub(super) fn applied(&self, old: Options, reconfigure: bool) -> Result<Options, Refused> {
        if reconfigure && self.named.subset && self.asked.pid_only != old.pid_only {
            return Err(Refused::plain("proc: subset=pid cannot be changed".into()));
        }
        let mut new = old;
        if self.named.gid {
            new.gid = self.asked.gid;
        }
        if self.named.hidepid {
            new.hidepid = self.asked.hidepid;
        }
        if self.named.subset {
            new.pid_only = self.asked.pid_only;
        }
        Ok(new)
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
    /// are the kernel's own `/proc`'s, whose links its own walks follow, so
    /// one with `nosymfollow` is not supported (`EOPNOTSUPP`).
    pub(super) fn mount(
        self,
        c: &Context<'_>,
        target: &[u8],
        refused: bool,
        sb_flags: u64,
        mount_flags: u32,
    ) -> Result<u64, Errno> {
        let namespaces = c.group.namespaces(c.tid);
        if !Self::capable(c) {
            return Err(Errno::EPERM);
        }
        let namespaced = c.files.namespaced();
        let locks = Self::revealing(c, mount_flags)?;
        super::lock_mount(refused)?;
        if !super::check_mnt(c, &namespaces.mnt) {
            return Err(Errno::EINVAL);
        }
        if !crate::files::mounts_directory(c, target)? {
            return Err(Errno::ENOTDIR);
        }
        if mount_flags & mnt::NOSYMFOLLOW != 0 {
            return Err(Errno::EOPNOTSUPP);
        }
        let read_only = self.read_only(sb_flags);
        let options = self.applied(Options::default(), false)?;
        let root = crate::files::proc_root(c, mount_flags, &namespaces.pid, options)?;
        let source = self.source.unwrap_or_else(|| b"none".to_vec());
        namespaced.mount_generated(target, root, source, locks, read_only)?;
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
    /// Whether the superblock flags `sb_flags` and the options make the
    /// superblock read-only, which is apart from whether the mount is.
    fn read_only(&self, sb_flags: u64) -> bool {
        (sb_flags | self.sb_set) & !self.sb_clear & MS_RDONLY != 0
    }
    /// `mount_too_revealing` for a new mount with the flags `mount_flags`:
    /// in a mount namespace the first user namespace does not own, the
    /// locks of a proc file system already wholly there, which the new one
    /// takes (`EPERM` for none); none else.
    pub(super) fn revealing(c: &Context<'_>, mount_flags: u32) -> Result<u32, Errno> {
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
    /// `mount`, one with `nosymfollow` is not supported (`EOPNOTSUPP`); the
    /// mount in a detached tree of its own, its path, the pin that keeps it
    /// and its ID.
    pub(super) fn fsmount(
        self,
        c: &Context<'_>,
        mount_flags: u32,
    ) -> Result<(Vec<u8>, paludarium_vfs::MountPin, u64), Errno> {
        let locks = Self::revealing(c, mount_flags)?;
        if mount_flags & mnt::NOSYMFOLLOW != 0 {
            return Err(Errno::EOPNOTSUPP);
        }
        let read_only = self.read_only(0);
        let pid = c.group.namespaces(c.tid).pid.clone();
        let options = self.applied(Options::default(), false)?;
        let root = crate::files::proc_root(c, mount_flags, &pid, options)?;
        let source = self.source.unwrap_or_else(|| b"none".to_vec());
        let (point, pin, id, _) = c
            .files
            .namespaced()
            .mount_detached_generated(root, source, locks, read_only)?;
        Ok((point, pin, id))
    }
}
