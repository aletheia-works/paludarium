//! Mounts of sysfs (`mount -t sysfs`): the options its context takes, the
//! checks before the mount is made, and the mount itself, which shows the
//! superblock of the caller's network namespace ([`crate::sysfs::Super`]).
use std::sync::Arc;

use paludarium_types::Errno;

use super::{CAP_SYS_ADMIN, MS_RDONLY, Refused, Value, common_flag};
use crate::namespaces::Namespace;
use crate::syscalls::Context;
use crate::sysfs::Super;

pub(super) use crate::sysfs::KIND;

/// What a mount was asked for: its source, the superblock flags the options
/// set and clear, and the network namespace whose sysfs it is, the caller's
/// when the context was made.
#[derive(Clone)]
pub(super) struct Sysfs {
    source: Option<Vec<u8>>,
    sb_set: u64,
    sb_clear: u64,
    net: Arc<Namespace>,
}
impl Sysfs {
    /// A context before any option is parsed, which already needs what the
    /// mount does ([`Self::capable`], `EPERM`).
    pub(super) fn fresh(c: &Context<'_>, source: Option<Vec<u8>>) -> Result<Self, Errno> {
        let new = Self {
            source,
            sb_set: 0,
            sb_clear: 0,
            net: Arc::clone(&c.group.namespaces(c.tid).net),
        };
        if new.capable(c) {
            Ok(new)
        } else {
            Err(Errno::EPERM)
        }
    }
    /// Whether the caller has CAP_SYS_ADMIN over its network namespace's
    /// owner, a user namespace.
    pub(super) fn capable(&self, c: &Context<'_>) -> bool {
        let creds = &c.process.credentials;
        creds.capable_in(CAP_SYS_ADMIN, self.net.owner())
    }
    /// One parameter: a common superblock flag or the source, which is
    /// given once; sysfs has none of its own, so any other is `EINVAL`.
    pub(super) fn parse(&mut self, key: &[u8], value: Value<'_>) -> Result<(), Refused> {
        if let Some((on, off)) = common_flag(key) {
            self.sb_set = (self.sb_set | on) & !off;
            self.sb_clear = (self.sb_clear | off) & !on;
            return Ok(());
        }
        if key != b"source" {
            return Err(Refused::plain(format!(
                "sysfs: Unknown parameter '{}'",
                String::from_utf8_lossy(key)
            )));
        }
        let Value::String(value) = value else {
            return Err(Refused::plain("Non-string source".into()));
        };
        if self.source.is_some() {
            return Err(Refused::plain("Multiple sources".into()));
        }
        self.source = Some(value.to_vec());
        Ok(())
    }
    /// The superblock of the network namespace. A new one is read-only when
    /// the options or `sb_flags` ask for it; one that is there stays as it
    /// is.
    pub(super) fn superblock(&self, c: &Context<'_>, sb_flags: u64) -> Arc<Super> {
        let read_only = (sb_flags | self.sb_set) & !self.sb_clear & MS_RDONLY != 0;
        let namespaced = c.files.namespaced();
        c.files
            .sys
            .super_of(&self.net, || namespaced.generated_super(read_only))
    }
    /// The mount on the resolved `target` with the superblock flags
    /// `sb_flags` and the mount flags `mount_flags`: where the caller may
    /// see no more than a sysfs already there shows it
    /// ([`super::revealing`], `EPERM`), on a target that takes a mount, in
    /// the caller's mounts (`EINVAL`), not the root of a mount of the same
    /// superblock (`EBUSY`), and a directory (`ENOTDIR`).
    pub(super) fn mount(
        self,
        c: &Context<'_>,
        (target, refused): (&[u8], bool),
        sb_flags: u64,
        mount_flags: u32,
    ) -> Result<u64, Errno> {
        let superblock = self.superblock(c, sb_flags);
        let locks = super::revealing(c, KIND, mount_flags)?;
        super::lock_mount(refused)?;
        if !super::check_mnt(c, &c.group.namespaces(c.tid).mnt) {
            return Err(Errno::EINVAL);
        }
        let namespaced = crate::files::telling_types(c, &[target]);
        if namespaced.is_root_of(target, superblock.generated())? {
            return Err(super::EBUSY);
        }
        if !namespaced.directory(target)? {
            return Err(Errno::ENOTDIR);
        }
        crate::files::seen_where_mounted(c, None, target)?;
        let root = c.files.sys.root(&superblock, mount_flags, false);
        namespaced.mount_generated_super(
            target,
            root,
            superblock.generated(),
            self.named(),
            locks,
        )?;
        Ok(0)
    }
    /// `fsmount` of `superblock` with the mount flags `mount_flags`: the
    /// mount in a detached tree of its own, its path, the pin that keeps it
    /// and its ID.
    pub(super) fn fsmount(
        &self,
        c: &Context<'_>,
        superblock: &Arc<Super>,
        mount_flags: u32,
    ) -> Result<(Vec<u8>, paludarium_vfs::MountPin, u64), Errno> {
        let locks = super::revealing(c, KIND, mount_flags)?;
        let root = c.files.sys.root(superblock, mount_flags, false);
        c.files.namespaced().mount_detached_generated_super(
            root,
            superblock.generated(),
            self.named(),
            locks,
        )
    }
    /// The source mountinfo shows, `none` when no one gave it.
    fn named(&self) -> Vec<u8> {
        self.source.clone().unwrap_or_else(|| b"none".to_vec())
    }
}
