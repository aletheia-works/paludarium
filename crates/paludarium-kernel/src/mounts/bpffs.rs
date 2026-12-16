//! The BPF file system's mounts (Linux's `kernel/bpf/inode.c`): the
//! options it takes, the root it makes and what mountinfo shows of them.
//! Its files, the maps and the programs `BPF_OBJ_PIN` leaves there, are
//! [`crate::bpf_fs`]'s.
use std::sync::Arc;

use paludarium_host::{ClockId, HostFs};
use paludarium_types::Errno;
use paludarium_vfs::{MemFs, NewTmpfs, Settings};

use super::{Refused, Value, common_flag, common_options};
use crate::kstrto;
use crate::syscalls::Context;
use crate::users::Ids;

/// Its type's name, as `mount` takes it and mountinfo shows it.
pub(super) const KIND: &str = "bpf";

const S_IALLUGO: u32 = 0o7777;
const S_IRWXUGO: u32 = 0o777;
const S_ISVTX: u32 = 0o1000;
const MS_RDONLY: u64 = 1;
const CAP_SYS_ADMIN: u64 = 21;

/// What a mount was asked for (`struct bpf_mount_opts`).
#[derive(Clone)]
pub(super) struct Bpffs {
    uid: u32,
    gid: u32,
    mode: u32,
    /// `delegate_cmds`, `delegate_maps`, `delegate_progs` and
    /// `delegate_attachs`, the BPF tokens' masks.
    delegates: [u64; 4],
    source: Option<Vec<u8>>,
    /// The superblock flags the options set and clear.
    sb_set: u64,
    sb_clear: u64,
    pub(super) sb_flags: u64,
}

/// An enum's constants: each name and its value.
type Names = &'static [(&'static str, u32)];

/// An option that says what a BPF token of the mount may allow: a mask with
/// a bit for each constant of an enum.
struct Delegation {
    option: &'static str,
    names: Names,
    /// What the option's value leaves out of the names.
    prefix: &'static str,
    /// The enum's end: the bits from it on are kept but not shown.
    end: u32,
}

/// In mountinfo's order.
const DELEGATIONS: [Delegation; 4] = [
    Delegation {
        option: "delegate_cmds",
        names: COMMANDS,
        prefix: "BPF_",
        end: MAX_COMMAND,
    },
    Delegation {
        option: "delegate_maps",
        names: MAP_TYPES,
        prefix: "BPF_MAP_TYPE_",
        end: MAX_MAP_TYPE,
    },
    Delegation {
        option: "delegate_progs",
        names: PROG_TYPES,
        prefix: "BPF_PROG_TYPE_",
        end: MAX_PROG_TYPE,
    },
    Delegation {
        option: "delegate_attachs",
        names: ATTACH_TYPES,
        prefix: "BPF_",
        end: MAX_ATTACH_TYPE,
    },
];

impl Delegation {
    /// Each constant's name as the option has it, and its bit. A value past
    /// the mask's width counts on from its start.
    fn bits(&self) -> impl Iterator<Item = (&'static str, u64)> {
        let short = |&(name, value): &(&'static str, u32)| {
            Some((name.strip_prefix(self.prefix)?, 1u64.wrapping_shl(value)))
        };
        self.names.iter().filter_map(short)
    }
    /// The mask of a value: names in any case, `any` and numbers, joined by
    /// `:`, each adding its bits (in Linux 7.0 a number replaced what came
    /// before it, which master's 4151f3558d6e stopped).
    fn mask(&self, value: &[u8]) -> Result<u64, Errno> {
        let one = |part: &[u8]| {
            if part == b"any" {
                return Ok(!0);
            }
            let named = |(name, _): &(&str, u64)| name.as_bytes().eq_ignore_ascii_case(part);
            match self.bits().find(named) {
                Some((_, bit)) => Ok(bit),
                None => kstrto::ull(part, 0),
            }
        };
        let mut mask = 0;
        for part in value.split(|&b| b == b':') {
            mask |= one(part)?;
        }
        Ok(mask)
    }
    /// The option as mountinfo shows it for `mask`, if it shows any bit: by
    /// the first name of each. (Linux has hex for a bit without one, but
    /// every bit before the end has one.)
    fn shown(&self, mask: u64) -> Option<String> {
        let all = (1 << self.end) - 1;
        let mask = mask & all;
        if mask == 0 || mask == all {
            return (mask != 0).then(|| format!(",{}=any", self.option));
        }
        let mut named = 0;
        let mut parts = vec![];
        for (name, bit) in self.bits() {
            if mask & !named & bit != 0 {
                named |= bit;
                parts.push(name.to_ascii_lowercase());
            }
        }
        Some(format!(",{}={}", self.option, parts.join(":")))
    }
}

impl Bpffs {
    /// Before any option: the caller's filesystem IDs, mode 0777 and
    /// nothing delegated.
    pub(super) fn fresh(c: &Context<'_>, source: Option<Vec<u8>>) -> Self {
        let creds = &c.process.credentials;
        Self {
            uid: creds.fsuid,
            gid: creds.fsgid,
            mode: S_IRWXUGO,
            delegates: [0; 4],
            source,
            sb_set: 0,
            sb_clear: 0,
            sb_flags: 0,
        }
    }
    /// One parameter: a common superblock flag, the BPF file system's own or
    /// the source; any other is ignored, as the BPF file system always has.
    pub(super) fn parse(
        &mut self,
        c: &Context<'_>,
        key: &[u8],
        value: Value<'_>,
    ) -> Result<(), Refused> {
        if let Some((on, off)) = common_flag(key) {
            self.sb_set = (self.sb_set | on) & !off;
            self.sb_clear = (self.sb_clear | off) & !on;
            return Ok(());
        }
        let creds = &c.process.credentials;
        let name = String::from_utf8_lossy(key).into_owned();
        let bad = || Refused::plain(format!("bpf: Bad value for '{name}'"));
        // A string, not empty.
        let string = || match value {
            Value::String(v) if !v.is_empty() => Ok(v),
            _ => Err(bad()),
        };
        let number = |base| kstrto::uint(string()?, base).map_err(|_| bad());
        // An ID of the caller's user namespace, which must map it.
        let owner = |ids| creds.user.kernel_of(ids, number(0)?).ok_or_else(bad);
        match key {
            b"uid" => self.uid = owner(Ids::User)?,
            b"gid" => self.gid = owner(Ids::Group)?,
            b"mode" => self.mode = number(8)? & S_IALLUGO,
            b"source" => {
                let Value::String(value) = value else {
                    return Err(Refused::plain("Non-string source".into()));
                };
                if self.source.is_some() {
                    return Err(Refused::plain("Multiple sources".into()));
                }
                self.source = Some(value.to_vec());
            }
            _ => {
                let mut each = DELEGATIONS.iter().zip(&mut self.delegates);
                if let Some((option, kept)) = each.find(|(d, _)| d.option.as_bytes() == key) {
                    // What is wrong with the value is said before the caller's
                    // lack of privilege; delegating nothing takes none.
                    let mask = option.mask(string()?)?;
                    if mask != 0 && !creds.capable(CAP_SYS_ADMIN) {
                        return Err(Errno::EPERM.into());
                    }
                    *kept |= mask;
                }
            }
        }
        Ok(())
    }
    /// The file system made (`EPERM` in another user namespace than the first
    /// without privilege in the first): a root directory of the mode asked for
    /// with the sticky bit, owned as asked, with the superblock flags
    /// `sb_flags` and the mount flags `mount_flags`.
    pub(super) fn built(
        mut self,
        c: &Context<'_>,
        sb_flags: u64,
        mount_flags: u32,
    ) -> Result<NewTmpfs, Errno> {
        let creds = &c.process.credentials;
        if !creds.user.is_first_user() && !creds.capable(CAP_SYS_ADMIN) {
            return Err(Errno::EPERM);
        }
        let sb_flags = (sb_flags | self.sb_set) & !self.sb_clear;
        self.sb_flags = sb_flags;
        let host = Arc::clone(c.shared_host);
        let fs = MemFs::with_clock(Arc::new(move || host.clock(ClockId::Realtime)));
        // `bpf_lookup`: a missing name with a dot is `EPERM`.
        fs.reserve_dotted_names();
        fs.set_mode(b"/", S_ISVTX | self.mode)?;
        fs.set_owner(b"/", true, Some(self.uid), Some(self.gid))?;
        let now = c.host.clock(ClockId::Realtime)?;
        fs.set_times(b"/", true, Some(i128::from(now)), Some(i128::from(now)))?;
        let source = self.source.take().unwrap_or_else(|| b"none".to_vec());
        Ok(NewTmpfs {
            fs,
            read_only: sb_flags & MS_RDONLY != 0,
            settings: self.settings(),
            flags: mount_flags,
            source,
            owner: Some(Arc::clone(&creds.user.0) as Arc<dyn std::any::Any + Send + Sync>),
            kind: KIND,
        })
    }
    /// What `statfs` and mountinfo report: no size or inodes
    /// (`simple_statfs`), and the options.
    pub(super) fn settings(self) -> Settings {
        let delegates = self.delegates;
        Settings {
            blocks: 0,
            inodes: 0,
            common_options: common_options(self.sb_flags),
            super_options: self.shown(),
            parsed: Arc::new(self),
            // Of the root as it is when read, so a `chmod` or `chown` of it
            // shows.
            show: Some(Arc::new(move |root: &paludarium_host::FileStat| {
                shown(root.uid, root.gid, root.mode, &delegates)
            })),
        }
    }
    /// [`shown`] of the root as it was mounted.
    fn shown(&self) -> String {
        shown(self.uid, self.gid, self.mode, &self.delegates)
    }
}

/// The options mountinfo shows of a root of owner `uid` and `gid` and mode
/// `mode`: an owner other than root, a mode other than 0777 (the sticky bit
/// and the file type aside), and what is delegated.
fn shown(uid: u32, gid: u32, mode: u32, delegates: &[u64; 4]) -> String {
    let mode = mode & S_IALLUGO & !S_ISVTX;
    let own = [
        (uid != 0).then(|| format!(",uid={uid}")),
        (gid != 0).then(|| format!(",gid={gid}")),
        (mode != S_IRWXUGO).then(|| format!(",mode={mode:o}")),
    ];
    let delegated = DELEGATIONS.iter().zip(delegates);
    let delegated = delegated.filter_map(|(option, &mask)| option.shown(mask));
    own.into_iter().flatten().chain(delegated).collect()
}

/// `__MAX_BPF_CMD` and the other ends of the enums, which bound `any`.
const MAX_COMMAND: u32 = 40;
const MAX_MAP_TYPE: u32 = 36;
const MAX_PROG_TYPE: u32 = 33;
const MAX_ATTACH_TYPE: u32 = 62;

/// The names and values of the UAPI enums the delegation options name,
/// in their order there, as the kernel's BTF of them lists them (Linux
/// master's `include/uapi/linux/bpf.h`; the `__MAX_` ends left out).
/// `enum bpf_cmd`.
const COMMANDS: &[(&str, u32)] = &[
    ("BPF_MAP_CREATE", 0),
    ("BPF_MAP_LOOKUP_ELEM", 1),
    ("BPF_MAP_UPDATE_ELEM", 2),
    ("BPF_MAP_DELETE_ELEM", 3),
    ("BPF_MAP_GET_NEXT_KEY", 4),
    ("BPF_PROG_LOAD", 5),
    ("BPF_OBJ_PIN", 6),
    ("BPF_OBJ_GET", 7),
    ("BPF_PROG_ATTACH", 8),
    ("BPF_PROG_DETACH", 9),
    ("BPF_PROG_TEST_RUN", 10),
    ("BPF_PROG_RUN", 10),
    ("BPF_PROG_GET_NEXT_ID", 11),
    ("BPF_MAP_GET_NEXT_ID", 12),
    ("BPF_PROG_GET_FD_BY_ID", 13),
    ("BPF_MAP_GET_FD_BY_ID", 14),
    ("BPF_OBJ_GET_INFO_BY_FD", 15),
    ("BPF_PROG_QUERY", 16),
    ("BPF_RAW_TRACEPOINT_OPEN", 17),
    ("BPF_BTF_LOAD", 18),
    ("BPF_BTF_GET_FD_BY_ID", 19),
    ("BPF_TASK_FD_QUERY", 20),
    ("BPF_MAP_LOOKUP_AND_DELETE_ELEM", 21),
    ("BPF_MAP_FREEZE", 22),
    ("BPF_BTF_GET_NEXT_ID", 23),
    ("BPF_MAP_LOOKUP_BATCH", 24),
    ("BPF_MAP_LOOKUP_AND_DELETE_BATCH", 25),
    ("BPF_MAP_UPDATE_BATCH", 26),
    ("BPF_MAP_DELETE_BATCH", 27),
    ("BPF_LINK_CREATE", 28),
    ("BPF_LINK_UPDATE", 29),
    ("BPF_LINK_GET_FD_BY_ID", 30),
    ("BPF_LINK_GET_NEXT_ID", 31),
    ("BPF_ENABLE_STATS", 32),
    ("BPF_ITER_CREATE", 33),
    ("BPF_LINK_DETACH", 34),
    ("BPF_PROG_BIND_MAP", 35),
    ("BPF_TOKEN_CREATE", 36),
    ("BPF_PROG_STREAM_READ_BY_FD", 37),
    ("BPF_PROG_ASSOC_STRUCT_OPS", 38),
    ("BPF_PROG_STREAM_OPEN", 39),
    ("BPF_COMMON_ATTRS", 65536),
];
/// `enum bpf_map_type`.
const MAP_TYPES: &[(&str, u32)] = &[
    ("BPF_MAP_TYPE_UNSPEC", 0),
    ("BPF_MAP_TYPE_HASH", 1),
    ("BPF_MAP_TYPE_ARRAY", 2),
    ("BPF_MAP_TYPE_PROG_ARRAY", 3),
    ("BPF_MAP_TYPE_PERF_EVENT_ARRAY", 4),
    ("BPF_MAP_TYPE_PERCPU_HASH", 5),
    ("BPF_MAP_TYPE_PERCPU_ARRAY", 6),
    ("BPF_MAP_TYPE_STACK_TRACE", 7),
    ("BPF_MAP_TYPE_CGROUP_ARRAY", 8),
    ("BPF_MAP_TYPE_LRU_HASH", 9),
    ("BPF_MAP_TYPE_LRU_PERCPU_HASH", 10),
    ("BPF_MAP_TYPE_LPM_TRIE", 11),
    ("BPF_MAP_TYPE_ARRAY_OF_MAPS", 12),
    ("BPF_MAP_TYPE_HASH_OF_MAPS", 13),
    ("BPF_MAP_TYPE_DEVMAP", 14),
    ("BPF_MAP_TYPE_SOCKMAP", 15),
    ("BPF_MAP_TYPE_CPUMAP", 16),
    ("BPF_MAP_TYPE_XSKMAP", 17),
    ("BPF_MAP_TYPE_SOCKHASH", 18),
    ("BPF_MAP_TYPE_CGROUP_STORAGE_DEPRECATED", 19),
    ("BPF_MAP_TYPE_CGROUP_STORAGE", 19),
    ("BPF_MAP_TYPE_REUSEPORT_SOCKARRAY", 20),
    ("BPF_MAP_TYPE_PERCPU_CGROUP_STORAGE_DEPRECATED", 21),
    ("BPF_MAP_TYPE_PERCPU_CGROUP_STORAGE", 21),
    ("BPF_MAP_TYPE_QUEUE", 22),
    ("BPF_MAP_TYPE_STACK", 23),
    ("BPF_MAP_TYPE_SK_STORAGE", 24),
    ("BPF_MAP_TYPE_DEVMAP_HASH", 25),
    ("BPF_MAP_TYPE_STRUCT_OPS", 26),
    ("BPF_MAP_TYPE_RINGBUF", 27),
    ("BPF_MAP_TYPE_INODE_STORAGE", 28),
    ("BPF_MAP_TYPE_TASK_STORAGE", 29),
    ("BPF_MAP_TYPE_BLOOM_FILTER", 30),
    ("BPF_MAP_TYPE_USER_RINGBUF", 31),
    ("BPF_MAP_TYPE_CGRP_STORAGE", 32),
    ("BPF_MAP_TYPE_ARENA", 33),
    ("BPF_MAP_TYPE_INSN_ARRAY", 34),
    ("BPF_MAP_TYPE_RHASH", 35),
];
/// `enum bpf_prog_type`.
const PROG_TYPES: &[(&str, u32)] = &[
    ("BPF_PROG_TYPE_UNSPEC", 0),
    ("BPF_PROG_TYPE_SOCKET_FILTER", 1),
    ("BPF_PROG_TYPE_KPROBE", 2),
    ("BPF_PROG_TYPE_SCHED_CLS", 3),
    ("BPF_PROG_TYPE_SCHED_ACT", 4),
    ("BPF_PROG_TYPE_TRACEPOINT", 5),
    ("BPF_PROG_TYPE_XDP", 6),
    ("BPF_PROG_TYPE_PERF_EVENT", 7),
    ("BPF_PROG_TYPE_CGROUP_SKB", 8),
    ("BPF_PROG_TYPE_CGROUP_SOCK", 9),
    ("BPF_PROG_TYPE_LWT_IN", 10),
    ("BPF_PROG_TYPE_LWT_OUT", 11),
    ("BPF_PROG_TYPE_LWT_XMIT", 12),
    ("BPF_PROG_TYPE_SOCK_OPS", 13),
    ("BPF_PROG_TYPE_SK_SKB", 14),
    ("BPF_PROG_TYPE_CGROUP_DEVICE", 15),
    ("BPF_PROG_TYPE_SK_MSG", 16),
    ("BPF_PROG_TYPE_RAW_TRACEPOINT", 17),
    ("BPF_PROG_TYPE_CGROUP_SOCK_ADDR", 18),
    ("BPF_PROG_TYPE_LWT_SEG6LOCAL", 19),
    ("BPF_PROG_TYPE_LIRC_MODE2", 20),
    ("BPF_PROG_TYPE_SK_REUSEPORT", 21),
    ("BPF_PROG_TYPE_FLOW_DISSECTOR", 22),
    ("BPF_PROG_TYPE_CGROUP_SYSCTL", 23),
    ("BPF_PROG_TYPE_RAW_TRACEPOINT_WRITABLE", 24),
    ("BPF_PROG_TYPE_CGROUP_SOCKOPT", 25),
    ("BPF_PROG_TYPE_TRACING", 26),
    ("BPF_PROG_TYPE_STRUCT_OPS", 27),
    ("BPF_PROG_TYPE_EXT", 28),
    ("BPF_PROG_TYPE_LSM", 29),
    ("BPF_PROG_TYPE_SK_LOOKUP", 30),
    ("BPF_PROG_TYPE_SYSCALL", 31),
    ("BPF_PROG_TYPE_NETFILTER", 32),
];
/// `enum bpf_attach_type`.
const ATTACH_TYPES: &[(&str, u32)] = &[
    ("BPF_CGROUP_INET_INGRESS", 0),
    ("BPF_CGROUP_INET_EGRESS", 1),
    ("BPF_CGROUP_INET_SOCK_CREATE", 2),
    ("BPF_CGROUP_SOCK_OPS", 3),
    ("BPF_SK_SKB_STREAM_PARSER", 4),
    ("BPF_SK_SKB_STREAM_VERDICT", 5),
    ("BPF_CGROUP_DEVICE", 6),
    ("BPF_SK_MSG_VERDICT", 7),
    ("BPF_CGROUP_INET4_BIND", 8),
    ("BPF_CGROUP_INET6_BIND", 9),
    ("BPF_CGROUP_INET4_CONNECT", 10),
    ("BPF_CGROUP_INET6_CONNECT", 11),
    ("BPF_CGROUP_INET4_POST_BIND", 12),
    ("BPF_CGROUP_INET6_POST_BIND", 13),
    ("BPF_CGROUP_UDP4_SENDMSG", 14),
    ("BPF_CGROUP_UDP6_SENDMSG", 15),
    ("BPF_LIRC_MODE2", 16),
    ("BPF_FLOW_DISSECTOR", 17),
    ("BPF_CGROUP_SYSCTL", 18),
    ("BPF_CGROUP_UDP4_RECVMSG", 19),
    ("BPF_CGROUP_UDP6_RECVMSG", 20),
    ("BPF_CGROUP_GETSOCKOPT", 21),
    ("BPF_CGROUP_SETSOCKOPT", 22),
    ("BPF_TRACE_RAW_TP", 23),
    ("BPF_TRACE_FENTRY", 24),
    ("BPF_TRACE_FEXIT", 25),
    ("BPF_MODIFY_RETURN", 26),
    ("BPF_LSM_MAC", 27),
    ("BPF_TRACE_ITER", 28),
    ("BPF_CGROUP_INET4_GETPEERNAME", 29),
    ("BPF_CGROUP_INET6_GETPEERNAME", 30),
    ("BPF_CGROUP_INET4_GETSOCKNAME", 31),
    ("BPF_CGROUP_INET6_GETSOCKNAME", 32),
    ("BPF_XDP_DEVMAP", 33),
    ("BPF_CGROUP_INET_SOCK_RELEASE", 34),
    ("BPF_XDP_CPUMAP", 35),
    ("BPF_SK_LOOKUP", 36),
    ("BPF_XDP", 37),
    ("BPF_SK_SKB_VERDICT", 38),
    ("BPF_SK_REUSEPORT_SELECT", 39),
    ("BPF_SK_REUSEPORT_SELECT_OR_MIGRATE", 40),
    ("BPF_PERF_EVENT", 41),
    ("BPF_TRACE_KPROBE_MULTI", 42),
    ("BPF_LSM_CGROUP", 43),
    ("BPF_STRUCT_OPS", 44),
    ("BPF_NETFILTER", 45),
    ("BPF_TCX_INGRESS", 46),
    ("BPF_TCX_EGRESS", 47),
    ("BPF_TRACE_UPROBE_MULTI", 48),
    ("BPF_CGROUP_UNIX_CONNECT", 49),
    ("BPF_CGROUP_UNIX_SENDMSG", 50),
    ("BPF_CGROUP_UNIX_RECVMSG", 51),
    ("BPF_CGROUP_UNIX_GETPEERNAME", 52),
    ("BPF_CGROUP_UNIX_GETSOCKNAME", 53),
    ("BPF_NETKIT_PRIMARY", 54),
    ("BPF_NETKIT_PEER", 55),
    ("BPF_TRACE_KPROBE_SESSION", 56),
    ("BPF_TRACE_UPROBE_SESSION", 57),
    ("BPF_TRACE_FSESSION", 58),
    ("BPF_TRACE_FENTRY_MULTI", 59),
    ("BPF_TRACE_FEXIT_MULTI", 60),
    ("BPF_TRACE_FSESSION_MULTI", 61),
];

#[cfg(test)]
mod tests {
    use super::*;

    fn options(delegates: [u64; 4]) -> Bpffs {
        Bpffs {
            uid: 0,
            gid: 0,
            mode: S_IRWXUGO,
            delegates,
            source: None,
            sb_set: 0,
            sb_clear: 0,
            sb_flags: 0,
        }
    }

    #[test]
    fn names_are_any_case_without_their_prefix() {
        let [commands, maps, ..] = &DELEGATIONS;
        assert_eq!(maps.mask(b"Array"), Ok(1 << 2));
        assert_eq!(commands.mask(b"PROG_LOAD"), Ok(1 << 5));
        assert_eq!(commands.mask(b"map_type_array"), Err(Errno::EINVAL));
        // An alias names its value too, after the name it follows.
        assert_eq!(commands.mask(b"prog_run"), Ok(1 << 10));
        // Every name has its enum's prefix, and every bit before the end a
        // name.
        for option in DELEGATIONS {
            assert_eq!(option.bits().count(), option.names.len());
            let named = option.bits().fold(0, |mask, (_, bit)| mask | bit);
            assert_eq!(named, (1 << option.end) - 1);
        }
    }

    /// Linux master's 4151f3558d6e, which the CI machines' Linux 7.0 has
    /// not: there a number replaces the mask, so `bpf.c` has no such row.
    #[test]
    fn a_number_adds_to_the_names_before_it() {
        let mask = |value: &[u8]| DELEGATIONS[0].mask(value);
        assert_eq!(mask(b"prog_load:0x1"), Ok(0x21));
        assert_eq!(mask(b"0x1:prog_load"), Ok(0x21));
        assert_eq!(mask(b"0x1:2:prog_load"), Ok(0x23));
        assert_eq!(mask(b"any:1"), Ok(!0));
        assert_eq!(mask(b"prog_load:0"), Ok(0x20));
        // What is neither a name nor a number fails wherever it is.
        assert_eq!(mask(b"prog_load:nothing"), Err(Errno::EINVAL));
        assert_eq!(mask(b"prog_load:"), Err(Errno::EINVAL));
        assert_eq!(mask(b"prog_load:0x10000000000000000"), Err(Errno::ERANGE));
    }

    #[test]
    fn masks_show_by_name() {
        assert_eq!(options([0; 4]).shown(), "");
        let all = options([!0, 1 << 2 | 1 << 1, 1 << 40 | 1, 0]).shown();
        assert_eq!(
            all,
            ",delegate_cmds=any,delegate_maps=hash:array,delegate_progs=unspec"
        );
        let mut owned = options([0; 4]);
        owned.uid = 1000;
        owned.mode = S_ISVTX | 0o700;
        assert_eq!(owned.shown(), ",uid=1000,mode=700");
        assert_eq!(options([1 << 60, 0, 0, 0]).shown(), "");
        assert_eq!(
            options([0, 0, 0, 1 << 61 | 1]).shown(),
            ",delegate_attachs=cgroup_inet_ingress:trace_fsession_multi"
        );
        assert_eq!(
            options([1 << 39 | 1 << 5, 0, 0, 0]).shown(),
            ",delegate_cmds=prog_load:prog_stream_open"
        );
    }
}
