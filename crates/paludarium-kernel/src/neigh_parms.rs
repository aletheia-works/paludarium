//! The parameters of a namespace's neighbour tables, ARP's (IPv4's) and
//! neighbour discovery's (IPv6's), as `/proc/sys/net/ipv4/neigh` and
//! `/proc/sys/net/ipv6/neigh` show and set them ([`crate::sysctl`]) and a
//! neighbour table dump gives them (`RTM_GETNEIGHTBL`,
//! [`crate::netlink`]).
//!
//! Each table has its own parameters, `default`'s, and each device of the
//! family has its own ([`crate::netdev::Device`]), a copy of `default`'s
//! as they were when the device came to the namespace (`neigh_parms_alloc`;
//! IPv4's of every device, `inetdev_init`, IPv6's of a device with IPv6,
//! `ipv6_add_dev`). A device's value that no write has set follows
//! `default`'s as it changes (`neigh_copy_dflt_parms`); one written once,
//! even by a write that failed, keeps its own (`data_state`). A table's
//! garbage collection, its interval and three thresholds, is `default`'s
//! alone. A new namespace's tables start as the first one's are then
//! ([`Table::inherited`]).
//!
//! The times are kept as jiffies of a machine of 1000 a second, x86-64
//! Ubuntu's `CONFIG_HZ`, so in milliseconds, and each file shows them in
//! its own unit: seconds, hundredths of a second (`USER_HZ`), or
//! milliseconds. IPv6's `retrans_time` shows the jiffies themselves, as
//! `ndisc_ifinfo_sysctl_change` reads it with `proc_dointvec`.
use paludarium_types::Errno;

/// Jiffies a second (`HZ`) and clock ticks a second (`USER_HZ`).
const HZ: u64 = 1000;
const USER_HZ: u64 = 100;
/// The bytes a packet of `unres_qlen` stands for in `unres_qlen_bytes`:
/// `SKB_TRUESIZE(ETH_FRAME_LEN)` on x86-64.
pub(crate) const PACKET_TRUESIZE: i32 = 2090;

/// One of the values (`NEIGH_VAR_*`), and the files that show them, in
/// the order of `neigh_sysctl_template`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub(crate) enum Var {
    McastProbes,
    UcastProbes,
    AppProbes,
    McastReprobes,
    RetransTime,
    BaseReachableTime,
    DelayProbeTime,
    IntervalProbeTimeMs,
    GcStaleTime,
    QueueLenBytes,
    ProxyQlen,
    AnycastDelay,
    ProxyDelay,
    Locktime,
    /// `unres_qlen`: `unres_qlen_bytes` in packets.
    QueueLen,
    /// `retrans_time_ms`: `retrans_time` in milliseconds.
    RetransTimeMs,
    /// `base_reachable_time_ms`: `base_reachable_time` in milliseconds.
    BaseReachableTimeMs,
    /// `default`'s alone: the table's garbage collection.
    GcInterval,
    GcThresh1,
    GcThresh2,
    GcThresh3,
}

/// The values a device's directory has, by name, in the order a
/// directory lists them (by name); `default`'s has [`TABLE_FILES`] too.
pub(crate) const FILES: [(&[u8], Var); 17] = [
    (b"anycast_delay", Var::AnycastDelay),
    (b"app_solicit", Var::AppProbes),
    (b"base_reachable_time", Var::BaseReachableTime),
    (b"base_reachable_time_ms", Var::BaseReachableTimeMs),
    (b"delay_first_probe_time", Var::DelayProbeTime),
    (b"gc_stale_time", Var::GcStaleTime),
    (b"interval_probe_time_ms", Var::IntervalProbeTimeMs),
    (b"locktime", Var::Locktime),
    (b"mcast_resolicit", Var::McastReprobes),
    (b"mcast_solicit", Var::McastProbes),
    (b"proxy_delay", Var::ProxyDelay),
    (b"proxy_qlen", Var::ProxyQlen),
    (b"retrans_time", Var::RetransTime),
    (b"retrans_time_ms", Var::RetransTimeMs),
    (b"ucast_solicit", Var::UcastProbes),
    (b"unres_qlen", Var::QueueLen),
    (b"unres_qlen_bytes", Var::QueueLenBytes),
];
/// The table's own, which `default`'s directory has besides.
pub(crate) const TABLE_FILES: [(&[u8], Var); 4] = [
    (b"gc_interval", Var::GcInterval),
    (b"gc_thresh1", Var::GcThresh1),
    (b"gc_thresh2", Var::GcThresh2),
    (b"gc_thresh3", Var::GcThresh3),
];

/// How a file reads and writes its value (its `proc_handler`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Unit {
    /// An `int` from 0 (`proc_dointvec_minmax` to `INT_MAX`).
    Count,
    /// Any `int` (`proc_dointvec`).
    Int,
    /// Seconds (`proc_dointvec_jiffies`).
    Seconds,
    /// Hundredths of a second (`proc_dointvec_userhz_jiffies`).
    Ticks,
    /// Milliseconds (`proc_dointvec_ms_jiffies`).
    Millis,
    /// Milliseconds from a second to a day
    /// (`proc_dointvec_ms_jiffies_minmax`, `NTBL_PARM_MS_MIN` to
    /// `NTBL_PARM_MS_MAX`).
    MillisBounded,
    /// Packets of [`PACKET_TRUESIZE`] (`proc_unres_qlen`).
    Packets,
}

impl Var {
    /// Where its value is in [`Parms::data`]: none for the table's own.
    fn slot(self) -> Option<usize> {
        Some(match self {
            Self::McastProbes => 0,
            Self::UcastProbes => 1,
            Self::AppProbes => 2,
            Self::McastReprobes => 3,
            Self::RetransTime | Self::RetransTimeMs => 4,
            Self::BaseReachableTime | Self::BaseReachableTimeMs => 5,
            Self::DelayProbeTime => 6,
            Self::IntervalProbeTimeMs => 7,
            Self::GcStaleTime => 8,
            Self::QueueLenBytes | Self::QueueLen => 9,
            Self::ProxyQlen => 10,
            Self::AnycastDelay => 11,
            Self::ProxyDelay => 12,
            Self::Locktime => 13,
            Self::GcInterval | Self::GcThresh1 | Self::GcThresh2 | Self::GcThresh3 => {
                return None;
            }
        })
    }
    /// Its unit, of IPv6's table where `v6`.
    fn unit(self, v6: bool) -> Unit {
        match self {
            Self::RetransTime if v6 => Unit::Int,
            Self::RetransTime | Self::AnycastDelay | Self::ProxyDelay | Self::Locktime => {
                Unit::Ticks
            }
            Self::BaseReachableTime
            | Self::DelayProbeTime
            | Self::GcStaleTime
            | Self::GcInterval => Unit::Seconds,
            Self::RetransTimeMs | Self::BaseReachableTimeMs => Unit::Millis,
            Self::IntervalProbeTimeMs => Unit::MillisBounded,
            Self::QueueLen => Unit::Packets,
            Self::McastProbes
            | Self::UcastProbes
            | Self::AppProbes
            | Self::McastReprobes
            | Self::QueueLenBytes
            | Self::ProxyQlen
            | Self::GcThresh1
            | Self::GcThresh2
            | Self::GcThresh3 => Unit::Count,
        }
    }
    /// Whether it is one of the times a write of which sets the reachable
    /// time anew (`neigh_proc_base_reachable_time`).
    pub(crate) fn base_reachable(self) -> bool {
        matches!(self, Self::BaseReachableTime | Self::BaseReachableTimeMs)
    }
    /// Whether a write of it to a device's directory of IPv6 tells
    /// `RTNLGRP_IPV6_IFINFO` of the device (`ndisc_ifinfo_sysctl_change`).
    pub(crate) fn ifinfo(self) -> bool {
        matches!(
            self,
            Self::RetransTime
                | Self::RetransTimeMs
                | Self::BaseReachableTime
                | Self::BaseReachableTimeMs
        )
    }
}

/// One set of parameters (`struct neigh_parms`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct Parms {
    /// The values, `NEIGH_VAR_MCAST_PROBES` to `NEIGH_VAR_LOCKTIME`.
    pub data: [i32; 14],
    /// Which of them a write has set (`data_state`).
    set: u16,
    /// The reachable time, in milliseconds: the base one, as it was when
    /// it was last set, where Linux's is random from half of it to one and
    /// a half times it (`neigh_rand_reach_time`).
    pub reachable: i32,
}

impl Parms {
    /// A table's as Linux starts them (`arp_tbl`, `nd_tbl`): IPv6's has no
    /// lock time.
    pub(crate) fn built(v6: bool) -> Self {
        let data = [
            3,
            3,
            0,
            0,
            1000,
            30_000,
            5000,
            5000,
            60_000,
            212_992,
            64,
            1000,
            800,
            if v6 { 0 } else { 1000 },
        ];
        Self {
            data,
            set: 0,
            reachable: data[5],
        }
    }
    /// A device's, as `neigh_parms_alloc` copies them from `default`'s:
    /// none set, and the reachable time from the base one.
    pub(crate) fn copied(&self) -> Self {
        Self {
            data: self.data,
            set: 0,
            reachable: self.data[5],
        }
    }
}

/// A table: `default`'s parameters and its garbage collection's interval
/// (in milliseconds) and thresholds.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct Table {
    pub parms: Parms,
    pub gc_interval: i32,
    pub thresh: [i32; 3],
}

impl Table {
    pub(crate) fn built(v6: bool) -> Self {
        Self {
            parms: Parms::built(v6),
            gc_interval: 30_000,
            thresh: [128, 512, 1024],
        }
    }
    /// A new namespace's copy of the first one's, as
    /// `neigh_table_inherit` takes it with `net.core.neigh_inherit_init_net`
    /// at 1, as built: the values and garbage collection, none set.
    pub(crate) fn inherited(&self) -> Self {
        Self {
            parms: self.parms.copied(),
            ..*self
        }
    }
}

/// What `var` of `table`'s `default`, or of a device's `parms`, shows, as
/// its file gives it, a newline after it.
pub(crate) fn line(table: &Table, parms: Option<&Parms>, var: Var, v6: bool) -> Vec<u8> {
    let value = match (var.slot(), var) {
        (Some(slot), _) => parms.unwrap_or(&table.parms).data[slot],
        (None, Var::GcInterval) => table.gc_interval,
        (None, Var::GcThresh1) => table.thresh[0],
        (None, Var::GcThresh2) => table.thresh[1],
        (None, _) => table.thresh[2],
    };
    let unit = var.unit(v6);
    if unit == Unit::Packets {
        return format!("{}\n", value / PACKET_TRUESIZE).into_bytes();
    }
    let magnitude = u64::from(value.unsigned_abs());
    let shown = match unit {
        Unit::Seconds => magnitude / HZ,
        Unit::Ticks => magnitude / (HZ / USER_HZ),
        _ => magnitude,
    };
    let sign = if value < 0 { "-" } else { "" };
    format!("{sign}{shown}\n").into_bytes()
}

/// The value a write of `magnitude`, negative where `negative`, to `var`
/// sets, as its handler converts it to jiffies and bounds it: `EINVAL` for
/// one an `int` cannot hold or one out of its bounds.
pub(crate) fn converted(var: Var, v6: bool, negative: bool, magnitude: u64) -> Result<i32, Errno> {
    let unit = var.unit(v6);
    let jiffies = match unit {
        Unit::Seconds => magnitude.saturating_mul(HZ),
        Unit::Ticks => magnitude.saturating_mul(HZ / USER_HZ),
        _ => magnitude,
    };
    let value = if negative {
        if jiffies > i32::MAX as u64 + 1 {
            return Err(Errno::EINVAL);
        }
        (jiffies as i64).wrapping_neg() as i32
    } else {
        i32::try_from(jiffies).map_err(|_| Errno::EINVAL)?
    };
    let bounds = match unit {
        Unit::Count => Some((0, i32::MAX)),
        Unit::MillisBounded => Some((1000, 86_400_000)),
        Unit::Packets => Some((0, i32::MAX / PACKET_TRUESIZE)),
        _ => None,
    };
    if let Some((least, most)) = bounds
        && !(least..=most).contains(&value)
    {
        return Err(Errno::EINVAL);
    }
    Ok(if unit == Unit::Packets {
        value * PACKET_TRUESIZE
    } else {
        value
    })
}

/// A write of `var` that set `value` (none for one that failed or was
/// past the start), to `default`'s where `device` is none, else to a
/// device's `parms`: it sets the value, and, but for the table's own,
/// marks it as set whatever came of the write (`neigh_proc_update`); a
/// write of the base reachable time that returned 0 sets the reachable
/// time anew where `reset` (`neigh_proc_base_reachable_time`,
/// `ndisc_ifinfo_sysctl_change`). `default`'s value then goes to every
/// one of `devices` that has not set its own (`neigh_copy_dflt_parms`),
/// whose reachable time stays.
pub(crate) fn set<'a>(
    table: &mut Table,
    device: Option<&mut Parms>,
    devices: impl Iterator<Item = &'a mut Parms>,
    var: Var,
    value: Option<i32>,
    reset: bool,
) {
    let Some(slot) = var.slot() else {
        if let Some(value) = value {
            match var {
                Var::GcInterval => table.gc_interval = value,
                Var::GcThresh1 => table.thresh[0] = value,
                Var::GcThresh2 => table.thresh[1] = value,
                _ => table.thresh[2] = value,
            }
        }
        return;
    };
    let is_default = device.is_none();
    let parms = device.unwrap_or(&mut table.parms);
    if let Some(value) = value {
        parms.data[slot] = value;
    }
    if reset && var.base_reachable() {
        parms.reachable = parms.data[5];
    }
    parms.set |= 1 << slot;
    if is_default {
        let value = table.parms.data[slot];
        for other in devices.filter(|p| p.set & (1 << slot) == 0) {
            other.data[slot] = value;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn each_file_reads_in_its_own_unit() {
        let table = Table::built(false);
        let read = |var, v6| String::from_utf8(line(&table, None, var, v6)).unwrap();
        assert_eq!(read(Var::RetransTime, false), "100\n");
        assert_eq!(read(Var::RetransTime, true), "1000\n");
        assert_eq!(read(Var::RetransTimeMs, false), "1000\n");
        assert_eq!(read(Var::BaseReachableTime, false), "30\n");
        assert_eq!(read(Var::QueueLen, false), "101\n");
        assert_eq!(read(Var::QueueLenBytes, false), "212992\n");
        assert_eq!(read(Var::ProxyDelay, false), "80\n");
        assert_eq!(read(Var::GcThresh3, false), "1024\n");
        assert_eq!(read(Var::GcInterval, false), "30\n");
    }

    #[test]
    fn a_write_converts_and_bounds_as_its_handler() {
        assert_eq!(converted(Var::BaseReachableTime, false, false, 7), Ok(7000));
        assert_eq!(converted(Var::BaseReachableTime, false, true, 7), Ok(-7000));
        assert_eq!(
            converted(Var::BaseReachableTime, false, false, 2_147_484),
            Err(Errno::EINVAL)
        );
        assert_eq!(converted(Var::RetransTime, false, false, 50), Ok(500));
        assert_eq!(converted(Var::RetransTime, true, false, 50), Ok(50));
        assert_eq!(
            converted(Var::McastProbes, false, true, 1),
            Err(Errno::EINVAL)
        );
        assert_eq!(
            converted(Var::IntervalProbeTimeMs, false, false, 999),
            Err(Errno::EINVAL)
        );
        assert_eq!(converted(Var::QueueLen, false, false, 3), Ok(6270));
        assert_eq!(
            converted(Var::QueueLen, false, false, 1_027_507),
            Err(Errno::EINVAL)
        );
    }

    #[test]
    fn default_goes_to_the_devices_that_set_none() {
        let mut table = Table::built(false);
        let mut a = table.parms.copied();
        let mut b = table.parms.copied();
        set(
            &mut table,
            Some(&mut a),
            [].into_iter(),
            Var::McastProbes,
            None,
            true,
        );
        set(
            &mut table,
            None,
            [&mut a, &mut b].into_iter(),
            Var::McastProbes,
            Some(9),
            true,
        );
        assert_eq!((a.data[0], b.data[0], table.parms.data[0]), (3, 9, 9));
        set(
            &mut table,
            Some(&mut b),
            [].into_iter(),
            Var::BaseReachableTimeMs,
            Some(4000),
            true,
        );
        assert_eq!((b.data[5], b.reachable), (4000, 4000));
    }
}
