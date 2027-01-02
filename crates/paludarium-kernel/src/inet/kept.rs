//! The socket options an internet socket keeps and gives back, which change
//! nothing here: those with no effect on Linux either, with the devices and
//! security modules there are, and hints of when and how fast a kernel works.
//! Their values and refusals are Linux 7.4's, as run.

use super::{ENOPROTOOPT, EOPNOTSUPP};
use paludarium_types::Errno;

/// `SOL_SOCKET`.
const SO_DEBUG: u64 = 1;
/// An IPv4 UDP datagram then goes with no checksum, which no one here
/// looks at.
const SO_NO_CHECK: u64 = 11;
const SO_BSDCOMPAT: u64 = 14;
const SO_WIFI_STATUS: u64 = 41;
const SO_NOFCS: u64 = 43;
const SO_BUSY_POLL: u64 = 46;
const SO_CNX_ADVICE: u64 = 53;
const SO_PREFER_BUSY_POLL: u64 = 69;
const SO_BUSY_POLL_BUDGET: u64 = 70;
const SO_TXREHASH: u64 = 74;
/// `IPPROTO_IP`. No packet here brings IP options (`IP_RETOPTS`), nor a
/// checksum of its whole (`CHECKSUM_COMPLETE`, `IP_CHECKSUM`).
const IP_RETOPTS: u64 = 7;
const IP_PASSSEC: u64 = 18;
const IP_CHECKSUM: u64 = 23;
/// `IPPROTO_TCP`. `TCP_LINGER2` and `TCP_INQ` do something: the socket's
/// close ([`Kept::orphaned`]) and its receives go by them.
const TCP_LINGER2: u64 = 8;
const TCP_FASTOPEN: u64 = 23;
const TCP_FASTOPEN_CONNECT: u64 = 30;
const TCP_INQ: u64 = 36;
const TCP_THIN_LINEAR_TIMEOUTS: u64 = 16;
const TCP_THIN_DUPACK: u64 = 17;
const TCP_RTO_MAX_MS: u64 = 44;
const TCP_RTO_MIN_US: u64 = 45;
const TCP_DELACK_MAX_US: u64 = 46;

/// Linux's default `tcp_fin_timeout` and the most `TCP_LINGER2` is
/// (`TCP_FIN_TIMEOUT_MAX`), in seconds.
const FIN_TIMEOUT: i32 = 60;
const FIN_TIMEOUT_MAX: i32 = 120;

/// The values kept, which a connection takes from its listener.
#[derive(Clone, Copy)]
pub(crate) struct Kept {
    debug: bool,
    no_check: bool,
    wifi_status: bool,
    no_fcs: bool,
    prefer_busy_poll: bool,
    tx_rehash: bool,
    pass_security: bool,
    return_options: bool,
    checksum: bool,
    /// Seconds, 0 for the default (`tcp_fin_timeout`), -1 for none.
    linger2: i32,
    pub(super) tell_left: bool,
    /// `TCP_FASTOPEN`, the most requests that wait with data: with the
    /// default `tcp_fastopen` no listener takes any.
    fast_open: u16,
    /// `TCP_FASTOPEN_CONNECT`: a connect asks for a cookie, which no one
    /// gives, and goes as any other.
    pub(super) fast_connect: bool,
    /// It asked and had none (`TFO_COOKIE_UNAVAILABLE`).
    pub(super) no_cookie: bool,
    /// `SO_MAX_PACING_RATE`, and the rate that it has come down to on a
    /// socket with no connection (`sk_pacing_rate`): bytes a second. Nothing
    /// sent here waits for it.
    pub(super) pacing: (u64, u64),
    /// `TCP_CONGESTION`, by its place among those built into Linux.
    pub(super) congestion: u8,
    thin_timeouts: bool,
    busy_poll: i32,
    /// `SO_BUSY_POLL_BUDGET`, which no `getsockopt` reads: a thread without
    /// `CAP_NET_ADMIN` cannot raise it, not from its first 0 either.
    budget: u16,
    /// Milliseconds.
    rto_max: i32,
    /// Microseconds, whole milliseconds of them.
    rto_min: i32,
    ack_delay_max: i32,
}
impl Default for Kept {
    fn default() -> Self {
        Self {
            debug: false,
            no_check: false,
            wifi_status: false,
            no_fcs: false,
            prefer_busy_poll: false,
            tx_rehash: true,
            pass_security: false,
            return_options: false,
            checksum: false,
            linger2: 0,
            tell_left: false,
            fast_open: 0,
            fast_connect: false,
            no_cookie: false,
            pacing: (u64::MAX, u64::MAX),
            congestion: 0,
            thin_timeouts: false,
            busy_poll: 0,
            budget: 0,
            rto_max: 120_000,
            rto_min: 200_000,
            ack_delay_max: 200_000,
        }
    }
}

/// Whether `name` of `level` is an option kept here, of a TCP socket or
/// (`tcp` false) a UDP one.
pub(crate) fn is_kept(level: u64, name: u64, tcp: bool) -> bool {
    match level {
        0 => matches!(name, IP_RETOPTS | IP_PASSSEC | IP_CHECKSUM),
        1 => matches!(
            name,
            SO_DEBUG
                | SO_NO_CHECK
                | SO_BSDCOMPAT
                | SO_WIFI_STATUS
                | SO_NOFCS
                | SO_BUSY_POLL
                | SO_CNX_ADVICE
                | SO_PREFER_BUSY_POLL
                | SO_BUSY_POLL_BUDGET
                | SO_TXREHASH
        ),
        6 => {
            tcp && matches!(
                name,
                TCP_LINGER2
                    | TCP_INQ
                    | TCP_FASTOPEN
                    | TCP_FASTOPEN_CONNECT
                    | TCP_THIN_LINEAR_TIMEOUTS
                    | TCP_THIN_DUPACK
                    | TCP_RTO_MAX_MS
                    | TCP_RTO_MIN_US
                    | TCP_DELACK_MAX_US
            )
        }
        _ => false,
    }
}
/// 0 or 1, and no other.
fn flag(value: i32) -> Result<bool, Errno> {
    match value {
        0 => Ok(false),
        1 => Ok(true),
        _ => Err(Errno::EINVAL),
    }
}
/// A time of more than 1 to 200 milliseconds, in microseconds, up to a whole
/// millisecond.
fn whole_ms(value: i32) -> Result<i32, Errno> {
    if (1001..=200_000).contains(&value) {
        Ok((value + 999) / 1000 * 1000)
    } else {
        Err(Errno::EINVAL)
    }
}
impl Kept {
    /// What an accepted connection does not take from its listener.
    pub(super) fn accepted(&mut self) {
        self.fast_open = 0;
        self.no_cookie = false;
    }
    /// How many seconds a closed connection waits for the other side's end
    /// once its own was acknowledged (`FIN_WAIT2`, `TCP_LINGER2`): none for
    /// it to end at once.
    pub(super) fn orphaned(&self) -> Option<u32> {
        match self.linger2 {
            0 => Some(FIN_TIMEOUT.unsigned_abs()),
            seconds => u32::try_from(seconds).ok(),
        }
    }
    /// Takes a new `SO_MAX_PACING_RATE`.
    pub(super) fn pace(&mut self, rate: u64) {
        self.pacing = (rate, self.pacing.1.min(rate));
    }
    /// Sets one that [`is_kept`] to `value`, for a thread with
    /// `CAP_NET_ADMIN` in the first user namespace where `admin`.
    pub(crate) fn set(
        &mut self,
        (level, name): (u64, u64),
        value: i32,
        tcp: bool,
        admin: bool,
    ) -> Result<(), Errno> {
        let on = value != 0;
        match (level, name) {
            (0, IP_PASSSEC) => self.pass_security = on,
            (0, IP_RETOPTS) => self.return_options = on,
            (0, IP_CHECKSUM) => self.checksum = on,
            (1, SO_DEBUG) if on && !admin => return Err(Errno::EACCES),
            (1, SO_DEBUG) => self.debug = on,
            (1, SO_NO_CHECK) => self.no_check = on,
            // Neither is kept.
            (1, SO_BSDCOMPAT | SO_CNX_ADVICE) => {}
            (1, SO_WIFI_STATUS) => self.wifi_status = on,
            (1, SO_NOFCS) => self.no_fcs = on,
            (1, SO_BUSY_POLL) if value < 0 => return Err(Errno::EINVAL),
            (1, SO_BUSY_POLL) => self.busy_poll = value,
            (1, SO_PREFER_BUSY_POLL) if on && !admin => return Err(Errno::EPERM),
            (1, SO_PREFER_BUSY_POLL) => self.prefer_busy_poll = on,
            (1, SO_BUSY_POLL_BUDGET) => {
                if value < 0 {
                    return Err(Errno::EINVAL);
                }
                if value > i32::from(self.budget) && !admin {
                    return Err(Errno::EPERM);
                }
                self.budget = u16::try_from(value).map_err(|_| Errno::EINVAL)?;
            }
            (1, SO_TXREHASH) if !tcp => return Err(EOPNOTSUPP),
            // -1 is the namespace's default, `net.core.txrehash`'s 1.
            (1, SO_TXREHASH) => self.tx_rehash = value == -1 || flag(value)?,
            (6, TCP_LINGER2) => self.linger2 = value.clamp(-1, FIN_TIMEOUT_MAX),
            (6, TCP_INQ) => self.tell_left = flag(value)?,
            (6, TCP_FASTOPEN) if value < 0 => return Err(Errno::EINVAL),
            (6, TCP_FASTOPEN) => self.fast_open = value.min(4096) as u16,
            (6, TCP_FASTOPEN_CONNECT) => self.fast_connect = flag(value)?,
            (6, TCP_THIN_LINEAR_TIMEOUTS) => self.thin_timeouts = flag(value)?,
            // Taken and not kept.
            (6, TCP_THIN_DUPACK) => {
                flag(value)?;
            }
            (6, TCP_RTO_MAX_MS) if !(1000..=120_000).contains(&value) => {
                return Err(Errno::EINVAL);
            }
            (6, TCP_RTO_MAX_MS) => self.rto_max = value,
            (6, TCP_RTO_MIN_US) => self.rto_min = whole_ms(value)?,
            (6, TCP_DELACK_MAX_US) => self.ack_delay_max = whole_ms(value)?,
            _ => return Err(ENOPROTOOPT),
        }
        Ok(())
    }
    /// What `getsockopt` gives of one that [`is_kept`].
    pub(crate) fn get(&self, (level, name): (u64, u64), tcp: bool) -> Result<i32, Errno> {
        Ok(match (level, name) {
            (0, IP_PASSSEC) => self.pass_security.into(),
            (0, IP_RETOPTS) => self.return_options.into(),
            (0, IP_CHECKSUM) => self.checksum.into(),
            (1, SO_DEBUG) => self.debug.into(),
            (1, SO_NO_CHECK) => self.no_check.into(),
            (1, SO_BSDCOMPAT) | (6, TCP_THIN_DUPACK) => 0,
            (1, SO_WIFI_STATUS) => self.wifi_status.into(),
            (1, SO_NOFCS) => self.no_fcs.into(),
            (1, SO_BUSY_POLL) => self.busy_poll,
            (1, SO_PREFER_BUSY_POLL) => self.prefer_busy_poll.into(),
            (1, SO_TXREHASH) if !tcp => return Err(EOPNOTSUPP),
            (1, SO_TXREHASH) => self.tx_rehash.into(),
            (6, TCP_LINGER2) if self.linger2 == 0 => FIN_TIMEOUT,
            (6, TCP_LINGER2) => self.linger2,
            (6, TCP_INQ) => self.tell_left.into(),
            (6, TCP_FASTOPEN) => self.fast_open.into(),
            (6, TCP_FASTOPEN_CONNECT) => self.fast_connect.into(),
            (6, TCP_THIN_LINEAR_TIMEOUTS) => self.thin_timeouts.into(),
            (6, TCP_RTO_MAX_MS) => self.rto_max,
            (6, TCP_RTO_MIN_US) => self.rto_min,
            (6, TCP_DELACK_MAX_US) => self.ack_delay_max,
            _ => return Err(ENOPROTOOPT),
        })
    }
}
