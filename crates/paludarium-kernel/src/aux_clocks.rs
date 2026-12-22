//! The machine's eight auxiliary clocks (`CLOCK_AUX` to `CLOCK_AUX + 7`),
//! as Linux built with `CONFIG_POSIX_AUX_CLOCKS` has them: each is off
//! until root turns it on through
//! `/sys/kernel/time/aux_clocks/<n>/aux_clock_enable`, and while it is off
//! it cannot be read, set or adjusted (`ENODEV`).
//!
//! A clock turned on starts at 0 and runs at the rate of the host's
//! monotonic clock, its raw clock. `clock_settime` and `ADJ_SETOFFSET`
//! move it, and its own NTP state, apart from the system clock's, sets its
//! rate: each of its seconds lasts the tick (in microseconds, times
//! `USER_HZ`) plus the frequency correction. Linux steers a clock towards
//! a new rate tick by tick; here the rate changes at once, with no jump in
//! the time. Turning a clock on or off, setting it, and stepping it clear
//! the NTP state but its frequency, tick and time constant, as Linux
//! clears it whenever it updates the whole timekeeper.
//!
//! An `ADJ_OFFSET` under `STA_PLL` and the time `adjtime` asks for are
//! slewed. As each of the clock's own seconds begins, counted from when it
//! was turned on whatever time it was set to, it takes how much of the two
//! the coming second delivers ([`Ntp::next_second`]), and `maxerror` grows
//! by 500 microseconds. Nothing runs in between: a clock is brought
//! forward to the present ([`Clock::advance`]) when it is looked at.

use std::sync::{Mutex, PoisonError};

use paludarium_types::Errno;

/// How many auxiliary clocks there are.
pub(crate) const COUNT: usize = 8;

/// `struct __kernel_timex`'s size.
pub(crate) const TIMEX_SIZE: usize = 208;

const ADJ_OFFSET: u32 = 0x0001;
const ADJ_FREQUENCY: u32 = 0x0002;
const ADJ_MAXERROR: u32 = 0x0004;
const ADJ_ESTERROR: u32 = 0x0008;
const ADJ_STATUS: u32 = 0x0010;
const ADJ_TIMECONST: u32 = 0x0020;
const ADJ_SETOFFSET: u32 = 0x0100;
const ADJ_MICRO: u32 = 0x1000;
const ADJ_NANO: u32 = 0x2000;
const ADJ_TICK: u32 = 0x4000;
const ADJ_OFFSET_READONLY: u32 = 0x2000;
const ADJ_ADJTIME: u32 = 0x8000;

const STA_PLL: i32 = 0x0001;
const STA_FLL: i32 = 0x0008;
const STA_UNSYNC: i32 = 0x0040;
const STA_FREQHOLD: i32 = 0x0080;
const STA_CLOCKERR: i32 = 0x1000;
const STA_NANO: i32 = 0x2000;
/// The last offset set the frequency as an FLL does.
const STA_MODE: i32 = 0x4000;
/// The status bits a program cannot set (`STA_RONLY`).
const STA_RONLY: i32 = 0xff00u32 as i32;

const TIME_OK: u64 = 0;
const TIME_ERROR: u64 = 5;

/// The phase errors' limit, in microseconds (`NTP_PHASE_LIMIT`).
const PHASE_LIMIT: i64 = 16_000_000;
/// The largest time constant (`MAXTC`).
const MAX_CONSTANT: i64 = 10;
/// The frequency's unit: nanoseconds a second, shifted 32 bits.
const SCALE_SHIFT: u32 = 32;
/// A part per million, shifted 16 bits as `timex.freq` gives it, in that
/// unit (`PPM_SCALE`).
const PPM_SCALE: i64 = 1000 << 16;
/// The largest frequency correction, 500 parts per million.
const MAX_FREQ: i64 = 500_000 << SCALE_SHIFT;
/// A second, in nanoseconds.
const SECOND: i128 = 1_000_000_000;
/// A second, in the unit of the times and phases kept here: nanoseconds
/// shifted [`SCALE_SHIFT`] bits.
const SECOND_SCALED: i128 = SECOND << SCALE_SHIFT;
/// A microsecond in that unit.
const MICRO_SCALED: i128 = 1000 << SCALE_SHIFT;
/// The most of `adjtime`'s time slewed in a second, 500 microseconds.
const MAX_ADJUST: i128 = 500 * MICRO_SCALED;
/// The largest offset `ADJ_OFFSET` takes, in nanoseconds (`MAXPHASE`).
const MAX_PHASE: i64 = 500_000_000;
/// How much `maxerror` grows in a second, in microseconds.
const ERROR_GROWTH: i64 = 500;
/// How stiff the PLL and the FLL are (`SHIFT_PLL`, `SHIFT_FLL`).
const SHIFT_PLL: u32 = 2;
const SHIFT_FLL: u32 = 2;
/// The seconds between two offsets from which `STA_FLL` counts (`MINSEC`),
/// and past which the FLL is used without it (`MAXSEC`).
const MIN_FLL: i64 = 256;
const MAX_PLL: i64 = 2048;
/// Linux's ticks a second (`CONFIG_HZ`): it keeps an offset by the tick,
/// so one that does not divide evenly reads back a nanosecond less.
const HZ: i128 = 1000;

/// The NTP state of one clock.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Ntp {
    /// The microseconds of a tick (`USER_HZ` ticks a second).
    tick: i64,
    /// The frequency correction, in nanoseconds a second shifted
    /// [`SCALE_SHIFT`] bits.
    freq: i64,
    status: i32,
    maxerror: i64,
    esterror: i64,
    constant: i64,
    /// What is left to slew of `ADJ_OFFSET`'s offset, in nanoseconds
    /// shifted [`SCALE_SHIFT`] bits, as the next two are.
    offset: i128,
    /// What is left to slew of the time `adjtime` asked for.
    adjust: i128,
    /// How much of the two this second delivers.
    slew: i128,
    /// The clock's second when an offset last came, or `STA_PLL` was set.
    reference: i64,
}

impl Default for Ntp {
    fn default() -> Self {
        Self {
            tick: 10_000,
            freq: 0,
            status: STA_UNSYNC,
            maxerror: PHASE_LIMIT,
            esterror: PHASE_LIMIT,
            constant: 2,
            offset: 0,
            adjust: 0,
            slew: 0,
            reference: 0,
        }
    }
}

impl Ntp {
    /// Clears what a new time makes stale, as Linux's `ntp_clear`.
    fn clear(&mut self) {
        self.offset = 0;
        self.adjust = 0;
        self.slew = 0;
        self.status |= STA_UNSYNC;
        self.maxerror = PHASE_LIMIT;
        self.esterror = PHASE_LIMIT;
    }
    /// How long one of the clock's seconds lasts, in nanoseconds shifted
    /// [`SCALE_SHIFT`] bits.
    fn second(self) -> i128 {
        ((i128::from(self.tick) * 100_000) << SCALE_SHIFT) + i128::from(self.freq)
    }
    /// Whether nothing is left to slew.
    fn settled(&self) -> bool {
        self.offset == 0 && self.adjust == 0
    }
    /// `count` of the clock's seconds passed: `maxerror` grows, and past
    /// its limit the clock is no longer synchronised.
    fn grow_error(&mut self, count: i128) {
        // More than this many seconds pass the limit from any value.
        let count = count.min(i128::from(PHASE_LIMIT / ERROR_GROWTH + 1)) as i64;
        self.maxerror += count * ERROR_GROWTH;
        if self.maxerror > PHASE_LIMIT {
            self.maxerror = PHASE_LIMIT;
            self.status |= STA_UNSYNC;
        }
    }
    /// A second of the clock begins: how much it slews. Of the offset that
    /// is a fraction the time constant sets, so it fades out; of
    /// `adjtime`'s time up to [`MAX_ADJUST`]. Where the two are opposed,
    /// the part they share is settled between them without moving the
    /// clock.
    fn next_second(&mut self) {
        self.grow_error(1);
        let constant = self.constant.clamp(0, MAX_CONSTANT) as u32;
        let mut offset = shift_right(self.offset, SHIFT_PLL + constant);
        if offset == 0 {
            offset = self.offset;
        }
        let adjust = self.adjust.clamp(-MAX_ADJUST, MAX_ADJUST);
        if offset.signum() * adjust.signum() < 0 {
            let shared = offset.signum() * offset.abs().min(adjust.abs());
            self.offset -= shared;
            self.adjust += shared;
        }
        self.slew = offset + adjust;
    }
    /// How fast `adjtime`'s time and the offset are slewed now, each in
    /// the direction of [`Ntp::slew`]: one in the other direction, or
    /// none, is not. `adjtime`'s time goes first, up to its own limit.
    fn slewing(&self) -> (i128, i128) {
        let way = self.slew.signum();
        let speed = self.slew.abs();
        let adjust = if way != 0 && self.adjust.signum() == way {
            speed.min(MAX_ADJUST)
        } else {
            0
        };
        let offset = if way != 0 && self.offset.signum() == way {
            speed - adjust
        } else {
            0
        };
        (adjust, offset)
    }
    /// `ADJ_OFFSET`, at the clock's second `now`: the offset to slew from
    /// the next second on, which also corrects the frequency by the time
    /// since the last one, as a PLL does and, after long enough, an FLL.
    /// Without `STA_PLL` it does nothing.
    ///
    /// Turning a clock off and on starts its seconds at 0 again but keeps
    /// `STA_PLL` and the second of the last offset, as on Linux: the next
    /// offset then counts a negative time, which moves the frequency the
    /// other way, and a long one wraps in Linux's 64 bits as here.
    fn set_offset(&mut self, offset: i64, now: i64) {
        if self.status & STA_PLL == 0 {
            return;
        }
        let unit = if self.status & STA_NANO != 0 { 1 } else { 1000 };
        let offset = offset.saturating_mul(unit).clamp(-MAX_PHASE, MAX_PHASE);
        let mut passed = now - self.reference;
        if self.status & STA_FREQHOLD != 0 {
            passed = 0;
        }
        self.reference = now;
        let mut change = 0;
        let fll = passed > MAX_PLL || (passed >= MIN_FLL && self.status & STA_FLL != 0);
        self.status &= !STA_MODE;
        if fll {
            self.status |= STA_MODE;
            change = (offset << (SCALE_SHIFT - SHIFT_FLL)) / passed;
        }
        let constant = self.constant.clamp(0, MAX_CONSTANT) as u32;
        // Offsets far apart do not count for more than this.
        let counted = passed.min(1 << (SHIFT_PLL + 1 + constant));
        let pll = offset.wrapping_mul(counted) << (SCALE_SHIFT - 2 * (SHIFT_PLL + 2 + constant));
        change = pll.wrapping_add(change);
        self.freq = self.freq.wrapping_add(change).clamp(-MAX_FREQ, MAX_FREQ);
        self.offset = (i128::from(offset) << SCALE_SHIFT) / HZ * HZ;
    }
}

/// One auxiliary clock.
#[derive(Clone, Copy, Debug, Default)]
struct Clock {
    on: bool,
    /// The raw clock the clock was brought forward to, in nanoseconds
    /// shifted [`SCALE_SHIFT`] bits, as the next two are.
    raw: i128,
    /// How long it has run since it was turned on, in its own seconds.
    /// Setting it does not change this.
    ran: i128,
    /// What its time is past that.
    ahead: i128,
    ntp: Ntp,
}

impl Clock {
    /// Its time, in nanoseconds.
    fn time(&self) -> i128 {
        (self.ran + self.ahead) >> SCALE_SHIFT
    }
    /// The second it is in, counted from when it was turned on.
    fn seconds(&self) -> i128 {
        self.ran / SECOND_SCALED
    }
    /// Sets its time to `ns`, which clears its NTP state.
    fn set(&mut self, ns: i128) {
        self.ahead = (ns << SCALE_SHIFT) - self.ran;
        self.ntp.clear();
    }
    /// Brings it forward to raw time `raw`; one already past (another
    /// thread was first) changes nothing.
    fn advance(&mut self, raw: u64) {
        let raw = i128::from(raw) << SCALE_SHIFT;
        while raw > self.raw {
            let mut passed = raw - self.raw;
            let rate = self.ntp.second();
            let second = self.seconds();
            if self.ntp.settled() {
                // The same rate all the way, however long that is.
                self.ran +=
                    passed / SECOND_SCALED * rate + passed % SECOND_SCALED * rate / SECOND_SCALED;
                self.raw = raw;
                let count = self.seconds() - second;
                if count > 0 {
                    self.ntp.grow_error(count);
                    self.ntp.slew = 0;
                }
                return;
            }
            // Up to where the rate changes: the next second, or where one
            // of the two is all slewed.
            let way = self.ntp.slew.signum();
            let (adjust, offset) = self.ntp.slewing();
            let time = |phase: i128, speed: i128| {
                // Rounded up, so that all of `phase` is delivered by then.
                (phase * SECOND_SCALED + speed - 1) / speed
            };
            let next = (second + 1) * SECOND_SCALED - self.ran;
            passed = passed.min(time(next, rate + way * (adjust + offset)));
            if adjust > 0 {
                // A second never takes twice the limit.
                passed = passed.min(time(self.ntp.adjust.abs().min(2 * MAX_ADJUST), adjust));
            }
            if offset > 0 {
                passed = passed.min(time(self.ntp.offset.abs(), offset));
            }
            let adjusted = (adjust * passed / SECOND_SCALED).min(self.ntp.adjust.abs());
            let offset = (offset * passed / SECOND_SCALED).min(self.ntp.offset.abs());
            self.ntp.adjust -= way * adjusted;
            self.ntp.offset -= way * offset;
            self.ran += rate * passed / SECOND_SCALED + way * (adjusted + offset);
            self.raw += passed;
            if self.seconds() > second {
                self.ntp.next_second();
            }
        }
    }
}

/// The machine's auxiliary clocks.
#[derive(Debug, Default)]
pub(crate) struct AuxClocks([Mutex<Clock>; COUNT]);

/// The time `ns` as a `timespec` (seconds and nanoseconds, the latter from
/// 0).
fn split(ns: i128) -> (i64, i64) {
    let seconds = ns.div_euclid(SECOND);
    (
        i64::try_from(seconds).unwrap_or(i64::MAX),
        ns.rem_euclid(SECOND) as i64,
    )
}

/// Linux's `shift_right`: a signed shift that rounds towards 0.
fn shift_right(value: i128, shift: u32) -> i128 {
    if value < 0 {
        -((-value) >> shift)
    } else {
        value >> shift
    }
}

impl AuxClocks {
    fn clock(&self, n: usize) -> std::sync::MutexGuard<'_, Clock> {
        self.0[n].lock().unwrap_or_else(PoisonError::into_inner)
    }
    /// Whether clock `n` is on.
    pub(crate) fn on(&self, n: usize) -> bool {
        self.clock(n).on
    }
    /// Turns clock `n` on or off at raw time `raw`; the state it has
    /// already changes nothing. A clock turned on starts at 0.
    pub(crate) fn turn(&self, n: usize, on: bool, raw: u64) {
        let mut clock = self.clock(n);
        if clock.on == on {
            return;
        }
        clock.on = on;
        clock.raw = i128::from(raw) << SCALE_SHIFT;
        clock.ran = 0;
        clock.set(0);
    }
    /// Clock `n`'s time at raw time `raw`, in nanoseconds: `ENODEV` while
    /// it is off.
    pub(crate) fn now(&self, n: usize, raw: u64) -> Result<u64, Errno> {
        let mut clock = self.clock(n);
        if !clock.on {
            return Err(Errno::ENODEV);
        }
        clock.advance(raw);
        Ok(u64::try_from(clock.time().max(0)).unwrap_or(u64::MAX))
    }
    /// Sets clock `n` to `ns` at raw time `raw`: `ENODEV` while it is off.
    pub(crate) fn set(&self, n: usize, raw: u64, ns: u64) -> Result<(), Errno> {
        let mut clock = self.clock(n);
        if !clock.on {
            return Err(Errno::ENODEV);
        }
        clock.advance(raw);
        clock.set(i128::from(ns));
        Ok(())
    }
    /// `clock_adjtime` of clock `n` at raw time `raw`, `timex` checked
    /// already: `ENODEV` while it is off. `ADJ_SETOFFSET` steps it first
    /// (`EINVAL` for a time it would take below 0); then the other modes
    /// set its NTP state, and `timex` is filled with that state and the
    /// clock's time as the call found it, before the step. Returns the
    /// clock's state, `TIME_ERROR` while it is not synchronised.
    pub(crate) fn adjust(
        &self,
        n: usize,
        raw: u64,
        timex: &mut [u8; TIMEX_SIZE],
    ) -> Result<u64, Errno> {
        let word = |timex: &[u8; TIMEX_SIZE], at: usize| {
            i64::from_le_bytes(timex[at..at + 8].try_into().unwrap_or_default())
        };
        let modes = u32::from_le_bytes(timex[..4].try_into().unwrap_or_default());
        let status = i32::from_le_bytes(timex[40..44].try_into().unwrap_or_default());
        let mut clock = self.clock(n);
        if !clock.on {
            return Err(Errno::ENODEV);
        }
        // The time it gives back is the one before any change.
        clock.advance(raw);
        let before = clock.time();
        if modes & ADJ_SETOFFSET != 0 {
            let unit = if modes & ADJ_NANO != 0 { 1 } else { 1000 };
            let step = i128::from(word(timex, 72)) * SECOND + i128::from(word(timex, 80)) * unit;
            let time = before + step;
            if time < 0 {
                return Err(Errno::EINVAL);
            }
            clock.set(time);
        }
        let offset = if modes & ADJ_ADJTIME != 0 {
            let old = clock.ntp.adjust / MICRO_SCALED;
            if modes & ADJ_OFFSET_READONLY == 0 {
                clock.ntp.adjust = i128::from(word(timex, 8)) * MICRO_SCALED;
            }
            i64::try_from(old).unwrap_or_default()
        } else {
            if modes != 0 {
                let second = i64::try_from(clock.seconds()).unwrap_or(i64::MAX);
                set_modes(&mut clock.ntp, modes, status, second, timex, word);
            }
            let unit = if clock.ntp.status & STA_NANO != 0 {
                1
            } else {
                1000
            };
            let nanos = shift_right(clock.ntp.offset, SCALE_SHIFT);
            i64::try_from(nanos / unit).unwrap_or_default()
        };
        let ntp = clock.ntp;
        let (seconds, nanos) = split(before);
        let nano = ntp.status & STA_NANO != 0;
        let freq = shift_right(
            (i128::from(ntp.freq) >> 19)
                * ((1i128 << (19 + SCALE_SHIFT)) / i128::from(PPM_SCALE) + 1),
            SCALE_SHIFT,
        );
        let longs: [(usize, i64); 17] = [
            (8, offset),
            (16, i64::try_from(freq).unwrap_or_default()),
            (24, ntp.maxerror),
            (32, ntp.esterror),
            (48, ntp.constant),
            (56, 1),
            (64, MAX_FREQ / PPM_SCALE),
            (72, seconds),
            (80, if nano { nanos } else { nanos / 1000 }),
            (88, ntp.tick),
            (96, 0),
            (104, 0),
            (120, 0),
            (128, 0),
            (136, 0),
            (144, 0),
            (152, 0),
        ];
        for (at, value) in longs {
            timex[at..at + 8].copy_from_slice(&value.to_le_bytes());
        }
        timex[40..44].copy_from_slice(&ntp.status.to_le_bytes());
        timex[112..116].copy_from_slice(&0i32.to_le_bytes());
        timex[160..164].copy_from_slice(&0i32.to_le_bytes());
        Ok(if ntp.status & (STA_UNSYNC | STA_CLOCKERR) != 0 {
            TIME_ERROR
        } else {
            TIME_OK
        })
    }
}

/// The modes of an `adjtimex` that is not `adjtime`'s, in Linux's order,
/// on `ntp`, in the clock's second `second`.
fn set_modes(
    ntp: &mut Ntp,
    modes: u32,
    status: i32,
    second: i64,
    timex: &[u8; TIMEX_SIZE],
    word: impl Fn(&[u8; TIMEX_SIZE], usize) -> i64,
) {
    if modes & ADJ_STATUS != 0 {
        // Leaving PLL mode makes the clock unsynchronised again.
        if ntp.status & STA_PLL != 0 && status & STA_PLL == 0 {
            ntp.status = STA_UNSYNC;
        }
        if ntp.status & STA_PLL == 0 && status & STA_PLL != 0 {
            ntp.reference = second;
        }
        ntp.status &= STA_RONLY;
        ntp.status |= status & !STA_RONLY;
    }
    if modes & ADJ_NANO != 0 {
        ntp.status |= STA_NANO;
    }
    if modes & ADJ_MICRO != 0 {
        ntp.status &= !STA_NANO;
    }
    if modes & ADJ_FREQUENCY != 0 {
        ntp.freq = word(timex, 16)
            .saturating_mul(PPM_SCALE)
            .clamp(-MAX_FREQ, MAX_FREQ);
    }
    if modes & ADJ_MAXERROR != 0 {
        ntp.maxerror = word(timex, 24).clamp(0, PHASE_LIMIT);
    }
    if modes & ADJ_ESTERROR != 0 {
        ntp.esterror = word(timex, 32).clamp(0, PHASE_LIMIT);
    }
    if modes & ADJ_TIMECONST != 0 {
        let micro = if ntp.status & STA_NANO == 0 { 4 } else { 0 };
        ntp.constant = (word(timex, 48).clamp(0, MAX_CONSTANT) + micro).clamp(0, MAX_CONSTANT);
    }
    if modes & ADJ_OFFSET != 0 {
        ntp.set_offset(word(timex, 8), second);
    }
    if modes & ADJ_TICK != 0 {
        ntp.tick = word(timex, 88);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const MS: u64 = 1_000_000;

    fn timex(modes: u32, set: &[(usize, i64)]) -> [u8; TIMEX_SIZE] {
        let mut t = [0u8; TIMEX_SIZE];
        t[..4].copy_from_slice(&modes.to_le_bytes());
        for &(at, value) in set {
            t[at..at + 8].copy_from_slice(&value.to_le_bytes());
        }
        t
    }
    fn word(t: &[u8; TIMEX_SIZE], at: usize) -> i64 {
        i64::from_le_bytes(t[at..at + 8].try_into().unwrap())
    }

    /// An auxiliary clock is off until it is turned on, then starts at 0
    /// and runs at the raw clock's rate; turned off, it cannot be read.
    #[test]
    fn a_clock_turned_on_counts_from_zero() {
        let clocks = AuxClocks::default();
        assert_eq!(clocks.now(3, 500 * MS), Err(Errno::ENODEV));
        assert_eq!(clocks.set(3, 500 * MS, 1), Err(Errno::ENODEV));
        let mut t = timex(0, &[]);
        assert_eq!(clocks.adjust(3, 500 * MS, &mut t), Err(Errno::ENODEV));
        clocks.turn(3, true, 1000 * MS);
        assert!(clocks.on(3));
        assert_eq!(clocks.now(3, 1250 * MS), Ok(250 * MS));
        // Turning it on again changes nothing.
        clocks.turn(3, true, 1250 * MS);
        assert_eq!(clocks.now(3, 1300 * MS), Ok(300 * MS));
        assert_eq!(clocks.now(2, 1300 * MS), Err(Errno::ENODEV));
        clocks.turn(3, false, 1400 * MS);
        assert_eq!(clocks.now(3, 1400 * MS), Err(Errno::ENODEV));
        // On again, it starts over.
        clocks.turn(3, true, 2000 * MS);
        assert_eq!(clocks.now(3, 2005 * MS), Ok(5 * MS));
    }

    /// `clock_settime` and `ADJ_SETOFFSET` move the clock; a step below 0
    /// is `EINVAL`.
    #[test]
    fn a_clock_is_set_and_stepped() {
        let clocks = AuxClocks::default();
        clocks.turn(0, true, 0);
        clocks.set(0, 10 * MS, 7_000 * MS).unwrap();
        assert_eq!(clocks.now(0, 20 * MS), Ok(7_010 * MS));
        // Back 2.5 s, in microseconds: -3 s and 500000 µs.
        let mut t = timex(ADJ_SETOFFSET, &[(72, -3), (80, 500_000)]);
        assert_eq!(clocks.adjust(0, 20 * MS, &mut t), Ok(TIME_ERROR));
        assert_eq!(clocks.now(0, 20 * MS), Ok(4_510 * MS));
        // It gives the time it found.
        assert_eq!((word(&t, 72), word(&t, 80)), (7, 10_000));
        let mut t = timex(ADJ_SETOFFSET | ADJ_NANO, &[(72, -5), (80, 0)]);
        assert_eq!(clocks.adjust(0, 20 * MS, &mut t), Err(Errno::EINVAL));
        assert_eq!(clocks.now(0, 20 * MS), Ok(4_510 * MS));
    }

    /// The frequency and the tick set the clock's rate from then on, with
    /// no jump, and are given back.
    #[test]
    fn the_frequency_and_the_tick_set_the_rate() {
        let clocks = AuxClocks::default();
        clocks.turn(1, true, 0);
        // +100 ppm.
        let mut t = timex(ADJ_FREQUENCY, &[(16, 100 << 16)]);
        assert_eq!(clocks.adjust(1, 1000 * MS, &mut t), Ok(TIME_ERROR));
        assert_eq!(word(&t, 16), 100 << 16);
        assert_eq!(clocks.now(1, 1000 * MS), Ok(1000 * MS));
        assert_eq!(clocks.now(1, 2000 * MS), Ok(2000 * MS + 100_000));
        // A tick of 10,100 µs makes a second 1% longer, with the 100 ppm.
        let mut t = timex(ADJ_TICK, &[(88, 10_100)]);
        clocks.adjust(1, 2000 * MS, &mut t).unwrap();
        assert_eq!(word(&t, 88), 10_100);
        assert_eq!(clocks.now(1, 3000 * MS), Ok(3010 * MS + 200_000));
        // Past 500 ppm, it stops at 500.
        let mut t = timex(ADJ_FREQUENCY, &[(16, -900 << 16)]);
        clocks.adjust(1, 3000 * MS, &mut t).unwrap();
        assert_eq!(word(&t, 16), -500 << 16);
        assert_eq!(word(&t, 64), 500 << 16);
    }

    /// The other modes are kept and given back; a new time clears the
    /// errors and makes the clock unsynchronised, but keeps the rest.
    #[test]
    fn the_ntp_state_is_kept_and_cleared_by_a_new_time() {
        let clocks = AuxClocks::default();
        clocks.turn(2, true, 0);
        let mut t = timex(0, &[]);
        assert_eq!(clocks.adjust(2, 0, &mut t), Ok(TIME_ERROR));
        assert_eq!(
            (word(&t, 24), word(&t, 32), word(&t, 48), word(&t, 88)),
            (PHASE_LIMIT, PHASE_LIMIT, 2, 10_000)
        );
        let modes = ADJ_STATUS | ADJ_MAXERROR | ADJ_ESTERROR | ADJ_TIMECONST;
        let mut t = timex(modes, &[(24, 300), (32, 20), (48, 3)]);
        t[40..44].copy_from_slice(&0i32.to_le_bytes());
        assert_eq!(clocks.adjust(2, 0, &mut t), Ok(TIME_OK));
        // In microseconds the constant counts 4 more.
        assert_eq!((word(&t, 24), word(&t, 32), word(&t, 48)), (300, 20, 7));
        assert_eq!(i32::from_le_bytes(t[40..44].try_into().unwrap()), 0);
        // adjtime's offset is kept and given back.
        let mut t = timex(ADJ_ADJTIME | ADJ_OFFSET, &[(8, 1234)]);
        clocks.adjust(2, 0, &mut t).unwrap();
        let mut t = timex(ADJ_ADJTIME | ADJ_OFFSET | ADJ_OFFSET_READONLY, &[]);
        clocks.adjust(2, 0, &mut t).unwrap();
        assert_eq!(word(&t, 8), 1234);
        clocks.set(2, 0, 5).unwrap();
        let mut t = timex(ADJ_ADJTIME | ADJ_OFFSET | ADJ_OFFSET_READONLY, &[]);
        assert_eq!(clocks.adjust(2, 0, &mut t), Ok(TIME_ERROR));
        assert_eq!(
            (word(&t, 8), word(&t, 24), word(&t, 48)),
            (0, PHASE_LIMIT, 7)
        );
        assert_eq!(
            i32::from_le_bytes(t[40..44].try_into().unwrap()),
            STA_UNSYNC
        );
        // Turned off and on again, it is cleared the same way.
        let mut t = timex(modes, &[(24, 300), (32, 20), (48, 3)]);
        t[40..44].copy_from_slice(&0i32.to_le_bytes());
        assert_eq!(clocks.adjust(2, 0, &mut t), Ok(TIME_OK));
        clocks.turn(2, false, 0);
        clocks.turn(2, true, 0);
        let mut t = timex(0, &[]);
        assert_eq!(clocks.adjust(2, 0, &mut t), Ok(TIME_ERROR));
        assert_eq!(
            (word(&t, 24), word(&t, 32), word(&t, 48)),
            (PHASE_LIMIT, PHASE_LIMIT, 7)
        );
    }

    /// Sets `STA_PLL` (with `more`) in nanoseconds, the time constant and
    /// `maxerror` 0.
    fn pll(clocks: &AuxClocks, raw: u64, more: i32, constant: i64) {
        let modes = ADJ_STATUS | ADJ_NANO | ADJ_TIMECONST | ADJ_MAXERROR;
        let mut t = timex(modes, &[(48, constant)]);
        t[40..44].copy_from_slice(&(STA_PLL | more).to_le_bytes());
        assert_eq!(clocks.adjust(0, raw, &mut t), Ok(TIME_OK));
    }
    /// How far clock 0 is past `raw`, in nanoseconds.
    fn ahead(clocks: &AuxClocks, raw: u64) -> i64 {
        clocks.now(0, raw).unwrap() as i64 - raw as i64
    }
    fn near(got: i64, want: i64) {
        assert!((got - want).abs() <= 1, "{got} is not about {want}");
    }
    fn status(t: &[u8; TIMEX_SIZE]) -> i32 {
        i32::from_le_bytes(t[40..44].try_into().unwrap())
    }

    /// `adjtime`'s time is slewed at 500 microseconds a second from the
    /// clock's next second on, and what is left is given back.
    #[test]
    fn the_time_of_adjtime_is_slewed() {
        for way in [1, -1] {
            let clocks = AuxClocks::default();
            clocks.turn(0, true, 0);
            let mut t = timex(ADJ_ADJTIME | ADJ_OFFSET, &[(8, way * 1200)]);
            clocks.adjust(0, 500 * MS, &mut t).unwrap();
            // Nothing before the second begins.
            assert_eq!(ahead(&clocks, 1000 * MS), 0);
            near(ahead(&clocks, 1500 * MS), way * 250_000);
            let mut t = timex(ADJ_ADJTIME | ADJ_OFFSET | ADJ_OFFSET_READONLY, &[]);
            clocks.adjust(0, 1500 * MS, &mut t).unwrap();
            assert!([949, 950].contains(&(way * word(&t, 8))), "{}", word(&t, 8));
            // All of it, and no more, after about 3.4 seconds.
            near(ahead(&clocks, 5000 * MS), way * 1_200_000);
            near(ahead(&clocks, 100_000 * MS), way * 1_200_000);
            let mut t = timex(ADJ_ADJTIME | ADJ_OFFSET | ADJ_OFFSET_READONLY, &[]);
            clocks.adjust(0, 100_000 * MS, &mut t).unwrap();
            assert_eq!(word(&t, 8), 0);
        }
    }

    /// An offset counts only under `STA_PLL`; each second then slews a
    /// part of what is left, which the time constant sets, to the end.
    #[test]
    fn an_offset_is_slewed_by_the_pll() {
        let clocks = AuxClocks::default();
        clocks.turn(0, true, 0);
        let mut t = timex(ADJ_OFFSET | ADJ_NANO, &[(8, 1_000_000)]);
        clocks.adjust(0, 0, &mut t).unwrap();
        assert_eq!(word(&t, 8), 0);
        pll(&clocks, 0, 0, 0);
        let mut t = timex(ADJ_OFFSET, &[(8, 1_000_000)]);
        clocks.adjust(0, 0, &mut t).unwrap();
        // As the PLL was turned on this second, the frequency stays.
        assert_eq!((word(&t, 8), word(&t, 16)), (1_000_000, 0));
        assert_eq!(ahead(&clocks, 1000 * MS), 0);
        // A quarter, then a quarter of the rest. A clock ahead begins its
        // next second that much early, at a slower rate: 0.25 ms at 62.5
        // parts per million less is 16 ns.
        let second = |n: u64| n * 1000 * MS;
        near(ahead(&clocks, second(2)), 250_000 - 16);
        let at = ahead(&clocks, second(3));
        assert!((437_000..=437_600).contains(&at), "{at}");
        let mut t = timex(0, &[]);
        clocks.adjust(0, second(3), &mut t).unwrap();
        near(word(&t, 8) + at, 1_000_000);
        near(ahead(&clocks, second(300)), 1_000_000);
        // Read by the second or at once, the clock ends the same.
        let mut t = timex(0, &[]);
        clocks.adjust(0, second(300), &mut t).unwrap();
        assert_eq!(word(&t, 8), 0);
        // Past half a second, it is half a second; in microseconds it is
        // given so. One nanosecond too many for the ticks reads back less.
        for (modes, asked, given) in [
            (ADJ_NANO, 700_000_000, 500_000_000),
            (ADJ_NANO, -1_234, -1_233),
            (ADJ_MICRO, i64::MAX, 500_000),
            (ADJ_MICRO, -1_234, -1_234),
        ] {
            let mut t = timex(ADJ_OFFSET | modes, &[(8, asked)]);
            clocks.adjust(0, second(300), &mut t).unwrap();
            assert_eq!(word(&t, 8), given);
        }
        // A new time drops what is left, and keeps the frequency.
        clocks.set(0, second(300), second(300)).unwrap();
        let drift = |n| ahead(&clocks, second(n + 5)) - ahead(&clocks, second(n));
        near(drift(300), drift(305));
    }

    /// Offsets a while apart correct the frequency: as a PLL, as an FLL too
    /// under `STA_FLL` from 256 seconds and without it past 2048
    /// (`STA_MODE`), and not at all under `STA_FREQHOLD`.
    #[test]
    fn offsets_correct_the_frequency() {
        // The seconds since the last offset, and the parts per million
        // (shifted 16 bits) 1 ms then gives with a time constant of 4. The
        // PLL gives offset * seconds / 2^16 ns a second, of at most 128
        // seconds; the FLL offset / 4 / seconds.
        for (more, passed, fll, freq) in [
            (0, 64, false, 1_000_000 * 64 / 1000),
            (0, 1000, false, 1_000_000 * 128 / 1000),
            (STA_FLL, 255, false, 1_000_000 * 128 / 1000),
            (STA_FLL, 1000, true, 1_000_000 * 128 / 1000 + 65_536 / 4),
            (0, 2048, false, 1_000_000 * 128 / 1000),
            (0, 2500, true, 1_000_000 * 128 / 1000 + 65_536 / 10),
            (STA_FREQHOLD, 1000, false, 0),
        ] {
            let clocks = AuxClocks::default();
            clocks.turn(0, true, 0);
            pll(&clocks, 0, more, 4);
            let mut t = timex(ADJ_OFFSET, &[(8, 1_000_000)]);
            clocks.adjust(0, passed * 1000 * MS, &mut t).unwrap();
            assert_eq!(status(&t) & STA_MODE != 0, fll, "{more:#x} {passed}");
            near(word(&t, 16), freq);
        }
    }

    /// Turned off and on, a clock keeps `STA_PLL` and the second of its last
    /// offset while its seconds start over, so the next offset counts a
    /// negative time, as on Linux; a long one wraps in 64 bits.
    #[test]
    fn an_offset_after_off_and_on_counts_a_negative_time() {
        for (last, constant, offset, freq) in [
            // 1 ms * -6 s / 2^8 is -23,437.5 ns a second.
            (6, 0, 1_000_000, -1_536_000),
            // Half a second * -2000 s * 2^24 is past 64 bits, and wraps to
            // the limit on the other side.
            (2000, 0, 500_000_000, 500 << 16),
            // A larger constant keeps it within them: -59,604.6 ns a second.
            (2000, 8, 500_000_000, -3_906_250),
        ] {
            let clocks = AuxClocks::default();
            clocks.turn(0, true, 0);
            pll(&clocks, last * 1000 * MS, 0, constant);
            clocks.turn(0, false, 5000 * 1000 * MS);
            clocks.turn(0, true, 6000 * 1000 * MS);
            let mut t = timex(ADJ_OFFSET, &[(8, offset)]);
            clocks.adjust(0, 6000 * 1000 * MS, &mut t).unwrap();
            assert_eq!(status(&t), STA_PLL | STA_NANO | STA_UNSYNC);
            near(word(&t, 16), freq);
        }
    }

    /// Opposed, the offset and `adjtime`'s time settle what they share
    /// without moving the clock, and both come to an end.
    #[test]
    fn opposed_slews_settle_between_them() {
        let clocks = AuxClocks::default();
        clocks.turn(0, true, 0);
        pll(&clocks, 0, 0, 0);
        let mut t = timex(ADJ_OFFSET, &[(8, 400_000)]);
        clocks.adjust(0, 0, &mut t).unwrap();
        let mut t = timex(ADJ_ADJTIME | ADJ_OFFSET, &[(8, -100)]);
        clocks.adjust(0, 0, &mut t).unwrap();
        // The first second's quarter, 100 us, is just the other's.
        assert_eq!(ahead(&clocks, 2000 * MS), 0);
        let mut t = timex(0, &[]);
        clocks.adjust(0, 2000 * MS - 1, &mut t).unwrap();
        near(word(&t, 8), 300_000);
        near(ahead(&clocks, 300_000 * MS), 300_000);
    }

    /// `maxerror` grows by 500 microseconds a second; past its limit the
    /// clock is unsynchronised, as it soon is if only its status is set.
    #[test]
    fn maxerror_grows_each_second() {
        let clocks = AuxClocks::default();
        clocks.turn(0, true, 0);
        let read = |raw| {
            let mut t = timex(0, &[]);
            let state = clocks.adjust(0, raw, &mut t).unwrap();
            (state, word(&t, 24), status(&t) & STA_UNSYNC != 0)
        };
        let mut t = timex(ADJ_STATUS, &[]);
        assert_eq!(clocks.adjust(0, 0, &mut t), Ok(TIME_OK));
        assert_eq!(read(999 * MS), (TIME_OK, PHASE_LIMIT, false));
        assert_eq!(read(1000 * MS), (TIME_ERROR, PHASE_LIMIT, true));
        let mut t = timex(ADJ_STATUS | ADJ_MAXERROR, &[(24, 100)]);
        assert_eq!(clocks.adjust(0, 1500 * MS, &mut t), Ok(TIME_OK));
        assert_eq!(read(4500 * MS), (TIME_OK, 1600, false));
        // While something is slewed too.
        let mut t = timex(ADJ_ADJTIME | ADJ_OFFSET, &[(8, 1200)]);
        clocks.adjust(0, 4500 * MS, &mut t).unwrap();
        assert_eq!(read(14_500 * MS), (TIME_OK, 6600, false));
        assert_eq!(read(40_000_000 * MS), (TIME_ERROR, PHASE_LIMIT, true));
    }

    /// Setting a clock does not move where its seconds begin, and reading
    /// it often gives the same time as reading it once.
    #[test]
    fn the_seconds_count_from_when_the_clock_was_turned_on() {
        let (often, once) = (AuxClocks::default(), AuxClocks::default());
        for clocks in [&often, &once] {
            clocks.turn(0, true, 0);
            clocks.set(0, 300 * MS, 7_900 * MS).unwrap();
            let mut t = timex(ADJ_ADJTIME | ADJ_OFFSET, &[(8, 3000)]);
            clocks.adjust(0, 300 * MS, &mut t).unwrap();
        }
        assert_eq!(often.now(0, 1000 * MS), Ok(8_600 * MS));
        let mut last = 0;
        for raw in (1000 * MS..9000 * MS).step_by(777_777) {
            let now = often.now(0, raw).unwrap();
            assert!(now > last);
            last = now;
        }
        let (a, b) = (often.now(0, 9000 * MS), once.now(0, 9000 * MS));
        near(a.unwrap() as i64, b.unwrap() as i64);
        near(b.unwrap() as i64, (16_600 * MS + 3_000_000) as i64);
    }
}
