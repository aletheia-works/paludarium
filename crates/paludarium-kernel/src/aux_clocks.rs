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
//! An `ADJ_OFFSET` under `STA_PLL` and the time `adjtime` asks to slew
//! change nothing here: their slewing is being implemented.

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
const STA_UNSYNC: i32 = 0x0040;
const STA_CLOCKERR: i32 = 0x1000;
const STA_NANO: i32 = 0x2000;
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
    /// What `adjtime` last asked to slew, in microseconds.
    adjust: i64,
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
            adjust: 0,
        }
    }
}

impl Ntp {
    /// Clears what a new time makes stale, as Linux's `ntp_clear`.
    fn clear(&mut self) {
        self.adjust = 0;
        self.status |= STA_UNSYNC;
        self.maxerror = PHASE_LIMIT;
        self.esterror = PHASE_LIMIT;
    }
    /// How long one of the clock's seconds lasts, in nanoseconds shifted
    /// [`SCALE_SHIFT`] bits.
    fn second(self) -> i128 {
        ((i128::from(self.tick) * 100_000) << SCALE_SHIFT) + i128::from(self.freq)
    }
}

/// One auxiliary clock.
#[derive(Clone, Copy, Debug, Default)]
struct Clock {
    on: bool,
    /// The raw clock when the time below was taken.
    raw: u64,
    /// The clock's time then, in nanoseconds.
    time: i128,
    ntp: Ntp,
}

impl Clock {
    /// The time at raw time `raw`.
    fn at(&self, raw: u64) -> i128 {
        let passed = i128::from(raw) - i128::from(self.raw);
        self.time + passed * self.ntp.second() / (SECOND << SCALE_SHIFT)
    }
    /// Takes the time at `raw`, from which a new rate counts.
    fn rebase(&mut self, raw: u64) {
        self.time = self.at(raw);
        self.raw = raw;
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
        clock.raw = raw;
        clock.time = 0;
        clock.ntp.clear();
    }
    /// Clock `n`'s time at raw time `raw`, in nanoseconds: `ENODEV` while
    /// it is off.
    pub(crate) fn now(&self, n: usize, raw: u64) -> Result<u64, Errno> {
        let clock = self.clock(n);
        if !clock.on {
            return Err(Errno::ENODEV);
        }
        Ok(u64::try_from(clock.at(raw).max(0)).unwrap_or(u64::MAX))
    }
    /// Sets clock `n` to `ns` at raw time `raw`: `ENODEV` while it is off.
    pub(crate) fn set(&self, n: usize, raw: u64, ns: u64) -> Result<(), Errno> {
        let mut clock = self.clock(n);
        if !clock.on {
            return Err(Errno::ENODEV);
        }
        clock.raw = raw;
        clock.time = i128::from(ns);
        clock.ntp.clear();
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
        let before = clock.at(raw);
        if modes & ADJ_SETOFFSET != 0 {
            let unit = if modes & ADJ_NANO != 0 { 1 } else { 1000 };
            let step = i128::from(word(timex, 72)) * SECOND + i128::from(word(timex, 80)) * unit;
            let time = before + step;
            if time < 0 {
                return Err(Errno::EINVAL);
            }
            clock.raw = raw;
            clock.time = time;
            clock.ntp.clear();
        }
        let offset = if modes & ADJ_ADJTIME != 0 {
            let old = clock.ntp.adjust;
            if modes & ADJ_OFFSET_READONLY == 0 {
                clock.ntp.adjust = word(timex, 8);
            }
            old
        } else {
            if modes != 0 {
                clock.rebase(raw);
                set_modes(&mut clock.ntp, modes, status, timex, word);
            }
            0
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
/// on `ntp`.
fn set_modes(
    ntp: &mut Ntp,
    modes: u32,
    status: i32,
    timex: &[u8; TIMEX_SIZE],
    word: impl Fn(&[u8; TIMEX_SIZE], usize) -> i64,
) {
    if modes & ADJ_STATUS != 0 {
        // Leaving PLL mode makes the clock unsynchronised again.
        if ntp.status & STA_PLL != 0 && status & STA_PLL == 0 {
            ntp.status = STA_UNSYNC;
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
    // An offset only counts under STA_PLL, whose slewing is being
    // implemented.
    let _ = ADJ_OFFSET;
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
}
