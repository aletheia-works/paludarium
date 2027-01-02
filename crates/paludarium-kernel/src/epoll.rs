//! Kernel epoll interests use (descriptor number, open-description identity).
//! Weak description references do not prolong a guest's last open descriptor.
use crate::events::{IN, INPUT, OUT, ROOM_BAND, ReadinessHub, poll_file};
use crate::syscalls::{Context, Outcome};
use paludarium_host::{FileHandle, FileStat, FirstWakes, WokenQueue};
use paludarium_types::{Errno, GuestAddr};
use std::collections::{BTreeMap, BTreeSet, HashSet};
use std::sync::{Arc, Mutex, PoisonError, Weak};

/// `O_PATH`: only a path, not an open file.
const O_PATH: u32 = 0o10000000;

const ET: u32 = 1 << 31;
const ONESHOT: u32 = 1 << 30;
const WRNORM: u32 = 0x100;
struct Interest {
    file: Weak<dyn FileHandle>,
    events: u32,
    data: u64,
    input_epoch: u64,
    output_epoch: u64,
    previous: u32,
    enabled: bool,
    /// Where it is on Linux's ready list (`rdllist`), whose items
    /// `epoll_wait` polls in order, by the clock of wake-ups
    /// ([`crate::events::wake_stamp`]); none while it is off the list. It
    /// goes at the end when `epoll_ctl` finds the file ready, when the file
    /// wakes (at its first wake-up since it was polled, [`Self::wakes`]),
    /// and again after a
    /// level-triggered report, and keeps its place while it is there.
    /// [`State::ready`] has the same place, so only [`State::list`] and what
    /// takes it from there change it.
    listed: Option<u64>,
    /// The file's generations when this interest last looked, so that a
    /// change since stands for the wakeup that would have listed it.
    seen: (u64, u64),
    /// When the file first woke since this interest last looked, for a file
    /// that tells it ([`FileHandle::watch_wakes`]).
    wakes: Option<Arc<FirstWakes>>,
    /// The file tells of every change ([`FileHandle::tells_every_change`]),
    /// so it is looked at only once it told of one.
    told: bool,
    /// Its file's wake-ups say what they are for
    /// ([`FileHandle::keyed_wakeups`]), or which of them this one hears
    /// ([`FileHandle::wakes_heard`]).
    keyed: bool,
    /// The file is a terminal.
    terminal: bool,
    /// A wake-up it waits for came before it was last polled, and no wait has
    /// reported or dropped it since ([`Self::polling`]).
    woken: bool,
    /// The file's generations when this last reported it: a wait that looks
    /// between a change and the wake-up that tells of it reports it, and
    /// Linux, whose waits do not look at a file that did not wake, once.
    reported_at: Option<(u64, u64)>,
}
/// What a look at a file off the ready list found to put on it.
struct Found {
    /// When the file woke, if it told.
    at: Option<u64>,
    /// It is ready, but did not wake.
    unwoken: bool,
}
impl Interest {
    /// It is about to look at its file: what changes from here on asks for
    /// another look.
    fn looking(&self) {
        if let Some(wakes) = &self.wakes {
            wakes.looking();
        }
    }
    /// Whether its file, polled now, goes on the ready list
    /// ([`State::listen`]).
    fn look(&self) -> Option<Found> {
        let file = self.file.upgrade()?;
        let ready = file.readiness().ok()?;
        let now = (ready.1, ready.2);
        let woken = match &self.wakes {
            Some(wakes) => {
                if let at @ Some(_) = wakes.get() {
                    return Some(Found { at, unwoken: false });
                }
                false
            }
            None if self.keyed => crate::syscalls::woke(self.events, self.seen, now),
            None => now != self.seen,
        };
        let unwoken = !woken && self.ready_unwoken(ready);
        (woken || unwoken).then_some(Found { at: None, unwoken })
    }
    /// As [`Self::look`], for a file that a wait looks at though it did not
    /// ask, as it does not tell of every change: it asks for each wake-up, so
    /// its place on the list is read only if it is ready.
    fn look_unasked(&self) -> Option<Found> {
        let Some(wakes) = &self.wakes else {
            return self.look();
        };
        let ready = self.file.upgrade()?.readiness().ok()?;
        self.ready_unwoken(ready).then(|| {
            let at = wakes.get();
            Found {
                at,
                unwoken: at.is_none(),
            }
        })
    }
    /// Whether it is `ready` though it woke for nothing it waits for. What
    /// `EPOLLPRI` tells of wakes whoever is to hear of it: a terminal's
    /// master wakes for `EPOLLIN` alone as its packet mode tells of the
    /// output's stop and start, so one that waits for `EPOLLPRI` is not
    /// told of those (`pty_stop`). Nor is one that waits for `EPOLLWRNORM`
    /// alone told of a terminal's room to write; a pipe's and a socket's
    /// room wakes for both (`pipe_read`, `sock_def_write_space`).
    fn ready_unwoken(&self, (mask, input, output): (u32, u64, u64)) -> bool {
        let silent = match self.wakes {
            Some(_) if self.terminal => crate::events::PRI | WRNORM,
            Some(_) => crate::events::PRI,
            None => 0,
        };
        !self.keyed && self.reported((mask & !silent, input, output)).is_some()
    }
    /// When its file first woke for what it waits for since it was last
    /// polled: its place on the ready list, whether or not the file is still
    /// ready ([`State::listen`]).
    fn first_wake(&self) -> Option<u64> {
        self.wakes.as_ref()?.get()
    }
    /// It is about to poll its file, which it takes off the ready list: a
    /// wake-up it waited for is one an edge-triggered interest reports,
    /// whatever changed since it last did (`ep_send_events`), and those from here on list it
    /// again.
    fn polling(&mut self) {
        self.looking();
        if let Some(wakes) = &self.wakes {
            self.woken |= wakes.take().is_some();
        }
    }
    /// Polls its file, taken off the ready list. What the file has yet to
    /// notice, as that a timer expired, it notices first, so that the
    /// wake-up belongs to this poll and does not list it once more. One that
    /// comes from here on does, though this poll may see what it was for.
    fn polled(&mut self, file: &dyn FileHandle) -> Result<(u32, u64, u64), Errno> {
        if !self.told {
            file.catch_up();
        }
        self.polling();
        poll_file(file)
    }
    /// What it would report as its file is, without polling that.
    fn ready(&self) -> Option<(u32, u64, u64)> {
        self.reported(self.file.upgrade()?.readiness().ok()?)
    }
    /// It polled its file, which was at `generations`.
    fn looked(&mut self, generations: (u64, u64)) {
        self.seen = generations;
    }
    /// Its file, polled, is at `generations`: a changed `/proc/sys` name
    /// or list of mounts wakes it anew, so what it reported before is no
    /// longer held against an edge.
    fn hear(&mut self, file: &dyn FileHandle, generations: (u64, u64)) {
        let tells = file.as_any().is_some_and(crate::sysctl::is_file) || crate::seq::tells(file);
        if generations != self.seen && tells {
            self.previous = 0;
        }
    }
    /// What it reports of its file's `ready` state.
    fn reported(&self, (mask, input, output): (u32, u64, u64)) -> Option<(u32, u64, u64)> {
        if !self.enabled {
            return None;
        }
        let mask = mask & (self.events | 0x18) & !(ET | ONESHOT);
        let edges = (mask & IN != 0 && input != self.input_epoch)
            || (mask & OUT != 0 && output != self.output_epoch)
            || mask & !self.previous & !5 != 0
            || self.woken && self.reported_at != Some((input, output));
        (mask != 0 && (self.events & ET == 0 || edges)).then_some((mask, input, output))
    }
}
/// An interest's key: the descriptor number it was added with, and the
/// open description's identity.
type Key = (u32, usize);
#[derive(Default)]
struct State {
    interests: BTreeMap<Key, Interest>,
    /// The interests whose files do not tell of every change, which each
    /// wait looks at.
    untold: BTreeSet<Key>,
    /// The ready list, in order: each interest that is [`Interest::listed`].
    ready: BTreeSet<(u64, Key)>,
    /// The interests whose files told of a change since they were looked at.
    woken: Arc<WokenQueue>,
    /// The empty rooms [`Self::listen`] works in, kept so that a wait that
    /// finds something does not allocate them each time.
    asked: Vec<Key>,
    found: Vec<(Key, Found)>,
    /// How many `epoll_ctl` calls there may be before
    /// [`Self::forget_closed`] looks for closed files again.
    calls_left: usize,
    /// [`ReadinessHub::shared`] when it last looked at all of them.
    shared: u64,
}
impl State {
    /// Puts `key`'s interest, which is not on the ready list, at `at` there.
    fn list(&mut self, key: Key, at: u64) {
        if let Some(i) = self.interests.get_mut(&key) {
            i.listed = Some(at);
            self.ready.insert((at, key));
        }
    }
    fn remove(&mut self, key: Key) -> Option<Interest> {
        let i = self.interests.remove(&key)?;
        self.untold.remove(&key);
        if let Some(at) = i.listed {
            self.ready.remove(&(at, key));
        }
        Some(i)
    }
    /// Takes out the interests in files that closed, before more come. A
    /// wait passes over them, and takes out those it comes to
    /// ([`Self::listen`]). This looks once in as many calls as it left
    /// interests the last time, and at least each 16, so that a call costs
    /// the same however many there are, and closed files do not stay.
    fn forget_closed(&mut self) {
        if let Some(left) = self.calls_left.checked_sub(1) {
            self.calls_left = left;
            return;
        }
        let closed: Vec<_> = self
            .interests
            .iter()
            .filter(|(_, i)| i.file.strong_count() == 0)
            .map(|(&key, _)| key)
            .collect();
        for key in closed {
            self.remove(key);
        }
        self.calls_left = self.interests.len().max(16);
    }
    /// Puts on the ready list what woke since it was last looked at, as
    /// Linux's `ep_poll_callback` would have as the file woke: an interest
    /// in a file with keyed wake-ups once it woke for what it waits for, one
    /// in another file once it changed at all, or is ready, as any change
    /// wakes it. A file that tells of its first wake-up since the interest
    /// last looked ([`FileHandle::watch_wakes`]) goes where that puts it,
    /// another at the end, in descriptor order. A one-shot that fired is
    /// not woken. Gives those that went on the list ready but not woken.
    ///
    /// When a file goes on the list, on Linux and here, on every host:
    ///
    /// - `EPOLL_CTL_ADD` watches the file, then polls it. The first of these
    ///   to find something lists it: a wake-up for what the interest waits
    ///   for, at that time, or the poll, once it is done.
    /// - `EPOLL_CTL_MOD` polls it too, and leaves one that is on the list, or
    ///   that woke for what it waited for, where that put it, whether it woke
    ///   before the call or during it.
    /// - A wake-up with no key is one for whatever the interest waits for
    ///   ([`paludarium_host::WakeWatchers::woke_all`]), and so is an error or
    ///   a hang-up.
    /// - A wake-up for something else does nothing: reading an eventfd wakes
    ///   for `EPOLLOUT`, which an interest in `EPOLLIN` passes over.
    /// - One that is on the list stays in its place, though it is read empty
    ///   or wakes again, until a wait polls it: that takes it off, or puts a
    ///   level-triggered report back at the end.
    /// - A one-shot that fired takes no wake-up until `EPOLL_CTL_MOD`.
    ///
    /// Linux lists a file as it wakes. Here the file notes the time of its
    /// first wake-up each way ([`Interest::first_wake`]), and the next wait
    /// lists it at that time. Hosts differ only in what time that is for a
    /// connection to the host, and a file that does not note it is listed
    /// as a wait finds it.
    ///
    /// It looks at the files that woke or told of a change, and at those that
    /// do not tell of every one. One on the list already is polled before it leaves
    /// it, and a one-shot that fired is polled as `epoll_ctl` arms it again,
    /// so neither needs a look, nor to ask for one until then.
    fn listen(&mut self, hub: &ReadinessHub) -> HashSet<Key> {
        let mut asked = std::mem::take(&mut self.asked);
        let mut found = std::mem::take(&mut self.found);
        let mut closed = Vec::new();
        let shared = hub.shared.load(std::sync::atomic::Ordering::SeqCst);
        if self.shared != shared {
            self.shared = shared;
            for (&key, i) in &self.interests {
                if i.told && i.listed.is_none() && i.enabled {
                    i.looking();
                    found.extend(i.look().map(|f| (key, f)));
                }
            }
        }
        self.woken.take(&mut asked);
        for key in asked.drain(..) {
            if let Some(i) = self.interests.get(&key)
                && i.listed.is_none()
                && i.enabled
            {
                i.looking();
                match i.look() {
                    Some(f) => found.push((key, f)),
                    None if i.file.strong_count() == 0 => closed.push(key),
                    None => {}
                }
            }
        }
        let off = |i: &Interest| !i.told && i.listed.is_none() && i.enabled;
        // Walking them all costs less than finding each, unless they are few.
        if self.untold.len() * 4 >= self.interests.len() {
            for (&key, i) in &self.interests {
                if off(i) {
                    match i.look_unasked() {
                        Some(f) => found.push((key, f)),
                        None if i.file.strong_count() == 0 => closed.push(key),
                        None => {}
                    }
                }
            }
        } else {
            for &key in &self.untold {
                if let Some(i) = self.interests.get(&key).filter(|i| off(i)) {
                    match i.look_unasked() {
                        Some(f) => found.push((key, f)),
                        None if i.file.strong_count() == 0 => closed.push(key),
                        None => {}
                    }
                }
            }
        }
        for key in closed {
            self.remove(key);
        }
        // One found twice, ready and then woken, goes where the wake-up puts it.
        found.sort_by_key(|(key, f)| (*key, f.at.unwrap_or(u64::MAX)));
        found.dedup_by_key(|&mut (key, _)| key);
        let mut unwoken = HashSet::new();
        for (key, Found { at, unwoken: only }) in found.drain(..) {
            self.list(key, at.unwrap_or_else(crate::events::wake_stamp));
            if only {
                unwoken.insert(key);
            }
        }
        self.asked = asked;
        self.found = found;
        #[cfg(test)]
        self.check();
        unwoken
    }
    /// That looking at every file, as [`Self::listen`] did before files told
    /// of their changes, would put no more on the list: a file that changed
    /// has told of it, or is about to. And that the list is what the
    /// interests say it is.
    #[cfg(test)]
    fn check(&self) {
        for (key, i) in &self.interests {
            if !i.told || i.listed.is_some() || !i.enabled || i.look().is_none() {
                continue;
            }
            let end = std::time::Instant::now() + std::time::Duration::from_secs(5);
            while !i.wakes.as_ref().is_some_and(|w| w.asked()) && i.look().is_some() {
                assert!(
                    std::time::Instant::now() < end,
                    "epoll: file {key:?} changed and did not tell"
                );
                std::thread::yield_now();
            }
        }
        let listed = self
            .interests
            .iter()
            .filter_map(|(&key, i)| Some((i.listed?, key)));
        assert_eq!(self.ready, listed.collect(), "epoll: the ready list");
    }
}
pub(crate) struct EpollInstance {
    state: Mutex<State>,
    hub: Arc<ReadinessHub>,
    /// Whose clock says what is due ([`Self::settle`]).
    host: Option<Arc<dyn paludarium_host::Host>>,
    /// What `F_SETFL` set on it ([`crate::files::StatusFlags`]).
    status: crate::files::StatusFlags,
}
impl EpollInstance {
    /// The files it watches, for `/proc/self/fdinfo`: each descriptor
    /// number it was added with, the events as Linux keeps them (with
    /// `EPOLLERR` and `EPOLLHUP`, which `epoll_ctl` adds), the data, and the
    /// file.
    pub(crate) fn targets(&self) -> Vec<(u32, u32, u64, Arc<dyn FileHandle>)> {
        let state = self.state.lock().unwrap_or_else(PoisonError::into_inner);
        state
            .interests
            .iter()
            .filter_map(|(&(fd, _), interest)| {
                let file = interest.file.upgrade()?;
                // A one-shot that fired keeps only the private bits
                // (`ep_send_events`).
                let events = if interest.enabled {
                    interest.events | 0x18
                } else {
                    interest.events & 0xf000_0000
                };
                Some((fd, events, interest.data, file))
            })
            .collect()
    }
    pub fn new(hub: Arc<ReadinessHub>) -> Self {
        Self {
            status: Default::default(),
            state: Mutex::default(),
            hub,
            host: None,
        }
    }
    /// [`Self::new`] on `host`.
    fn on(hub: Arc<ReadinessHub>, host: &Arc<dyn paludarium_host::Host>) -> Self {
        Self {
            host: Some(Arc::clone(host)),
            ..Self::new(hub)
        }
    }
    /// Runs what is due by now, which may make a file ready: a connection
    /// does so as it is polled, but one that did not tell is not.
    fn settle(&self) {
        if let Some(host) = &self.host {
            let now = || host.clock(paludarium_host::ClockId::Monotonic).ok();
            self.hub.deadlines.run(now);
        }
    }
    fn identity(file: &Arc<dyn FileHandle>) -> usize {
        Arc::as_ptr(file) as *const () as usize
    }
    /// The file of the `offset`-th interest for descriptor `fd`, in the
    /// order Linux's `ep_find_tfd` walks them (by file, for one number), as
    /// [`Self::identity`] tells it apart; `None` when there is none
    /// (`get_epoll_tfile_raw_ptr`'s `ENOENT`). A closed file's interest is
    /// gone, as Linux's `eventpoll_release` takes it out.
    pub(crate) fn target(&self, fd: u32, offset: u64) -> Option<usize> {
        let state = self.state.lock().unwrap_or_else(PoisonError::into_inner);
        state
            .interests
            .iter()
            .filter(|((number, _), interest)| *number == fd && interest.file.strong_count() > 0)
            .nth(usize::try_from(offset).ok()?)
            .map(|(&(_, identity), _)| identity)
    }
    fn reaches(&self, target: usize, seen: &mut HashSet<usize>) -> bool {
        let identity = self as *const Self as usize;
        if identity == target {
            return true;
        }
        if !seen.insert(identity) {
            return false;
        }
        let children: Vec<_> = self
            .state
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .interests
            .values()
            .filter_map(|i| i.file.upgrade())
            .collect();
        children.iter().any(|f| {
            f.as_any()
                .and_then(|a| a.downcast_ref::<Self>())
                .is_some_and(|e| e.reaches(target, seen))
        })
    }
    pub fn control(
        &self,
        op: u64,
        fd: u32,
        file: Arc<dyn FileHandle>,
        events: u32,
        data: u64,
    ) -> Result<(), Errno> {
        let _graph = self
            .hub
            .graph
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        if !matches!(op, 1..=3) {
            file.readiness()?;
            return Err(Errno::EINVAL);
        }
        let identity = Self::identity(&file);
        if identity == self as *const Self as usize {
            return Err(Errno::EINVAL);
        }
        if op != 2 {
            file.readiness()?;
            if file
                .as_any()
                .and_then(|a| a.downcast_ref::<Self>())
                .is_some_and(|e| e.reaches(self as *const Self as usize, &mut HashSet::new()))
            {
                return Err(Errno(40));
            }
        }
        let mut state = self.state.lock().unwrap_or_else(PoisonError::into_inner);
        state.forget_closed();
        let key = (fd, identity);
        match op {
            1 if state.interests.contains_key(&key) => return Err(Errno::EEXIST),
            2 => {
                if state.remove(key).is_none() {
                    // Nothing that cannot be polled is here.
                    drop(state);
                    file.readiness()?;
                    return Err(Errno::ENOENT);
                }
            }
            3 if !state.interests.contains_key(&key) => return Err(Errno::ENOENT),
            _ => {
                // Linux's `ep_insert` and `ep_modify` poll the file once,
                // and list it if it is ready. The file is watched first, so
                // that a change after the poll is heard.
                let told = file.tells_every_change();
                let first = FirstWakes::queued_on(&state.woken, key, events);
                // Linux's `ep_modify` leaves it where it is in the file's
                // wait queue.
                let old = state.interests.get(&key).and_then(|i| i.wakes.as_ref());
                let first = Arc::new(match old {
                    Some(old) => first.instead_of(old),
                    None => first,
                });
                let wakes = file.watch_wakes(&first).then_some(first);
                let told = told && wakes.is_some();
                // `ep_modify` leaves one on the list where it is, and one
                // that woke is on Linux's list already, before a wait puts
                // it on ours. Read once the file is watched anew: a wake-up
                // before that is here, and one after it is the new
                // interest's too.
                let kept = state.interests.get(&key).and_then(|i| {
                    let woke = || i.enabled.then(|| i.first_wake()).flatten();
                    i.listed.or_else(woke)
                });
                let (mask, input, output) = poll_file(&*file)?;
                if events & ROOM_BAND != 0 && mask & OUT == 0 {
                    crate::sockets::polled_full(&file);
                }
                let ready = mask & (events | 0x18) & !(ET | ONESHOT) != 0;
                state.remove(key);
                if !told {
                    state.untold.insert(key);
                }
                let interest = Interest {
                    file: Arc::downgrade(&file),
                    events,
                    data,
                    input_epoch: 0,
                    output_epoch: 0,
                    previous: 0,
                    enabled: true,
                    listed: None,
                    seen: (input, output),
                    wakes,
                    told,
                    keyed: file.keyed_wakeups()
                        || crate::syscalls::passed_by(events) && file.wakes_heard(events).is_some(),
                    terminal: crate::pty::is_terminal(&file),
                    // One ready now is reported once, edge-triggered or
                    // not, whether or not its file counts what changes, as
                    // a UDP socket does not count room.
                    woken: ready,
                    reported_at: None,
                };
                let listed = kept
                    .or_else(|| interest.first_wake())
                    .or_else(|| ready.then(crate::events::wake_stamp));
                state.interests.insert(key, interest);
                if let Some(at) = listed {
                    state.list(key, at);
                }
                // One changed again and again with no wait between asks each
                // time.
                let most = 2 * state.interests.len() + 64;
                let interests = &state.interests;
                state.woken.trim(most, |key| interests.contains_key(key));
            }
        }
        self.hub.changed();
        Ok(())
    }
    /// A poll of the epoll itself, which polls the files on its ready list
    /// in order until one is ready, as Linux's `__ep_eventpoll_poll` does,
    /// and takes off the list those that are not: what it gives is what
    /// [`FileHandle::readiness`] gives.
    pub(crate) fn poll(&self) -> (u32, u64, u64) {
        self.settle();
        let mut state = self.state.lock().unwrap_or_else(PoisonError::into_inner);
        state.listen(&self.hub);
        let mut ready = false;
        while let Some(&(at, key)) = state.ready.first() {
            let Some(i) = state.interests.get_mut(&key) else {
                state.ready.pop_first();
                continue;
            };
            if let Some(file) = i.file.upgrade()
                && let Ok(polled) = i.polled(&*file)
            {
                i.hear(&*file, (polled.1, polled.2));
                i.looked((polled.1, polled.2));
                if i.reported(polled).is_some() {
                    ready = true;
                    break;
                }
            }
            i.listed = None;
            i.woken = false;
            state.ready.remove(&(at, key));
        }
        (
            u32::from(ready) * INPUT,
            u64::from(self.hub.token.value()) + 1,
            0,
        )
    }
    #[cfg(test)]
    pub fn collect(&self, max: usize) -> Vec<(u32, u64)> {
        self.collect_within(max, max).0
    }
    /// The ready events, at most `max`, with room to copy only `room` of
    /// them, from the ready list in order, as Linux's `ep_send_events`
    /// takes them: one that is not ready leaves the list, a level-triggered
    /// report goes back at its end, and what it did not get to stays where
    /// it was. A further one that is ready stays so, untaken, as one that
    /// `ep_send_events` cannot copy goes back where it was, and its mask
    /// comes back with the events (`epoll_put_uevent` writes it before the
    /// data).
    pub(crate) fn collect_within(&self, max: usize, room: usize) -> (Vec<(u32, u64)>, Option<u32>) {
        self.settle();
        let mut state = self.state.lock().unwrap_or_else(PoisonError::into_inner);
        let unwoken = state.listen(&self.hub);
        let mut out = Vec::new();
        // What goes back at the end of the list, once this pass is over.
        let mut again = Vec::new();
        let mut faulted = None;
        while out.len() < max
            && let Some((place, key)) = state.ready.pop_first()
        {
            let Some(i) = state.interests.get_mut(&key) else {
                continue;
            };
            i.listed = None;
            // One asked to take a write that cannot is noted as full
            // (`polled_full`), so that a read frees room with POLL_OUT.
            let Some(file) = i.file.upgrade() else {
                state.remove(key);
                continue;
            };
            if !i.enabled {
                continue;
            }
            let Ok(ready) = i.polled(&*file) else {
                continue;
            };
            let (mask, input, output) = ready;
            i.hear(&*file, (input, output));
            i.looked((input, output));
            if !unwoken.contains(&key) && i.events & ROOM_BAND != 0 && mask & OUT == 0 {
                crate::sockets::polled_full(&file);
            }
            let Some((mask, input, output)) = i.reported(ready) else {
                i.woken = false;
                continue;
            };
            if out.len() == room {
                state.list(key, place);
                faulted = Some(mask);
                break;
            }
            // A level-triggered report goes back on the list, at its end.
            if i.events & (ET | ONESHOT) == 0 {
                again.push((crate::events::wake_stamp(), key));
            }
            out.push((mask, i.data));
            i.previous = mask;
            i.woken = false;
            i.reported_at = Some((input, output));
            i.input_epoch = input;
            i.output_epoch = output;
            if i.events & ONESHOT != 0 {
                i.enabled = false;
            }
        }
        for (at, key) in again {
            state.list(key, at);
        }
        (out, faulted)
    }
}
impl FileHandle for EpollInstance {
    fn operations(&self) -> paludarium_host::Operations {
        paludarium_host::Operations::Neither
    }
    fn as_any(&self) -> Option<&dyn std::any::Any> {
        Some(self)
    }
    fn readiness(&self) -> Result<(u32, u64, u64), Errno> {
        let state = self.state.lock().unwrap_or_else(PoisonError::into_inner);
        Ok((
            u32::from(state.interests.values().any(|i| i.ready().is_some())) * INPUT,
            u64::from(self.hub.token.value()) + 1,
            0,
        ))
    }
    fn read(&self, _: &mut [u8]) -> Result<usize, Errno> {
        Err(Errno::EINVAL)
    }
    fn write(&self, _: &[u8]) -> Result<usize, Errno> {
        Err(Errno::EINVAL)
    }
    fn seek(&self, _: i64, _: u32) -> Result<u64, Errno> {
        Err(Errno::ESPIPE)
    }
    fn stat(&self) -> Result<FileStat, Errno> {
        Ok(crate::files::anon_inode_stat())
    }
    fn truncate(&self, _: u64) -> Result<(), Errno> {
        Err(Errno::EINVAL)
    }
    fn flock(&self, _: u32) -> Result<(), Errno> {
        Err(Errno::ENOSYS)
    }
    fn flags(&self) -> u32 {
        self.status.of(2)
    }
    /// `F_SETFL`, as Linux's `setfl`.
    fn set_flags(&self, flags: u32) -> Result<(), Errno> {
        self.status.set(flags);
        Ok(())
    }
}
/// An `epoll_event` as x86-64 packs it: the events, then the data.
pub(crate) fn event_from(bytes: &[u8; 12]) -> (u32, u64) {
    let (events, data) = bytes.split_at(4);
    (
        u32::from_le_bytes(events.try_into().unwrap_or_default()),
        u64::from_le_bytes(data.try_into().unwrap_or_default()),
    )
}

/// `epoll_ctl(epfd, op, fd, event)`: the event unless `op` is
/// `EPOLL_CTL_DEL`, then the epoll descriptor and the target, as `fdget`
/// takes them (`EBADF` for `O_PATH`), then whether the target can be polled
/// (`EPERM`) and the first is an epoll (`EINVAL`, `do_epoll_ctl_file`).
/// io_uring's `IORING_OP_EPOLL_CTL` read its event already, so its `event`
/// gives what it read.
pub(crate) fn control(
    c: &mut Context<'_>,
    epfd: u64,
    op: u64,
    fd: u64,
    event: impl FnOnce(&Context<'_>) -> Result<(u32, u64), Errno>,
) -> Result<(), Errno> {
    let (events, data) = if op == 2 { (0, 0) } else { event(c)? };
    let d = c.files.descriptor(epfd)?;
    if d.file.flags() & O_PATH != 0 {
        return Err(Errno::EBADF);
    }
    let target = c.files.descriptor(fd)?;
    if target.file.flags() & O_PATH != 0 {
        return Err(Errno::EBADF);
    }
    let any = d.file.as_any();
    let Some(epoll) = any.and_then(|v| v.downcast_ref::<EpollInstance>()) else {
        target.file.readiness()?;
        return Err(Errno::EINVAL);
    };
    epoll.control(op, fd as u32, target.file, events, data)
}

/// The events of `epoll` that are ready, at most `max`, written to `at` as
/// `epoll_wait` writes them (`ep_send_events`): each is taken only if
/// there is mapped room to copy it, so that one that cannot be copied stays
/// ready, with its mask written if those bytes are mapped. That gives
/// `EFAULT` when it is the first, and otherwise the ones before it; `None`
/// when none is ready. For `epoll_wait`, the store that faults (of the mask,
/// or of the data after it, each one access) counts in `page-faults`, as
/// `do_user_addr_fault` counts it as it starts.
fn write_events(
    c: &Context<'_>,
    epoll: &EpollInstance,
    at: u64,
    max: usize,
    count_fault: bool,
) -> Result<Option<u64>, Errno> {
    let (events, faulted) = epoll.collect_within(max, writable_slots(c, at, max));
    if let Some(mask) = faulted {
        let slot = GuestAddr(at.wrapping_add(events.len() as u64 * 12));
        let mask_fits = c.mem.check_write(slot, 4).is_ok();
        if mask_fits {
            c.mem
                .write(slot, &mask.to_le_bytes())
                .map_err(|_| Errno::EFAULT)?;
        }
        if count_fault {
            let (store, len) = if mask_fits {
                (GuestAddr(slot.0.wrapping_add(4)), 8)
            } else {
                (slot, 4)
            };
            let _ = c.mem.check_write_as_copy(store, len);
        }
        if events.is_empty() {
            return Err(Errno::EFAULT);
        }
    }
    if events.is_empty() {
        return Ok(None);
    }
    let mut bytes = Vec::with_capacity(events.len() * 12);
    for (mask, data) in &events {
        bytes.extend_from_slice(&mask.to_le_bytes());
        bytes.extend_from_slice(&data.to_le_bytes());
    }
    c.mem
        .write(GuestAddr(at), &bytes)
        .map_err(|_| Errno::EFAULT)?;
    Ok(Some(events.len() as u64))
}

/// How many of `max` events from `at` have all 12 bytes mapped writable,
/// looked at a page at a time past the first fault.
fn writable_slots(c: &Context<'_>, at: u64, max: usize) -> usize {
    const PAGE: u64 = 4096;
    let len = max * 12;
    if c.mem.check_write(GuestAddr(at), len).is_ok() {
        return max;
    }
    let mut good = 0;
    while good < len {
        let here = at.wrapping_add(good as u64);
        let step = ((PAGE - here % PAGE) as usize).min(len - good);
        if c.mem.check_write(GuestAddr(here), step).is_err() {
            break;
        }
        good += step;
    }
    good / 12
}

/// `epoll_sendevents`, for io_uring's `IORING_OP_EPOLL_WAIT`: `max` from 1
/// to `EP_MAX_EVENTS` (`EINVAL`), the events' room in the user half
/// (`EFAULT`) and an epoll file (`EINVAL`), as `ep_check_params` checks
/// them; then, only if some are ready, they are written as `epoll_wait`
/// writes them. `None` when none is: the request waits.
pub(crate) fn send_events(
    c: &Context<'_>,
    file: &Arc<dyn FileHandle>,
    at: u64,
    max: i32,
) -> Result<Option<u64>, Errno> {
    if max <= 0 || max > i32::MAX / 12 {
        return Err(Errno::EINVAL);
    }
    crate::sockets::access_ok(at, max as usize * 12)?;
    let epoll = file
        .as_any()
        .and_then(|v| v.downcast_ref::<EpollInstance>())
        .ok_or(Errno::EINVAL)?;
    if epoll.poll().0 & IN == 0 {
        return Ok(None);
    }
    write_events(c, epoll, at, max as usize, false)
}

pub(crate) fn dispatch(c: &mut Context<'_>, a: [u64; 6]) -> Outcome {
    let result = (|| {
        let number = c.number;
        if number == 213 || number == 291 {
            if (number == 213 && a[0] as i32 <= 0) || (number == 291 && a[0] & !0x80000 != 0) {
                return Err(Errno::EINVAL);
            }
            return c
                .files
                .install(
                    Arc::new(EpollInstance::on(
                        Arc::clone(&c.files.readiness),
                        c.shared_host,
                    )),
                    number == 291 && a[0] & 0x80000 != 0,
                    c.group.nofile(),
                )
                .map(u64::from);
        }
        if number == 233 {
            let at = a[3];
            control(c, a[0], a[1], a[2], |c| {
                let mut bytes = [0; 12];
                c.mem
                    .read(GuestAddr(at), &mut bytes)
                    .map_err(|_| Errno::EFAULT)?;
                Ok(event_from(&bytes))
            })?;
            return Ok(0);
        }
        // The order of the kernels after 6.12 (CI's native one): epoll_pwait2
        // reads and checks its timeout, the signal mask is set, then the
        // descriptor (EBADF, `CLASS(fd, f)`) and maxevents are checked, and
        // last that it is an epoll (`do_epoll_pwait`, `do_epoll_wait`,
        // `ep_check_params`, which checks the events lie in user space
        // between). 6.12 itself checked maxevents before the descriptor.
        // The deadline is taken at entry.
        let now = c.host.clock(paludarium_host::ClockId::Monotonic)?;
        let deadline = if number == 441 {
            if a[3] == 0 {
                None
            } else {
                let [seconds, nanos] = crate::syscalls::read_words::<2>(c.mem, a[3])?;
                // `timespec64_valid`, then `timespec64_add_safe`, which
                // saturates.
                if (seconds as i64) < 0 || nanos >= 1_000_000_000 {
                    return Err(Errno::EINVAL);
                }
                Some(
                    now.saturating_add(seconds.saturating_mul(1_000_000_000).saturating_add(nanos)),
                )
            }
        } else {
            let timeout = a[3] as i32;
            (timeout >= 0).then(|| now.saturating_add(timeout as u64 * 1_000_000))
        };
        let old_mask = c.process.signal_mask;
        let masked = number != 232 && a[4] != 0;
        if masked {
            if a[5] != 8 {
                return Err(Errno::EINVAL);
            }
            c.process.signal_mask = c.mem.read_u64(GuestAddr(a[4])).map_err(|_| Errno::EFAULT)?
                & !((1 << 8) | (1 << 18));
            // Sends from now see the mask (`set_current_blocked`).
            c.group.settle_mask(c.process);
            c.process.wait_own_mask = Some((c.process.signal_mask, old_mask));
        }
        let result = (|| {
            // The epoll descriptor too, as `fdget` takes it (EBADF for `O_PATH`).
            let d = c.files.descriptor(a[0])?;
            if d.file.flags() & O_PATH != 0 {
                return Err(Errno::EBADF);
            }
            let max = a[2] as i32;
            if max <= 0 || max > i32::MAX / 12 {
                return Err(Errno::EINVAL);
            }
            crate::sockets::access_ok(a[1], max as usize * 12)?;
            let epoll = d
                .file
                .as_any()
                .and_then(|v| v.downcast_ref::<EpollInstance>())
                .ok_or(Errno::EINVAL)?;
            let mut slept = crate::waits::Slept::default().looks_again(true);
            loop {
                let ticket = c.files.readiness.token.value();
                // A signal file's edge wakes the wait as the signal is sent.
                crate::signalfd::waiting(c);
                if let Some(count) = write_events(c, epoll, a[1], max as usize, true)? {
                    return Ok(count);
                }
                slept.nothing(c)?;
                if deadline.is_some_and(|end| {
                    c.host
                        .clock(paludarium_host::ClockId::Monotonic)
                        .is_ok_and(|now| now >= end)
                }) {
                    return Ok(0);
                }
                slept.wait(c, ticket, deadline)?;
            }
        })();
        if masked
            && result == Err(Errno(4))
            && crate::signals::next_pending(c.process, true).is_some()
        {
            // Defer original-mask restoration until the eligible signal is
            // installed at the syscall checkpoint. Its frame saves old_mask.
            c.process.wait_restore_mask = Some(old_mask);
        } else {
            c.process.signal_mask = old_mask;
        }
        result
    })();
    Outcome::Return(result.unwrap_or_else(Errno::to_syscall_return))
}
#[cfg(test)]
mod events_tests {
    use super::*;
    use crate::events::EventCounter;
    thread_local! {
        /// The clock of the test's wake-ups. Without one of its own, another
        /// test that makes the process's only machine would lend it that
        /// machine's in the middle, and what it stamped before and after
        /// could not be compared.
        static CLOCK: Arc<paludarium_host::WakeClock> = paludarium_host::WakeClock::new(Arc::new(
            paludarium_host::testing::RecordingHost::new(),
        ));
    }
    fn epoll(hub: &Arc<ReadinessHub>) -> EpollInstance {
        CLOCK.with(paludarium_host::WakeClock::enter);
        EpollInstance::new(Arc::clone(hub))
    }
    fn setup() -> (EpollInstance, Arc<dyn FileHandle>) {
        let hub = Arc::default();
        (epoll(&hub), Arc::new(EventCounter::new(0, 0, hub).unwrap()))
    }
    #[test]
    fn events_epoll_lt() {
        let (e, f) = setup();
        e.control(1, 3, Arc::clone(&f), IN, 7).unwrap();
        f.write(&1u64.to_le_bytes()).unwrap();
        assert_eq!(e.collect(1), vec![(IN, 7)]);
        assert_eq!(e.collect(1), vec![(IN, 7)]);
    }
    #[test]
    fn events_epoll_et() {
        let (e, f) = setup();
        e.control(1, 3, Arc::clone(&f), IN | ET, 7).unwrap();
        f.write(&1u64.to_le_bytes()).unwrap();
        assert_eq!(e.collect(1).len(), 1);
        assert!(e.collect(1).is_empty());
        f.read(&mut [0; 8]).unwrap();
        f.write(&1u64.to_le_bytes()).unwrap();
        assert_eq!(e.collect(1).len(), 1);
    }
    #[test]
    fn epoll_event_output_read_callback() {
        let hub = Arc::default();
        let e = epoll(&hub);
        let f: Arc<dyn FileHandle> = Arc::new(EventCounter::new(2, 1, hub).unwrap());
        e.control(1, 3, Arc::clone(&f), OUT | ET, 79).unwrap();
        assert_eq!(e.collect(1), vec![(OUT, 79)]);
        f.read(&mut [0; 8]).unwrap();
        assert_eq!(e.collect(1), vec![(OUT, 79)]);
        assert!(e.collect(1).is_empty());
    }
    #[test]
    fn epoll_socket_output_consumed_write_callbacks() {
        let hub = Arc::default();
        let e = epoll(&hub);
        let [writer, reader] = crate::sockets::SocketPairEnd::pair(0x801, hub).unwrap();
        e.control(1, 3, writer.clone(), OUT | ET, 81).unwrap();
        assert_eq!(e.collect(1), vec![(OUT, 81)]);
        writer.write(b"abc").unwrap();
        writer.write(b"de").unwrap();
        assert!(e.collect(1).is_empty());
        reader.read(&mut [0; 3]).unwrap();
        assert_eq!(e.collect(1), vec![(OUT, 81)]);
        assert!(e.collect(1).is_empty());
        reader.read(&mut [0; 1]).unwrap();
        assert!(e.collect(1).is_empty());
        reader.read(&mut [0; 1]).unwrap();
        assert_eq!(e.collect(1), vec![(OUT, 81)]);
    }
    #[test]
    fn events_epoll_oneshot() {
        let (e, f) = setup();
        f.write(&1u64.to_le_bytes()).unwrap();
        e.control(1, 3, Arc::clone(&f), IN | ONESHOT, 1).unwrap();
        assert_eq!(e.collect(1).len(), 1);
        assert!(e.collect(1).is_empty());
        e.control(3, 3, Arc::clone(&f), IN | ONESHOT, 2).unwrap();
        assert_eq!(e.collect(1), vec![(IN, 2)]);
    }
    #[test]
    fn epoll_errors() {
        let (e, f) = setup();
        assert_eq!(e.control(3, 3, Arc::clone(&f), IN, 0), Err(Errno::ENOENT));
        e.control(1, 3, Arc::clone(&f), IN, 0).unwrap();
        assert_eq!(e.control(1, 3, Arc::clone(&f), IN, 0), Err(Errno::EEXIST));
        assert_eq!(e.control(4, 3, f, 0, 0), Err(Errno::EINVAL));
    }
    #[test]
    fn epoll_delete() {
        let (e, f) = setup();
        e.control(1, 3, Arc::clone(&f), IN, 0).unwrap();
        e.control(2, 3, Arc::clone(&f), 0, 0).unwrap();
        f.write(&1u64.to_le_bytes()).unwrap();
        assert!(e.collect(1).is_empty());
    }
    #[test]
    fn epoll_last_close() {
        let (e, f) = setup();
        f.write(&1u64.to_le_bytes()).unwrap();
        e.control(1, 3, Arc::clone(&f), IN, 0).unwrap();
        drop(f);
        assert!(e.collect(1).is_empty());
    }
    #[test]
    fn epoll_dup_entries() {
        let (e, f) = setup();
        f.write(&1u64.to_le_bytes()).unwrap();
        e.control(1, 3, Arc::clone(&f), IN, 1).unwrap();
        e.control(1, 4, Arc::clone(&f), IN, 2).unwrap();
        assert_eq!(e.collect(2), vec![(IN, 1), (IN, 2)]);
    }
    #[test]
    fn events_epoll_fairness() {
        let (e, f) = setup();
        f.write(&1u64.to_le_bytes()).unwrap();
        e.control(1, 3, Arc::clone(&f), IN, 1).unwrap();
        e.control(1, 4, Arc::clone(&f), IN, 2).unwrap();
        assert_eq!(e.collect(1), vec![(IN, 1)]);
        assert_eq!(e.collect(1), vec![(IN, 2)]);
    }
    /// Files found ready by `epoll_ctl` go on the ready list in the order
    /// they were added, not by descriptor number.
    #[test]
    fn epoll_lists_files_ready_when_added_in_the_order_they_were_added() {
        let (e, f) = setup();
        let (_, g) = setup();
        f.write(&1u64.to_le_bytes()).unwrap();
        g.write(&1u64.to_le_bytes()).unwrap();
        e.control(1, 5, Arc::clone(&f), IN, 5).unwrap();
        e.control(1, 4, Arc::clone(&g), IN, 4).unwrap();
        assert_eq!(e.collect(2), vec![(IN, 5), (IN, 4)]);
    }
    /// Files that woke go on the ready list in the order they woke.
    #[test]
    fn epoll_lists_files_in_the_order_they_woke() {
        let (e, f) = setup();
        let (_, g) = setup();
        e.control(1, 3, Arc::clone(&f), IN, 3).unwrap();
        e.control(1, 4, Arc::clone(&g), IN, 4).unwrap();
        g.write(&1u64.to_le_bytes()).unwrap();
        f.write(&1u64.to_le_bytes()).unwrap();
        assert_eq!(e.collect(2), vec![(IN, 4), (IN, 3)]);
    }
    /// A file goes on the ready list at its first wake-up, and keeps that
    /// place when it wakes again before it is polled.
    #[test]
    fn epoll_lists_a_file_at_its_first_wakeup_since_it_was_polled() {
        let (e, f) = setup();
        let (_, g) = setup();
        e.control(1, 3, Arc::clone(&f), IN, 3).unwrap();
        e.control(1, 4, Arc::clone(&g), IN, 4).unwrap();
        g.write(&1u64.to_le_bytes()).unwrap();
        f.write(&1u64.to_le_bytes()).unwrap();
        g.write(&1u64.to_le_bytes()).unwrap();
        assert_eq!(e.collect(2), vec![(IN, 4), (IN, 3)]);
        // Polled, then woken again: in the order of the new wake-ups.
        f.read(&mut [0; 8]).unwrap();
        g.read(&mut [0; 8]).unwrap();
        assert!(e.collect(2).is_empty());
        f.write(&1u64.to_le_bytes()).unwrap();
        g.write(&1u64.to_le_bytes()).unwrap();
        f.write(&1u64.to_le_bytes()).unwrap();
        assert_eq!(e.collect(2), vec![(IN, 3), (IN, 4)]);
    }
    /// Pipes and socket pairs go on the ready list at their first wake-up
    /// since they were polled too.
    #[test]
    fn epoll_lists_pipes_and_sockets_in_the_order_they_first_woke() {
        let hub: Arc<ReadinessHub> = Arc::default();
        let e = epoll(&hub);
        let [a_read, a_write] = crate::sockets::PipeEnd::pair(0, Arc::clone(&hub)).unwrap();
        let [b_read, b_write] = crate::sockets::PipeEnd::pair(0, Arc::clone(&hub)).unwrap();
        let [c, c_peer] = crate::sockets::SocketPairEnd::pair(0x801, Arc::clone(&hub)).unwrap();
        e.control(1, 3, a_read.clone(), IN, 3).unwrap();
        e.control(1, 4, b_read.clone(), IN, 4).unwrap();
        e.control(1, 5, c.clone(), IN, 5).unwrap();
        c_peer.write(b"c").unwrap();
        b_write.write(b"b").unwrap();
        a_write.write(b"a").unwrap();
        c_peer.write(b"c").unwrap();
        assert_eq!(e.collect(3), vec![(IN, 5), (IN, 4), (IN, 3)]);
    }
    /// A level-triggered report goes to the end of the ready list, after
    /// the files it did not get to, and before a file that woke since.
    #[test]
    fn a_level_triggered_report_goes_after_what_waits_and_before_what_wakes_next() {
        let (e, f) = setup();
        let (_, g) = setup();
        let (_, h) = setup();
        f.write(&1u64.to_le_bytes()).unwrap();
        g.write(&1u64.to_le_bytes()).unwrap();
        e.control(1, 3, Arc::clone(&f), IN, 3).unwrap();
        e.control(1, 4, Arc::clone(&g), IN, 4).unwrap();
        e.control(1, 5, Arc::clone(&h), IN, 5).unwrap();
        assert_eq!(e.collect(1), vec![(IN, 3)]);
        h.write(&1u64.to_le_bytes()).unwrap();
        assert_eq!(e.collect(3), vec![(IN, 4), (IN, 3), (IN, 5)]);
    }
    use paludarium_host::wake_key;
    /// `EPOLLRDHUP`.
    const RDHUP: u32 = 0x2000;
    /// What a test does in the middle of something else.
    type Change = Box<dyn FnOnce() + Send>;
    /// A file that tells of every change: what it gives, how often it was
    /// looked at, and what to do in the middle of the next look, after it
    /// read what it gives.
    #[derive(Default)]
    struct Told {
        ready: Mutex<(u32, u64, u64)>,
        watchers: paludarium_host::WakeWatchers,
        looks: std::sync::atomic::AtomicUsize,
        during: Mutex<Option<Change>>,
        /// After how many looks to do what, before that look reads what it
        /// gives.
        before: Mutex<Option<(usize, Change)>>,
        /// What it finds only as it is looked at that it woke for before.
        late: Mutex<Option<Change>>,
        /// What to do right before the next waiter watches it.
        asked: Mutex<Option<Change>>,
        /// What to do once the next waiter watches it.
        watched: Mutex<Option<Change>>,
        /// It does not say that it tells of every change.
        untold: bool,
        /// Its wake-ups say what they are for.
        keyed: bool,
    }
    impl Told {
        /// It wakes every waiter, for what is not otherwise seen.
        fn wake_all(&self) {
            self.ready.lock().unwrap().1 += 1;
            self.watchers.woke_all();
        }
        fn wake(&self, mask: u32) {
            let mut ready = self.ready.lock().unwrap();
            *ready = (mask, ready.1 + 1, ready.2);
            drop(ready);
            self.watchers.woke(wake_key::INPUT);
        }
        /// It is read empty, which wakes for output, as an eventfd does.
        fn drain(&self) {
            let mut ready = self.ready.lock().unwrap();
            *ready = (ready.0 & RDHUP | OUT, ready.1, ready.2 + 1);
            drop(ready);
            self.watchers.woke(wake_key::OUTPUT);
        }
        /// Its other end shuts down, which wakes every waiter.
        fn half_close(&self) {
            let mut ready = self.ready.lock().unwrap();
            *ready = (ready.0 | RDHUP, ready.1 + 1, ready.2);
            drop(ready);
            self.watchers.woke_all();
        }
        fn looks(&self) -> usize {
            self.looks.swap(0, std::sync::atomic::Ordering::SeqCst)
        }
    }
    impl FileHandle for Told {
        fn readiness(&self) -> Result<(u32, u64, u64), Errno> {
            self.looks.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            let before = {
                let mut before = self.before.lock().unwrap();
                match before.take() {
                    Some((0, change)) => Some(change),
                    Some((looks, change)) => {
                        *before = Some((looks - 1, change));
                        None
                    }
                    None => None,
                }
            };
            if let Some(change) = before {
                change();
            }
            let ready = *self.ready.lock().unwrap();
            let during = self.during.lock().unwrap().take();
            if let Some(during) = during {
                during();
            }
            Ok(ready)
        }
        fn watch_wakes(&self, waiter: &Arc<FirstWakes>) -> bool {
            self.watchers.add(waiter);
            let watched = self.watched.lock().unwrap().take();
            if let Some(watched) = watched {
                watched();
            }
            true
        }
        fn catch_up(&self) {
            let late = self.late.lock().unwrap().take();
            if let Some(late) = late {
                late();
            }
        }
        fn tells_every_change(&self) -> bool {
            let asked = self.asked.lock().unwrap().take();
            if let Some(asked) = asked {
                asked();
            }
            !self.untold
        }
        fn keyed_wakeups(&self) -> bool {
            self.keyed
        }
        fn read(&self, _: &mut [u8]) -> Result<usize, Errno> {
            Err(Errno::EINVAL)
        }
        fn write(&self, _: &[u8]) -> Result<usize, Errno> {
            Err(Errno::EINVAL)
        }
        fn seek(&self, _: i64, _: u32) -> Result<u64, Errno> {
            Err(Errno::ESPIPE)
        }
        fn stat(&self) -> Result<FileStat, Errno> {
            Ok(FileStat::default())
        }
        fn truncate(&self, _: u64) -> Result<(), Errno> {
            Err(Errno::EINVAL)
        }
        fn flock(&self, _: u32) -> Result<(), Errno> {
            Err(Errno::ENOSYS)
        }
        fn flags(&self) -> u32 {
            2
        }
        fn set_flags(&self, _: u32) -> Result<(), Errno> {
            Ok(())
        }
    }
    /// An epoll that watches `count` such files for `events`, the data of
    /// each its place.
    fn told(count: u32, events: u32) -> (EpollInstance, Vec<Arc<Told>>) {
        let (e, _) = setup();
        let files: Vec<_> = (0..count).map(|_| Arc::new(Told::default())).collect();
        for (n, file) in (0..).zip(&files) {
            e.control(1, n, Arc::clone(file) as _, events, u64::from(n))
                .unwrap();
            file.looks();
        }
        (e, files)
    }
    /// A wait looks at the files that woke, not at those that did not: the
    /// idle ones only as [`State::check`] walks them all.
    #[test]
    fn a_wait_looks_only_at_the_files_that_woke() {
        let (e, files) = told(8, IN);
        files[5].wake(IN);
        assert_eq!(e.collect(8), vec![(IN, 5)]);
        // Once to list it and once to poll it; the others, for the check.
        assert_eq!(files[5].looks(), 2);
        assert!(files.iter().all(|file| file.looks() <= 1));
    }
    /// A file that a setting makes the epoll look at, ready though it has not
    /// woken, and that wakes before the wait takes those that woke, goes where
    /// that puts it: before one that wakes after it.
    #[test]
    fn a_wake_up_beside_a_look_at_all_files_keeps_its_place() {
        let (e, files) = told(3, IN);
        *files[0].ready.lock().unwrap() = (IN, 1, 0);
        let [first, second] = [0, 1].map(|n| Arc::clone(&files[n]));
        *files[2].during.lock().unwrap() = Some(Box::new(move || {
            first.wake(IN);
            second.wake(IN);
        }));
        e.hub.all_changed();
        assert_eq!(e.collect(3), vec![(IN, 0), (IN, 1)]);
        assert!(files[2].during.lock().unwrap().is_none());
    }
    /// Files changed and woken with no wait between ask once each, in the
    /// end: what they asked before is not kept for ever.
    #[test]
    fn interests_changed_with_no_wait_do_not_pile_up() {
        let (e, files) = told(2, IN);
        for _ in 0..1000 {
            files[1].wake(IN);
            files[1].wake(0);
            e.control(3, 1, Arc::clone(&files[1]) as _, IN, 1).unwrap();
            // Taken out, and added anew.
            files[0].wake(0);
            e.control(2, 0, Arc::clone(&files[0]) as _, 0, 0).unwrap();
            e.control(1, 0, Arc::clone(&files[0]) as _, IN, 0).unwrap();
        }
        files[0].wake(IN);
        files[1].wake(IN);
        let queue = Arc::clone(&e.state.lock().unwrap().woken);
        queue.trim(100, |_| panic!("more than 100 ask"));
        let mut events = e.collect(2);
        events.sort_unstable();
        assert_eq!(events, vec![(IN, 0), (IN, 1)]);
    }
    /// When a file goes on the ready list, by the rules [`State::listen`]
    /// gives, for a file that tells of every change and one that does not.
    ///
    /// Each step names a file, `a` or `b`, and what is done to it: `+` adds
    /// it and `~` changes it, both edge-triggered, for input, or with `o` for
    /// output, `r` for output and a half-close, `h` for a half-close, or `1`
    /// for one input; `-`
    /// takes it out; `w` writes to it, `d` reads it empty, and `h` shuts its
    /// other end down. What is in brackets happens within the
    /// `epoll_ctl`, after the file is watched and before it is polled. `?`
    /// is a wait.
    #[test]
    fn a_file_goes_on_the_ready_list_when_linux_puts_it_there() {
        let table = [
            ("the order they woke", "a+ b+ bw aw", "ba"),
            ("ready as it is added", "aw b+ a+ bw", "ab"),
            ("read empty, but listed", "a+ b+ aw ad bw aw", "ab"),
            (
                "read empty, and a wait finds it",
                "a+ b+ aw ad ? bw aw",
                "ba",
            ),
            ("woken as it is added", "b+ a+[w] bw", "ab"),
            (
                "woken, read empty and waited for",
                "b+ a+[wd] ? bw aw",
                "ba",
            ),
            (
                "woken and read empty as it is added",
                "b+ a+[wd] bw aw",
                "ab",
            ),
            ("read empty as it is added", "aw b+ a+[d] bw aw", "ba"),
            ("read empty after its report", "a+ b+ aw ? ad bw aw", "ba"),
            ("changed before a wait", "a+ b+ aw bw a~", "ab"),
            ("and read empty before that", "a+ b+ aw ad bw aw a~", "ab"),
            ("changed after its report", "a+ b+ aw ? bw a~", "ba"),
            ("woken as it is changed", "a+ b+ aw ? ad bw a~[w]", "ba"),
            (
                "read empty as it is changed",
                "a+ b+ aw ? a~[d] bw aw",
                "ba",
            ),
            ("taken out and added", "a+ b+ aw bw a- a+", "ba"),
            (
                "one-shot, woken after it fired",
                "a+1 b+ aw ? ad aw bw a~",
                "ba",
            ),
            (
                "one-shot, armed while empty",
                "a+1 b+ aw ? ad a~1 bw aw",
                "ba",
            ),
            (
                "one-shot, armed as it wakes",
                "a+1 b+ aw ? ad a~1[w] bw",
                "ab",
            ),
            ("for output, read empty", "a+o b+ ad bw", "ab"),
            ("for output, written first", "a+o b+ aw bw ad", "ba"),
            ("half-closed, then room", "a+r b+ ah bw ad", "ab"),
            ("room, then half-closed", "a+r b+ ad ? bw ah", "ba"),
            ("for output, half-closed", "a+o b+ ad ? ah bw ad", "ab"),
            ("changed to output", "a+ b+ aw ? ad bw a~o", "ba"),
            (
                "for a half-close alone, written first",
                "a+h b+ aw bw ah",
                "ba",
            ),
            ("for a half-close alone", "a+h b+ ah bw", "ab"),
        ];
        for (name, steps, order) in table {
            for untold in [false, true] {
                let (e, _) = setup();
                let files = [(); 2].map(|()| {
                    Arc::new(Told {
                        untold,
                        ..Told::default()
                    })
                });
                let act = |file: &Told, step: char| match step {
                    'w' => file.wake(IN),
                    'd' => file.drain(),
                    'h' => file.half_close(),
                    _ => panic!("{step}"),
                };
                for step in steps.split(' ') {
                    if step == "?" {
                        e.collect(2);
                        continue;
                    }
                    let n = usize::from(step.starts_with('b'));
                    let file = &files[n];
                    let op = match &step[1..2] {
                        "+" => 1,
                        "-" => 2,
                        "~" => 3,
                        _ => {
                            act(file, step.chars().nth(1).unwrap());
                            continue;
                        }
                    };
                    let (how, within) = step[2..].split_once('[').unwrap_or((&step[2..], ""));
                    if !within.is_empty() {
                        let within = within.trim_end_matches(']').to_owned();
                        let changes = Arc::clone(file);
                        *file.watched.lock().unwrap() = Some(Box::new(move || {
                            within.chars().for_each(|c| act(&changes, c))
                        }));
                    }
                    let events = ET
                        | match how {
                            "o" => OUT,
                            "r" => OUT | RDHUP,
                            "h" => RDHUP,
                            "1" => IN | ONESHOT,
                            _ => IN,
                        };
                    e.control(op, n as u32, Arc::clone(file) as _, events, n as u64)
                        .unwrap();
                }
                let listed: String = e
                    .collect(2)
                    .iter()
                    .map(|&(_, n)| if n == 0 { 'a' } else { 'b' })
                    .collect();
                assert_eq!(listed, order, "{name}: {steps}, untold {untold}");
            }
        }
    }
    /// What `epoll_ctl` does to the file `a` in
    /// [`each_step_of_epoll_ctl_lists_a_file_as_linux_does`].
    #[derive(Clone, Copy, Debug, PartialEq)]
    enum Call {
        Add,
        Change,
        /// Arms a one-shot that fired.
        Arm,
        TakeOut,
        TakeOutAndAdd,
    }
    /// The places in an `epoll_ctl` where something else can come: before
    /// the call, as it first looks at the file, right before and right after
    /// it watches the file, as it polls the file, and after the call.
    const PLACES: usize = 6;
    /// What happens at each of them: `a` is written or read empty, or `b` is
    /// written.
    type Happens = [Vec<char>; PLACES];
    /// The order Linux's ready list gives `a` and `b` in: a file goes to the
    /// end as it wakes, if it is watched, or as `epoll_ctl` has polled it
    /// and found it ready, and stays where it is once it is there.
    fn linux_lists(call: Call, happens: &Happens) -> String {
        let (mut list, mut ready) = (String::new(), false);
        let mut watched = !matches!(call, Call::Add | Call::Arm);
        let put = |list: &mut String, file| {
            if !list.contains(file) {
                list.push(file);
            }
        };
        for (place, acts) in happens.iter().enumerate() {
            if place == 1 && matches!(call, Call::TakeOut | Call::TakeOutAndAdd) {
                list.retain(|file| file != 'a');
                watched = false;
            }
            watched |= place == 3 && call != Call::TakeOut;
            let polled = place == 4 && ready && call != Call::TakeOut;
            for &act in acts {
                match act {
                    'b' => put(&mut list, 'b'),
                    _ => {
                        ready = act == 'w';
                        if ready && watched {
                            put(&mut list, 'a');
                        }
                    }
                }
            }
            if polled {
                put(&mut list, 'a');
            }
        }
        list.retain(|file| file == 'b' || ready);
        list
    }
    fn epoll_lists(call: Call, happens: &Happens, untold: bool, (old, new): (u32, u32)) -> String {
        let (e, _) = setup();
        let [a, b] = [(); 2].map(|()| {
            Arc::new(Told {
                untold,
                ..Told::default()
            })
        });
        let control = |op, events| e.control(op, 0, Arc::clone(&a) as _, events | ET, 0);
        e.control(1, 1, Arc::clone(&b) as _, IN | ET, 1).unwrap();
        let once = if call == Call::Arm { ONESHOT } else { 0 };
        if call != Call::Add {
            control(1, old | once).unwrap();
        }
        if call == Call::Arm {
            a.wake(IN);
            assert_eq!(e.collect(2), vec![(IN, 0)]);
            a.drain();
        }
        let at = |place: usize| {
            let (a, b, acts) = (Arc::clone(&a), Arc::clone(&b), happens[place].clone());
            move || {
                for act in acts {
                    match act {
                        'w' => a.wake(IN),
                        'd' => a.drain(),
                        _ => b.wake(IN),
                    }
                }
            }
        };
        at(0)();
        if matches!(call, Call::TakeOut | Call::TakeOutAndAdd) {
            control(2, 0).unwrap();
        }
        if call == Call::TakeOut {
            (1..PLACES - 1).for_each(|place| at(place)());
        } else {
            *a.during.lock().unwrap() = Some(Box::new(at(1)));
            *a.asked.lock().unwrap() = Some(Box::new(at(2)));
            let (watched, polled, file) = (at(3), at(4), Arc::clone(&a));
            *a.watched.lock().unwrap() = Some(Box::new(move || {
                watched();
                *file.during.lock().unwrap() = Some(Box::new(polled));
            }));
            let op = if matches!(call, Call::Change | Call::Arm) {
                3
            } else {
                1
            };
            control(op, new | once).unwrap();
            assert!(a.during.lock().unwrap().is_none());
        }
        at(PLACES - 1)();
        let name = |&(_, n): &(u32, u64)| if n == 0 { 'a' } else { 'b' };
        e.collect(2).iter().map(name).collect()
    }
    /// A file that wakes, and may be read empty and woken again, at any place
    /// around the steps of `epoll_ctl`, is listed where Linux lists it
    /// beside one that wakes at any of them.
    #[test]
    fn each_step_of_epoll_ctl_lists_a_file_as_linux_does() {
        let mut orders = 0;
        // The places `a` is written, read empty and written again, of which
        // the last ones may be missing, and the turn `b` has among them.
        for places in 0..(PLACES + 1).pow(3) {
            let turns = [0, 1, 2].map(|n| places / (PLACES + 1).pow(n) % (PLACES + 1));
            if !turns.is_sorted() {
                continue;
            }
            for (b, first) in (0..PLACES).flat_map(|b| (0..=3).map(move |first| (b, first))) {
                let mut happens = Happens::default();
                for (n, (&place, act)) in turns.iter().zip(['w', 'd', 'w']).enumerate() {
                    if n == first {
                        happens[b].push('b');
                    }
                    if let Some(acts) = happens.get_mut(place) {
                        acts.push(act);
                    }
                }
                if first == 3 {
                    happens[b].push('b');
                }
                for call in [
                    Call::Add,
                    Call::Change,
                    Call::Arm,
                    Call::TakeOut,
                    Call::TakeOutAndAdd,
                ] {
                    for untold in [false, true] {
                        assert_eq!(
                            epoll_lists(call, &happens, untold, (IN, IN)),
                            linux_lists(call, &happens),
                            "{call:?}, {happens:?}, untold {untold}"
                        );
                        orders += 1;
                    }
                }
            }
        }
        assert_eq!(orders, 84 * 24 * 10);
    }
    /// The order Linux's ready list gives if `EPOLL_CTL_MOD` changes the mask
    /// from `old` to `new` before the event `at[0]`, reads what the file
    /// gives before `at[1]`, and lists it, if that is ready, before `at[2]`.
    fn linux_lists_changed(events: &[char], (old, new): (u32, u32), at: [usize; 3]) -> String {
        let (mut list, mut gives, mut ready) = (String::new(), 0, false);
        for n in 0..=events.len() {
            if n == at[1] {
                ready = gives & new != 0;
            }
            let mask = if n < at[0] { old } else { new };
            let woke = |gives| (mask & gives != 0).then_some('a');
            let polled = (n == at[2] && ready).then_some('a');
            let event = match events.get(n) {
                Some('b') => Some('b'),
                Some(act) => {
                    gives = if *act == 'w' { IN } else { OUT };
                    woke(gives)
                }
                None => None,
            };
            for file in polled.into_iter().chain(event) {
                if !list.contains(file) {
                    list.push(file);
                }
            }
        }
        list.retain(|file| file == 'b' || gives & new != 0);
        list
    }
    /// `EPOLL_CTL_MOD` changes the mask at one moment, whatever wakes the
    /// file meanwhile, for the mask it had or for the one it gets: the list
    /// is one that Linux gives for some moments in the call at which it
    /// changes the mask, polls the file and lists it.
    #[test]
    fn a_mask_changes_at_one_moment() {
        let masks = [IN, OUT, IN | OUT];
        let mut orders = 0;
        for places in 0..PLACES.pow(3) {
            let turns = [0, 1, 2].map(|n| places / PLACES.pow(n) % PLACES);
            if !turns.is_sorted() {
                continue;
            }
            for (acts, b, turn) in (0..8).flat_map(|acts| {
                (0..PLACES).flat_map(move |b| (0..=3).map(move |turn| (acts, b, turn)))
            }) {
                let mut happens = Happens::default();
                for n in 0..=3 {
                    if n == turn {
                        happens[b].push('b');
                    }
                    if let Some(&place) = turns.get(n) {
                        happens[place].push(if acts >> n & 1 == 0 { 'w' } else { 'd' });
                    }
                }
                let events = happens.concat();
                let first = happens[0].len();
                let last = events.len() - happens[PLACES - 1].len();
                for mask in masks
                    .into_iter()
                    .flat_map(|old| masks.map(|new| (old, new)))
                {
                    let lists = epoll_lists(Call::Change, &happens, false, mask);
                    let mut moments = (first..=last).flat_map(|change| {
                        (change..=last).flat_map(move |poll| {
                            (poll..=last).map(move |list| [change, poll, list])
                        })
                    });
                    assert!(
                        moments.any(|at| linux_lists_changed(&events, mask, at) == lists),
                        "{mask:?}, {happens:?}: {lists}"
                    );
                    orders += 1;
                }
            }
        }
        assert_eq!(orders, 56 * 8 * 24 * 9);
    }
    /// A file that wakes as `epoll_ctl` polls it, too late for what the poll
    /// found, is on the list.
    #[test]
    fn a_change_while_epoll_ctl_polls_a_file_is_found() {
        for op in [1, 3] {
            let (e, _) = setup();
            let file = Arc::new(Told::default());
            if op == 3 {
                e.control(1, 1, Arc::clone(&file) as _, IN, 1).unwrap();
                assert_eq!(e.collect(1), vec![]);
            }
            // `epoll_ctl` looks once to see whether the file can be watched,
            // then watches it and polls it.
            let changes = Arc::clone(&file);
            *file.watched.lock().unwrap() = Some(Box::new(move || {
                let next = Arc::clone(&changes);
                *changes.during.lock().unwrap() = Some(Box::new(move || next.wake(IN)));
            }));
            e.control(op, 1, Arc::clone(&file) as _, IN, 2).unwrap();
            assert!(file.during.lock().unwrap().is_none());
            assert_eq!(e.collect(1), vec![(IN, 2)], "{op}");
        }
    }
    /// A file that wakes once `epoll_ctl` watches it, before the poll that
    /// finds it ready, goes where that wake-up puts it: before a file that
    /// woke between the two.
    #[test]
    fn a_wake_up_before_epoll_ctl_polls_a_file_places_it() {
        for op in [1, 3] {
            let (e, files) = told(1, IN);
            let file = Arc::new(Told::default());
            if op == 3 {
                e.control(1, 1, Arc::clone(&file) as _, IN, 1).unwrap();
                assert_eq!(e.collect(2), vec![]);
            }
            let (first, second) = (Arc::clone(&file), Arc::clone(&files[0]));
            *file.watched.lock().unwrap() = Some(Box::new(move || {
                first.wake(IN);
                second.wake(IN);
            }));
            e.control(op, 1, Arc::clone(&file) as _, IN, 1).unwrap();
            assert_eq!(e.collect(2), vec![(IN, 1), (IN, 0)], "{op}");
        }
    }
    /// An edge-triggered interest in output reports a wake-up of every
    /// waiter though output did not change, once; also when the events did
    /// not fit, or a poll of the epoll saw it first. One for input is not
    /// its.
    #[test]
    fn an_edge_for_every_waiter_is_reported_whatever_it_waits_for() {
        for untold in [false, true] {
            for before in 0..3 {
                let (e, _) = setup();
                let file = Arc::new(Told {
                    untold,
                    ..Told::default()
                });
                *file.ready.lock().unwrap() = (OUT, 1, 1);
                e.control(1, 1, Arc::clone(&file) as _, OUT | ET, 1)
                    .unwrap();
                assert_eq!(e.collect(1), vec![(OUT, 1)]);
                file.wake(OUT);
                assert_eq!(e.collect(1), vec![], "{untold}");
                file.half_close();
                match before {
                    1 => assert_eq!(e.collect_within(1, 0), (vec![], Some(OUT))),
                    2 => assert_eq!(e.poll().0, crate::events::INPUT),
                    _ => {}
                }
                assert_eq!(e.collect(1), vec![(OUT, 1)], "{untold} {before}");
                assert_eq!(e.collect(1), vec![], "{untold} {before}");
                // It counts what it told of, though it gives the same.
                file.wake_all();
                assert_eq!(e.collect(1), vec![(OUT, 1)], "{untold} {before}");
                assert_eq!(e.collect(1), vec![], "{untold} {before}");
                // A wake-up for what was reported already is no second one.
                file.watchers.woke_all();
                assert_eq!(e.collect(1), vec![], "{untold} {before}");
            }
        }
    }
    /// A file whose wake-ups say what they are for is listed only by one the
    /// epoll waits for, though it is ready and a wait looks at it.
    #[test]
    fn a_file_with_keyed_wakeups_waits_for_its_own() {
        for (keyed, unheard) in [(true, vec![]), (false, vec![(OUT, 1)])] {
            let (e, _) = setup();
            let file = Arc::new(Told {
                untold: true,
                keyed,
                ..Told::default()
            });
            e.control(1, 1, Arc::clone(&file) as _, OUT, 1).unwrap();
            // Ready for output, without a word.
            file.ready.lock().unwrap().0 = OUT;
            assert_eq!(e.collect(1), unheard);
            // It wakes for input, then for output.
            file.wake(OUT);
            assert_eq!(e.collect(1), unheard);
            file.drain();
            assert_eq!(e.collect(1), vec![(OUT, 1)]);
        }
    }
    /// A wait forgets the closed files it would look at each time.
    #[test]
    fn a_wait_forgets_closed_files_that_do_not_tell() {
        // Fewer than a quarter of the files, and more.
        for told in [0, 40] {
            let (e, _) = setup();
            let mut kept = Vec::new();
            for fd in 0..told + 4 {
                let file = Arc::new(Told {
                    untold: fd >= told,
                    ..Told::default()
                });
                e.control(1, fd, Arc::clone(&file) as _, IN, 0).unwrap();
                if fd < told {
                    kept.push(file);
                }
            }
            assert_eq!(e.collect(1), vec![]);
            let state = e.state.lock().unwrap();
            assert_eq!(state.interests.len(), told as usize);
            assert!(state.untold.is_empty());
        }
    }
    /// Files that close with no wait to notice do not pile up, though not
    /// every `epoll_ctl` looks for them.
    #[test]
    fn closed_files_do_not_pile_up() {
        let (e, _) = setup();
        let kept: Vec<_> = (0..20).map(|_| Arc::new(Told::default())).collect();
        for (fd, file) in (0..).zip(&kept) {
            e.control(1, fd, Arc::clone(file) as _, IN, 0).unwrap();
        }
        for fd in 0..1000 {
            e.control(1, 100 + fd, Arc::new(Told::default()) as _, IN, 0)
                .unwrap();
            assert!(e.state.lock().unwrap().interests.len() <= 2 * (kept.len() + 1));
        }
    }
    /// Once many files closed, adding and taking out one again and again
    /// forgets them too, in no more calls than there were files.
    #[test]
    fn closed_files_go_though_few_files_come() {
        let (e, _) = setup();
        let burst: Vec<_> = (0..1000).map(|_| Arc::new(Told::default())).collect();
        for (fd, file) in (0..).zip(&burst) {
            e.control(1, fd, Arc::clone(file) as _, IN, 0).unwrap();
        }
        drop(burst);
        let len = || e.state.lock().unwrap().interests.len();
        for call in 0..600 {
            let file = Arc::new(Told::default());
            e.control(1, 5000, Arc::clone(&file) as _, IN, 0).unwrap();
            assert!(len() <= if call < 520 { 1001 } else { 1 }, "{call}");
            e.control(2, 5000, file as _, 0, 0).unwrap();
        }
        // Files that close with no `epoll_ctl` for them.
        for _ in 0..600 {
            e.control(1, 5000, Arc::new(Told::default()) as _, IN, 0)
                .unwrap();
            assert!(len() <= 18);
        }
    }
    /// Linux's ready list, for files 0 and 1: what each is watched for, what
    /// it gives, and which of them are on the list.
    struct Model {
        files: [(u32, u32); 2],
        list: Vec<usize>,
    }
    impl Model {
        /// `n` woke for `key` (`ep_poll_callback`).
        fn wake(&mut self, n: usize, key: u32) {
            let waited = self.files[n].0 & !(ET | ONESHOT);
            if waited != 0 && key & (waited | 0x18) != 0 && !self.list.contains(&n) {
                self.list.push(n);
            }
        }
        /// A wait for `max` events (`ep_send_events`): each and its file.
        fn wait(&mut self, max: usize) -> Vec<(u32, u64)> {
            let mut out = Vec::new();
            let mut again = Vec::new();
            while out.len() < max && !self.list.is_empty() {
                let n = self.list.remove(0);
                let (events, gives) = &mut self.files[n];
                let mask = *gives & *events;
                if mask == 0 {
                    continue;
                }
                out.push((mask, n as u64));
                if *events & ONESHOT != 0 {
                    *events = 0;
                } else if *events & ET == 0 {
                    again.push(n);
                }
            }
            self.list.extend(again);
            out
        }
    }
    /// Every order of a wake-up for input, one for output, another file's
    /// wake-up and a wait, gives the events Linux's ready list gives, for a
    /// file that tells of every change and one that does not, whatever it is
    /// watched for and how, and however many events a wait takes.
    #[test]
    fn every_order_of_wake_ups_gives_what_the_ready_list_of_linux_gives() {
        const STEPS: usize = 5;
        let modes = [0, ET, ONESHOT, ET | ONESHOT];
        for untold in [false, true] {
            for watched in [IN, OUT, IN | OUT, 0x2, RDHUP] {
                for mode in modes {
                    for max in [1, 2] {
                        for order in 0..4usize.pow(STEPS as u32) {
                            let (e, _) = setup();
                            let files = [untold, false].map(|untold| {
                                let file = Told {
                                    untold,
                                    ..Told::default()
                                };
                                file.ready.lock().unwrap().0 = OUT;
                                Arc::new(file)
                            });
                            let mut model = Model {
                                files: [(watched | mode, OUT), (IN | ET, OUT)],
                                list: Vec::new(),
                            };
                            if watched & OUT != 0 {
                                model.list.push(0);
                            }
                            for (n, file) in files.iter().enumerate() {
                                let events = model.files[n].0;
                                e.control(1, n as u32, Arc::clone(file) as _, events, n as u64)
                                    .unwrap();
                            }
                            for step in 0..=STEPS {
                                match order / 4usize.pow(step as u32) % 4 {
                                    0 if step < STEPS => {
                                        files[0].wake(IN | OUT);
                                        model.files[0].1 = IN | OUT;
                                        model.wake(0, wake_key::INPUT);
                                    }
                                    1 if step < STEPS => {
                                        files[0].drain();
                                        model.files[0].1 = OUT;
                                        model.wake(0, wake_key::OUTPUT);
                                    }
                                    2 if step < STEPS => {
                                        files[1].wake(IN);
                                        model.files[1].1 = IN;
                                        model.wake(1, wake_key::INPUT);
                                    }
                                    _ => assert_eq!(
                                        e.collect(max),
                                        model.wait(max),
                                        "untold {untold}, {watched:#x}, {mode:#x}, max {max}, \
                                         order {order:#x}, step {step}"
                                    ),
                                }
                            }
                        }
                    }
                }
            }
        }
    }
    /// A file that finds as it is polled that it woke before is reported
    /// once for it, by an edge too; one that wakes while it is polled is
    /// reported again, as Linux's `ep_poll_callback` lists it anew.
    #[test]
    fn a_wake_up_found_by_the_poll_is_reported_once() {
        for (untold, late) in [(false, false), (true, false), (true, true)] {
            let (e, _) = setup();
            let file = Arc::new(Told {
                untold,
                ..Told::default()
            });
            file.ready.lock().unwrap().0 = IN;
            e.control(1, 1, Arc::clone(&file) as _, IN | ET, 1).unwrap();
            let found = Arc::downgrade(&file);
            let when = if late { &file.late } else { &file.during };
            *when.lock().unwrap() = Some(Box::new(move || {
                found.upgrade().unwrap().wake(IN);
            }));
            assert_eq!(e.collect(1), vec![(IN, 1)]);
            assert!(when.lock().unwrap().is_none());
            assert_eq!(e.collect(1).len(), usize::from(!late), "untold {untold}");
            assert_eq!(e.collect(1), vec![]);
        }
    }
    /// A second wake-up between the start of a wait's look and what the look
    /// reads is part of what that wait reports, and takes nothing from the
    /// ones after it: each is reported, whether or not the file was read
    /// empty before.
    #[test]
    fn a_wake_up_right_before_a_look_reads_hides_none_after_it() {
        for events in [IN | ET, IN] {
            for look in 0..2 {
                for read in [false, true] {
                    let (e, files) = told(1, events);
                    files[0].wake(IN);
                    let second = Arc::clone(&files[0]);
                    *files[0].before.lock().unwrap() =
                        Some((look, Box::new(move || second.wake(IN))));
                    let case = format!("{events:x}, look {look}, read {read}");
                    assert_eq!(e.collect(1), vec![(IN, 0)], "{case}");
                    assert!(files[0].before.lock().unwrap().is_none(), "{case}");
                    if read {
                        files[0].drain();
                        assert!(e.collect(1).is_empty(), "{case}");
                    }
                    files[0].wake(IN);
                    assert_eq!(e.collect(1), vec![(IN, 0)], "{case}");
                }
            }
        }
    }
    /// A change in the middle of a look is not lost, whichever look it is:
    /// the one of `epoll_ctl`, the one that lists the file, or the one that
    /// polls it. `State::check` looks too, but lists nothing.
    #[test]
    fn a_change_during_a_look_asks_for_another() {
        for nested in [false, true] {
            for change_at in 0..3 {
                let (e, _) = setup();
                let file = Arc::new(Told::default());
                let change = |file: &Arc<Told>| {
                    let changes = Arc::clone(file);
                    *file.during.lock().unwrap() = Some(Box::new(move || changes.wake(IN)));
                };
                let add = |events| e.control(1, 3, Arc::clone(&file) as _, events, 7).unwrap();
                match change_at {
                    0 => {
                        // The check before `watch_wakes` takes the first look.
                        let changes = Arc::clone(&file);
                        *file.during.lock().unwrap() = Some(Box::new(move || {
                            let again = Arc::clone(&changes);
                            *changes.during.lock().unwrap() =
                                Some(Box::new(move || again.wake(IN)));
                        }));
                        add(IN | ET);
                    }
                    1 => {
                        add(IN | ET);
                        // Woken with nothing to read, so that it is looked at.
                        file.watchers.look();
                        change(&file);
                    }
                    _ => {
                        add(IN | ET);
                        file.wake(0);
                        // The look that lists it passes the change on to the
                        // look that polls it.
                        let changes = Arc::clone(&file);
                        *file.during.lock().unwrap() = Some(Box::new(move || {
                            let again = Arc::clone(&changes);
                            *changes.during.lock().unwrap() =
                                Some(Box::new(move || again.wake(IN)));
                        }));
                    }
                }
                let mut got = Vec::new();
                for _ in 0..3 {
                    if nested {
                        e.poll();
                    }
                    got.extend(e.collect(4));
                }
                assert_eq!(got, vec![(IN, 7)], "look {change_at}, nested {nested}");
            }
        }
    }
    /// Nor is one in the poll of a file that woke while it was on the ready
    /// list, whose mark that it asked is still set as the poll begins.
    #[test]
    fn a_change_during_the_poll_of_a_file_that_woke_while_listed_is_not_lost() {
        for nested in [false, true] {
            let (e, files) = told(1, IN);
            files[0].wake(IN);
            assert_eq!(e.collect(1), vec![(IN, 0)]);
            files[0].wake(0);
            let changes = Arc::clone(&files[0]);
            *files[0].during.lock().unwrap() = Some(Box::new(move || changes.wake(IN)));
            if nested {
                assert_eq!(e.poll().0, 0);
            } else {
                assert!(e.collect(1).is_empty());
            }
            assert_eq!(e.collect(1), vec![(IN, 0)], "nested {nested}");
        }
    }
    /// A one-shot that fired is not looked at however often its file wakes,
    /// and hears of what woke it once it is armed again, and after.
    #[test]
    fn a_one_shot_armed_again_hears_of_its_file_again() {
        let (e, files) = told(1, IN | ONESHOT);
        files[0].wake(IN);
        assert_eq!(e.collect(1).len(), 1);
        files[0].looks();
        files[0].wake(IN);
        files[0].wake(IN);
        assert!(e.collect(1).is_empty());
        assert_eq!(files[0].looks(), 0);
        let file: Arc<dyn FileHandle> = Arc::clone(&files[0]) as _;
        e.control(3, 0, Arc::clone(&file), IN | ONESHOT, 1).unwrap();
        assert_eq!(e.collect(1), vec![(IN, 1)]);
        files[0].wake(0);
        e.control(3, 0, file, IN | ONESHOT, 2).unwrap();
        assert!(e.collect(1).is_empty());
        files[0].wake(IN);
        assert_eq!(e.collect(1), vec![(IN, 2)]);
    }
    /// A file that woke and then closed, or was taken out, gives no event,
    /// whether it is on the ready list or not, and one added after with the
    /// same number gives its own.
    #[test]
    fn a_closed_or_removed_file_gives_no_event() {
        let (e, mut files) = told(4, IN);
        files[0].wake(IN);
        files[1].wake(IN);
        assert_eq!(e.collect(1), vec![(IN, 0)]);
        // 1 and 0 are listed; 2 and 3 have only told of a change.
        files[2].wake(IN);
        files[3].wake(IN);
        let last = files.pop().unwrap();
        e.control(2, 3, last as _, 0, 0).unwrap();
        files.remove(1);
        files.remove(1);
        let next = Arc::new(Told::default());
        next.wake(IN);
        e.control(1, 1, Arc::clone(&next) as _, IN, 9).unwrap();
        assert_eq!(e.collect(4), vec![(IN, 0), (IN, 9)]);
        assert_eq!(e.state.lock().unwrap().interests.len(), 2);
    }
    /// What has no room to be copied keeps its place, and what `max` leaves
    /// does too.
    #[test]
    fn what_a_wait_leaves_keeps_its_place() {
        let (e, files) = told(3, IN);
        for n in [2, 0, 1] {
            files[n].wake(IN);
        }
        assert_eq!(e.collect_within(3, 1), (vec![(IN, 2)], Some(IN)));
        assert_eq!(e.collect_within(1, 1), (vec![(IN, 0)], None));
        assert_eq!(e.collect(3), vec![(IN, 1), (IN, 2), (IN, 0)]);
    }
    /// Room in a send buffer comes back only as the message goes, after the
    /// reader took it out and woke the writer.
    #[test]
    fn epoll_finds_the_room_a_read_packet_gives_back() {
        for kind in [0x805, 0x801] {
            let hub = Arc::default();
            let e = epoll(&hub);
            let [writer, reader] = crate::sockets::SocketPairEnd::pair(kind, hub).unwrap();
            while writer.write(&[0; 4096]).is_ok() {}
            e.control(1, 3, writer.clone(), OUT, 5).unwrap();
            assert!(e.collect(1).is_empty());
            while reader.read(&mut [0; 4096]).is_ok() {}
            assert_eq!(e.collect(1), vec![(OUT, 5)]);
        }
    }
    /// Writers on other threads and a waiter that has seen all of what they
    /// wrote before: no write is missed.
    #[test]
    fn no_wake_up_is_lost_between_threads() {
        const ROUNDS: u64 = 20_000;
        let hub = Arc::default();
        let e = epoll(&hub);
        let files: Vec<Arc<EventCounter>> = (0..4)
            .map(|_| Arc::new(EventCounter::new(0, 0x800, Arc::clone(&hub)).unwrap()))
            .collect();
        for (n, file) in (0..).zip(&files) {
            e.control(1, n, Arc::clone(file) as _, IN | ET, u64::from(n))
                .unwrap();
        }
        std::thread::scope(|scope| {
            for file in &files {
                scope.spawn(move || {
                    for _ in 0..ROUNDS {
                        file.write(&1u64.to_le_bytes()).unwrap();
                    }
                });
            }
            let mut left = ROUNDS * 4;
            let end = std::time::Instant::now() + std::time::Duration::from_secs(60);
            while left > 0 {
                assert!(std::time::Instant::now() < end, "{left} writes not told of");
                for (_, n) in e.collect(4) {
                    let mut bytes = [0; 8];
                    // An event can come for a write the last read took.
                    if files[n as usize].read(&mut bytes).is_ok() {
                        left -= u64::from_le_bytes(bytes);
                    }
                }
            }
        });
    }
}
