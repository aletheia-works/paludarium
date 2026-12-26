//! Session and execution loop for paludarium.
//!
//! A [`Session`] places the configured files in the virtual file system,
//! loads the program, and runs the thread loop (W2, W3): the CPU runs for a
//! budget of instructions, the kernel handles each stop, and between two runs
//! the loop checks whether [`Session::kill`] was requested. That, a signal the
//! thread takes and a deadline task's timer end a run before its budget.
#![forbid(unsafe_code)]
// Proving that `Kernel` is `Send` walks every type it holds, its child
// `Kernel`s' among them, and io_uring's registered buffers (their pinned
// pages) take it past the default depth of 128.
#![recursion_limit = "256"]

use std::collections::{BTreeMap, BTreeSet};
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, PoisonError};

mod workers;
use paludarium_host::Host;
use paludarium_jit::{CodeCache, NoopCodeCache};
pub use paludarium_kernel::{InvalidRule, NetworkPolicy, end_host_thread};
use paludarium_kernel::{Kernel, SignalInbox};
use paludarium_loader::{StartInfo, load_with};
use paludarium_mmu::{AddressSpace, MemoryMeter};
#[cfg(test)]
use paludarium_types::signal;
use paludarium_types::{Error, ErrorKind, ExitReason, ExitStatus};
use paludarium_vfs::{GuestEntry, GuestFile, HostFs, MemFs, MountedFs};
use workers::Execution;

/// Instructions a run of guest code goes on for at most, until the loop
/// checks the kill request and the thread's signals again (internal, default
/// 100000).
pub const DEFAULT_BUDGET: u64 = 100_000;

/// A host directory shown to the guest (`--mount`). Implemented by the files
/// support; the core emulator accepts only an empty list.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Mount {
    pub host: PathBuf,
    pub guest: Vec<u8>,
}

/// Terminal size given to the guest. Used by the terminal support.
/// ```compile_fail
/// use paludarium_runtime::TerminalInfo;
/// let _ = TerminalInfo { columns: 80, rows: 24 };
/// ```
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub struct TerminalInfo {
    pub columns: u16,
    pub rows: u16,
}
impl TerminalInfo {
    /// Creates the explicit guest terminal size, including zero dimensions.
    #[must_use]
    pub const fn new(columns: u16, rows: u16) -> Self {
        Self { columns, rows }
    }
}

/// Limits on what a guest may take from the host; `None`, the
/// default, adds none to the guest's own, which its root can raise.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
#[non_exhaustive]
pub struct Limits {
    /// The most tasks at once: threads, and processes until they are
    /// reaped, as a cgroup's `pids.max`. `clone` and `fork` beyond it fail
    /// with `EAGAIN`. At least 1, the first process. The guest's
    /// `/proc/sys/kernel/threads-max` holds as well, with or without this:
    /// the smaller of the two applies.
    pub tasks: Option<u64>,
    /// The ceiling of `RLIMIT_NOFILE`, as Linux's `fs.nr_open`: the guest
    /// starts with both limits at most this and cannot raise them above it
    /// (`EPERM`), so opening more files fails with `EMFILE`. At most
    /// 1048576, Linux's default `fs.nr_open`.
    pub open_files: Option<u64>,
    /// The most bytes of guest memory at once, as a cgroup's `memory.max`:
    /// a page counts from its first write until every process that has it
    /// unmaps it or ends, and shared memory counts once, as does a page that
    /// `fork` shares until a write copies it. A write beyond it ends the
    /// process that made it with `SIGKILL`, as the OOM killer does, and an
    /// `execve` that does not fit fails with `ENOMEM`.
    /// The bytes waiting in the guest's sockets count too, and a send that
    /// does not fit ends its process the same way (for `AF_MCTP` and
    /// `AF_NETLINK` it fails with `ENOMEM`). What the host has for a TCP
    /// connection waits there while it does not fit, but for 16 KiB of each
    /// connection; what came counts (on WebAssembly the bytes of a connection
    /// to the host do not yet). File contents and pipe buffers are not
    /// counted.
    pub memory: Option<u64>,
}

impl Limits {
    /// Limits the tasks (see [`Limits::tasks`]).
    #[must_use]
    pub const fn with_tasks(mut self, max: u64) -> Self {
        self.tasks = Some(max);
        self
    }

    /// Limits the open files (see [`Limits::open_files`]).
    #[must_use]
    pub const fn with_open_files(mut self, max: u64) -> Self {
        self.open_files = Some(max);
        self
    }

    /// Limits the guest memory (see [`Limits::memory`]).
    #[must_use]
    pub const fn with_memory(mut self, max: u64) -> Self {
        self.memory = Some(max);
        self
    }
}

/// Configuration of one run.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
#[non_exhaustive]
pub struct Config {
    /// Absolute guest path of the program.
    pub program: Vec<u8>,
    /// Optional absolute initial working directory; omitted means `/`.
    pub cwd: Option<Vec<u8>>,
    /// argv, including `argv[0]`.
    pub args: Vec<Vec<u8>>,
    pub env: Vec<(Vec<u8>, Vec<u8>)>,
    /// Files placed in the virtual file system before start: (path, content).
    pub files: Vec<(Vec<u8>, Vec<u8>)>,
    /// Optional initial permission overrides. Entries must name configured
    /// files once each and contain only Linux permission bits (0o7777).
    pub file_modes: Vec<(Vec<u8>, u32)>,
    /// A tree placed after `files`: directories, symlinks and hard links with
    /// their modes and times (`MemFs::add_entries` gives the rules).
    pub entries: Vec<GuestEntry>,
    pub mounts: Vec<Mount>,
    pub tty: Option<TerminalInfo>,
    /// The WebAssembly build's JIT; the native build does not read it, and
    /// has its own through [`Session::with_compiler`].
    pub jit: bool,
    /// What the guest may take from the host; by default only its own
    /// limits hold.
    pub limits: Limits,
    /// The destinations the guest may reach over TCP, and resolve; no
    /// network without it.
    pub network: Option<NetworkPolicy>,
}

impl Config {
    /// A configuration running `program` with `args` (`argv[0]` included).
    #[must_use]
    pub fn new(program: impl Into<Vec<u8>>, args: Vec<Vec<u8>>) -> Self {
        Config {
            program: program.into(),
            args,
            ..Config::default()
        }
    }

    /// Adds an environment variable.
    #[must_use]
    pub fn with_env(mut self, key: impl Into<Vec<u8>>, value: impl Into<Vec<u8>>) -> Self {
        self.env.push((key.into(), value.into()));
        self
    }

    /// Adds a file to place before start.
    #[must_use]
    pub fn with_file(mut self, path: impl Into<Vec<u8>>, content: impl Into<Vec<u8>>) -> Self {
        self.files.push((path.into(), content.into()));
        self
    }

    /// Adds a file with explicit initial permissions. Existing `with_file`
    /// callers retain the default 0o755 mode. Invalid overrides are rejected
    /// by [`Session::new`], before any guest executes.
    #[must_use]
    pub fn with_file_mode(
        mut self,
        path: impl Into<Vec<u8>>,
        content: impl Into<Vec<u8>>,
        mode: u32,
    ) -> Self {
        let path = path.into();
        self.files.push((path.clone(), content.into()));
        self.file_modes.push((path, mode));
        self
    }

    /// Adds one entry of the tree to place before start.
    #[must_use]
    pub fn with_entry(mut self, entry: GuestEntry) -> Self {
        self.entries.push(entry);
        self
    }

    /// Lets the guest reach what `policy` allows.
    #[must_use]
    pub fn with_network(mut self, policy: NetworkPolicy) -> Self {
        self.network = Some(policy);
        self
    }
}

/// One guest run.
pub struct Session {
    config: Config,
    file_modes: BTreeMap<Vec<u8>, u32>,
    mounts: Vec<(Vec<u8>, Arc<dyn HostFs>)>,
    host: Arc<dyn Host>,
    code_cache: Arc<dyn CodeCache>,
    accelerated: bool,
    compiler: Option<Arc<dyn paludarium_cpu::compile::Compiler>>,
    budget: u64,
    kill_requested: Arc<AtomicBool>,
    /// Where signals for the program that runs come, or for the next one
    /// ([`Self::inbox`]).
    signal_inbox: Mutex<Arc<SignalInbox>>,
    stopped: Arc<AtomicBool>,
    last_stop: Arc<Mutex<Option<ExitReason>>>,
    unimplemented: Arc<Mutex<BTreeSet<u64>>>,
}

impl Session {
    /// Selects a synchronous execution cache supplied by the wasm launcher.
    /// Native/default sessions retain the interpreter-only cache.
    #[must_use]
    pub fn with_code_cache(mut self, cache: Arc<dyn CodeCache>) -> Self {
        self.code_cache = cache;
        self.accelerated = true;
        self
    }
    /// Runs the guest's hot blocks as host code from `compiler` (the
    /// native JIT); the interpreter runs the rest.
    #[must_use]
    pub fn with_compiler(mut self, compiler: Arc<dyn paludarium_cpu::compile::Compiler>) -> Self {
        self.compiler = Some(compiler);
        self
    }
    /// Validates the configuration and opens the mounted host directories.
    pub fn new(config: Config, host: Arc<dyn Host>) -> Result<Self, Error> {
        if let Some(cwd) = &config.cwd
            && (!cwd.starts_with(b"/") || paludarium_vfs::normalize_path(cwd).is_err())
        {
            return Err(Error::new(
                ErrorKind::InvalidProgram,
                "invalid current directory",
            ));
        }
        if config.program.is_empty() {
            return Err(Error::new(ErrorKind::InvalidProgram, "no program given"));
        }
        if config.limits.tasks == Some(0) {
            return Err(Error::new(ErrorKind::InvalidProgram, "task limit below 1"));
        }
        if config.limits.open_files.is_some_and(|max| max > 1 << 20) {
            return Err(Error::new(
                ErrorKind::InvalidProgram,
                "open file limit above 1048576",
            ));
        }
        let mut file_modes = BTreeMap::new();
        for (path, mode) in &config.file_modes {
            let path = paludarium_vfs::normalize_path(path)
                .map_err(|_| Error::new(ErrorKind::InvalidProgram, "invalid file mode path"))?;
            if path == b"/" || mode & !0o7777 != 0 {
                return Err(Error::new(
                    ErrorKind::InvalidProgram,
                    "invalid file mode override",
                ));
            }
            if !config.files.iter().any(|(configured, _)| {
                paludarium_vfs::normalize_path(configured).as_ref() == Ok(&path)
            }) {
                return Err(Error::new(
                    ErrorKind::InvalidProgram,
                    "file mode path has no configured file",
                ));
            }
            if file_modes.insert(path, *mode).is_some() {
                return Err(Error::new(
                    ErrorKind::InvalidProgram,
                    "duplicate file mode override",
                ));
            }
        }
        let mut mounts = Vec::new();
        let mut validate = MountedFs::new(MemFs::new());
        for mount in &config.mounts {
            let capability = host
                .mount_fs(&mount.host)
                .map_err(|_| Error::new(ErrorKind::Host, "cannot acquire mount root"))?;
            validate
                .mount(mount.guest.clone(), Arc::clone(&capability))
                .map_err(|_| Error::new(ErrorKind::InvalidProgram, "invalid guest mount"))?;
            mounts.push((mount.guest.clone(), capability));
        }
        Ok(Session {
            mounts,
            config,
            file_modes,
            host,
            code_cache: Arc::new(NoopCodeCache),
            accelerated: false,
            compiler: None,
            budget: DEFAULT_BUDGET,
            kill_requested: Arc::new(AtomicBool::new(false)),
            signal_inbox: Mutex::default(),
            stopped: Arc::new(AtomicBool::new(false)),
            last_stop: Arc::new(Mutex::new(None)),
            unimplemented: Arc::default(),
        })
    }

    /// Sets the number of instructions between kill checks (tests).
    #[must_use]
    pub fn with_budget(mut self, budget: u64) -> Self {
        self.budget = budget.max(1);
        self
    }

    /// Requests the guest to stop; it ends with SIGKILL once each thread
    /// running guest code reaches its next block, or ends a step of a
    /// repeated string instruction that has more iterations to run. A
    /// thread stepped one instruction at a time (trap flag, hardware
    /// breakpoints) stops after that instruction.
    pub fn kill(&self) {
        self.kill_requested.store(true, Ordering::SeqCst);
        self.inbox().interrupt();
    }

    /// Sends a Linux signal to the single guest process. One sent before the
    /// program runs waits for it; one the program leaves pending as it ends
    /// goes with it.
    pub fn signal(&self, number: i32) -> Result<(), paludarium_types::Errno> {
        self.inbox().send(number)
    }

    /// The inbox of the program that runs, or of the next one to.
    fn inbox(&self) -> Arc<SignalInbox> {
        let inbox = self.signal_inbox.lock();
        Arc::clone(&inbox.unwrap_or_else(PoisonError::into_inner))
    }

    /// Whether the execution loop has observed a job-control stop.
    #[must_use]
    pub fn is_stopped(&self) -> bool {
        self.stopped.load(Ordering::SeqCst)
    }

    /// The CPU stop that ended the guest, if it ended by a guest exception
    /// (for diagnostics; not part of the guest-visible result).
    #[must_use]
    pub fn termination_detail(&self) -> Option<ExitReason> {
        *self
            .last_stop
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
    }

    /// The system-call numbers the guest called that paludarium does not
    /// implement (they returned `ENOSYS`), in ascending order. For
    /// diagnostics; not part of the guest-visible result.
    #[must_use]
    pub fn unimplemented_syscalls(&self) -> Vec<u64> {
        self.unimplemented
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .iter()
            .copied()
            .collect()
    }

    fn file_system(&self) -> Result<MountedFs, Error> {
        let host = self.host.clone();
        let mut fs = MemFs::with_clock(Arc::new(move || {
            host.clock(paludarium_host::ClockId::Realtime)
        }));
        fs.mkdir(b"/tmp", 0o1777)
            .map_err(|_| Error::new(ErrorKind::Internal, "temporary directory"))?;
        for (path, content) in &self.config.files {
            let mut file = GuestFile::new(path.clone(), content.clone());
            let normalized = paludarium_vfs::normalize_path(path)
                .map_err(|_| Error::new(ErrorKind::InvalidProgram, "invalid file placement"))?;
            if let Some(mode) = self.file_modes.get(&normalized) {
                file.mode = *mode;
            }
            fs.add_file(file)
                .map_err(|_| Error::new(ErrorKind::InvalidProgram, "invalid file placement"))?;
        }
        fs.add_entries(&self.config.entries)
            .map_err(|_| Error::new(ErrorKind::InvalidProgram, "invalid filesystem entry"))?;
        let mut mounted = MountedFs::new(fs);
        for (path, capability) in &self.mounts {
            mounted
                .mount(path.clone(), Arc::clone(capability))
                .map_err(|_| Error::new(ErrorKind::InvalidProgram, "invalid guest mount"))?;
        }
        Ok(mounted)
    }

    /// Runs the guest to completion (W2–W4).
    pub fn run(&self) -> Result<ExitStatus, Error> {
        self.run_with_file_system(self.initial_file_system()?)
    }

    /// Creates the validated initial filesystem without executing the guest.
    /// Callers may retain it for explicitly shared, sequential guest runs.
    pub fn initial_file_system(&self) -> Result<Arc<dyn paludarium_vfs::FileSystem>, Error> {
        Ok(Arc::new(self.file_system()?))
    }

    /// Runs using an explicitly supplied filesystem. Initial `files`, mode
    /// overrides and mounts are applied by `initial_file_system`, not again
    /// here. The caller owns synchronization and its filesystem's lifetime.
    /// Ordinary `run()` continues to create an independent filesystem.
    pub fn run_with_file_system(
        &self,
        fs: Arc<dyn paludarium_vfs::FileSystem>,
    ) -> Result<ExitStatus, Error> {
        let inbox = self.inbox();
        let result = self.run_with_inbox(fs, &inbox);
        // The next program has an inbox of its own: nothing of this one's
        // signals, masks or end is left for it.
        let next = self.signal_inbox.lock();
        let mut next = next.unwrap_or_else(PoisonError::into_inner);
        if Arc::ptr_eq(&next, &inbox) {
            *next = Arc::default();
        }
        result
    }

    fn run_with_inbox(
        &self,
        fs: Arc<dyn paludarium_vfs::FileSystem>,
        inbox: &Arc<SignalInbox>,
    ) -> Result<ExitStatus, Error> {
        let mut random = [0u8; 16];
        self.host.random_bytes(&mut random)?;
        let envp: Vec<Vec<u8>> = self
            .config
            .env
            .iter()
            .map(|(k, v)| {
                let mut s = k.clone();
                s.push(b'=');
                s.extend_from_slice(v);
                s
            })
            .collect();
        let mut kernel = Kernel::new(Arc::clone(&self.host))
            .with_file_system(Arc::clone(&fs))
            .with_signal_inbox(Arc::clone(inbox))
            .with_unimplemented_log(Arc::clone(&self.unimplemented));
        if let Some(tty) = self.config.tty {
            kernel = kernel.with_terminal_size(tty.columns, tty.rows);
        }
        if let Some(max) = self.config.limits.tasks {
            kernel = kernel.with_task_limit(max);
        }
        if let Some(max) = self.config.limits.open_files {
            kernel = kernel.with_open_file_limit(max);
        }
        if let Some(policy) = &self.config.network {
            kernel = kernel.with_network(policy.clone());
        }
        if let Some(cwd) = &self.config.cwd {
            kernel = kernel.with_current_directory(cwd).map_err(|_| {
                Error::new(ErrorKind::InvalidProgram, "current directory unavailable")
            })?;
        }
        // A script runs its interpreter, as exec runs it.
        let mut argv = self.config.args.clone();
        let (loaded, script) = kernel
            .first_program(&self.config.program, &mut argv, &envp)
            .map_err(script_error)?;
        // Its segments are named as `/proc/self/maps` and a core name them.
        let program = kernel.program_keep(&loaded);
        let start = StartInfo {
            argv: &argv,
            envp: &envp,
            execfn: &self.config.program,
            random,
            // The first process runs as root.
            ids: [0; 4],
            secure: false,
            program: Some(&program),
            // As root, it has CAP_SYS_RAWIO.
            map_low: true,
            // It starts with the default RLIMIT_STACK.
            stack_limit: paludarium_loader::STACK_SIZE,
        };
        let mut mem = match self.config.limits.memory {
            Some(max) => AddressSpace::new().with_memory_meter(Arc::new(MemoryMeter::new(max))),
            None => AddressSpace::new(),
        }
        .with_min_addr(kernel.mmap_min_addr())
        .with_max_map_count(kernel.max_map_count());
        if let Some(meter) = mem.memory_meter() {
            kernel.count_sockets(meter);
        }
        // As `load` finds an interpreter, whose mappings hold its file.
        let image = load_with(&*fs, &loaded, &start, &mut mem, &mut |name| {
            let path = kernel.first_interpreter(name)?;
            kernel.first_interpreter_read(&path);
            let keep = kernel.interpreter_keep(&path);
            Ok((path.into(), keep))
        })
        .map_err(|error| {
            if mem.take_out_of_memory() {
                Error::new(
                    ErrorKind::InvalidProgram,
                    "program does not fit in the memory limit",
                )
            } else if script && matches!(error, paludarium_loader::LoadError::NotFound) {
                script_error(paludarium_types::Errno::ENOENT)
            } else {
                error.into()
            }
        })?;
        let mut thread = kernel.spawn_initial(&image);
        kernel.set_executable(&loaded);
        thread.state.name_after(&self.config.program);
        let execution = Arc::new(Execution::new(
            Arc::clone(&self.host),
            kernel.thread_group(),
            kernel.processes(),
            Arc::clone(&self.kill_requested),
            Arc::clone(inbox),
            Arc::clone(&self.stopped),
            Arc::clone(&self.last_stop),
            Arc::clone(&self.code_cache),
            self.accelerated,
            self.compiler.clone(),
            self.budget,
        ));
        execution.execute(kernel, thread, Arc::new(mem));
        execution.finish()
    }
}

/// The error of a first program whose `#!` line names no interpreter that
/// runs.
fn script_error(errno: paludarium_types::Errno) -> Error {
    let message = match errno.0 {
        2 => "the script's interpreter was not found",
        7 => "the script's arguments are too long",
        8 => "invalid #! line",
        13 => "the script's interpreter may not be run",
        40 => "too many levels of script interpreters",
        _ => "the script's interpreter cannot be run",
    };
    Error::new(ErrorKind::InvalidProgram, message)
}

#[cfg(test)]
mod tests;

#[cfg(test)]
mod terminal_tests;

#[cfg(test)]
mod programs_tests;

#[cfg(all(test, not(target_arch = "wasm32")))]
mod threads_tests;

#[cfg(all(test, not(target_arch = "wasm32")))]
mod processes_tests;
