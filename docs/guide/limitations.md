# Limitations

paludarium is a young project. These things are not possible yet, or not
verified.

The Linux it reproduces is the latest one, the master branch of torvalds/linux.
The kernel the differential tests run on is older (Linux 7.0 when this was
written), so this page gives the known differences between the two. Some entries
still follow 7.0 and are moving to master
([Which Linux it reproduces](../design/quality#which-linux-it-reproduces)).

## Not supported

- **Part of x87, for now**: `FISTTP` belongs to SSE3, which `CPUID` does not
  report, and is not implemented. Where the last instruction and its memory
  operand were, which `FNSTENV`, `FNSAVE` and `FXSAVE` write, is not kept:
  those fields are zero, and Intel's and AMD's CPUs fill them in differently.
  Where `FPREM` and `FPREM1` stop on the way when their operands are far apart
  is each CPU's choice: the final remainder is the same.
- **A dynamically linked program's files, unless given**: a program runs with
  its interpreter as on Linux, on musl's dynamic linker or glibc's. A session
  reads the interpreter and the libraries from its own files, so they must be
  mounted or given to it.
- **32-bit x86, AVX, AVX-512, MMX**: out of scope. `CPUID` reports MMX because
  glibc requires it, but its instructions stop with `SIGILL`, as do the SSE and
  SSE2 ones that use MMX registers (`CVTPI2PS`, `MOVQ2DQ`, `PSHUFW` and the like).
- **SSE3, SSSE3, SSE4.1 and SSE4.2**: `CPUID` does not report them, and only
  some of their instructions are implemented. A program built to need them does
  not run: Bun does not start, as it needs SSE4.2.
- **The last bit of x87's transcendental instructions**: `FSIN`, `FCOS`,
  `FSINCOS`, `FPTAN`, `FPATAN`, `F2XM1`, `FYL2X` and `FYL2XP1` give the correctly
  rounded result of what Intel's and AMD's CPUs compute (the four that take an
  angle take multiples of π/2 away as π/2 cut to 66 bits, as both do). A real
  CPU's result is within one unit in the last place of that, and differs from
  it in a few values in a hundred, Intel's more often than AMD's, which differ
  from each other too; C1 then goes by the CPU's own result. Where the result of
  a tiny value is that value, Intel's CPUs give it as it is in every rounding
  mode, and the emulator and AMD's round it. `FSINCOS` sets C1 by the sine, as
  AMD's CPUs do (Intel's go by the cosine). So the `long double` functions of
  glibc and musl that use these (`expl`, `logl`, `atan2l` and the like) can
  differ from a real CPU's in their last bit or two. Where the manuals leave the
  result undefined, the emulator does as both CPUs: `F2XM1` leaves a value
  beyond ±1 as it is, and `FYL2XP1` a value where 1 + x is not positive. The
  tests compare every bit where the CPUs agree, and that bound elsewhere.
- **The exact results of `RCPPS`, `RCPSS`, `RSQRTPS` and `RSQRTSS`**: x86 only
  bounds their error (1.5 × 2⁻¹²), and each CPU answers from its own table. The
  emulator computes them by floating-point division (after a square root for
  `RSQRT`), so the low bits can differ from a real CPU's. The tests check that
  bound and the special values, not the bits.
- **`MASKMOVDQU` with an empty mask on memory it cannot reach**: the emulator
  makes no access, and a real CPU may fault (an AMD EPYC does, and exits with
  `SIGSEGV`). A fault on a later byte also leaves the earlier ones written, which
  has not been compared with a real CPU.
- **A working directory moved out of its mount's root**: a working
  directory or root that a rename moved out of the root of the mount it was
  entered through is found where another mount in its namespace shows it.
  Where none does, it stays at the old path for lookups, where Linux's
  `d_move` keeps its files reachable. A `..` within a mount on a directory
  below it is refused, where Linux goes up in that mount, and the mounts a
  walk from it enters are those the other mount shows there, where Linux's
  sees only those made through the mount it left. A `..` in the target of
  a symbolic link that a call follows as its last name goes up, where
  Linux refuses it.
- **The link of a removed working directory**: a `/proc/<pid>/cwd` link of a
  working directory that was removed leads to what has its name by now,
  where on Linux it leads to the removed directory itself.
- **A file opened from a working directory out of its mount's root**: a
  file opened by a walk from a working directory that a rename moved out of
  the root of the mount it was entered through is named `/`, as on Linux,
  and its return under that root is followed by its path where a mount
  shows it. Where no mount in the namespace shows the mount's root, or
  none shows the root and the file together, it keeps the name `/` once
  back under it, where Linux's `d_path` names it from the mount again. A
  file that a rename moved out is followed in its file system, as Linux
  follows its dentry, and has no such gap.
- **Walks through a mount namespace that ended**: once the last process
  leaves a mount namespace (and nothing else holds it), a file still open
  or mapped through one of its mounts is named from that mount's root, as
  on Linux. Walks from such a descriptor are unchanged: `..` at the
  mount's root goes up, and a walk enters the mounts that were on it, where
  Linux's detached mount stays at its root and shows what is below them.
  A file such a walk opens after the namespace ended keeps its full name,
  where Linux names it from the mount's root too.
- **Locked mounts of a mount namespace that ended**: a mount copied into
  the namespace of another user namespace (locked) is detached like the
  others when the namespace ends, as on the kernel the comparisons run on
  and Linux master (01cbebb42070). A walk from its parent into its mount
  point enters it, where Linux finds knullfs's empty file or directory
  there. Linux 7.0's `umount_tree` leaves it on its parent
  (`disconnect_mount`), keeping the full name of a file open through it.
- **Mounts below one whose directory is removed**: when a directory another
  mount namespace has a mount on is removed or replaced, each mount below
  that one is left apart from it too, as in Linux master. Linux 7.0 on
  the CI runners (7.0.0-1024-azure) leaves them on it, so a process there
  still reaches them.
- **The vDSO, in part**: its functions make their system calls, as Linux's
  vDSO does only when no clock can be read from user space, so a seccomp
  filter, a ptrace tracer's syscall stops and syscall counts see a call
  where Linux's fast path makes none. For the same reason they do not
  fault while a thread's time stamp counter is off (`PR_SET_TSC`, seccomp's
  strict mode), and strict mode kills the thread at their call, as Linux
  does on a machine whose clocksource the vDSO cannot read (`hpet`,
  `acpi_pm`); with the TSC or `kvm-clock`, Linux's vDSO reads the counter
  and the thread takes `SIGSEGV`. `[vvar]` holds zeros, where Linux's
  holds the time, which nothing here reads. `__vdso_getrandom` and
  `__vdso_sgx_enter_enclave` (and their weak aliases) are not there: the
  first's contract, the opaque state a C library asks it for, is not a
  system call's, and SGX is not emulated; a C library falls back to
  `getrandom(2)`. `smaps` counts a touched page of `[vvar]` and `[vdso]` as
  shared by every process (`Shared_Clean`, `Pss` 0), and
  `/proc/<pid>/pagemap` does not call it exclusive (bit 56), as if the many
  processes of a running machine mapped it, where Linux counts the
  processes that do: one that only a few map has a share of `Pss`, and one
  that only the caller maps is `Private_Clean` and exclusive. What Linux shows hangs on
  what else runs on the machine, so a count of its own processes would
  not make it the same. A time namespace's own page 0 of `[vvar]` is
  counted by the namespace's processes that map it, as on Linux.
  `[vvar]` is as in Linux master, which the differential tests do not compare: in 7.0 it is
  `VM_IO | VM_PFNMAP`, so `mlock` does not fill it, `MADV_DONTNEED` is
  `EINVAL`, `get_user_pages` never reaches it, and its pages 1 and 3 are a bus
  error. `[vdso]` has the 3 pages a build of 7.4 has, where the test
  machines' 7.0 has 2, so `VmLib` differs too; the last is zeros here.
- **`/proc/self/smaps` and `smaps_rollup`, in part**: what they count comes from the emulator's
  page entries. A page of a loaded program's segment that no write changed
  is its file's, as on Linux, but each process that runs the program has
  its own (`Private_Clean`), where Linux's page cache page is shared by
  every process that maps it (`Shared_Clean`). A read fault in a file's mapping
  maps no more than the 16 pages around it
  ([features](./features#system-calls)), where Linux maps a large folio
  of its page cache whole when the folio lies within the file, the VMA
  and the page table (`filemap_map_folio_range`): the emulator's page
  cache has no large folios, whose size each file system picks. `pagemap`
  shows the same pages.
  `THPeligible` is always 0 and there is no `ProtectionKey`, as there are
  no huge pages and the CPU has no protection keys. A page of a host file
  that `write` filled is clean (see "Pages `write` filled" below).
- **Huge pages**: the pool of hugetlbfs is empty and cannot be filled. There
  is no `/proc/sys/vm/nr_hugepages` (so no write to it), no
  `/sys/kernel/mm/hugepages`, and `hugetlbfs` cannot be mounted (`ENODEV`),
  though `sysfs` lists it. `MAP_HUGETLB` and `SHM_HUGETLB` of 1 GiB pages
  are `EINVAL`, and `MFD_HUGETLB` of them `ENODEV`, as on a CPU without
  them; the differential tests do not compare them. `userfaultfd` does not
  register such a mapping, and the device in `maps` of an anonymous one is
  0, and of a segment's 00:01.
- **`/proc/<pid>/mem`'s offsets past `i64::MAX`**: `pread64`, `pwrite64`,
  `preadv` and `pwritev` take them, as Linux master does (since its
  697f252a941c) for a file of unsigned offsets (`FOP_UNSIGNED_OFFSET`).
  Linux 7.0, on the CI runners, refuses them for every file (`EINVAL`),
  before it looks the descriptor up (here and in master a bad one is
  `EBADF` first), and does not count such a `preadv` or `pwritev` in
  `/proc/<pid>/io`. The differential tests do not compare this; unit tests
  cover it.
- **A shared mapping of `/dev/zero` open only for reading**: its memory is
  shmem's, as in Linux master (since its d3ed3a40951c), so a read brings a
  page in (`Rss` 4 kB) and `maps` names it `/dev/zero (deleted)`. Linux 7.0,
  on the CI runners, maps anonymous memory there, where a read shows the
  zero page (`Rss` 0), named `/dev/zero`. The differential tests compare
  only what both have, that it can never become writable; unit tests cover
  the rest.
- **A private mapping of `/dev/zero` whose file is closed**: the mapping
  does not keep the file, so the credentials that opened it, and their
  keyrings in `/proc/keys`, go at the close, as in Linux 7.4. Linux 7.0, on
  the CI runners, counts them until the unmap. The differential tests
  compare this only on the latest kernel; a unit test covers it.
- **Where Linux 7.0 differs in signals, `mq_notify` and `socketpair`**: these
  follow Linux master, and where 7.0 differs the unit tests alone check them.
  A `kill` to a process of another user namespace shows the sender's own
  user ID in `si_uid` even before the sender's `uid_map` is written (since
  306d71b09190; 7.0 shows the overflow ID, 65534). `mq_notify` refuses
  `SIGEV_SIGNAL` with signal 0 (`EINVAL`, since 1184f5e82009; 7.0 takes it).
  `socketpair` stores the numbers only once both sockets are made (since
  65734bbe4a9f; 7.0 stores them first, so they stay in the array of a call
  that fails for its family, protocol or type, and an unwritable array is
  `EFAULT` before those errors).
- **`statx`'s `STATX_ATTR_VERITY` in `stx_attributes_mask`**: every file
  has it, as in Linux master (since its f9e450420da2), where Linux 7.0, on
  the CI runners, says it only for a file system with fs-verity. The
  differential test compares `stx_attributes` only; a unit test covers the
  mask. No file here has fs-verity.
- **A `userfaultfd` fill of a full tmpfs at a page its file has**:
  `UFFDIO_COPY` and `UFFDIO_ZEROPAGE` into a shared mapping of a shmem file
  whose mount is full give `EEXIST` for a page the file's page cache already
  has, as Linux master does: it looks in the page cache before it charges
  the page to the mount. Linux 7.0, on the CI runners, charges first and
  gives `ENOMEM`. Master's order comes from reading its source
  (`__mfill_atomic_pte`, `shmem_mfill_filemap_add`); it has not been run on
  a master kernel. The differential tests compare only a guard and a hole,
  which are `ENOMEM` in both; a unit test covers the page the file has.
- **Where Linux 7.0 differs in pidfds**: these follow Linux master, and where
  7.0 differs only the unit tests check them, but for the last. `PIDFD_GET_INFO` fills
  master's 88-byte struct, whose `coredump_code` comes before
  `supported_mask` (701f7f4fbabb; 7.0 has `supported_mask` at byte 72 of an
  80-byte one), sets no bit for a field that does not fit the caller's
  struct (1534c3716748; 7.0 sets `PIDFD_INFO_COREDUMP` and
  `PIDFD_INFO_SUPPORTED_MASK` for a 64-byte one), and answers
  `PIDFD_INFO_COREDUMP` for a zombie (6b1c66c9cca9; 7.0 does not). A pidfd
  opened from its handle with `O_EXCL` keeps `PIDFD_THREAD` (bb6bc13c53e2;
  7.0 drops it). fanotify takes `FAN_REPORT_PIDFD` with `FAN_REPORT_TID` and
  gives the thread's pidfd (17171128513b; 7.0 gives `EINVAL`), and gives a
  pidfd of a process reaped before the read (82c6dd20479b; 7.0 gives
  `FAN_NOPIDFD`, or `-ESRCH` with `FAN_REPORT_FD_ERROR`). A `trusted.*`
  extended attribute that a process does not have is `ENODATA` by its pidfd
  (50704c391fbf), where 7.0 gives 0 for a process that was never given one; the latest kernel's job
  compares this one too (`attribute-never`).
- **Linux 7.0's `/proc` where master differs**: `SEEK_DATA` and `SEEK_HOLE`
  from a negative offset are `ENXIO` in `oom_score_adj` and the files of
  `/proc/sys`, and in a message queue (7a5783cfac71), where 7.0 gives `EINVAL` for the first and
  moves to 0 for the second; a range looked up in the `map_files` of a
  process with no memory left is `ESRCH` (6650527444da), where 7.0 gives
  `ENOENT`; a bad value written to `kernel.sem` sets none of its four
  (242bac52294e), where 7.0 sets those before it; and a write of a sysctl
  that is an unsigned `int` (`fs.nr_open`, `fs.pipe-max-size`,
  `fib_multipath_hash_seed`, `fib_multipath_hash_policy`,
  `fib_multipath_hash_fields`, `fib_multipath_use_neigh`,
  `tcp_shrink_window`, `tcp_notsent_lowat`, `auto_flowlabels`,
  `ip_nonlocal_bind` and `ip_default_ttl`) returns the bytes it read and moves the file past them
  (b96b5c6708ea), where 7.0 returns the whole write's length and leaves the
  file where it was; and `icmp_ratelimit` and IPv6's `icmp/ratelimit` read
  back a negative value as written
  (e955f14fa846) and refuse one past `INT_MAX` (`EINVAL`, afdf35cfae0d), where 7.0 shows the first as
  a large number and cuts the second to 32 bits. Unit tests check these; the differential tests do not compare
  them.
- **Where Linux 7.0 differs in `sched_setattr` and `seccomp`**: these follow
  Linux master, and the unit tests alone check them. A utilization clamp past
  1024 other than -1 is `EINVAL` (8127ec8458df; 7.0 takes the other negative
  ones), and `SECCOMP_IOCTL_NOTIF_ADDFD` takes an `O_PATH` descriptor
  (54971c806194; 7.0 gives `EBADF`).
- **`/proc/<pid>/pagemap`, in part**: its entries come from the
  emulator's page entries, as `smaps`'s counts do. A page of a loaded
  program's segment is one of its `execve`'s own page cache, which its
  forks share, not the file's: processes of separate `execve`s of the
  program each map it exclusively (bit 56), where Linux's page cache page
  is shared by them. Using the file's page cache there is being
  implemented. The frame number is 0 for every reader, also one
  with `CAP_SYS_ADMIN`, to whom Linux shows the physical frame; and
  user space ends at 2^47 bytes, as with 4-level page tables.
- **`PAGEMAP_SCAN`, in part**:
  - It follows Linux master, from which the CI runners' Linux 7.0 differs:
    7.0 calls a page written (`PAGE_IS_WRITTEN`) in any VMA (until
    338964881982), refuses `PAGE_IS_ACCESSED` (`EINVAL`, until the same),
    gives `EINVAL` for an unknown ioctl (until bfc1d9724c78), and finds no
    pages once the address space is gone (until 4fb975471717). The
    differential tests compare these only on the newest tagged kernel (a
    case marked `latest`); unit tests cover them.
  - No page is `PAGE_IS_HUGE`, as there are no huge pages.
  - Protecting a guard or poison marker's page leaves it written. Linux
    sets the marker's uffd-wp bit.
  - A 2 MiB block has a page table while one of its pages has an entry or
    a marker. Linux keeps page tables otherwise. This matters only for
    `PM_SCAN_WP_MATCHING` without a buffer, which protects every page
    where there is a page table.
  - User space ends at 2^47 bytes for its checks, as with 4-level page
    tables.
- **`Referenced` of `smaps`, in part**: a page counts when it was accessed
  through its own page table entry since `clear_refs` 1 to 3 cleared it.
  Linux also counts one whose folio is marked as referenced, as a `read` of
  its file or another process's access may have it. The kernel never ages
  a page here, as it may on Linux; only `MADV_COLD` and `MADV_FREE` clear
  the bit, as on Linux. Linux flushes no TLB for 1 to 3, so
  there an access to a page that the CPU's TLB still holds may leave it
  unreferenced; here the next access always marks it.
- **No KSM merging**: KSM never merges pages, so the counts of
  `/proc/<pid>/ksm_stat` and `ksm_merging_pages` stay 0, as Linux's do
  while `ksmd` does not run (`/sys/kernel/mm/ksm/run` 0, its default; that
  file is not in `/sys` here, see sysfs below).
  `MADV_MERGEABLE` and `MADV_UNMERGEABLE` only set and clear the flag that
  `ksm_mergeable` and `smaps`'s `VmFlags` show, and so does
  `PR_SET_MEMORY_MERGE` for every mapping.
- **4-level paging only**: the emulated machine always has 4-level page
  tables, whatever CPU the host has: user space ends below 2^47 bytes, and
  `TASK_SIZE_MAX` is 2^47 - 4096 for every check that asks for it, as the
  `fs` and `gs` bases `ptrace`'s `PTRACE_POKEUSER`, `PTRACE_SETREGS` and
  `PTRACE_ARCH_PRCTL` take (`EIO`, `EPERM`) and the range of a hardware
  breakpoint in a debug register (`EINVAL`). Linux on a CPU with 5-level paging (LA57) maps
  above 2^47 only for a process that asks with an `mmap` hint there, but
  its `TASK_SIZE_MAX` is 2^56 - 4096, so these checks take a value between
  the two that paludarium refuses ([decisions](../design/decisions)).
- **Device counters, in part**: `/proc/net/dev` and a link's
  `IFLA_STATS64` and `IFLA_STATS` count UDP datagrams, ICMP's port
  unreachable, ARP, neighbour discovery's solicitations and their answers,
  and TCP's segments alone (see [features](./features)).
  A SYN that a listener's full queue drops is not counted, nor are its
  retries, nor the answer of the namespace a SYN comes to where that
  answer goes nowhere. A SYN that leaves through a veth end and is lost
  (to a neighbour whose link address is not the peer's, say) counts with
  each of its retries, as it goes out and comes in on the peer, as on
  Linux; one waiting for a neighbour that nobody answers does not, as
  Linux holds it in the neighbour's queue. A connection's own
  retransmissions, the SYN-ACK's sent again among them, are, as is its
  handshake once the listener has answered, whether or not the request
  is dropped later. Nor are the MLD reports, router solicitations and duplicate
  address detection that IPv6 sends of itself, nor the probes that ARP
  and neighbour discovery send of a neighbour whose entry ages, nor what
  goes to the host (a TCP connection to a port no
  guest socket holds, the DNS stub's answers) or through the loopback to
  a broadcast or group address, nor an MCTP send out through the
  loopback. No error, multicast or drop is counted but `tx_dropped` of a
  veth end without its carrier, and of that only what goes at once, not
  the requests that ARP and neighbour discovery send again on their
  timers; a TCP segment counts each time it is sent, retransmissions
  included.
- **`/proc/net`, in part**: it has `anycast6`, `arp`, `dev`, `dev_mcast`,
  `if_inet6`, `igmp`, `igmp6`, `ipv6_route`, `mcfilter`, `mcfilter6`,
  `netstat`, `protocols`, `route`, `snmp`, `snmp6`, `sockstat`, `sockstat6`
  and those of the sockets (see [features](./features)) alone; the rest are
  `ENOENT`. Of `sockstat`, TCP's `alloc` counts
  the namespace's TCP sockets, where Linux counts the machine's; TCP's
  `orphan` and `mem`, UDP's `mem`, and the `RAW` and `FRAG` lines,
  and those of `sockstat6`, are 0: no socket here is orphaned while it
  finishes or takes its protocol's memory, there are no raw
  sockets, and no fragments wait to be put together.
  `protocols` lists only the protocols of the sockets made here, in the
  order Linux registers them, and none of its others (raw, ping, packet,
  those of modules). Their `size` and `maxhdr` are those of Linux
  v7.0 for x86-64 as built for the CI runners (Ubuntu's 7.0.0-1020-azure
  and 7.0.0-1018-aws give the same), read there, whatever the host's
  kernel. Linux master's sizes differ, as `struct sock`, which each of
  these sockets holds, and `tcp_sock`, `udp_sock` and `unix_sock` have
  changed since 7.0; by how much depends on how it is built, and the
  differential tests do not compare sizes, which depend on the build.
  TCP's and UDP's `memory` is 0, as no socket here takes memory of its
  protocol's, and TCP is never under memory pressure; every `module` is `kernel`, as on
  those runners, where MCTP is built in. Of `snmp` and `snmp6`, only TCP's, UDP's and ICMP's counters
  and IP's `OutNoRoutes` count, and the rest are 0: IP's packets; ICMP's
  `OutErrors` and `InCsumErrors`, as no message here fails to go or is
  corrupted; TCP's `InCsumErrors`, as no segment is corrupted; and UDP's
  `SndbufErrors`, `InCsumErrors` and `MemErrors`, as a send here never runs
  out of buffer and no datagram is corrupted or runs out of memory.
  `OutNoRoutes` leaves out a listener's answer to a SYN that finds no route
  back (`inet_csk_route_req`) and an ICMPv6 error that finds none
  (`icmpv6_xrlim_allow`), as here an answer that goes nowhere looks up no
  route of its own. TCP's segments are those of the guest's own
  connections, on the loopback and between network namespaces: a
  connection to the outside counts in `ActiveOpens` and `CurrEstab` alone,
  as its segments are the host's, and neither its failure nor its reset
  counts. A SYN that leaves through a veth device and is lost counts in
  `RetransSegs` each time it is sent again, as on Linux. One waiting for a
  neighbour that nobody answers counts as it goes into that neighbour's
  queue, when an IPv6 one sent again takes another hop, and not while it
  waits there, as Linux sends nothing again then
  (`skb_still_in_host_queue`). One to an anycast address through the
  loopback does not count as it is sent again. That such a SYN came to another namespace
  does not count there. Of ICMPv6, neither what Linux sends again on its
  timers counts (solicitations, router solicitations, MLD reports), nor
  duplicate address detection, nor the probes of a neighbour whose entry
  ages, as none is sent here. A connection that nobody answers ARP or
  neighbour discovery for counts no host unreachable once its socket is
  closed. Where a SYN's timeout comes just as the neighbour gives up, Linux
  may send it again then or not, by which of its timers runs first; the
  differential cases keep clear of that moment.
  Of `netstat`, the counts the [features](./features) name are counted,
  and the others are 0: nothing here counts the other items of `TcpExt`,
  of `IpExt` (IP's octets and packets by kind) or of `MPTcpExt` (there are
  no MPTCP sockets).
  `TCPRetransFail` is 0 as on Linux, which counts a retransmission that
  fails only once its route is found (a queue's or a filter's drop), as
  none here does.
  There is no UDP-Lite, as in Linux master: a socket of `IPPROTO_UDPLITE`
  is `EPROTONOSUPPORT`, there is no `/proc/net/udplite` and `sockstat`,
  `sockstat6`, `snmp` and `snmp6` have no lines of it, where Linux v7.0 has
  them all; the differential tests, which run on 7.0, leave those lines out
  and unit tests check them. `SIOCADDMULTI` and `SIOCDELMULTI` are not supported, so
  `dev_mcast` has only the addresses the devices' groups map to, none of
  them global, and the `RTM_GETMULTICAST` dump of them (`AF_PACKET`) has the
  same limit. That dump is Linux master's; v7.0 gives `EOPNOTSUPP`.
  A session with no network has files of no device and no
  Internet socket. Of a socket, its address in the kernel is 0, its
  references are the same for each of a kind, the memory its unsent
  datagrams and messages take is 0, and so is a TCP connection's `quick` with
  `pingpong`. `netlink` leaves out
  the kernel's own sockets, whose port is 0.
- **`/proc/cpuinfo` of the virtual CPU**: `bogomips` is 0.00 and there is no
  `cpu MHz`, as `CPUID` reports no time stamp counter though `RDTSC` works;
  `initial apicid` is 0 on every CPU, as `CPUID`'s leaf 1 gives no CPU its
  own ID; and `bugs` lists what Linux assumes of an AMD CPU of family
  15, though the virtual CPU does not speculate.
- **The rest of `/proc`, in part**: only the process directories and a few
  system files are made (see [features](./features)). The other system files
  (`/proc/interrupts`, `/proc/kallsyms`, the files of `/proc/sys` but for
  the ones of `fs`, `kernel`, `net` and `user` it has and `vm/drop_caches`,
  `vm/max_map_count`, `vm/admin_reserve_kbytes`, `vm/mmap_min_addr`,
  `vm/overcommit_kbytes`, `vm/overcommit_memory`, `vm/overcommit_ratio`,
  `vm/unprivileged_userfaultfd` and `vm/user_reserve_kbytes`, ...) and the
  other names in the reader's own directory (`stack`, `attr`, ...) are
  `ENOENT`, as in another process's directory, whatever the filesystem holds
  there (with `--mount /:/`, the host's `/proc`), where Linux shows them,
  and root `stack` and the rest of another's. With a security module Linux
  has `attr`, whose `current` reads `unconfined` under AppArmor; there is
  none here, so a task's directory has one link (`st_nlink`) fewer. `wchan` is `0` for a waiting task too, where Linux names the
  kernel function it waits in for a reader that may read the task: there are
  no kernel functions here to name.
  `vm/max_map_count` does not bound `mbind`: a policy
  that `mbind` gives part of a VMA does not split it in the mappings here
  (`numa_maps` shows the part), so the VMA counts once and the call is
  never refused for room, where Linux splits the VMA and its `split_vma`
  refuses that past the limit (`ENOMEM`). `mremap`
  and `msync` are as Linux master's where 7.0 differs, which the
  differential tests do not compare: 7.0 asks for room for 6 VMAs, and only
  of a call that names a new address (else for 4, once it moves), charges a
  move that shrinks memory for what it drops, gives 0 for an `msync`
  whose length rounds up past the top (`ENOMEM`), and makes what
  `MREMAP_DONTUNMAP` moves next to the place it left one VMA with it if the
  two are alike, which master (since its 838bb60dc215) keeps apart.
  A write of 2 to `fs/suid_dumpable` logs nothing, where Linux logs that 2
  wants an absolute or pipe `kernel.core_pattern`; there is no
  `kernel.core_pattern` here, and its `core` is never one, so a process left
  dumpable as root writes no core. `vm/mmap_min_addr` is wholly what was
  written, where a Linux built with a security module's floor
  (`CONFIG_LSM_MMAP_MIN_ADDR`) never places a mapping below that floor.
  `vm/overcommit_memory` bounds what is charged as Linux's
  `__vm_enough_memory` does (see [features](./features)), with these
  differences. `execve` weighs the new image's charges once it has loaded
  it, after its strings, and those past the point of no return VMA by VMA
  in address order, where Linux weighs them as it maps each, in its own
  order: an exec at the very edge of the limit may be refused at another
  of them, which ends it by `SIGSEGV` all the same. What it weighs there,
  and what another call's new mapping weighs, is held only once the memory is
  mapped, not from the moment it is weighed as in Linux: two tasks that ask at
  the same instant may both be let through, past the limit. The pages of an
  `execve`'s strings are held as they are weighed. A mapping that grows
  down has its new pages weighed only when it is charged (`VM_ACCOUNT`),
  as master does since a fix marked for the stable kernels (b1ee87802111),
  where v7.0 weighs those of one that is not (`MAP_NORESERVE`) too, adds
  them to `Committed_AS` and never takes them off: that leak is the
  kernel's bug, which is not copied. A strict overcommit counts the
  pages a tmpfs or memfd file takes in (`shmem_acct_blocks`) but never
  refuses one, where Linux's write gives `ENOSPC` and its fault `SIGBUS`
  past what is left: what is left is counted over every address space
  here, which a fault cannot read while it holds its own. A page that is
  pinned (`FOLL_LONGTERM`) keeps the charge of the shared memory it is of
  until it is unpinned, where Linux gives the charge back as the memory's
  file goes. The differential tests compare only 0, the
  mode the machine starts in, as their native run cannot write the sysctl;
  1 and 2 are checked by unit tests only.
  `io` does not count what Linux's
  `kernel_write` counts for the process (a core dump's writes), counts each
  of an exec's reads of its files even after one that a `FAN_ACCESS_PERM`
  listener denies, where Linux makes none from that one on.
  The split of CPU time into user and system time is approximated. Linux
  takes it from the ticks that found a task in user or kernel mode, scaled
  to the precise runtime (`cputime_adjust`), or with
  `VIRT_CPU_ACCOUNTING_GEN` from the time between each kernel entry and
  exit. Here one system call in 16 of a thread, its first included, is
  timed from its entry to its return by the thread's CPU clock on the
  host, which leaves out what the host gave other threads and the time it
  slept (by the monotonic clock where the host cannot measure CPU time, as
  in WebAssembly), and each
  other call is taken to take what the timed calls that did not sleep
  took, the latest the most (it moves the estimate a quarter of the way).
  That time is system time, but no more than the CPU time the next look at
  the thread's clock adds. So the split is coarser than Linux's: an untimed call
  that takes much more or less than the timed ones is counted as taking
  what they took. Where the host cannot measure CPU time, a call the host
  preempts counts its wait as system time up to that CPU time, and a timed
  call that sleeps counts its sleep as system time, where an untimed one
  counts it as user time. The kernel's work outside a
  system call (a fault, a signal's delivery between calls) is user time.
  `getrusage`, `times`, a wait's rusage, a SIGCHLD's
  `si_utime` and `si_stime`, `/proc/<pid>/stat`, `/proc/stat` and a core's
  `NT_PRSTATUS` all give that split.
  `/proc/stat` counts each thread's user and system time to the CPU it was
  on at its system calls or that another thread's `sched_setaffinity` moved
  it to since, and none as idle; it
  counts no interrupts or softirqs, and as context switches only the times
  threads went to sleep, as nothing preempts a guest thread, so `status` shows
  those as `voluntary_ctxt_switches` and 0 as `nonvoluntary_ctxt_switches`,
  and `getrusage` and a wait's rusage as `ru_nvcsw` and 0 as `ru_nivcsw`.
  Being implemented: a call that sleeps more than once counts only some of
  its sleeps, those before a part of a transfer or between which io_uring's
  task work ran, where Linux counts each (a `wait4` woken for a child it does
  not take, an `epoll_wait` whose event another thread took).
  For the same reason `/proc/<pid>/schedstat` shows 0 as the time a task
  waited for a CPU, and as the times it came onto one those it went to
  sleep, and one more while it runs. The nice value an autogroup's
  `/proc/<pid>/autogroup` sets is kept and shown, but the host schedules the
  guest's threads, so it gives no process more or less of a CPU. Every
  process has its file, as on Linux with autogroups on (as Ubuntu boots);
  the `noautogroup` boot option and `kernel.sched_autogroup_enabled` 0,
  where Linux's is `ENOENT`, are not modelled. For the same reason
  `/proc/<pid>/sched` shows 0 as the fair class's figures it does not
  model: `se.exec_start`, `se.vruntime`, `se.avg.load_sum`,
  `se.avg.runnable_sum`, `se.avg.util_sum`, `se.avg.load_avg`,
  `se.avg.runnable_avg`, `se.avg.util_avg`, `se.avg.last_update_time` and
  `se.avg.util_est`; 0 as `nr_involuntary_switches` and the NUMA fault
  counts.
  `status` has no `VmPTE`, as there are no page tables whose bytes to
  count. Its `VmPin` counts a registered io_uring buffer's pages on the
  address space that registers it, where Linux counts them on the space
  that made the ring.
  Another process's thread is `D (disk sleep)` only in the waits Linux makes
  `TASK_KILLABLE` or `TASK_UNINTERRUPTIBLE` that paludarium has (see
  features) and `S (sleeping)` in every other, where Linux also shows its
  other uninterruptible locks and its I/O waits as `D`: a read or write of
  the host's files does not show the thread asleep at all, so it is `R`.
  A thread that what it waited for has woken still shows `S` until its call
  ends or goes on to its next part, where Linux shows `R` at once.
  The inode numbers of `/proc` (`st_ino` and `d_ino`) are not Linux's, though
  as there two files of one mount do not share one (here because a hash of
  what each is practically never gives the same), and a listing gives those
  `stat` does. A file of a process and one of `/proc/sys` keep their number,
  where Linux gives them another once nothing uses them and it has let go of
  their inodes, as a write to `/proc/sys/vm/drop_caches` makes it. As on
  Linux, once a lookup found the number of an open `fdinfo` closed, the
  `fdinfo` of that number used again is a new file with another inode number.
  A thread shows another process what it published at its last system call
  or signal check, so a mask changed only for the length of a call
  (`rt_sigsuspend`, `ppoll`) is seen
  only while the thread is stopped in it. A task with no memory left (a
  zombie, or a leader that ended before its other threads) keeps its files,
  as in Linux master, so `environ`, `auxv` and `pagemap` are `ESRCH` to its
  user; in Linux 7.0 all but its directory are root's, and those three
  `EACCES` to that user. Of whose they are where the two kernels differ, the
  differential tests compare one zombie's on the latest kernel alone (one
  that shared its memory), and nothing of such a leader; they leave out
  those three files, and the lines
  of a perf event's `fdinfo`, which 7.0 does not have.
  `meminfo` shows the fixed 4 GiB that `sysinfo` reports, all of it free
  (`MemFree`, `MemAvailable`) whatever is used. Of what is used it counts
  only the pages mapped (`AnonPages`, `Mapped`, and of those `Shmem` and
  `Cached`, so a page of tmpfs, a memfd or a file that nothing maps counts
  nowhere), the pages of locked mappings (`Mlocked`, in each space that
  locks a shared page), 16 KiB of kernel stack for each task that has not ended (not a zombie), and the
  memory charged against overcommit (`Committed_AS`: private writable
  memory, shared anonymous and System V shared memory while they live,
  the pages tmpfs and memfd files hold, and those of the strings of an
  `execve` under way); the page lists
  (`Active`, `Inactive` and the rest), slab, page tables and dirty or
  writeback pages are 0.
  Its `GPUActive` and `GPUReclaim` lines come from kernels after 7.0, as the
  CI runners' kernels print them, so a program that expects 7.0's lines
  exactly sees two more.
- **Roots of their own, in part**: once the task of a directory in its `/proc`
  directory is gone, a path from there may end at a directory of the task
  without a name (`.`, `..` or the root itself). `stat`, `statx`, `open`,
  `chdir` and `fchdir` find that directory when it is the process's or a
  thread's, `task`, `fd`, `fdinfo`, `map_files`, `net` or `ns`. Any other
  directory, any other call and `openat2` with `RESOLVE_*` flags look it up
  again by its path. That gives `ENOENT`, `ESRCH` for the process's directory
  as the root, or the directory of a new task given the same ID, where Linux
  finds the old directory. In another `proc` mount than `/proc`, `.`, `..` and
  the working directory of such a task are always looked up again so; that is
  being implemented. Such a `task` keeps the owner the task had when the
  directory the walk started from was taken, where Linux keeps the one its
  last lookup gave it. Below `net` there, names are `ENOENT` and `..` leads
  out, where Linux still finds them. Another root's `/proc` or `/dev` shows
  the generated files only through a proc file system mounted there or a bind
  mount of `/proc` or `/dev` (or a directory in them) made onto it before. In
  a path that climbs above the root as written, `..` in the generated files
  such a bind mount shows is taken from the names as written, where Linux
  takes a `..` after a link in `/proc` (such as `/proc/self/cwd`) from its
  target. By a path relative to a process's directory in `/proc`, `access` of
  `cwd/.` and `cwd/..` is `ENOENT`, and so is every call that does not change
  mounts for `cwd/NAME/..`; Linux finds them. `readlink` of a symbolic link to
  such a link followed by `/` gives the target of the link in `/proc`, where
  Linux gives `EINVAL`. `fchroot` of a removed directory's descriptor is
  `ENOENT`, where Linux makes it the root.
- **`access` in a process's directory, in part**: these answers differ from
  Linux's, and are being implemented. To write `/proc/<pid>` itself is
  `EPERM` on Linux, where here its mode decides. The process's own `fd` and
  `map_files` let it do anything on Linux, where here a mode or an owner may
  refuse it (`EACCES`), as it may a watch, a mark, a new time and an extended attribute by the
  path. `..` after another task's `fd`, `fdinfo` or
  `map_files`, and a name looked up from a descriptor of one, is `EACCES` on
  Linux for who may not look in it, where here the first is found and the
  second `ENOENT`.
  In another `proc` mount than `/proc`, `cwd/` and `root/` of `self`, and
  what is below a descriptor of a directory of `/proc` in `fd`, are
  `ENOENT`, where Linux finds them. A task that `hidepid=4` hides is always
  `ENOENT`, where Linux gives `EPERM` once someone who may see it has looked
  it up.
- **The mount of a program, in part**: a call by `/proc/<pid>/exe` reaches the
  program's own file, but asks a mount found by the program's path, where
  Linux asks the one it was run from. So once a mount covers that path, or the
  program's mount is detached, `statfs` may describe another file system, and
  `access` with `X_OK` and an exec may be refused for the `noexec` of a bind
  mount of the same file. The mount ID `statx` gives a program run through a
  bind mount is that of the first mount of its file system. `access` with
  `W_OK` never finds the mount read-only (`EROFS`), and `statx` gives neither
  the file's inode flags nor whether it is a mount's root. On a host other than Linux, an open by the link of a program in
  a host folder that no name shows any more is `ENXIO`. These are being
  implemented, but for the last, as such a host opens a file only by its name.
- **Names in `/dev`, in part**: root makes, removes, links and renames
  names of its own in `/dev` for the whole machine, as devtmpfs keeps them,
  but the kernel's own names there (`/dev/null` and the like) can be
  neither removed nor renamed, nor replaced by a rename (`EPERM`), where
  Linux's root may. A character or block device node is `EPERM` there as
  elsewhere. A new devtmpfs mount holds the same names, the kernel's and
  root's, as it is `/dev`'s superblock mounted again.
- **Changing the generated files, in part**: `/dev`, its devices and its
  links, `/dev/pts` and `/dev/pts/ptmx` keep a new mode, owner and modification time for the whole machine,
  as devtmpfs's inodes do, and a pseudo-terminal's slave keeps its own.
  Only the modification time is kept: their `stat`, like every file's
  here, shows access and change times of 0, where Linux keeps the access
  time given and sets the change time to the time of each change. `/proc`'s
  own files keep a new mode and owner, and the modification time too. On
  Linux a proc file system that had already looked at a file shows the mode
  and owner it had until the file's cached inode goes, where here every one
  shows the new ones at once, and the times last only as long as that inode.
  A file of a process's directory (`/proc/<pid>/stat`) changes through a
  descriptor of it, `fchown`, `futimens` or its link in `/proc/self/fd`,
  and each open file of it then shows that, as on Linux; by its path, `chown`
  and `utimensat` succeed and change nothing, and `stat` does not show the
  time an open file has, where Linux does both while the file's inode is
  cached. A process's directory, which takes no time, shows a modification
  time of 0, where Linux shows when its inode was made. The descriptor of a link opened itself (`O_PATH | O_NOFOLLOW`)
  of a process that has ended differs in two: that of `/proc/<pid>/fd/3` has
  `(deleted)` at the end of its name only once the name is looked up, where Linux's has
  it at once, and `readlinkat` of that of `/proc/<pid>/ns/net` is `ENOENT`,
  where Linux gives `EACCES`. A process that is not dumpable opens its own
  `/proc/self/ns`, where Linux refuses it (`EACCES`). All of these are being
  implemented.
  A directory of `/sys` that is open, once its mount was read-only and a file
  system of another kind covers it or it is detached, is not asked by its
  descriptor's link in an open to write: that is `ENXIO`, where Linux gives
  `EISDIR`; this is being implemented.
- **Access and change times**: `stat` and `statx` give 0 for both, whatever
  the file and its file system, a mounted host directory's too: neither
  `utimensat`, a read nor a change of the file's bytes, mode or owner shows
  in them. On Linux the access time is the one given or that of a read, as
  the mount's `relatime` and the like allow, and the change time that of the
  last change. Only the modification time is kept.
- **A pipe's times**: a pipe's and a FIFO's access and change times are 0,
  as every file's here, where Linux's pipe takes the time it is made for
  all three, a FIFO's read stamps its access time, and a FIFO's write and
  a change of mode or owner its change time. Their modification times
  are Linux's.
- **What the kernel's own files keep**: a new owner and new times of a
  task's files in `/proc` are not all shown. This is being implemented. A
  terminal's modification time is 0 until it is set, and then stays as it was
  set, where Linux moves it on as the terminal is written to. An open FIFO
  whose name is gone, or names another file, takes no `trusted.*` or
  `security.*` attribute (`EOPNOTSUPP`), which Linux keeps with its inode.
- **Device nodes and FIFOs on the host**: `mknod` of a character or block
  device is `EPERM`, although the guest runs as root, since paludarium has
  no device for it to stand for. A FIFO in a mounted host directory can be
  made on Linux hosts only, and connects only the guest's own openers, not
  host programs that open the same node.
- **`open`'s flags, where Linux 7.0 differs**: the CI runners' Linux 7.0
  does not know `O_EMPTYPATH` (an empty path stays `ENOENT`, and `openat2`
  gives `EINVAL`) or `OPENAT2_REGULAR` (`EINVAL`), which Linux master has
  (31cf44efa6df, 8b82cacad92e), nor do its `io_uring` opens take an empty
  path (080434cbb0). Unit tests cover them. The differential tests compare
  `O_EMPTYPATH`, for `openat`, `openat2` and `io_uring`'s opens, on the
  latest kernel only; `OPENAT2_REGULAR` only unit tests cover.
- **A namespace link of a process that may not be looked at**: an open with
  `O_PATH | O_NOFOLLOW` of `/proc/<pid>/ns/net` is `EACCES`, where Linux 7.4
  opens the link itself, and one with `O_NOFOLLOW` alone is `EACCES` too,
  where Linux gives `ELOOP` (in progress).
- **A new name written with a slash after it, on a way through a magic
  link**: a call that makes a name in `/dev`, `/dev/mqueue` or `/proc` asks
  the way to it first (`EACCES` where a directory on it may not be searched).
  For a path that goes through a magic link (such as `/proc/self/cwd`) and
  ends in a slash, the way is asked only where the call's own walk asks it,
  so a name the kernel generates may still answer before a directory on the
  way refuses. Linux 7.4 was measured for this form only with a new name in
  `/dev`.
- **`RESOLVE_CACHED` finds every name but a magic link**: Linux gives
  `EAGAIN` wherever its walk would wait, also for a name that is not in its
  cache. Here it is `EAGAIN` only at a magic link that would be followed, so
  these are found, or refused as without the flag, where Linux 7.4 gives
  `EAGAIN`: a name of `/proc` that is asked for again at each lookup (one in
  `fd`, `fdinfo` or `map_files`, one below a task's `net`, one that is not
  there, and every name that
  is not a task's, as `/proc/version` and `/proc/sys`), a directory that may
  not be searched (`EACCES` here), with `RESOLVE_NO_XDEV` another mount that
  a name or `..` leads to (`EXDEV` here), and a symbolic link whose time of
  access is to be written.
- **`O_CREAT | O_DIRECTORY` by a link of `/proc` that leads to no directory**
  (`/proc/self/fd/3/name`): `open` tells the link's error, where Linux gives
  `EINVAL` (in progress).
- **Names past `/proc` that some calls do not find**: these are `ENOENT` for a
  name that is there, where Linux finds it (in progress):
  - `execve` and `execveat` by a path that goes up out of `/proc`
    (`/proc/../tmp/name`), or by a relative one with a `..` after a link there
    (`proc/self/cwd/../name`);
  - most calls by a path with a dot before a link of `/proc`
    (`/proc/./self/fd/3/name`);
  - `chdir` and `open` past a link of a `/proc` mounted at another place
    (`/tmp/proc/self/fd/3/name`), where `rename` may be `EXDEV` too, and most
    calls past one of the `/proc` in a process's own root;
  - calls by a symbolic link whose text has a `..` after such a link there
    (`/tmp/proc/self/cwd/../name`), and those of mounts and of BPF's pinned
    objects by such a path itself.
- **Opens by a symbolic link into a `/proc` mounted at another place**: a slash
  after the link's text asks for no directory (a link to `/tmp/proc/version/` opens
  the file), and with `O_CREAT` the open may tell what is wrong past the link
  where Linux gives `EEXIST` or `EISDIR` (in progress).
- **How many links a path through `/proc` may have**: Linux follows 40 in all,
  symbolic links and those of `/proc` (`self`, `cwd`, `fd/3`, `exe`) alike, and
  gives `ELOOP` at the next. Here some of those of `/proc` are not counted, and by
  a `/proc` mounted at another place some twice, so that a path with nearly 40 may
  be followed where Linux refuses it, or refused where Linux follows it. The
  permissions on the way are asked for in either case (in progress).
- **`nosymfollow` on a second `/proc`**: a path that goes by a link of one `/proc`
  into another that is mounted elsewhere may follow a link there, though that one
  is `nosymfollow` and Linux gives `ELOOP` (in progress).
- **`.` and `..` after a file of a `/proc` mounted at another place**: `stat`,
  `access`, `open` and `chdir` may take one (`/tmp/proc/self/comm/..`), where
  Linux gives `ENOTDIR`. After a name that is not there
  (`/tmp/proc/self/none/..`), an `open` with `O_CREAT` is `EISDIR`, or `EEXIST`
  with `O_EXCL`, and `rename` of a name past it `EXDEV`, where Linux gives
  `ENOENT` (in progress).
- **`link` and `rename` past a descriptor of another mount namespace**: by
  `/proc/self/fd/3/name`, where the descriptor was opened before `unshare` with
  `CLONE_NEWNS`, they work, where Linux gives `EXDEV` (in progress).
- **`O_TMPFILE` in a host directory**: on a Windows host an `open` with
  `O_TMPFILE` in a directory mounted from the host is `EOPNOTSUPP`, as no
  unnamed file is made there; Linux makes one on most disk file systems. A
  Linux host names the file through its own `/proc/self/fd`, so the host
  must have `/proc` mounted (`ENOENT` otherwise). A macOS host, which has
  no file without a name, gives the file a hidden name
  `.paludarium-tmpfile-<number>` in that directory until its last close,
  and names it with host links to that name. The guest sees neither the
  name nor its link, but other programs on the host see the name, and the
  host's count of links of the directory and its modification time change
  with it; the name stays if the emulator ends without closing the file;
  `rmdir` of the directory is `ENOTEMPTY` while the file is open; and the
  guest can make no name that starts with `.paludarium-tmpfile-` in a host
  directory (`ENOENT`).
- **`O_DIRECT`'s alignment**: a read or write of a file opened with
  `O_DIRECT` goes through as any other. On a disk file system such as
  ext4, Linux refuses a buffer, offset or length that is not aligned to its
  block size (`EINVAL`); the emulator does not.
- **A removed or renamed link's descriptor on Windows**: in a host
  directory mounted on a Windows host, `fstat` of an `O_PATH | O_NOFOLLOW`
  descriptor of a symbolic link reads the link by its path, as Windows
  gives no handle of the link itself, so once that path no longer names it
  (the link was removed or renamed), it shows the status the link had when
  it was opened, where Linux reads the link's inode and shows it as it is
  now (with no link left, after a removal).
- **Network**: without an allow list (`--allow-net`,
  `Config::with_network`, or the JavaScript `network` option, which a
  browser needs a [relay](./relay) for) `socket()` returns `EAFNOSUPPORT` for every family.
  With one, only TCP clients, TCP and UDP servers for the guest's own
  sockets and name resolution work ([Network](./features#network)):
  - A guest serves only its own sockets, on its loopback
    ([Loopback servers](./features#loopback-servers)): neither the host nor
    another machine can connect to it, and `bind` takes only the addresses
    of the guest's network namespace and the unspecified one
    (`EADDRNOTAVAIL` for any other, where Linux takes each of the machine's
    own), or any address with `IP_FREEBIND`, `IP_TRANSPARENT` or
    `ip_nonlocal_bind`.
  - From an address its namespace does not have
    ([`IP_FREEBIND`](./features#network)), a connection that waits is not
    sent again when the address comes: it still ends in `ETIMEDOUT`. A
    datagram to an IPv4 address that waits for more (`MSG_MORE`,
    `UDP_CORK`) is checked as it is pushed: if the socket is transparent
    no longer by then, the push is `ENETUNREACH` and the datagram is lost.
    A disconnect keeps the address. A TCP socket bound with port 0 and
    disconnected twice in a row loses its address with the disconnect
    after its next connection, whatever it was bound to: a transparent
    one's connection after that goes from the loopback's address and is
    answered. Such a socket sends nothing
    out through a veth end (`ENETUNREACH`), whatever its options are by
    then, where Linux is expected to send for a transparent or an IPv6
    one; that is not compared. Nor are, for such a socket: a transparent
    one that sends to a multicast group (`ENETUNREACH` here); one that
    sends into a route that rejects; the order of `ENETUNREACH` and a
    control message's error; and `OutNoRoutes`, which that `ENETUNREACH`
    does not count. An IPv6 address that no device has and a local route
    covers (`ip -6 route add local`) is not here: a connection from a
    socket bound to it with `IPV6_FREEBIND` times out, where Linux 7.4
    answers it. A link-local address or `::1` that only another device
    than the one the socket names has is missing to `bind` alone, which
    takes it with `IP_FREEBIND`, `IP_TRANSPARENT` or `ip_nonlocal_bind`,
    or IPv6's own of them: the socket then goes on as one
    bound to an address that is here, while any device has it, and counts
    as bound to one that is not once none does. Neither is compared with
    Linux.
  - A socket bound to an address that was there and is then taken away
    from the namespace goes on as if it were there: it sends and connects from it
    on the loopback. Linux 7.4 answers `ENETUNREACH` to an IPv4 socket's
    `sendto`, a UDP one's `connect` and a TCP one's, each with no option
    set. A transparent socket and an IPv6 one are not compared.
  - A UDP socket reaches the DNS stub and the guest's own sockets on the
    loopback; a datagram to any other address is `ENETUNREACH`. One
    connected elsewhere to a peer the policy does not allow, or in
    WebAssembly, which cannot see the host's routes, keeps its port on every
    address, where Linux takes it on the
    route's source address: `getsockname` gives the unspecified address,
    and a `bind` of that port on a loopback address is `EADDRINUSE`, where
    Linux allows it.
    Broadcast datagrams reach no one but through a veth end or `lo` (below). A
    datagram is always
    stamped as it comes, as Linux stamps it while some socket on the
    machine takes timestamps; with none, Linux stamps it only when
    `SO_TIMESTAMP` or its kin read it, at that time. A DNS stub's answer
    is stamped when it is read. Raw sockets are `EPERM`,
    ICMP sockets `EACCES`, and other kinds (SCTP's `SOCK_SEQPACKET`, which
    Linux loads a module for) `ESOCKTNOSUPPORT`.
  - Under a directory mounted from the host, an AF_UNIX socket binds to a
    path only on a Linux host, which makes the socket file there; on macOS,
    which lets only root make one, and on Windows, `bind` to a path there
    is `EPERM`. Guest sockets reach one another through such a file, but a
    host program's socket file finds no socket (`ECONNREFUSED`), and a
    host program cannot reach a guest's. A host without `/proc` (a chroot,
    a minimal container) also takes its own umask's bits from the file's
    mode. A socket file's write permission is not checked, as for root.
  - The DNS stub answers only `A` and `AAAA`, and ignores EDNS, so a
    datagram answer holds at most 512 bytes; a name the host cannot resolve
    is `SERVFAIL`. A TCP connection to port 53 always reaches the stub, never
    a real DNS server. A datagram answer takes nothing of the socket's
    `SO_RCVBUF`, where Linux counts what it takes as any datagram's: it is
    never dropped for a full buffer, leaves its room to the datagrams and
    errors that come while it waits, is not in `sock_diag`'s or
    `/proc/net/udp`'s queue, and gives nothing back when it is read.
  - Before a connection through the host is open, `getsockname` gives the
    address the socket is bound to, or the unspecified one with port 0,
    where Linux gives the port it took; a port the socket bound does not
    reach the host, whose connection leaves from a port of its own. `SIOCOUTQ` counts what the
    host has not yet taken to send, not what the peer has not acknowledged.
    Through the host, `SO_SNDBUF` and `SO_RCVBUF` are kept for `getsockopt`
    but do not size the buffers, which hold 256 KiB each way; the other options but
    `TCP_NODELAY` do not reach the host's socket.
  - TCP bytes are always stamped as they come, as Linux stamps a segment
    while some socket on the machine takes timestamps; with none, Linux
    gives a segment that came then no timestamp. All the bytes waiting
    unread take the time the last came, where Linux joins a segment to
    the one before it only while that holds fewer than its limit of
    fragments (`MAX_SKB_FRAGS`), so a read of an earlier one can get an
    earlier time.
  - Through the host, `MSG_OOB` sends its byte as an ordinary one and finds
    no urgent data (`EINVAL`), so no `SIGURG` comes either.
  - On the loopback, an urgent byte sends `SIGURG` once, when it reaches
    the peer. Linux sends one more for each segment that arrives while the
    byte is more than 64 KiB further on, as when it waits behind a full
    buffer: the sender's `__tcp_transmit_skb` then gives each segment a
    stand-in urgent pointer 65535 bytes past its start, which the
    receiver's `tcp_check_urg` takes for a new one. How many segments that
    is hangs on Linux's own segmenting and window updates: with the default
    buffers, a few tens.
  - On the loopback, the `SO_SNDBUF` and `SO_RCVBUF` a guest sets bound a
    connection's buffers only roughly ([Loopback servers](./features#loopback-servers)):
    Linux also counts each segment's overhead, so a sender that nobody
    reads fits a different number of bytes before it waits, and a
    receiver drops what comes past its free room at other points. Data
    past the window a receiver last offered that ends within the furthest
    one it has offered is counted as dropped there (`TCPZeroWindowDrop`),
    as in Linux master (`rcv_mwnd_seq`), where 7.0 drops it uncounted if
    something waits to be read; a unit test checks it, as the CI's kernel
    differs from master. One the guest does
    not set holds 256 KiB, where Linux grows it as it tunes the connection
    (to megabytes).
  - `tcp_info` (`TCP_INFO`, `INET_DIAG_INFO`) has what the loopback
    carries as Linux counts it: the state, options, window scales,
    listener's queue, bytes sent, acknowledged, received and not yet sent,
    and the slow start threshold, congestion window, path MTU, advertised
    MSS and reordering Linux starts with. What Linux's TCP measures or
    tunes takes the values of a loopback connection in the simplest case:
    the round trip (30 µs) and the timeout, rates and pacing it gives, and
    the windows, which never grow, so the send MSS stays 32 KiB (or half
    the largest window the peer has offered, if that is less) and no
    acknowledgement goes for a grown window; the window scale its handshake
    offered stays. The segments, and so what waits in the sender and how
    long, are Linux's ([Network](./features#network)) while the
    reader keeps up with writes of at most 536 bytes; larger ones and a
    full window take more or fewer than Linux. What has reached the peer
    and waits for its acknowledgement takes no room of `SO_SNDBUF`, though
    `SIOCOUTQ` counts it. A connection across a veth pair has segments of
    its device's MTU, but the loopback's path MTU, advertised MSS and
    windows; across one whose ends' MTUs differ, with the smaller under 296,
    both ends send segments of the smaller one's size, where Linux's other
    end sends 244 bytes. A segment is lost only when a socket filter drops or cuts it
    ([System calls](./features#system-calls)); its recovery is Linux's with its
    default congestion control, cubic, but past the slow start threshold the
    window grows by a segment a window, where cubic's grows with the time
    since the loss, and an acknowledgement of a gap goes at once,
    where Linux puts the fourth and later ones off a little. What a
    connection ends with is kept for the next between the same addresses
    (`tcp_metrics`), but the round trip kept is the model's own, and there
    is no bound on the entries, no route metric that locks one, no netlink
    `TCP_METRICS` family, no `tcp_no_metrics_save` or
    `tcp_no_ssthresh_metrics_save`, no check that a peer is known when the
    SYN queue is nearly full (`tcp_peer_is_proven`), and no Fast Open
    cookies. A connection the host carries has Linux's default as its
    peer's window scale, and its segments estimated, in 32 KiB segments
    with one acknowledgement for each.
- **File mappings**: a file mapping shows the file's page cache as on Linux
  (a `MAP_PRIVATE` one in the pages it has not written), but the stores of a
  `MAP_SHARED` mapping reach the file on the host only when the guest reads
  the file, `stat`s it or calls `msync` or `fsync`, or the file's last
  mapping goes away (Linux writes them back in its own time), and a change
  another host program makes to the file does not reach the mappings. On a
  Windows host, the stores of a shared mapping made through a descriptor
  open with `O_APPEND` do not reach the file. The end of a mapped file, past
  which a page raises `SIGBUS`, is the size the guest's own file operations
  give it, so a host program changing the size does not move it.
- **Pages `write` filled**: a page of a host file that `write` (or another
  system call) filled is clean at once, as the data goes straight to the
  file on the host, so a mapping of it counts it among the clean pages in
  `smaps`. On Linux it stays dirty in the page cache until writeback, and
  `smaps` counts it among the dirty ones until then.
- **A long write of a host file against other programs**: a write to a
  regular file goes a MiB at a time, under a lock that keeps it whole against
  the guest's other writes, truncations, `fallocate`s and copies of the file,
  as Linux's inode lock keeps it. A write longer than a MiB is several writes
  on the host, so another program on the host can write between them, where
  Linux keeps it whole against every writer.
- **Mappings that grow down**: `RLIMIT_AS` does not stop the growth of
  such a mapping ([features](./features#system-calls)), as it does not stop
  `mmap`.
- **Copy-outs that run into an unmapped page, in part**: `process_vm_readv`,
  inotify's reads, `getrandom`, `readlink`, `getdents`, `getdents64`,
  `bpf`'s test runs, verifier log, map lookups, next keys, lookups and
  deletes and batches, AF_UNIX sockets' `getsockopt`, the data of their
  `read` and `readv`, the data, addresses and control messages of their
  `recv`, `recvfrom` and `recvmsg`, inet sockets' `getsockopt`, received
  data and addresses, `get_mempolicy`'s node mask (its zeros past the
  machine's nodes first), the statuses of `move_pages` without nodes (16 at
  a time), and the lock of `fcntl`'s `F_GETLK` and `F_OFD_GETLK` write the
  part before the page that faults, as Linux's `copy_to_user` does. The lock
  is read in whole first, so only a page that cannot be written but can be
  read shows its part. So do `ptrace`'s `GETREGS`, `GETFPREGS`, `GETREGSET`
  (whose length is not written back then), `GETSIGINFO`, `PEEKSIGINFO`
  (which gives the number copied before the one that faults), `GETSIGMASK`,
  `GET_SYSCALL_INFO` and `GET_RSEQ_CONFIGURATION`; its `PEEK*`, `PEEKUSER`,
  `GETEVENTMSG` and `ARCH_PRCTL`'s `GET_FS` and `GET_GS` store one value
  (`put_user`), whole or not at all. The same goes for `keyctl`'s `READ`,
  `DESCRIBE` and `CAPABILITIES` (whose zeros after the capabilities come
  second), the messages of `msgrcv` and `mq_timedreceive`, the structures of
  `msgctl`, `semctl` (with `GETALL`'s values), `shmctl` and `mq_getsetattr`,
  aio's events, io_uring's setup parameters, probe, buffer ring status and
  registered ring descriptors, seccomp's notification sizes and received
  notifications, `UFFDIO_API`'s reply, `listmount`'s IDs, `statmount`'s
  strings and then its struct (a fault in the strings leaving the struct
  unwritten), the ID `PERF_EVENT_IOC_ID` gives, and a perf event's `read`
  and `readv`, which are then `EFAULT`, after `ENOSPC` for a buffer smaller
  than the read format, before the buffer is looked at. A `read` or `readv`
  of a signal file, an eventfd or a timerfd takes what it reads before it
  copies it out, as Linux's does, `readv` into its buffers in turn as into
  one, so what meets that page is lost: a signal file gives the whole
  records before the one that faults, a timerfd the bytes of its count it
  copied, each `EFAULT` for none, and an eventfd is `EFAULT`. The values
  Linux stores in one go (`put_user`), such as `msgrcv`'s type,
  `mq_timedreceive`'s priority, `io_setup`'s context, `lsm_list_modules`'
  IDs and `UFFDIO_REGISTER`'s ioctls, are written whole or not at all there
  and here alike. So do `read`, `readv`, `pread64` and `preadv` of a pipe or
  a regular file, `/proc`'s included, giving the bytes copied and moving the
  file position by them alone; a seq file keeps the rest for the next read.
  `/proc`'s `mem` and `pagemap` and `/proc/sys`'s files give `EFAULT` before
  reading and keep their position. The structs of `clock_gettime`,
  `clock_getres`, `nanosleep`'s remaining time, `getitimer` and `setitimer`,
  `timer_gettime` and `timer_settime`, `timerfd_gettime` and
  `timerfd_settime`, `rt_sigaction`, `sigaltstack`, the timeouts that
  `select` and `recvmmsg` write back, the host terminal's `TCGETS` and
  `TIOCGWINSZ`, a pseudo-terminal's termios, termio and winsize (`TCGETS`,
  `TCGETS2`, `TCGETA`, `TIOCGLCKTRMIOS`, `TIOCGWINSZ`), `F_GETOWN_EX`'s
  `f_owner_ex`, `F_GET_RW_HINT`'s hint, `prlimit`'s and `getrlimit`'s old
  limits, the rusage of `wait4` and `waitid`, `capget`'s sets,
  `gettimeofday`'s timezone, `getrusage`, `times`, `sysinfo`, `uname`,
  `sched_getparam`, `sched_getattr` (whose larger buffer's tail is cleared
  first, as `copy_struct_to_user` does), `sched_rr_get_interval`,
  `sched_getaffinity`, the old mask of `rt_sigprocmask`, `rt_sigpending`,
  `rt_sigtimedwait`'s siginfo, `adjtimex` and `clock_adjtime`,
  `timer_create`'s ID, `mincore`'s vector, `modify_ldt`'s read, the structs
  of `stat` and its kin, `statx`, `statfs`, `fstatfs`, `ustat`, `cachestat`,
  `name_to_handle_at`'s handle, `FS_IOC_FSGETXATTR` and `file_getattr` (a
  larger struct's rest cleared first, `EFAULT` before the struct when that
  faults), and the values and lists of the `getxattr` and `listxattr` calls
  are copied up to that page too. `gettimeofday`'s timeval, `time`,
  `getcpu`, `arch_prctl`'s `ARCH_GET_FS` and `ARCH_GET_GS`, `wait4`'s
  status, `waitid`'s siginfo fields (leaving the bytes between them),
  `get_robust_list`, `getresuid`, `getresgid`, `getgroups` and
  `name_to_handle_at`'s mount ID (which, when it faults, leaves the handle
  unwritten) write each field whole or not at all, as `put_user` does. Other
  kinds of file, and most other calls, write their output whole or not at
  all, so one that faults leaves the part before the fault unwritten, where
  Linux has written it.
- **A socket read that faults**: TCP data waiting to be read counts as one segment, as loopback's
  small segments coalesce (`tcp_try_coalesce`), so a read that faults takes
  none of it, where Linux takes the segments it did not join before the
  one the fault is in.
- **File calls where Linux 7.0 differs from master**: these are as master's,
  which the differential tests do not compare. An iovec count past 32 bits is
  `EINVAL`, where 7.0 drops its upper half; `FIONREAD` of a regular file gives
  the nearest `int`, where 7.0 gives the low 32 bits; `copy_file_range` with
  nothing to copy does not ask `RLIMIT_FSIZE`, where 7.0 may give `EFBIG` and
  `SIGXFSZ`; a negative offset of `fadvise64` or `readahead` is `EINVAL`, where 7.0 takes
  it; `F_SET_RW_HINT` on an immutable file is `EPERM`, even from its owner,
  where 7.0 sets the hint; and a write past the end of a memfd with
  `F_SEAL_GROW` is refused whole (`EPERM`) unless it starts below an earlier
  2 MiB boundary, where 7.0 writes up to the last page boundary within the
  file.
- **Write hints kept by inode number**: `F_SET_RW_HINT`'s hint is kept by
  the file's device and inode number, where Linux keeps it on the inode. It
  goes when paludarium makes a file under that number, when the file's last
  name is removed or replaced by a rename, at the last close of a file that
  was held then or has no name, and when the device's superblock goes. A
  file that a host program outside paludarium makes under a removed file's
  number starts with that file's hint, where on Linux it starts with none.
  A host file keeps its hint while no description holds it, where Linux
  loses it if it evicts the inode.
- **Buffers checked whole before a copy**: some calls check that the
  whole buffer can be read or written before they copy, and give `EFAULT`
  if any page of it cannot, where Linux copies only what it needs, up to
  the page that faults. A `write`, `pwrite64` or `writev` to a regular
  file, a pipe or an AF_UNIX stream takes the bytes before such a page, as
  on Linux, but one to another file (a terminal, among others) gives
  `EFAULT`, where Linux's write to many of them takes the bytes before the
  page and returns their count. A TCP send takes the whole pieces before
  the one with such a page, as Linux copies a piece at a time into the
  thread's 32 KiB page fragment, which goes on in a page while bytes copied
  into it are not yet acknowledged or read. A received buffer holds its
  page here until its last byte is read; Linux frees one once it is read
  whole, and joins received buffers in ways not followed here, so a page
  can start again sooner or later there. A UDP datagram too long for one
  buffer's head copies its bytes into the same page and holds it until it
  is read, as on Linux; one read is taken as freeing it at once, where
  Linux may free it a little after the read returns. A transmit stamp
  that carries a datagram's payload, or a TCP send's bytes, holds their
  page until the error queue is read, as on Linux. The 4 KiB page Linux
  falls back to when it has no 32 KiB one is not followed. A connection the
  host carries is cut into pieces of 32768 bytes. A datagram longer than its
  socket ever sends (UDP, netlink, an AF_UNIX datagram or packet socket) is
  `EMSGSIZE` before a byte of it is read, as on Linux: only the checks Linux
  makes first come before it, such as an IPv6 route, netlink's permission
  for an address, or a packet socket's connection. A regular file's write that gives `EFAULT` with nothing written
  leaves its times and set-user-ID and set-group-ID bits as they were,
  where Linux has already updated the times and cleared the bits. A
  `read` of a stream of the host's (standard input, or a FIFO or a device
  of a mounted directory), which takes nothing back, asks only for the
  bytes before that page, and with none there gives `EFAULT` without
  reading, where Linux's read of a stream at its end is 0. aio's
  `IOCB_CMD_PREAD` and `IOCB_CMD_PREADV` of a regular file give `EFAULT`,
  where Linux reads up to the page. Each of these `EFAULT`s counts one
  `page-faults`, as a copy that faults does, where Linux counts none when
  it does not fault (a read whose data does not reach the page).
- **A corked UDP datagram**: while one waits, `SIOCOUTQ` gives 0, where
  Linux gives the memory its buffers take. Its route is looked up again as
  it goes, where Linux keeps the one its first send found. An IPv4
  socket's send that would add to it checks its address first, where
  Linux adds to it whatever the address is. On a device whose MTU is
  16 KiB or more, a corked datagram longer than the MTU puts the bytes a
  new packet takes from the last one in that packet's head, which may
  leave the thread's page fragment elsewhere than Linux does.
- **Two answers of AF_UNIX sockets that Linux 7.0 gives otherwise**: they
  follow Linux master, so the differential tests leave them out and unit
  tests check them. `SO_PEERPIDFD` with a length under 4 is `EINVAL`
  (fa827805a629), where 7.0 makes the pidfd and gives part of its number;
  `SIOCATMARK` on a datagram or packet socket is `EOPNOTSUPP`
  (d119775f2bad), where 7.0.0 answers 0.
- **`SO_PEERPIDFD` and the thread pidfd options of other sockets**: inet,
  netlink and MCTP sockets record no peer process, so their `SO_PEERPIDFD`
  is `ENODATA`, but `EINVAL` with a length under 4 (fa827805a629), where
  Linux 7.0 gives `ENODATA`. They refuse `SO_PASSPIDFD_THREAD` and
  `SO_PEERPIDFD_THREAD` with `EOPNOTSUPP` (be3a5e06b9a1, e10899b2a0),
  where 7.0, which has neither, gives `ENOPROTOOPT`. These follow Linux
  master, so unit tests check them; the differential tests compare only
  `SO_PEERPIDFD` with a length of 4 or more.
- **`SO_INQ` of AF_UNIX datagram, packet and accepted sockets**:
  Linux master (de1c489b57c1) looks at the length before the kind of
  socket, so one other than 4 bytes is `EINVAL`; Linux 7.0, the CI
  runners' kernel, refuses the option there with `ENOPROTOOPT` first. A
  socket a listener accepts takes the listener's `SO_INQ`, as Linux master
  does (0359338fd8cf); 7.0 leaves it off. The differential tests compare
  both only on the latest kernel's job (`unix-inq-master`), not on 7.0,
  and unit tests check them.
- **`SO_RIGHTS_NOTRUNC` of AF_UNIX sockets**: it follows Linux master
  (fd8756fa1487, de1c489b57c1); Linux 7.0, the CI runners' kernel, refuses
  it with `ENOPROTOOPT`. The differential tests compare it only on the
  latest kernel's job (`unix-rights-notrunc`), not on 7.0, and unit tests
  check it.
- **The most `SO_SNDBUF` and `SO_RCVBUF` take**: until the guest writes
  `/proc/sys/net/core/wmem_max` and `rmem_max`, it is their default on Linux
  master (4194304, a6d4f25888b8), whatever the host sets. CI sets its runners
  to the same.
- **A TCP window scale and `rmem_max`**: the scale is at most 10, for
  `tcp_rmem[2]`'s 32 MiB, whatever the guest wrote to
  `/proc/sys/net/core/rmem_max` or set with `SO_RCVBUFFORCE`; Linux's covers
  a larger buffer too, up to 14. In progress.
- **The ID of an IPv4 packet that may not be fragmented**: it is 0, as in
  Linux master, for a connection's segments and SYN and for a connected
  socket's datagrams. The CI runners' older kernel gives these other IDs, so
  the unit tests and the comparison with the latest kernel alone check
  them.
- **The thread pidfds of AF_UNIX sockets**: `SO_PASSPIDFD_THREAD`,
  `SCM_PIDFD_THREAD` and `SO_PEERPIDFD_THREAD` follow Linux master
  (be3a5e06b9a1, e10899b2a0); Linux 7.0, the CI runners' kernel, has none
  of them and refuses the options with `ENOPROTOOPT`, nor does it keep apart
  stream data that different threads wrote. The differential tests compare
  them only on the latest kernel's job (`unix-thread-pidfds`), not on 7.0,
  and unit tests check them.
- **Page-fault counts**: `ru_minflt` counts each fault as it is taken, as
  Linux does, from a thread's first fault, before its first system call.
  The faults that bring a loaded program's pages in as it first touches
  them, a read fault for up to 16 of them at once (`fault_around_bytes`),
  as on Linux, are no `perf` event. Every page of a file is taken to be in
  the page cache, so the only major faults (`ru_majflt`, `major-faults`)
  are those of the kernel's accesses that a `userfaultfd` had try again.
  `/proc/<pid>/stat`'s `minflt`, `cminflt`, `majflt` and `cmajflt` read
  the same counts, with the same limits.
- **perf events, in part**: only the software events count; cgroup
  switches, tracepoints, breakpoints, kprobes and uprobes are `ENOENT`, as
  are hardware events even on a host with a PMU: cycles and cache misses
  mean nothing here, and the x86-64 test machines, which are virtual, have
  no PMU to compare a count of instructions with. A thread's context
  switches and CPU migrations are those it last accounted, at its latest
  system call; its CPU time is looked at as the event is read, and its page
  faults count as they are taken. An event of
  a CPU counts those of every thread there, with the same limits. A copy
  that fails with `EFAULT` counts one `page-faults`, as on Linux, whether
  the system call makes it or checks its buffer before it would, and so do
  the reads of inotify, fanotify, signal files, eventfds and timerfds and
  `epoll_wait` when they fail there. Each counts one
  where Linux's `copy_to_user` or `copy_from_user` can count two: on a CPU
  without fast short `rep movsb` (FSRM), it tries the bytes from the fault
  again one at a time. A regular file's write that stops at a fault counts
  one too, and two when it starts past the end and stops within its first
  page, as Linux master faults that page in before it copies
  (76e1b20670b5, a fix for stable kernels): with page-size folios, where a
  file system with larger ones faults a larger first piece in. Linux 7.0,
  without that fix, counts one there, as it faults the source in only
  after a copy that took nothing. A
  context switch is a sleep of the thread, not a preemption (but for a
  thread with `rseq` that gives its virtual CPU to another); and a thread
  without `rseq` moves to another CPU only when a new CPU mask changes the
  lowest CPU it allows.
  A fault of a thread's own code is sampled, and signalled, at its
  instruction, as on Linux. A sampling event's other samples are taken as
  its thread enters or leaves a system call, or reaches the emulator's
  checkpoint, of what it did since then, where Linux takes each at its
  occurrence: they show the thread's instruction, registers, stack and
  frames as of then (a fault's own address is its own, but 0 for one
  before the thread's last 4096), and one of the kernel (a fault in a
  system call, a switch or a migration) has the instruction 0 and no
  kernel frames. While a `cpu-clock` or `task-clock` samples a thread, the
  thread's runs end about halfway to when the clock is to fire next, at the
  rate its last run went at, and run at least 5,000 instructions, so that
  its samples come at most about one at each checkpoint, with their own
  registers, though a run goes up to twice as slowly as the last. Such a
  thread so stops at a checkpoint about twice a period or more, which costs
  it time that a thread no clock samples does not spend. That is not an
  interrupt: a sample comes as much later as that estimate is off, and two
  can still share a checkpoint. `freq` follows the rate at those
  points, not at each tick. A `cpu-clock` or `task-clock` event is throttled at
  `perf_event_max_sample_rate` over `HZ` (1000) interrupts in a tick, as
  Linux's hrtimer events are, the ticks being those of its own count, and
  is unthrottled at the next one, when it or its group is enabled again or
  when its period is set: the `PERF_RECORD_UNTHROTTLE` of the latter two is written
  with its next samples, by the thread it counts. It stops its group, as
  on Linux, but for the members that count faults, switches or
  migrations, which count on, as when those came is not known here, where
  Linux stops them too; and a member of a group with two sampling clocks
  can keep the samples it took in the time it stopped when the checkpoint
  that took the other's throttling came after that interrupt, not at it. The sample rate is not lowered
  for samples that take too long (`perf_sample_event_took`), which
  `perf_cpu_time_max_percent` sets the limit of; and no other event is
  throttled, as no other event here is an hrtimer's or the hardware's. An
  event of a CPU takes a thread's samples as that thread enters a system
  call or reaches a checkpoint too, so that what it did there after its
  last one before the event is disabled is counted but has no samples; its
  `cpu-clock` or `task-clock` samples only the time the guest's threads ran
  on the CPU, where Linux samples the idle task too. Of the side-band
  records, an `execve` writes the new program's mappings once it has loaded
  it, the stack's two first and the rest by address: the temporary stack's
  is placed at the top of 4-level user space with the length of the
  arguments' pages, where Linux gives where it was. Linux
  first writes a position-independent program's or interpreter's first
  segment as long as the whole image, before it trims it; a stack that
  grows down as the program touches it writes none; a mapping's inode
  generation is 0; a build ID is read from a file whose page cache the
  emulator does not keep (a host's, or one of the in-memory file system from
  start-up) as if its pages were all cached, where Linux gives none for a
  page it has not read or has evicted; a thread the host cannot
  start gets `FORK` and `EXIT` records, the latter on CPU 0, where Linux's
  failed `clone` writes neither; a thread is switched out only when it
  sleeps, never preempted (`PERF_RECORD_MISC_SWITCH_OUT_PREEMPT`), and both
  `SWITCH` records of a sleep are written as it runs again, the first with
  the time it woke, where Linux writes it as the thread goes to sleep; a
  sleep is taken to be on the CPU the thread was on at its last system
  call or clock read, so that another thread's `sched_setaffinity` between
  that and the sleep switches it out on the old CPU; an
  event of a CPU takes only the guest's threads' switches, each with the
  idle task (0) as the thread that ran instead; and `CGROUP`,
  `KSYMBOL`, `BPF_EVENT`, `TEXT_POKE` and `AUX` records are not
  written. When `REFRESH`'s last overflow disables the event, its count
  stops there, but its times (a clock's apart) and its group's other
  events go on up to that point. Its user page shows the count and
  times as of the `mmap`, the event's enabling and its reset, and of its
  thread's return from each sleep and move to another CPU, which is when
  Linux schedules the event in again here, as a thread here is switched
  out only when it sleeps. An event of a CPU's is not updated at those,
  where Linux also updates it each time it is scheduled in again.
  `cap_user_time` is never set.
  Where Linux's checks of a mapping and of where it goes both fail, the
  mapping's are the error here. The cgroup mode
  (`PERF_FLAG_PID_CGROUP`) is `EBADF`. `remove_on_exec`
  takes the event out of its group as Linux master has done since 7.2
  (037a3c43edfb), and such an event leads no new group (`ENODEV`,
  fa091f46c383); the test machines' Linux 7.0 leaves it in its group and
  takes it as a leader, so these are checked by the unit tests alone. The
  events that wait for an `execve`, and those each thread opened, are kept
  per emulated machine, matched by thread group and thread, and dropped as
  they close. An event whose task has ended also leads no new group
  (`ENODEV`), as in master, where the test machines' 7.0 takes it. A
  group's members count whenever their leader does, whatever software
  event they are. In Linux, a member of another software PMU than its
  leader's (a `cpu-clock` member of a `task-clock` group, the other way
  round, or either with `dummy`) keeps its own PMU's context
  (`find_get_pmu_context`), which is scheduled in and out apart from its
  leader's, so it runs for a part of its leader's time that changes from
  run to run, from none to nearly all, on the x86-64 test machines; the
  tests group only events of one PMU.
  The SIMD register fields of Linux master's 176-byte structure are checked
  as master checks them and not compared with Linux: the test machines'
  Linux 7.0 knows 144 bytes and gives `E2BIG` for any of them that is not
  0. `kernel.perf_event_paranoid` starts at Linux's 2 (Debian's and
  Ubuntu's kernels default to more).
- **BPF, maps and socket filters only**: `bpf` makes
  arrays, hashes, LRU hashes, longest-prefix-match tries, queues, stacks,
  bloom filters, and arrays and hashes of maps, and loads socket filters,
  and nothing else. A socket filter, attached with `SO_ATTACH_BPF` or a
  classic one with `SO_ATTACH_FILTER`, runs only on an AF_UNIX datagram
  or packet socket, on a UDP socket, and on the segments of a handshake and
  connection on the loopback or across a veth pair. A handshake whose SYN-ACK
  the client's filter drops leaves no request with the listener, whose
  SYN-ACK so comes again only with the client's SYN; a request that opens is
  taken though the queue has filled up since its SYN. Three bug fixes of Linux
  master are followed, which v7.0 does not have: a request drops what comes
  with a lower TTL or hop limit than its listener's `IP_MINTTL` or
  `IPV6_MINHOPCOUNT` (d988860c9329), where v7.0 takes the handshake's last
  acknowledgement, data or a reset whatever its TTL; a request that a reset
  reaches past what it expects, as the filter dropped the data before it,
  acknowledges it and goes with the exact reset that answers
  (a28c4fcbf774), where v7.0 drops the request at once; and urgent data
  (`MSG_OOB`) goes again one segment to a packet (ce2b807f42ed), where v7.0
  puts several in one. Data
  that goes again after it has come, where no filter saw it before, reads
  as zeros. What a TCP timer sends (a segment or SYN-ACK sent again, a
  delayed acknowledgement, a probe), and what answers it at once, gives
  `bpf_get_current_uid_gid` its socket owner's user and group, where
  Linux's are those of whichever task the timer's softirq comes in; and
  data that an acknowledgement lets go has the IDs of the call that took
  the acknowledgement in, as on Linux only while the sending socket is in
  no call of its own (otherwise Linux's are those of the task whose call
  releases the socket). A connection the host made has no segments here, and its filter
  never runs. On a UDP socket no
  filter runs on the DNS stub's answers, which come through no device
  here; a datagram that Linux sends in fragments across a veth pair comes
  whole, though its filter sees the reassembled one's linear part and
  checksum; the IPv4 ID (but for the 0 of a packet that may not be
  fragmented), the IPv6 flow label and `skb->hash` are random, as on
  Linux, but not drawn as Linux draws them.
  No JIT compiles a program: the interpreter runs it. Of the helpers'
  values, the processor is 0, the coarse clock is the monotonic
  one, and `CLOCK_TAI` is the real time. A network namespace's cookie
  (its ID) and a mount namespace's ID are counted apart, where Linux
  counts every namespace's from one count: a network namespace's cookie
  may be a mount namespace's ID, and the numbers other kinds of namespace
  take on Linux are not skipped. The verifier's
  rewrites are counted, not made: the interpreter runs the instructions as
  loaded. Linux's verifier knows of more branches that they are never
  taken than the one here does (below), and removes the code only those
  reach, which is counted here, with the registers it reads as 64 bits
  and the maps its lookups get: so a program with such code may take
  other memory in fdinfo (`memlock`) and be charged otherwise to its
  socket than on Linux.
  Every other program type is
  `EINVAL`, as on a kernel built without it. The verifier refuses, where
  Linux may take them, with a log line of its own ("paludarium: ... are
  not verified yet", `EINVAL`; a helper call's starts "unknown func %s#%d",
  so that libbpf and bpftool take the helper as missing): the helpers
  Linux gives a socket filter other than those
  [Features](./features) lists (`bpf_perf_event_output`,
  `bpf_trace_printk`, the ring buffer, spin locks and the rest),
  `bpf_get_netns_cookie` of a scalar it does not know is 0, kfuncs, the
  context's socket (`__sk_buff.sk`), the pointers in a map's own struct
  (`struct bpf_map`) and what is past its name,
  `BPF_LD_IMM64` of BTF IDs, `may_goto` and `unwind_goto`, indirect
  jumps, and
  `BPF_F_TEST_REG_INVARIANTS` with a conditional jump; and with
  Linux's line, a back-edge ("back-edge from insn %d to %d", where Linux
  takes a bounded loop from a privileged loader; bounded loops are being
  added), once the shape's other checks have passed, as Linux makes them
  past the loop. A function that a `BPF_LD_IMM64` names, as a callback is,
  is refused where a path comes to it ("missing btf func_info", `EINVAL`),
  as in master for a program with no BTF; in one with function info it is
  "not verified yet". Where none does, the checks
  before and after the walk follow it as they do a call, and a circle it
  is part of, or a call that a jump decided beforehand skips, is refused
  after the walk; the `latest` case bpf-prog-references checks it.
  Callbacks are being added. The calls and the
  stack are master's where the test machines' 7.0 differs,
  so the unit tests alone check them: a recursive call is refused before
  the walk ("recursive call from () to ()", `EINVAL`; 7.0 refuses it as the
  walk goes 9 frames deep, `E2BIG`), calls go 16 frames deep (8 in 7.0),
  a chain of them takes 2048 bytes of stack, as with master's x86-64 JIT
  (512 in 7.0), and an exit may have master's `BPF_UNWIND_EXIT` as its
  source ("BPF_EXIT uses reserved fields" in 7.0). So is the arithmetic on
  a pointer that neither adds nor subtracts, which makes a number of it
  (7.0 refuses it, "R%d pointer arithmetic with %s operator prohibited"
  and others, `EACCES`). So is how far a pointer may be moved: its whole
  least offset must be within 2^29 of 0 ("%s pointer offset %lld is not
  allowed", `EINVAL`), where 7.0 asks that of the fixed offset and of the
  variable one apart; so 7.0 takes some programs refused here, refuses some
  taken here, and says of others "value %lld makes %s pointer be out of
  bounds". And a function with `BPF_LD_ABS`, `BPF_LD_IND` or
  `bpf_tail_call` is refused for that before a jump out of it or an end
  that falls through, which 7.0 says first. The unit tests check these
  two, and so does a case that must match on the newest tagged kernel only
  (`bpf_prog_far`). The types a helper's memory may have are master's
  too, which end with the context: a register of another type is refused
  with a list that ends with `ctx`, and the context there is refused for
  its bytes after its offset is checked ("R%d type=ctx expected=fp", with
  the length's line after it for `bpf_skb_load_bytes`), where 7.0 refuses
  it at once by its type, with a list without it. The unit tests check
  it, and so does a case that must match on the newest tagged kernel only
  (`bpf_prog_context_memory`). What the verifier knows
  of a scalar is master's too. Master keeps one interval of the values a
  register may have, round the circle they make, and one of its low 32
  bits; 7.0 keeps an unsigned and a signed one of each. So a sum that goes
  past the least or the greatest number and back is still known, `!=`
  leaves its number out where any number was possible, an end of the
  register's interval moves to the nearest value whose low half is
  possible, a 64-bit sign extension keeps a low half whose signed bounds
  are within the size's signed range, and a side of a jump that leaves a
  register no value is not walked: 7.0 refuses some programs taken here.
  And where 7.0's two intervals meet in two pieces (a number from -5 to
  250 that is at least 95 unsigned is -5 to -1 or 95 to 250), master keeps
  only the shorter of the intervals it had, -5 to 250, so 7.0 takes some
  programs refused here. Unit tests check these, and so does a case that
  must match on the newest tagged kernel only (`bpf_prog_arcs`). Master
  also keeps the step a scalar's values are apart, and their remainder by
  it, which 7.0 does not: of a product by a known number, a left shift by
  a known amount and a sum with a known number in 64 bits, where no value
  passes the least or the greatest number, and in 32 bits too where none
  of the 64-bit values reaches 2^32. A byte times 12 that is at most 100
  is then at most 96, and the interval's ends move to values of the step:
  7.0 refuses some programs taken here. A unit test checks it against the
  values, and so does a case that must match on the newest tagged kernel
  only (`bpf_prog_steps`). What is known is never more than master knows,
  and is less in places, so it may walk both ways of a jump master knows
  goes one way. As master does, it decides a jump that compares a register
  with itself (`BPF_JSET` where its signed bounds leave out 0), and walks
  an `AND` or an `OR` of a number that is -1 or 0 with a known one once
  for each. It follows, as Linux does, a division or a remainder only by
  a known value (a quotient as the interval's ends divided, a remainder
  below the divisor and of the dividend's sign, or the dividend itself when it is already
  within that; x / 0 is 0 and x % 0 is x), `BPF_NEG` as 0 minus the
  value, a byte swap as its known bits swapped, the bounds made again
  from them, a sign-extending move or load as an interval that stays on
  one side of the sign or else any value of the size's signed range, and
  a shift by a register only of a known amount below the width. It keeps
  a product's bounds and known bits as Linux does (the ends' products,
  unsigned and signed, where none overflows, and the bits by long
  multiplication); it keeps the bounds of the low 32 bits that a 32-bit
  jump tells, as Linux keeps a register's 32-bit bounds, for later
  32-bit jumps and operations and for copies, spills and fills of the
  whole register, and works them out as Linux does when an operation
  writes the register: a 32-bit operation's are its result's, a 4-byte
  load of a spilled value's are its low half's, and a 64-bit addition,
  subtraction, product, `AND`, `OR`, `XOR` or left shift by a
  constant below 32 works out its result's low half in 32 bits beside
  it, a negation as 0 minus the value; a byte swap that leaves the value
  or its low 32 bits as they were keeps them. A right shift forgets
  them, as Linux does, since its low half takes bits of the upper half,
  and so do a 64-bit division and remainder, a sign extension that does
  not keep them and a byte swap that moves the bytes, as in Linux, which
  makes them again only from the 64-bit facts there. Any other write
  makes them again from the 64-bit facts alone, as Linux does, and so
  does a 64-bit `BPF_JSET` that does not hold, which forgets the
  register's bounds; otherwise it derives them from the 64-bit ones.
  What such a jump tells
  also narrows the register, as above. From `!=` and `BPF_JSET` with a
  known value it learns what Linux does: an end that is the value moves
  off it, a set bit alone is known set, and bits not set are known
  clear, the bounds made again from the bits. What a jump tells of a
  register it tells the copies of it that a move, a spill of 8 bytes or
  a fill made (a 32-bit move of a value below 2^32 and a sign extension
  of a value whose sign bit is clear too), five at most as master has it
  (Linux 7.0 tells six), and, moved by the constant, a copy plus or
  minus one constant of 32 bits (in a 32-bit operation, of a value below
  2^32), as Linux does: one of a 32-bit operation tells one of a 64-bit
  operation nothing, nor the other way, and `r += r` makes no copy as in
  master (7.0 makes one). A narrower spill or fill is a copy, as in
  Linux, when the value fits in it (a 4-byte fill of a 4-byte spill
  makes one if the spill was none), and otherwise none. A copy nothing
  reads any more is not among the five, as in master. Where ways may meet,
  a slot whose low 4 bytes nothing on from there reads has forgotten its
  number, unless that is known to be 0 and the high 4 are read, and one of
  which only the high 4 are not read holds it as a spill of 4 bytes, as in
  master: so a key that is only the low half of a number spilled whole is
  known from there on.
  At most 32 million instructions are looked at to tell, and what a call
  does at most 4 million times; past that, which only a very long program
  or path may reach, a slot keeps what it holds, so a program may be
  refused that master takes, or taken that it refuses. A sign-extending
  fill is a copy only when the sign bit is clear, as in
  master (7.0 makes one whenever the value fits). It also prunes no
  states: a path that reaches a state another was in is not walked
  again, but its instructions are counted all the same, so a program
  with many branches may reach the limits sooner. A lookup's result
  may be null until a 64-bit `BPF_JEQ` or `BPF_JNE` with 0, the
  immediate or a register known to be 0, or with a value's or a map's
  pointer it equals, tells, or an array's key is one the stack holds
  ([System calls](./features#system-calls)), as in master. Linux 7.0
  learns nothing from a register known to be 0, and learns that the
  result is not null from equality with the stack's or the context's
  pointer too, so unit tests and `bpf_prog_null_checks` check it. A read of the
  stack is known where Linux knows it (zeros stored, a scalar spilled
  read from its start, an atomic's old value). A read of bytes of 0 and
  of a spill of 0 together, or of a spill of 0 at an offset it does not
  know, is 0 as in master; Linux 7.0 does not know it, so unit tests and
  `bpf_prog_zero_spills` check it.
  A pointer to a map's value keeps its fixed and variable offsets in
  one, as master does: a pointer moved below the value's start and read
  from at an offset that brings it back is taken, and so is one moved by
  an index that may be negative and a constant that keeps their sum at
  least 0, while one whose index and constant may sum below 0 has no
  greatest offset below 2^29 and is refused; a "map forbidden" line
  names the least offset. Linux
  7.0 keeps the fixed offset apart and decides otherwise there, so unit
  tests and `bpf_prog_value_offsets` check it. Each step that moves a
  pointer once its offset is not known is added to that one offset in
  turn, as master adds it, so its known bits may differ from 7.0's, whose
  sum of the constants comes last (a negative fixed offset with an index
  can leave every high bit unknown, as -4 with one of 0 to 7 does); and a stack's pointer at such an offset
  that is refused is named by that offset and the instruction's own
  ("var_off=(0xfffffffffffff800; 0x7) off=-8", where 7.0 writes
  "var_off=(0x0; 0x7) off=-2056"), which the same case checks.
  A pointer to the context keeps its offsets in one too, which a read
  through it needs to be 0: one it does not know is refused first,
  named by its bits ("variable ctx access"), and then one below 0 or
  above, named by its value. Linux 7.0 names the constant it was moved
  by before it looks at an index, so unit tests and
  `bpf_prog_context_memory` check it.
  A store at a variable offset over a spill makes the whole slot bytes
  it does not know, as master and the test machines' Linux (Ubuntu's 7.0,
  which has master's fix) do, where the v7.0 tag leaves the spill's
  other bytes with no register in them and refuses reads of them, which
  the verifier does not do ([System calls](./features#system-calls)).
  Where master and the test machines' Linux 7.0 decide differently, it
  refuses: master takes a larger stack where its JIT can, makes a number
  of a pointer that any operator is applied to, and takes an exit for
  unwinding. It checks every instruction's fields (the "uses reserved
  fields" errors) before it walks any path, in master's order; Linux 7.0
  checks them only when a path reaches the instruction, so for a program
  wrong in more than one way it may give another error first. It has
  only a privileged loader's rules (pointers may leak, the stack may be
  read before it is written, no Spectre sanitizing), so a loader without
  `CAP_PERFMON` gets `EPERM` once the type is known. CO-RE
  relocations and a signature are refused, and an `fd_array` holds
  maps alone. Of a program with function info (`func_info`), a global
  function other than the main program, and `BPF_LD_ABS`, `BPF_LD_IND` or
  `bpf_tail_call` in a function, which Linux takes by the function's type,
  are "not verified yet" (`EINVAL`). These are being added. `fd_array` follows
  master where the test machines' 7.0 differs: an index is unsigned (7.0
  reads before the array for a negative one); with `fd_array_cnt`, a
  count without an array is `EINVAL` ("fd_array_cnt %u without fd_array
  is invalid", `EFAULT` in 7.0), one above 4096 `E2BIG` ("fd_array has
  too many entries (%u, max %u)"; 7.0 takes up to `U32_MAX / 4` and reads
  them), and an index at or past the count `EINVAL` ("fd_idx %u out of
  bounds, fd_array_cnt %u"; 7.0 reads the array there). The log of a
  program refused for an entry that `fd_array_cnt` binds, or for a last
  instruction that is half of a `BPF_LD_IMM64`, has the reason alone, as
  in master, where 7.0 adds the statistics. Master's "fd_idx
  %u is not a map" for an entry that is a BTF (7.0's "fd %d is not
  pointing to valid bpf_map") does not come yet: such an entry is refused
  as any other file. The hash of a map made with `excl_prog_hash` is compared where
  master compares it (55f17779d649), once every instruction's fields are
  checked. The test machines' 7.0 compares as it adds each map, which
  differs in three ways, so the unit tests alone check them: for a map
  that `fd_array_cnt` binds, 7.0 has no hash of the program yet and
  compares with 32 zero bytes, so it refuses the program the map was made
  for (`EACCES`), which is taken here, and takes any program with a map
  whose hash is all zeros, which is `EACCES` here; and for another
  program's map with a wrong instruction after the one that names it, it
  gives the hash's error, where here the instruction's comes first. At
  level 1 the log has master's trace: each instruction of the path refused,
  with the registers and stack slots it read or changed as they are after
  it, and the whole state where the text goes on from a branch's other way.
  As on Linux, the text of a path that ends well is taken back, so a
  program taken leaves none, but `log_true_size` is the longest the text
  was, and a log too small for that is `ENOSPC` for a program taken too.
  The `latest` case bpf-prog-trace checks it against master. Three things
  are not as on master: a map's instruction shows the map's descriptor, not
  its address in the kernel; a path that comes to a state another left is
  ended here only where the two are the same, and in master also where they
  differ in what no way on needs, so the longest text, and `log_true_size`
  with it, may be longer;
  and the counts of states in the "processed %d insns" line are 0. Level 2,
  where master writes each state and keeps the text of every path, is being
  added: there the log has no trace yet. At level 1 master explains a
  refusal after its line
  (5ad746166341): "Verification failed: " with its kind and problem, the
  reason, the instruction with the two before and after it as master's
  log writes instructions, and what to do. It is being added here in
  stages. So far it is written for the refusals of the program's shape (a
  jump out of its function or of the program, a function that does not
  end in an exit or a jump, an instruction no path reaches, a jump into
  the second half of a 64-bit constant, a call that closes a circle of
  calls, named at the call master meets first) and of a helper the type
  may not call; and of a path's registers and memory where it is about a
  register not readable, a number or a pointer that may be NULL read
  through, the context read through once moved, arithmetic a pointer does
  not take (32-bit, before its NULL check, by an offset too far, a map's,
  a stack's subtraction, a pointer taken from a number), a helper's
  argument (of a type it does not take, that may be NULL, a size that may
  be 0, negative or too large, or a buffer shorter than its size), or an
  access to a map's value that may be out of its bounds. For those, master
  also writes what the path did before ("Causal path"): each branch it
  took, and what happened to the register, back through the moves that
  copied it and to a value that did not read the one before it, which is
  kept here for each path as it is walked; of more than 64 such events,
  the first and last 32.
  As in master, a move, a load and a helper's result are always listed.
  The value before is the one the register held, or an uninitialized
  value where master has forgotten it: master forgets a register that no
  way on reads, where a function called begins, after a call, at a
  conditional jump and where a jump lands. A function's return is listed as a
  change of its caller's R0, and what gave the function its result
  before it. The branches of a function called are listed too, and what
  it did to its other registers is not. A call takes from its caller the
  arguments that the function reads. The list begins at the first change of
  the register in the function whose it is, and leaves out the branches
  before that; where nothing changed it there, it has the branches the
  callers took before the call and nothing else of them. Of a value read
  from the stack at a known place, what happened to its slot is listed,
  back to what was stored there
  ("spilled: stack slot") and from there to the register it came from; so
  is a write that broke it, and a store at an offset not known that may
  have. A slot's value is forgotten as a register's is, by whether its
  low 4 bytes are read, or any of it if it is known to be 0. The walk
  forgets a number itself (above); of another value this is worked out only
  once a program is refused, from at most 32 million instructions looked
  at: past that, and on a path with more events than are kept (below), the
  value before a write may be one that master has forgotten.
  Before the walk, master writes each conditional jump whose way the
  numbers in registers tell as a plain one (of 0 where it is never
  taken), so the explanation lists it as `goto` and it is no branch. It
  follows only numbers moved in, copied (with the sign extended or not),
  and added, subtracted or anded
  with a number (and two known registers anded); a call leaves R0 to R5
  unknown, a function starts with none known, an atomic operation makes
  only the register it writes unknown, and it decides only on values
  whose upper 32 bits are clear. This was found from master's
  explanations, the same here, and the `latest` case bpf-prog-known-jumps
  checks it. A jump decided only on the walk (a check of a pointer that
  cannot be null against 0, a number past 32 bits) stays a branch.
  Among the instructions, master writes a map's BPF_LD_IMM64 with the
  map's kernel address, which differs on every boot even on Linux, so no
  run gives a value to compare; here it is the map's descriptor, and the
  native comparison leaves out the rows that show one. Master keeps a
  path's newest 441505 events, of every register, and says after the last
  event shown how many older ones it left out ("older causal-history
  events not retained"), as is done here; of a register not readable that
  no event kept tells of, it says that it may never have been initialized
  or may have been invalidated. The `latest` cases bpf-prog-long-paths,
  bpf-prog-long-paths-before and bpf-prog-long-paths-branches check it. Other refusals (of a direct access
  to the stack or the context,
  an access not aligned, a map the program may not read or write, an
  instruction's fields) have the line alone, as on master; but memory
  passed to a helper with its size is explained as such a pair whatever
  is wrong with it, a read-only map's value too. The explanations of
  refusals not verified here yet, such as those about references, are
  being added together with their verification. A loop has no explanation
  either: Linux takes a bounded one
  from the privileged loaders this verifier is for, so master explains
  nothing there, and the refusal here is the emulator's own (above). The
  test machines' 7.0 writes none of it, so the native comparison reads
  the log only up to it, and the
  `latest` case bpf-prog-explained checks it against master. A kfunc call
  among the instructions written is `call <error>#%d`, as there is no
  kernel BTF to name it from. Some lines are worded as master does and the test machines' 7.0
  does not, so only unit tests check them: a misaligned access has one
  offset for the pointer, not two, with a small negative one in decimal
  (022ac0750883), a sleepable program is "Program of this type cannot be
  sleepable" (8cfb77d30920), a helper's argument that is 0 or may
  be null where a pointer must be there is "Possibly NULL pointer passed to
  trusted R%d", not a register of the wrong type (750f3770809a), and a
  helper's memory and size that are refused are named in a line after the
  reason ("R%d and R%d memory, len pair leads to invalid memory access",
  ab7fff217fd1). With `BPF_LOG_STATS` the statistics are written as master
  writes them, which the test machines' 7.0 does not, so the native
  comparison leaves them out and the `latest` case bpf-prog-statistics
  checks them against master: "stack depth max %d" has no function's own
  depth before it, and a line for each function follows it ("subprog %d
  (%s) %s insns_self %d insns_total %d stack %d", c2e6c7de8830 and
  14c950ac2be8), with its name, or `<unknown>` without function info, and `main`,
  `global` or `static`. Its counts are, as `verified_insns`, those of every path
  walked; where Linux prunes a path, its counts are smaller.
  `BPF_PROG_TEST_RUN` runs socket filters as
  master does, which the test machines' Linux 7.0 does otherwise in three
  ways: it takes an IPv4 or IPv6 packet shorter than its header, gives a
  packet's protocol after a length as `ETH_P_802_3` when it starts with
  `0xffff` (IPX), and copies none of a packet in pages that
  `data_size_out` cuts; so the unit tests alone check those. The other
  program commands (`BPF_PROG_QUERY` and the rest),
  links, attachment, the IDs of links (`BPF_LINK_GET_FD_BY_ID` and the
  rest), tokens, iterators and statistics are `ENOSYS`, as each command
  Linux has that is not here; a number Linux has no command for is
  `EINVAL`, as there. A BTF can be loaded, asked about and found by its ID,
  and a program takes one for its functions, but a map takes none yet
  (`EINVAL`): that is being added. There is no BTF of the kernel's own, so the IDs of
  BTFs start at 1 with the first one loaded, where Linux has its own and
  its modules' first. A log level that there is not is `EINVAL` before a
  token or a missing `CAP_BPF` is looked at, as in master; the test
  machines' 7.0 looks at those first (`EBADF`, `EPERM`). In
  four ways the checks of a BTF are those of master after 7.4, as a build of
  it of 2026-12-25 (Ubuntu's mainline build, 258de9dd01ca) answered them:
  names of up to 4,096 bytes and not 512 (00b7fccc41c7), a section's name on
  the type of an address (17fb63b1b3a3), an address that is read from
  (5cd0f5e2c7de), and structures and arrays looked at before the other types
  (9867cc99fb19). What 7.4 answers in another way is not compared with it;
  the unit tests check it, until there is a 7.5 to compare with. So it is
  with the memory of a `BPF_MAP_TYPE_LPM_TRIE` whose value would not begin
  at 8 bytes (6856b42055e0), and with a new regular file in a BPF file
  system, `/sys` or `/dev/pts`, `EOPNOTSUPP` where 7.4 has `EACCES`, and a
  new directory in `/sys`, `/dev/pts` or `/dev/mqueue`, `EOPNOTSUPP` where
  7.4 has `EPERM` (48bcdb86d9ff).
  A program's `BPF_OBJ_GET_INFO_BY_FD` is that of a kernel without a JIT,
  where the test machines compile programs: `jited_prog_len` is 0, every
  program is one function (one kernel symbol, function length and tag,
  where the test machines count each function of a program with calls),
  and `jited_ksyms` and `jited_func_lens` become 0 when asked for, as for
  a caller who may not see kernel addresses. The instructions as the
  verifier left them are not given: `xlated_prog_len` is 0, where Linux
  gives their length and, to a caller who may see them, the instructions.
  The run counts are 0, as statistics are never on. A BPF file system's
  extended attributes follow Linux master, which has had `trusted.` and
  `security.` ones since 7.2 (9722955b5430); the test machines' Linux 7.0
  has none (each call is `EOPNOTSUPP` there), so the unit tests alone check
  them, and the differential case can compare them once the runners have
  7.2. So
  libbpf's trivial-program probe loads a socket filter and finds no other
  program type, and `bpftool feature` finds socket filters and only the
  helpers the verifier checks. A command with master's `BPF_COMMON_ATTRS`
  (bit 16) runs as on master, with the log its `struct bpf_common_attr`
  names; the test machines' Linux 7.0 has no such flag (`EINVAL`), so only
  unit tests check it. A program array's `owner_jited` is 0, as its
  programs are never JIT-compiled here (`prog_jited` is 0 too), and its
  programs are let go of at once when the last descriptor or pin goes,
  where Linux does it a little later from a work queue. A program with
  functions may make a tail call, as on a kernel that compiles programs
  (the test machines' does); one that interprets them refuses it ("mixing
  of tail_calls and bpf-to-bpf calls is not supported"). The other map
  types are `EINVAL`,
  as on a kernel built without them; the per-CPU ones
  (`BPF_MAP_TYPE_PERCPU_ARRAY`, `PERCPU_HASH`, `LRU_PERCPU_HASH`) could not
  be compared with Linux anyway, as their values are one per possible CPU,
  which a test machine and the emulator count differently. A hash gives
  its keys in the order of their bytes, where Linux's order follows its
  buckets and a random seed, and a batch of it takes each element as a
  bucket of its own, so `in_batch` and `out_batch` count elements. An LRU
  hash keeps the lists of one CPU, which every command uses: on Linux each
  CPU has its own local lists, so where updates of one map come from
  several CPUs, the key that goes when it is full may be another (the
  differential test pins itself to one CPU). A trie takes memory only as
  elements come, as Linux counts it, but Linux also fills a cache of
  nodes for each CPU when it makes one, so a trie with a value of
  megabytes may be `ENOMEM` there and is not here. A map's
  memory follows Linux master's structure sizes. The test machines' Linux
  7.0 takes more: 8 bytes in every map but a trie and a mappable array,
  whose header has Ubuntu's `excl` (below), and in a hash a header of 896
  bytes where master has 832 (1cd28b5354ab), and 48 bytes for every element besides its key and value
  where master has 16, or 24 with a key longer than 8 bytes
  (26c9dc906692, 0d0421c96f67; an LRU hash's has 48 in both). So the unit
  tests alone check how much these maps take, and the differential tests
  how it grows; the amounts are those Linux 7.4 gave in one run of the
  differential tests on it. The elements are not taken from
  the machine until they are written: no memory cgroup is charged, and
  making a map is `ENOMEM` only for one larger than the machine's 4 GiB,
  where Linux may also run out of the memory it really has. A lookup or an
  update is `ENOMEM` where the host has no memory for a copy of the value. A preallocated hash counts a
  spare element for each CPU of the host, where Linux counts the possible
  CPUs, which may be more. `BPF_F_RDONLY` with `BPF_F_WRONLY` is refused
  once the map is made, as Linux master does (the test machines' Linux 7.0
  refuses it before the NUMA node and the type, so another error may come
  first here). Map IDs are the emulated machine's, so they
  start at 1 and do not see the host's maps. A program reads a map's own
  struct as Linux master lays it out. The test machines' kernel, Ubuntu's
  Linux 7.0, carries a `u32 excl` after the SHA-256 (from Linux 7.2's
  0fb6c9ed6493, which 7.3 removed again), so its members from `ops` on are
  8 bytes further: only unit tests read them. Where `BPF_OBJ_GET_INFO_BY_FD`
  of a map differs between 7.0 and master, it follows master. Bytes past
  `hash_size` (from 100) that are not 0 are `E2BIG`; 7.0 checks only from
  the end of its structure's padding (104). Of the caller's structure only
  `hash` and `hash_size` are read, each when the length takes it whole
  (458575e1f2dd). The test machines' Linux 7.0 reads all of it in, up to
  the length, so there a field the map has nothing for keeps the caller's
  bytes, a structure that runs into an unmapped page is `EFAULT` with
  nothing written, and a part of `hash` that is not 0 (a length from 89 to
  95 bytes) asks for a SHA-256 and is `EINVAL`. The unit tests cover these,
  not the differential tests. So too a number in a BPF file system's
  `delegate_*` option: it adds to the names before it, as on master
  (4151f3558d6e), where the test machines' Linux 7.0 forgets them.
- **Virtual CPUs**: a thread that has registered `rseq` runs on a virtual
  CPU, not on a CPU of the host's, so the CPU its area and `getcpu` show is
  not where the host runs it, and `/proc/<pid>/stat` shows CPU 0. Its
  critical section is aborted when it changes CPU or another thread ran on
  its own, which is when Linux's could be interrupted too, but not when the
  host preempts it, which no other thread with `rseq` can notice. A CPU mask
  another thread sets takes effect at the thread's next stop, and a thread
  in a system call holds no CPU, so its area shows the CPU it last ran on.
  Threads without `rseq` run on no virtual CPU and are not counted. There is
  no time slice extension: `RSEQ_FLAG_SLICE_EXT_DEFAULT_ON` gives `EINVAL`
  and `rseq_slice_yield` gives `ENOSYS`, as on a Linux built without it.
- **Protection keys**: the virtual CPU has none (`CPUID` reports no PKU), so
  `pkey_alloc` gives `ENOSPC` as Linux does on such a CPU, and programs carry
  on without them. `RDPKRU` and `WRPKRU` stop a program with `SIGILL`, as on
  such a CPU.
- **Segment registers, in part**: `lfs`, `lgs` and `lss`, `lar`, `lsl`,
  `verr` and `verw` stop a program with `SIGILL`. The CPU runs only in
  64-bit mode: a far `jmp`, `call` or `ret` to a compatibility-mode
  segment (`__USER32_CS`, or any code segment `modify_ldt` writes, which
  Linux never makes 64-bit) is `SIGILL` at the transfer, where Linux runs
  32-bit code there, and an `rt_sigreturn` frame whose `cs` is one is a bad
  frame. So is a frame whose
  instruction pointer is no canonical address or in the `vsyscall` page,
  which Linux restores: for an instruction pointer that is no canonical
  address it takes the signals that wait and lets the return itself fault.
  What a return to the `vsyscall` page does on Linux was not measured.
  A frame whose instruction pointer is in the kernel's half is restored, but
  not where its floating-point state cannot be read, or its `cs` or an `ss`
  that it says to restore strictly does not load: none of its registers is
  restored then, which was not compared with Linux. Where the frame of a
  signal's handler cannot be written, the process ends by `SIGSEGV`; Linux
  then runs the handler of `SIGSEGV`, where that one has an alternate stack. Where a `SIGSEGV` waits for the thread already as a frame
  cannot be restored, the process ends at once; on Linux the one that waits
  takes the forced one in and goes in its own turn among the others, so
  that a `SIGILL` or `SIGFPE` that waits, or a handler, may come first.
  After a floating-point state that could not be read, the thread keeps the
  state it had, which was not compared with Linux. Where the frame's `cs`, or
  an `ss` that it says to restore strictly, does not load either, none of the frame's registers is restored, so a
  `SIGSEGV` handler sees those the thread had; this too was not compared
  with Linux. A near `call` to an address that is not canonical faults before it
  writes the return address, as AMD's processors do; Intel's write it under
  the stack pointer first, and then fault with the stack pointer where it
  was (Linux 7.4 on a Xeon 6975P-C, on an EPYC 9V45 and on an EPYC 7763).
  A relative `jmp`, `call` or conditional jump whose target is not
  canonical, and running on past the last canonical address, still give
  the `SIGSEGV` of a page that is not mapped, at the target; Linux was not
  measured for these, nor for `iret` and `sysret` to such an address. Of
  the instructions that read or write at an address that is not canonical,
  Linux was measured for the general-purpose ones, the string instructions,
  `movaps`, `movups` and `fld`; the others follow the same rule unmeasured.
  An access that begins at a canonical address and runs over the last one
  still gives the `SIGSEGV` of a page that is not mapped, unmeasured too.
  Canonical is what four levels of page tables make it (48 bits): an
  address that only five levels make canonical is none here, so a `push`
  just under the kernel's half is `SIGBUS` where a machine with five levels
  (a Xeon Platinum 8573C) gives the `SIGSEGV` of a page fault, and
  `arch_prctl` refuses (`EPERM`) a base for `%fs` or `%gs` from a page under
  bit 47 on, where a machine with five levels (a Xeon Platinum 8370C) takes
  one two pages under bit 56 and refuses one a page under it; `clone` with
  `CLONE_SETTLS` has the same limit here, and what it answers for the bases
  between was measured with four levels only. Where such a `clone` has
  another fault as well, three were measured: `CLONE_THREAD` with no
  `CLONE_SIGHAND`, `CLONE_SIGHAND` with no `CLONE_VM`, and `CLONE_NEWNS`
  with `CLONE_FS` are `EINVAL` first, on Linux 7.4 and here. For every other
  fault, which error Linux gives first was not measured; here the ones
  checked after the base give way to its `EPERM`, among them `CLONE_NEWIPC`
  with `CLONE_SYSVSEM` and the limits on tasks. A
  far `jmp` or `call` with REX.W takes an `m16:64` pointer, as
  Intel's CPUs do, where AMD's read `m16:32`. `set_thread_area` is not implemented,
  so the GDT's thread-local entries stay empty, and the limit of the CPU
  number segment is 0. A `mov` or `pop` to `%ss` does not hold off the
  single-step trap of the instruction after it, as the CPU does. After
  `modify_ldt` only the calling thread's `%ds` and `%es` load again, where
  Linux reloads them in every thread of the address space. A null selector
  clears the `%fs` or `%gs` base, where AMD's CPUs before Zen 2 keep it.
- **io_uring, in part**: only `IORING_OP_NOP` and `_NOP128`, `IORING_OP_EPOLL_CTL`,
  `_EPOLL_WAIT`, `IORING_OP_READ`, `_READ_MULTISHOT`, `_WRITE`, `_READV`,
  `_WRITEV`, `_FSYNC`,
  `_READ_FIXED`, `_WRITE_FIXED`, `_READV_FIXED`, `_WRITEV_FIXED`,
  `IORING_OP_FILES_UPDATE`, `IORING_OP_PROVIDE_BUFFERS`,
  `_REMOVE_BUFFERS`, `IORING_OP_ASYNC_CANCEL`, `IORING_OP_TIMEOUT`,
  `_TIMEOUT_REMOVE`, `_LINK_TIMEOUT`, `IORING_OP_POLL_ADD`,
  `_POLL_REMOVE`, the file requests `IORING_OP_OPENAT`, `_OPENAT2`,
  `_CLOSE`, `_STATX`, `_FALLOCATE`, `_FADVISE`, `_MADVISE`, `_RENAMEAT`,
  `_UNLINKAT`, `_MKDIRAT`, `_SYMLINKAT`, `_LINKAT`, `_FTRUNCATE`, `_PIPE`,
  `_SYNC_FILE_RANGE`, `_FSETXATTR`, `_SETXATTR`, `_FGETXATTR`, `_GETXATTR`
  and `_FIXED_FD_INSTALL`, `IORING_OP_MSG_RING`, `IORING_OP_SPLICE`,
  `_TEE` and `_COPY_FILE_RANGE`, and the socket
  requests `IORING_OP_SHUTDOWN`, `_SOCKET`, `_BIND`, `_LISTEN`, `_ACCEPT`,
  `_CONNECT`, `_SEND`, `_RECV`, `_SENDMSG`, `_RECVMSG`, `_SEND_ZC` and
  `_SENDMSG_ZC`, the futex requests `IORING_OP_FUTEX_WAIT`,
  `_FUTEX_WAKE` and `_FUTEX_WAITV`, `IORING_OP_WAITID`, and the commands
  `IORING_OP_URING_CMD` and `_URING_CMD128` run; Linux 7.0's other
  operations complete with `EOPNOTSUPP`. `_COPY_FILE_RANGE` is master's after
  7.4, as a build of 2026-12-25 (258de9dd01ca) has it, so the comparison with
  7.4 has neither it nor what counts the operations, `IORING_REGISTER_PROBE`'s
  last one (65, and 64 on 7.4) and `IO_URING_QUERY_OPCODES`'s number of them;
  unit tests do. Only a socket takes a command, as
  none of the devices that do on Linux (NVMe, ublk, FUSE) is here. A
  socket's `SOCKET_URING_OP_TX_TIMESTAMP` that cannot post a stamp because
  the completion queue is full ends with `ENOBUFS`, as in Linux master
  since 3a3d93070c5e. In Linux 7.0, it puts the stamps back and waits on,
  but its poll is edge-triggered and nothing runs it again once the queue
  drains, so the stamps wait until another error comes, and the command
  may never post them. This is an exception to following 7.0, so as not to
  copy a bug that master fixed for the stable kernels too. The
  differential tests do not compare it, as the runners' kernel may or may
  not carry the fix. The command runs again only when an error is
  reported to the socket, where Linux also runs it on any wake-up of the
  socket without a key, such as a change of a TCP connection's state; it
  then posts nothing new unless the socket's flags changed. A socket
  command with `IORING_URING_CMD_MULTISHOT` that succeeds completes with
  its result, as in Linux master since 360941242f09. In Linux 7.0, it posts
  nothing and keeps the request, which can never complete or be cancelled,
  so the request and its file leak. This is an exception to following
  7.0, so as not to copy a kernel leak that master fixed for the stable
  kernels too. The differential tests do not compare it, as the runners'
  kernel may or may not carry the fix. Zero-copy receive is not here either:
  `IORING_OP_RECV_ZC` is `EOPNOTSUPP`, and `IORING_REGISTER_ZCRX_IFQ` and
  `_ZCRX_CTRL` are `EINVAL`, where Linux 7.0 receives into the program's
  memory from the queue of a network device that splits headers. A
  receive with `MSG_WAITALL` that filled in part a buffer of a ring with
  `IOU_PBUF_RING_INC`, or a bundle (`IORING_RECVSEND_BUNDLE`) of several of
  a ring's buffers, ends short and fails its link, as on Linux master since
  8444de681a17. The kernels of the differential tests' runners, all Linux
  7.0, differ here from one another: some wait to fill the rest, while the
  ring hands out again what it has not moved past. They also differ, each
  in its own way, on a bundle that tried again: here, as on master, it has
  `IORING_CQE_F_BUF_MORE` as its last try left the buffer, does not try
  again past its length or a buffer left out for it, and counts its bytes
  once against a multishot receive's limit. On all of them, unlike on
  master, a multishot bundle ends once it used the group's last buffer,
  even if some of it is left, and a ring's buffer outside the user half is
  `EFAULT` (here and on master `ENOBUFS`). So the differential tests
  compare these points on the latest kernel only. A bundle's receive that gives no length takes
  one buffer at first, as on a new ring in Linux; there, one after a bundle
  of several buffers on the same ring can take as many as that did, as
  Linux keeps its array of iovecs and that array's size for the next
  request. A send's selected buffers follow Linux master; the kernel of
  the differential tests' runners still sends a provided buffer whole
  whatever the length (before master's b7322810d187), so the tests do not
  compare that, nor whether a bundle whose length runs out on the last
  buffer goes on (8742f4b5a472): there the runners' kernel neither ends a
  send's bundle nor a multishot receive's, and here both end, as on
  master. A multishot receive whose socket keeps
  having more goes on at once however many times in a row, where Linux
  requeues it after 32 (`MULTISHOT_MAX_RETRY`), letting other task work
  run first. A send or a receive with
  `IORING_RECVSEND_FIXED_BUF` moves the bytes of a registered buffer, as on
  Linux master; on Linux 7.0 it is `EINVAL`, so the differential tests compare it on the
  latest kernel only. An `IORING_OP_RECVMSG` with `MSG_WAITALL` that
  receives in parts writes the sender's address with its first part only,
  as Linux master since bbdf19889585, and one that waited has the control
  messages of its data at the head of its buffer, as master since
  437e79d6a2a7; an `IORING_OP_BIND` to an AF_UNIX path goes to io-wq, as
  master since ccd25890f7, which a BPF filter sees as `IOSQE_ASYNC`. Linux
  7.0, the kernel the differential tests run on, writes the address again
  with each part, can give the control messages of a try that found
  nothing, and binds inline, so only unit tests check these. A
  send's or a bind's address is read again as it runs, so a request before
  it in its link that writes there changes it, and an `IORING_OP_RECV` with
  `MSG_WAITALL` does not fail its link for ancillary data it has no room
  for, as Linux's does. A zero-copy send (`IORING_OP_SEND_ZC`,
  `_SENDMSG_ZC`) copies its bytes as it runs and posts its notification
  right after its completion. Linux posts it once the network lets go of
  the pages, which on TCP can wait for the peer's acknowledgement. A
  device that sends without copying would report no
  `IORING_NOTIF_USAGE_ZC_COPIED`, but every send here reports it, except one that sent nothing as its
  datagram has too many pieces of pages or its data cannot be read. (A
  datagram longer than a `veth` packet whose data cannot be read does report
  it on Linux, and not here.) One of a
  registered buffer (`IORING_RECVSEND_FIXED_BUF`) follows Linux master
  where the test runners' kernel (7.0) differs, and the differential tests
  compare these points on the latest kernel only: 7.0 gives `EINVAL` for iovecs with
  `IORING_OP_SEND_ZC` (master's dce00c83035b takes them), and its
  `IORING_OP_SENDMSG_ZC` looks for the buffer before the socket and before
  `IORING_RECVSEND_POLL_FIRST` waits (403fec55bf93 moved it after both).
  So it is with an `addr3`, which 7.0 refuses with `EINVAL` and
  master gives the notification as its `user_data` (cb9487333652). The pieces of pages of a
  datagram sent without copying are counted here in pages of 4096 bytes,
  where Linux takes memory of larger pages in fewer, so one that has more
  than 17 (`MAX_SKB_FRAGS`) only by that count goes on Linux and is
  `EMSGSIZE` here. One that also has memory that cannot be read after the
  first 17 is `EFAULT` here, and `EMSGSIZE` on Linux. The pages of one that is
  not registered do not count against RLIMIT_MEMLOCK while it runs
  (`io_notif_account_mem`), and with a linked timeout, the timeout's
  `ECANCELED` posts before the notification of a send that ended, where
  Linux posts it after. A futex wait that a wake took goes on at the end
  of the call that woke it, where Linux adds its task work as it wakes
  it. The futex requests follow Linux master where the test runners'
  kernel (7.0) differs, and the differential tests do not compare these
  points. On 7.0, a cancelled wait does not fail its link, and
  `IOSQE_CQE_SKIP_SUCCESS` skips its completion (master's 9a7cbe50dd95); a
  wake that finds another word of a woken vector (`IORING_OP_FUTEX_WAITV`)
  leaves that word queued, and the vector gives the first index woken, not
  the last (7faaa6812aba); and a thread that exits alone cancels its waits
  on a shared word too (4d327bbd1cd2). A wake here also finds a private wait queued before the
  process's first thread, as master does (3eff68bce255), where 7.0 misses
  it once that thread gives the process its own futex hash. An
  `IORING_OP_WAITID` whose child changed looks again at the next checkpoint
  of any thread, or within 10 ms of its submitter's wait, where Linux's
  wake adds its task work at once. It follows master where 7.0 differs,
  and the differential tests do not compare these points. A waitid
  on a nonblocking pidfd with no event gives `EAGAIN`, as the call does
  (c82621eb2c9a), where 7.0 gives 0. 7.0 writes a siginfo of no child with
  the code, PID, user and status the request's storage held before, which
  master clears (93d93f5f8da7); here they are 0. Task work that comes
  after the submitting thread exited fails it with `ECANCELED` and writes
  no siginfo, as master's 14572de82e50 and 2cf20c4e0f72 have it, where 7.0
  looks from a kernel worker. A cancellation with `IORING_ASYNC_CANCEL_ALL`
  counts each waitid request and futex wait, as master does (21ddbb14f7c3),
  where 7.0 counts those one search finds once; the differential tests
  compare the futex waits' count on the latest kernel only. A request that ends with an error fails its link
  whatever its operation, and posts even with `IOSQE_CQE_SKIP_SUCCESS`, as
  in master (9ed19503a7b3). On 7.0 only some do: a failed
  `IORING_OP_MKDIRAT` or `IORING_OP_FSYNC`, for one, lets its link go on,
  so the differential tests compare those links on the latest kernel only.
  Large completions, resized rings, the answers of `IORING_REGISTER_QUERY`
  and the NAPI registrations follow master where Linux 7.0 differs. The
  differential tests compare these on the latest kernel only: a completion
  that is no request's zeros the other 16 bytes of a 32-byte entry
  (f11a16c82001), which 7.0 leaves as they were; the empty
  `IORING_CQE_F_SKIP` entry is only in mixed queues, and only when there is
  room for it and the 32-byte completion after (210775174428, 4f3c75125533),
  where 7.0 writes it with no room for the other; an `IORING_OP_MSG_RING`
  that passes `IORING_CQE_F_32` to a ring with neither `_CQE32` nor
  `_CQE_MIXED` is `EINVAL` (15cd3ccf9b17), where 7.0 posts it and zeros the
  next entry; a completion with `IORING_CQE_F_32` in an `IORING_SETUP_CQE32`
  queue needs one free entry, where 7.0 asks for two (ab5853c068b1); and
  `IORING_REGISTER_QUERY` gives master's answers and knows
  `IO_URING_QUERY_ZCRX_EVENT`, `EOPNOTSUPP` on 7.0.
  `IORING_REGISTER_RESIZE_RINGS` moves the entries the submission queue's
  array names and writes the new array (1fe703cc70), where 7.0 leaves the
  new one zeroed, so an entry waiting there is submitted as entry 0; it
  keeps a 32-byte completion and a 128-byte operation of a mixed queue
  whole, and a resize that would wrap one is `EOVERFLOW` (0edf1930b8,
  0feb5bcd2d), where 7.0 splits them; and it moves entries whose indices
  wrap past 2³² (e8dee8d549), which 7.0 leaves behind. Some of the CI
  runners' 7.0 kernels have these fixes to resizing and others have not, so
  the differential tests compare them on the latest kernel only too, and
  unit tests hold them. Only unit tests hold one more: once a 32-byte
  completion finds no room, the completions after it wait in the kernel
  behind it, where in 7.0 a 16-byte one later in the same batch could still
  take the entry left (78f9c9cffef0). All of CI's 7.0 kernels have master's
  limits on a query's size (`E2BIG` past a page, ba77efee1b) and on a
  busy-poll time (10 ms, df8599ee18).
  An `IORING_OP_SHUTDOWN`, an `IORING_OP_FSYNC` and a file request run while `io_uring_enter` takes them, where Linux
  runs them, but for a close and some opens and advice, in a worker, so
  their completions can come before those Linux posts first, and an open of
  a FIFO that may create it waits there. A file that `IORING_OP_MSG_RING`
  sends to a ring with `IORING_SETUP_DEFER_TASKRUN` goes in at once, where
  Linux installs it as task work of that ring's submitter, so another
  thread that owns it sees it sooner. An `IORING_OP_SPLICE` or `_TEE` that
  waits is cancelled as a request that waits for its file, where Linux
  interrupts its worker, and a splice to a socket can wait there for part
  of it. A timeout expires at
  the checkpoints where its process can run: one due while every thread
  sleeps in `nanosleep` completes as the sleep ends, where Linux's timer
  completes it then. The setup flags
  `IORING_SETUP_IOPOLL`, `_SQPOLL`, `_SQ_AFF`, `_ATTACH_WQ` and
  `_HYBRID_IOPOLL`
  give `EINVAL`, and `io_uring_register` has only `IORING_REGISTER_PROBE`,
  `IORING_REGISTER_BUFFERS`, `IORING_UNREGISTER_BUFFERS`,
  `IORING_REGISTER_BUFFERS2`, `IORING_REGISTER_BUFFERS_UPDATE`,
  `IORING_REGISTER_FILES`, `IORING_UNREGISTER_FILES`,
  `IORING_REGISTER_FILES_UPDATE`, `IORING_REGISTER_FILE_ALLOC_RANGE`,
  `IORING_REGISTER_FILES2`, `IORING_REGISTER_FILES_UPDATE2`,
  `IORING_REGISTER_PBUF_RING`, `IORING_UNREGISTER_PBUF_RING`,
  `IORING_REGISTER_PBUF_STATUS`, `IORING_REGISTER_SYNC_CANCEL`,
  `IORING_REGISTER_PERSONALITY`, `IORING_UNREGISTER_PERSONALITY`,
  `IORING_REGISTER_RESTRICTIONS`, `IORING_REGISTER_ENABLE_RINGS`,
  `IORING_REGISTER_RING_FDS`, `IORING_UNREGISTER_RING_FDS`,
  `IORING_REGISTER_EVENTFD`, `_EVENTFD_ASYNC`, `IORING_UNREGISTER_EVENTFD`,
  `IORING_REGISTER_IOWQ_AFF`, `IORING_UNREGISTER_IOWQ_AFF`,
  `IORING_REGISTER_IOWQ_MAX_WORKERS`, `IORING_REGISTER_CLOCK`,
  `IORING_REGISTER_CLONE_BUFFERS`, `IORING_REGISTER_RESIZE_RINGS`,
  `IORING_REGISTER_MEM_REGION`, `IORING_REGISTER_QUERY`,
  `IORING_REGISTER_SEND_MSG_RING`, `IORING_REGISTER_BPF_FILTER`,
  `IORING_REGISTER_NAPI` and `IORING_UNREGISTER_NAPI` (the others give
  `EINVAL`). There is no NAPI device here, so the busy-poll settings change
  no wait. A ring starts with a busy-poll time of 0, where Linux starts
  with `net.core.busy_poll`, which is not here; a NAPI ID must be past
  8192, Ubuntu's x86-64 `NR_CPUS`; a kernel without
  `CONFIG_NET_RX_BUSY_POLL` gives `EOPNOTSUPP`. The differential tests
  compare neither the first time nor that bound, which depend on the
  system. `IORING_REGISTER_QUERY` answers what Linux
  master knows, including the setup flags above that give `EINVAL` here and
  zero-copy receive, which has no registration here.
  Registered files, buffers, buffer rings and regions follow Linux master
  where 7.0, the kernel the differential tests run on, differs. Unit
  tests hold these points, and the differential tests compare the first,
  `IORING_RSRC_UPDATE_EXTENDED` and the mapping's on the latest kernel only:
  `IORING_REGISTER_FILES_UPDATE` with a descriptor that is not open leaves
  the slot's file there, where 7.0 empties the slot. A direct open with
  `O_PATH` is `EBADF`, where 7.0 puts the file in the slot. A registered
  buffer may be 1 TiB long (7.0: 1 GiB). `IORING_REGISTER_BUFFERS_UPDATE`
  reads each slot's tag before its buffer (7.0: after) and takes
  `IORING_RSRC_UPDATE_EXTENDED`, which `IORING_FEAT_REGBUF_TYPES` reports
  (7.0: `EINVAL`, and no such feature). A description of a dma-buf
  (`IO_REGBUF_TYPE_DMABUF`) is `EOPNOTSUPP`, as there is no dma-buf here. A
  buffer ring charges no RLIMIT_MEMLOCK (7.0 charges its pages) and has
  `min_left` (7.0: reserved, `EINVAL`), and a group holds 65536 provided
  buffers (7.0: 65535). A region of the program's memory of 2²⁸ pages or
  more is `EOVERFLOW` (7.0: `ENOMEM`), and the kernel's pages charge
  RLIMIT_MEMLOCK for the whole power of two allocated if it fits (7.0: for
  the region's). A mapping at an offset no region of a ring has is `EINVAL`
  (7.0: `ENOMEM`).
  A request that Linux hands to an io-wq worker because a try that may
  not wait would have waited (an open whose path is not in the dentry
  cache, a read of a regular file whose pages are not in memory) runs with
  the credentials of when it runs: here that try does not wait. Only the
  rest of such a request's link sees the difference, if it waits and the
  thread's credentials change meanwhile.
  An eventfd registered with
  `IORING_REGISTER_EVENTFD_ASYNC` counts only some of the completions that an
  io-wq worker posts on Linux: those of a no-op, read, write, send, receive,
  shutdown, splice, copy or other file request that has `IOSQE_ASYNC` or that
  Linux always hands to a worker, did not wait for its file, ended without an
  error (with fewer bytes than asked too) and found room in the queue. It does
  not count one that waited for its file, ended with an error, was skipped
  (`IOSQE_CQE_SKIP_SUCCESS`), posts more than one completion, reads or writes
  with `O_DIRECT`, has `IOSQE_IO_DRAIN` or stands before such a request in its
  link, a no-op with `IORING_NOP_TW`, a message, a command or another
  operation, one that goes to a worker only because of a drain, of the
  worker's request before it in its link or of a link that a submission left
  open, the completion that tells of a registered file's or buffer's tag, nor
  any on a ring with `IORING_SETUP_DEFER_TASKRUN`; Linux counts many of these.
  Where several workers complete at once, each counts here; Linux may count
  some of them together. Where two threads use one ring at once, a completion
  that one of them posts as the other ends its batch may not count.
  No request runs on a worker here, so one that Linux hands to a worker (a read
  or an open with `IOSQE_ASYNC`, an `IORING_OP_SPLICE` or `_COPY_FILE_RANGE`) waits
  for the answer to its fanotify permission event in the thread that submits it.
  The thread stops wherever the request is started, until the answer is there,
  where on Linux the call returns at once: mostly in the call that submits it,
  but a request that starts later (once its file is ready, after a drain or an
  earlier request of its link, or as deferred task work) stops the thread in a
  later call, or between two calls. A thread that would answer it itself waits for good, no other
  request of the thread runs meanwhile, and no cancellation finds it. Another
  thread that submits to the same ring waits as well, so a listener must not
  answer through that ring. With
  `IORING_SETUP_DEFER_TASKRUN`, the count for
  task work that a wake-up (a file becoming ready) puts on the ring's list
  comes at once; the test runners' kernel, as Linux master, gives it after
  an RCU grace period (`IOU_F_TWQ_IN_WAKE`). A task's restrictions
  hold the registrations without a ring (descriptor -1) too, as on Linux
  master: one they do not allow is `EACCES` (4a93427e99a8), where 7.0 allows
  every one. The differential tests compare it on the latest kernel only. Two points of the BPF
  filters (`IORING_REGISTER_BPF_FILTER`) follow Linux master, which fixed
  them after 7.0. A thread's filters that a new thread, process or ring
  starts with are copied when either side adds one (50b617ba788e). In
  7.0, a filter the thread adds to them afterwards also reaches what
  started with them. And an `IORING_REGISTER_SEND_MSG_RING` without a ring
  is held to the thread's restrictions and filters (`EACCES`,
  fc66b07da5f4). 7.0 holds its message to neither, so it gets past both.
  These are exceptions to following 7.0, so as not to copy holes in the
  restrictions that master closed. The differential tests do not compare
  them, as the runners' kernel may or may not carry the fixes. A filter
  also sees an `IORING_OP_CONNECT`'s destination (899bea8248ce, from 24
  bytes for IPv6 since aa5d5f8e5023) and an `IORING_OP_SOCKET`'s type
  without `SOCK_CLOEXEC` and `SOCK_NONBLOCK` (e66907c3ba22), as on Linux
  master. Linux 7.0 gives a connection no data, so it refuses a filter that
  expects the 24 bytes (`EMSGSIZE`), and leaves the flags in the type;
  only unit tests check these.
  A process's
  whole exit cancels the requests its threads submitted at once, as Linux
  master does (`io_task_group_exiting`, 044e5f30b3e0). Linux 7.0, the kernel
  the differential tests run on, leaves them waiting, as for a thread that
  exits alone: they fail with `ECANCELED` once their files are ready. So the
  differential tests look for them before that on the latest kernel only. A huge page of a
  registered buffer charges RLIMIT_MEMLOCK for each 4 KiB page the buffer
  has in it, where Linux charges the whole huge page, once a ring. An `IORING_OP_ASYNC_CANCEL` with `IORING_ASYNC_CANCEL_OP` and an
  operation past `IORING_OP_LAST` is refused with `EINVAL`, as Linux
  master's `io_async_cancel_prep` does (85a58309c0d5). On Linux 7.0, the
  kernel the differential tests run on, it finds no request (`ENOENT`), so
  they compare it on the latest kernel only.
  A file without a position (a pipe, a socket, a terminal, an eventfd) is
  taken as one that can be polled, which decides when a read uses a ring's
  buffer and whether a transfer waits for it.
  A write to a nonblocking socket with no room waits for it after its peer
  stopped sending too, as on Linux master (`io_poll_unmask`, 74c1f1048e44).
  On 7.0 that event wakes it again and again, and it may end with `EAGAIN`
  first, so the differential tests do not compare it.
  A one-shot poll of a terminal's master in packet mode that a stop and a
  start of the output both reach before it looks reports what the master
  shows for input, where Linux reports the events of the first: after the two
  typed in one write, one for `POLLIN | POLLPRI` reports both, Linux `POLLIN`
  alone. The differential tests do not compare it, as it is a matter of time.
- **Native AIO, in part**: every read, write and sync runs as `io_submit`
  takes it, as Linux's buffered I/O does; one of a file opened with
  `O_DIRECT` does not run in the background as on Linux, and a sync's event
  is in the ring when the call returns, where Linux's comes from a worker
  soon after. A poll that waits for a file made ready by no call (a
  timerfd that expires, input from the host) completes at the next call of
  any process, while a call waits for files, or at the next checkpoint of
  a running thread, where Linux's comes at once: while every thread sleeps
  in a call that waits for no file, it comes once one wakes. Which files'
  polls wait on two queues, which Linux refuses with `EINVAL` unless the
  file is ready, is guessed from the kind of file: a FIFO
  open to read and write, and a character device (a terminal). A ring holds
  exactly one request fewer than its events, where Linux's per-CPU counts
  can stop one sooner; and the I/O priority of `IOCB_FLAG_IOPRIO` is checked
  but changes nothing.
- **CPUs (in progress)**: the CPUs that may be brought up are the online
  ones, none is offline, and there is no cpuset, so
  `IORING_REGISTER_IOWQ_AFF` refuses no CPU in its mask, where Linux
  refuses one that the thread's cpuset does not allow (`EINVAL`). The root
  cpuset allows an offline CPU, so Linux takes one there. Offline CPUs and
  cpusets are being implemented.
- **`Mems_allowed` in `/proc/<pid>/status`**: it has a hexadecimal digit for
  each four of the memory nodes the machine may have, as in Linux master
  (c4f392a35c4f), so it is `1`. Linux 7.0, on the CI runners, shows a digit
  for each four of the nodes the kernel was built for. A unit test covers it,
  and a differential test on the latest kernel alone ([The latest
  kernel](../design/quality.md#the-latest-kernel)).
- **Speculation in `status` (in progress)**: `/proc/<pid>/status` has no
  `Speculation_Store_Bypass` and `SpeculationIndirectBranch` lines, which
  tell on Linux how the CPU's speculation is held back for the task.
- **sysfs (in progress)**: `/sys` has only the switches of the auxiliary
  clocks, which CPUs there are (`/sys/devices/system/cpu`, see
  [Features](./features.md)) and the directories on the way to them; any other
  name is `ENOENT`, where Linux has the whole of sysfs, and one longer than
  255 bytes `ENAMETOOLONG`, where Linux looks it up as any other. Of the CPUs'
  directory, `modalias`, `uevent`, `crash_hotplug`, `cpufreq`, `cpuidle`,
  `hotplug`, `power`, `smt` and `vulnerabilities` are not there yet, nor, of
  a CPU's own, anything but `online` and `cpu_capacity`; turning a CPU off
  there gives `EBUSY`. The other files and taking a CPU offline are being
  implemented. A write whose writer the call does not tell
  (`copy_file_range` into a switch) is taken as without `CAP_SYS_TIME`.
  `poll` of a file nothing was read from lacks Linux's `POLLERR` and
  `POLLPRI`, which are being implemented.
- **Some system calls**: unimplemented system calls return `ENOSYS`, so some
  programs can carry on without the feature.
  - An io_uring write to a file of `/proc` runs as a thread of its own, but
    there is no such task as Linux's worker: perf events get no
    `PERF_RECORD_FORK`, no name (`iou-wrk-<tid>`) and no `PERF_RECORD_EXIT`
    of the one a thread's first write starts, and those that hear of a new
    `comm` it writes name the writer as thread 0. Linux may start more
    workers later, which inherit the events there are by then; here a
    thread's writes are all its first one's.
  - `pwritev2`'s `RWF_NOAPPEND` cannot turn an `O_APPEND` file's append off
    on a Windows host, which gives `EOPNOTSUPP` for such a file there.
    A regular file's `RWF_NOWAIT` read never finds its pages uncached
    (Linux's `EAGAIN`). On a macOS or Windows host a host file takes
    `RWF_NOWAIT` and `RWF_DONTCACHE` as ext4's does, whatever its own file
    system, and only ext4, xfs, btrfs and f2fs are told apart on a Linux
    host (any other file system takes neither).
  - `MADV_COLLAPSE` refuses a regular file's mappings (`EINVAL`). Linux's
    rules for them changed after v6.12, which collapses only a file nobody
    has open for writing (`READ_ONLY_THP_FOR_FS`), where later kernels take
    any file on a file system with large folios. The result also depends
    on the host's page cache: pages not read in yet, and dirty ones, which
    are written back once and are otherwise `EAGAIN`. A collapsed extent
    stays 512 ordinary pages, so `/proc/<pid>/smaps` shows no
    `AnonHugePages` or `ShmemPmdMapped` for it. Whether an extent of
    private anonymous memory has a page table is taken as whether a page of
    it has an entry or a marker. For shmem only the collapsing VMA's own
    `userfaultfd` registration counts, where Linux refuses holes if any VMA
    of the file, in any process, is registered for missing pages, and
    sysfs's `shmem_enabled` is taken as never `deny`. Linux can also fail a
    collapse for want of a free huge page (`ENOMEM`) or for a page in use
    (`EAGAIN`), which never happens here.
  - With `CAP_SYS_ADMIN`, `MADV_HWPOISON` refuses (`EIO`) a page of a file
    or of shared memory, which Linux poisons in the page cache, for every
    mapping and for the file. Of a page `fork` shares it poisons only the
    caller's entry, where Linux unmaps it from every process. The zero page
    gives `EBUSY` each time, where Linux marks the machine's zero page
    poisoned at the first. Nothing of the advice with `CAP_SYS_ADMIN` is
    differentially tested, as natively it would poison the host's memory.
  - `process_madvise` takes for the caller's own memory only the advice
    `madvise` takes, and another process's ranges are only checked to be
    mapped, but for `MADV_COLLAPSE`. It refuses advice Linux does not know
    before any range (`EINVAL`), as Linux master does; the CI's kernel
    checks it with each range, so with no ranges, or only empty ones, it
    gives 0 there.
  - A program's ELF segments are backed by the bytes the loader read at
    `execve`. The program's own file cannot be written while it runs
    (`ETXTBSY`), but Linux gives its interpreter's back for writing once it
    is loaded: a later write to that file is not seen in a segment page
    nothing wrote yet, and a page past the end at `execve` stays `SIGBUS`
    when the file grows, where Linux maps both from the page cache.
  - The first program runs no interpreter that only its standard streams
    hold (`#!/proc/self/fd/0`, `ENOENT`), where Linux runs the file.
  - A call that reads one path through a descriptor's link
    (`/proc/self/fd/3/name`) and another that names the same file by the
    same text (`link("/proc/self/fd/3/name", "/top/d/name")`, with 3 on
    `/top/d`) searches the directories above the descriptor's for both, so
    the first may be `EACCES` where Linux searches from the descriptor's
    directory alone; the second is searched from the root, as on Linux.
  - A fault of a `memfd_secret` page takes the faulting process's
    `RLIMIT_MEMLOCK` as of its last system call (its creator's before
    one), and the pages count only `memfd_secret` files and `io_uring`'s
    registered buffers, rings of buffers and regions, where Linux's `locked_vm` of a user also counts
    `perf`'s buffers and the like.
    Kernels without the change that counts them as they are faulted in
    (97d34aa65c29, "mm/secretmem: properly account locked pages") count
    its mappings as locked instead: `mmap` gives `EAGAIN` past the limit,
    and `msync` with `MS_INVALIDATE` of the mapping gives `EBUSY`, where it
    succeeds here, as on kernels with the change.
  - The interval timers of CPU time and `RLIMIT_CPU` count as Linux's do:
    `ITIMER_VIRTUAL` the process's user time, and `ITIMER_PROF` and
    `RLIMIT_CPU` its whole CPU time. The user time is the share the split
    of the CPU time into user and system time, approximated as above,
    leaves. Where the host
    cannot measure a thread's CPU time, as in WebAssembly, that is wall time,
    so they also count the time a thread sleeps or waits, all of it once it
    wakes. They are looked
    at as a thread makes a system call and at least every 100,000
    instructions it runs, not at each tick as on Linux, and a tick is taken as 1 ms, the
    CI runners' `CONFIG_HZ`. Only a thread that ran since it last looked
    expires them, as Linux's tick runs on the task that runs: one only woken
    in a wait leaves them to the others. One that has run less than a tick
    since it last slept leaves them to another thread that runs, as a tick
    seldom finds a task woken a moment ago, and with none running sees them
    a tick late; a timer may so come up to a tick late. POSIX timers on the CPU-time clocks count
    and are looked at the same way, and so does a sleep on the process's
    CPU clock, which the sleeping thread looks at every tick; where that is
    wall time, the sleep counts its own time too, so a process alone ends
    it after the wall time it asked for.
    A timer on another process's CPU time is looked at as that process's
    threads make system calls, the same way. A process's CPU time, read or
    set from any of its threads or from outside it, is each running
    thread's as of then, where Linux counts all but the calling thread's as
    of its last tick, at most a millisecond before on the CI runners (a
    thread's own clock is exact on Linux too); so it can be ahead of
    Linux's by as much. A thread's CPU time is as fine as the host shows
    another thread's: 1 ns on Linux, 1 µs on macOS, and on Windows its
    scheduler's tick, about 15.6 ms.
  - The time cannot be set: `settimeofday`, `clock_settime` and an
    `adjtimex` or `clock_adjtime` that changes something (on any clock but
    an auxiliary one) give `EPERM` even to a caller with
    `CAP_SYS_TIME`, where Linux sets the clock, its time zone or its NTP
    state. The guest's clocks are the host's, which every other program on
    the host shares, and a guest's root is not the host's: setting them
    would change the time of programs outside the guest. So the NTP state
    is only ever read: the host's on native Linux,
    and elsewhere the one Linux starts with. The host's state
    is read at each call, so two reads can differ when the host's time
    daemon changes it in between (chrony, for one, moves the tick by a few
    microseconds); a comparison with a native run therefore matches only
    while the host leaves it as it is. Where the host's sandbox refuses
    even that read (Docker's default seccomp profile without
    `CAP_SYS_TIME`), a native `adjtimex` gives `EPERM`, while here it reads
    the state Linux starts with.
  - The auxiliary clocks (`CLOCK_AUX`, see [Features](./features.md)) take
    a new rate at once, where Linux steers its clock to it tick by tick.
  - A set of the host's realtime clock is seen as the host tells of it
    on Linux, macOS and Windows. In WebAssembly, as a browser tells a page
    of no set of its clock, it is seen by comparing the realtime clock with
    the monotonic one as timers are looked at, so a set by less than 2 ms
    (`Date.now()` and `performance.now()` count milliseconds), or by less
    than a thousandth of the time since the last look, is not seen, where
    Linux cancels a `TFD_TIMER_CANCEL_ON_SET` timerfd for any set; a POSIX
    timer kept on the realtime clock (an absolute one, or a relative one on
    `CLOCK_REALTIME_ALARM` or `CLOCK_TAI`) sees a set as the process next
    looks at its timers, where Linux fires it as the clock is set. When the host is
    suspended, a `CLOCK_BOOTTIME` timerfd's expiry that an epoll notices
    later is placed on its ready list by how far the timer's clock was
    ahead of the monotonic one when it was last looked at, where Linux
    places it at its own time. This is being implemented. The guest cannot set the clock,
    nor can CI's runner, so unit tests that set a fake host's clock cover
    it; the latest-kernel virtual machine, whose clock may be set, compares
    POSIX timers, timerfds and sleeps across sets with a native run too
    (`diff_signals_time`'s `clock_sets`, see
    [Quality](../design/quality.md#the-latest-kernel)).
  - The host's I/O ports cannot be used: `iopl` above level 0 and `ioperm`
    turning ports on give `EPERM` even to a caller with `CAP_SYS_RAWIO`, as
    a kernel locked down against port access gives, where Linux without
    lockdown grants them. Process accounting cannot be turned on: `acct`
    with a file gives `EPERM` even with `CAP_SYS_PACCT`, without reading
    its name, where Linux opens the file (so a bad pointer gives `EFAULT`,
    a missing file `ENOENT` and one that is not regular `EACCES`) and writes
    a record as each process exits.
  - The kernel log that `syslog` reads is always empty, where Linux's holds
    its boot messages, and `kernel.dmesg_restrict` is always 1 (there is no
    `/proc/sys/kernel/dmesg_restrict`, `/proc/kmsg` or `/dev/kmsg`).
    `sysfs` knows only ten file system types, where Linux has dozens, so
    their indexes differ from Linux's though not their order. There is no
    AppArmor or SELinux: `lsm_list_modules` lists four modules, and
    `lsm_get_self_attr` finds no attribute where Linux gives AppArmor's
    context.
  - The kernel is always locked down for integrity, where Linux without
    Secure Boot is not: a module or kexec image is never loaded, even one
    signed by a key Linux trusts, and a module's PKCS#7 signature is not
    parsed, so a malformed one gives `EPERM` where Linux gives `EBADMSG`.
    `finit_module` does not decompress a `MODULE_INIT_COMPRESSED_FILE`
    module, and neither it nor `kexec_file_load` refuses a file open for
    writing (Linux's `ETXTBSY`). A restart by `reboot` in the first PID
    namespace ends the run rather than starting it again.
  - There is no swap and no quota: `swapon` of a host file gives `EINVAL`
    where Linux on ext4 swaps on a file with a swap signature, and
    `quotactl_fd` of a host file gives `ENOSYS` where ext4 answers.
  - `/dev` is the devtmpfs as the kernel mounts it while it starts, with
    the size and inodes a tmpfs has by default, so mountinfo shows neither
    `size=` nor `nr_inodes=` among its options.
    A machine often shows both there, as its memory grew after that mount or
    user space set others (systemd). Only the nodes `/dev` has here count
    among its inodes, fewer than a machine's.
  - In a mount namespace that `fsmount` with `FSMOUNT_NAMESPACE` gives with
    the devtmpfs as its root, a descriptor of `/proc` opened before entering
    it is used by its path, which leads into the devtmpfs (`ENOENT`), where
    Linux looks up from the `/proc` it was opened on.
  - A file handle (`name_to_handle_at`, an inotify watch's in
    `/proc/self/fdinfo`) has the generation 0 (1 for a memfd), where tmpfs
    picks a random one for each inode. A file of a host's directory is taken as one of a
    file system without NFS export (`EOPNOTSUPP`, or the `FILEID_INO64_GEN`
    identifier with `AT_HANDLE_FID`), where Linux gives the handle of that
    file system (ext4's, say). `open_by_handle_at` decodes only pidfs's
    handles and, with `CAP_DAC_READ_SEARCH`, those of the in-memory root's
    tmpfs, of a file a name still links (Linux also opens one that is
    unlinked but open); on another mount (a host's directory, a memfd's) it
    gives `ESTALE`. A caller without `CAP_DAC_READ_SEARCH` gets `EPERM`
    there even for a directory with `O_DIRECTORY`, where Linux 6.10 and
    later let one with `CAP_SYS_ADMIN` over the mount in. A namespace file
    has no nsfs handle (`EOPNOTSUPP`, where Linux 6.18 gives one of type
    `FILEID_NSFS`), so nothing decodes on nsfs (`ESTALE`).
  - A process the first process makes with `CLONE_PARENT` has its parent
    outside the emulator (`getppid` gives 0), and is gone as it exits; on
    Linux that parent gets the signal of its exit and waits for it.
  - A pidfd's `PIDFD_GET_*_NAMESPACE` requests follow Linux's master where
    it fixed Linux 7.0: a task outside the caller's PID namespace is
    `EREMOTE` (ee8323fdc827), where 7.0 and the kernel of the x86-64 CI
    runners open its namespaces, so the differential tests leave this out;
    and a zombie the caller may not read is `EACCES` (9688a4680293), where
    7.0 gives `ESRCH`. A zombie that is not dumpable is `EACCES` too (one that shared its
    memory is what those still in it set), as
    the flag outlives its memory since 6b1c66c9 (7.2); only a unit test
    covers that. A PID namespace file's `NS_GET_PID_FROM_PIDNS` and its kin
    follow master too: a number no task has is `ESRCH` (725ecd80688b),
    where 7.0 gives `ENOTTY`. The runners' kernel has 9688a4680293 and
    725ecd80688b. `PIDFD_GET_INFO` never reports a dumped core
    (`PIDFD_COREDUMPED`, `coredump_signal`, `coredump_code`), which
    Linux records only when `core_pattern` pipes the core to a program or a
    socket, not for the file `core` written here, and a thread's pidfd does
    not get its process's, as later kernels give it (3209535cd39e).
  - System V IPC's `IPCMNI` is always 32768, as without the
    `ipcmni_extend` boot option.
  - The POSIX message queues' filesystem cannot be mounted anywhere else:
    `/dev/mqueue` always shows the first IPC namespace's. Through it,
    `open`, `stat`, `access`, `getdents`, `unlink`, `rmdir`, `statfs`,
    `mkdir`, `mknod`, `symlink`, `link`, `rename`, `chmod`, `chown`,
    `utimensat` and `truncate` work as on Linux, but only on a path that names
    `/dev/mqueue` itself: one that reaches it through a symbolic link
    elsewhere is looked up on the host. An `open` with `O_CREAT` of a name of
    more than 255 bytes there with a slash after it is `ENAMETOOLONG`, and
    with a `.` or `..` after it `ENOENT`, where Linux has `EISDIR` and
    `ENAMETOOLONG`. `fallocate` takes a queue, where Linux
    refuses it, and tells no watch of the queue. What `sendfile`, `splice` and
    `copy_file_range` do with a queue to write to has been compared with
    Linux only for a `sendfile` and a `copy_file_range` from a queue. From
    one, they are refused as Linux refuses them, but for two cases: a
    `copy_file_range` between a queue that `mq_open` opened and one that a
    path opened gives `EXDEV`, where Linux gives `EINVAL`, and 0 for no
    bytes; and a ring's splice from a queue has not been compared with
    Linux. A read
    or write of one by a ring completes at once, where Linux has it wait for a
    message or for room (with `O_NONBLOCK`, only a write, and a read that got
    fewer bytes than it asked for but not none), and tells a watch only of a
    queue that a path opened. These are in progress. The first namespace's root has the
    host's boot time until a queue is made or unlinked there, where Linux's is
    when the kernel made it as it booted, a little later.
  - A `SIGEV_THREAD` cookie takes 960 bytes of its netlink socket's
    receive buffer, its `truesize` on the CI runner's kernel, while the
    socket's other datagrams take their length, where Linux counts their
    `truesize` too, so a socket may hold more of them before it is full.
  - Keys have no `big_key`, `asymmetric`, `encrypted` or `trusted` types, no
    Diffie-Hellman, public-key or watch operations (`EOPNOTSUPP`) and no
    `/sbin/request-key` to construct a key. The first process starts with
    no session keyring, where a login gives one, and the kernel's own
    `.builtin_trusted_keys`, BPF, dm-verity and fs-verity keyrings are not
    there (`ENOKEY`). The garbage collector's work (unlinking invalidated
    keys, and keys `kernel.keys.gc_delay` seconds after they expire) is
    done as the next key call begins, not by a worker of its own, and a
    key whose last link goes is gone at once, its quota given back and its
    owner's `/proc/key-users` line one key shorter and its `/proc/keys`
    line gone, where Linux frees it a little later and counts it there
    until then; a thread keyring follows only the file-system IDs that
    `setfsuid`, `setuid` and the like change. Credentials that a thread
    lets go of, as it ends or changes them, let go of their keyrings at
    once, where Linux does so after an RCU grace period, so a keyring's
    usage in `/proc/keys` drops a little later there.
    What else keeps credentials in Linux, and with them their keyrings, is
    in progress: an io-wq worker does not keep those it was made with here,
    so a keyring those credentials held shows a usage one lower than in
    Linux if the thread that had them changed them since, or ended.
  - A traced thread that has exited, other than its process's leader, is gone
    from `/proc` and for `tgkill` (`ESRCH`) at once, though its tracer has
    not waited for it. In Linux it stays a zombie until then.
  - `PTRACE_ATTACH` and `PTRACE_SEIZE` of a process that is running
    `execve` answer at once, by what the process is then. Linux has them
    wait for the `execve` and answer by what it is after it, so that one may
    succeed here which Linux refuses (`EPERM`): one by the number of a
    leader that another thread's program replaces, whose trace then ends
    with the leader, or one the process let trace it (`PR_SET_PTRACER`).
    And one is refused here (`EPERM`) which Linux lets through: one without
    `CAP_SYS_PTRACE` that comes while an `execve` is to give the process IDs
    or capabilities, if that `execve` then fails, or if the caller may
    attach to the process as it is after it.
  - A `PTRACE_INTERRUPT` that comes while the tracee is in a stop, or just
    after its tracer resumed it, is lost, but in `PTRACE_LISTEN`'s stop. In
    Linux the tracee stops again once that stop is over.
  - A process whose threads each end with `exit` has the status of the
    thread that is gone last. In Linux it is that of the thread that began
    its `exit` last. The two differ when a thread is held in its exit while
    another ends, as by a tracer in the `PTRACE_EVENT_EXIT` stop.
  - A `SIGKILL` sent while a process writes its core dump does not cut the
    dump short, and the process ends by the signal that dumped it, with 0x80.
    Linux 7.4 ends it by `SIGKILL`, without 0x80.
  - `ptrace` requests the features do not list give `EIO`. `PTRACE_ARCH_PRCTL` has only the `fs` and `gs` bases,
    as the emulator's `arch_prctl`, and gives `EINVAL` for the rest.
    `NT_X86_XSTATE` gives `ENODEV`, as on a CPU
    without XSAVE, which the emulated CPU does not offer. A data
    breakpoint on a `rep` string instruction stops after the iteration that
    touched its range, as the architecture defines it; a CPU's fast-string
    operation may report it some iterations later.
    A read breakpoint on the 48 bytes at the end of an `FXRSTOR` area,
    which the architecture leaves to software, is not hit, as `FXRSTOR`
    reads only the 416 bytes it restores; an AMD CPU reads them too, and
    stops there.
    A write breakpoint on a byte that `MASKMOVDQU`'s mask leaves out is not
    hit either, as no byte there is written; an Intel CPU stops there, and
    an AMD CPU does not.
    A `cs` or `ss` selector a tracer writes other than the 64-bit user ones
    is kept and shown, but the tracee runs on in 64-bit mode, where Linux
    would run it in that segment or fault.
  - `mincore` counts a page of a file as in memory whenever it lies within the
    file, where Linux asks its page cache.
  - A memory policy that `mbind` gives a shared mapping belongs to that
    mapping, where Linux keeps it with the shared memory itself, for every
    process that maps it. `/proc/<pid>/numa_maps`' `active=` counts the
    pages referenced since they were mapped or `clear_refs` cleared them
    (`smaps`' `Referenced`), as there are no LRU lists here, where Linux
    counts the pages on its active lists, which it moves pages between as it
    ages them.
  - An `mprotect`, `mlock`,
    `madvise`, `mseal` or `userfaultfd` registration that gives part of an
    attachment back the flags of the piece next to it makes a piece of its
    own, which counts as an attachment, where recent Linux moves the
    boundary between the two.
- **Extended attributes**: a mounted host directory behaves as a file system
  without them, so reading finds none (`ENODATA`) and writing gives `EOPNOTSUPP`.
  In memory, a file's `system.*` attributes do not exist (`EOPNOTSUPP`), so it
  has no POSIX ACLs (`system.posix_acl_access`) where tmpfs has them.
- **Names past a link in `/proc`**: a call that makes, moves or removes a name
  past such a link does not judge `.`, `..` or a slash in or after the path,
  the permissions there, or a read-only mount in every case as Linux does. An
  `lstat`, and an `open` with `O_CREAT | O_NOFOLLOW`, of a symbolic link that
  leads there, with `/.` after it, is `ENOENT` whatever is there. All are being
  implemented.
- **Paths past a directory that is gone**: from the descriptor of a removed
  directory, or of a process's `/proc` directory once the process has ended, a
  path with `..` or a name, and one by its link in `/proc/self/fd` with a slash
  after it, is mostly `ENOENT`, where Linux goes on from the directory. From
  the descriptor of a directory that another file system covers now, `.` and
  any other path go on from what is at the directory's path. So they do from
  one opened through a proc file system or a devtmpfs mounted elsewhere, or
  through a bind mount of the kernel's `/proc` or `/dev`, once that mount was
  taken away. From one in a proc file system that was mounted on `/proc` itself,
  `..` then leads out of it, to what is in `/`. And an open of `/proc` with a
  tmpfs, a sysfs or a directory mounted on it opens the kernel's own directory,
  and one of another process's `fd` directory in `/proc` with `/.` after it does
  not ask for the permission to search that directory. All are being implemented.
- **Where an unnamed file is made**: an `open` with `O_TMPFILE` looks for its
  directory by path once more. It makes no file, mostly with `EOPNOTSUPP` or
  `ENOENT`, by a symbolic link that leads through a link in `/proc` to a
  directory elsewhere, such as one to `/proc/self/cwd/dir`, by a descriptor's
  link in `/proc/self/fd` or by an empty path, where Linux makes one in that
  directory, or gives `EROFS` on a read-only mount. In a removed directory
  Linux gives `EPERM`. The link in `/proc/self/fd` of a file made by way of a
  symbolic link names that link, not the directory it leads to. With something
  other than a proc file system on `/proc`, neither `/proc/`, with a slash, nor
  a name after it makes a file. And an `open` of `/dev`, or of a devtmpfs mounted
  elsewhere, is `EOPNOTSUPP`, where Linux makes a file. All are being
  implemented.
- **The first name of an unnamed file under Landlock**: in a Landlock domain,
  `linkat` gives a file that `O_TMPFILE` made no name, with `ENOENT`, where the
  new path has a `..` at the root of a tree that `open_tree` cloned, where a
  short path leads through a symbolic link to a directory, on a mount made
  while the guest runs, whose full path reaches 4096 bytes, or where a symbolic link on the way
  is exchanged during the call. Linux gives the name. This is being
  implemented.
- **`OPENAT2_REGULAR` of a device with a slash after its name**: an `openat2`
  gives `ENOTDIR`, where Linux gives `EFTYPE`. This is being implemented.
- **Rename flags**: on a Windows host, `renameat2` in a mounted directory
  takes neither `RENAME_NOREPLACE` nor `RENAME_EXCHANGE` (`EINVAL`), as a
  Linux filesystem without them.
- **File owners**: in a mounted host directory, the owner and group that
  `chown` gives a file, and those of a file a guest makes there, are kept
  only while the emulator runs, not on the host file. The next run sees
  every file there as root's again.
- **proc file systems, in part**: Landlock checks a file of a proc file system mounted inside a
  directory the kernel makes (`/proc`, `/dev`), or of a bind mount of `/proc`
  there, by its path in the kernel's own `/proc` (an open by a link in
  `/proc/<pid>/fd`, or by a `cwd` or `root` link, asks for the directories
  above the mount the file was opened through, or the directory is on, as
  well). A call that takes two
  paths or descriptors, one through a proc file system `mount` or
  `fsmount` made, reads the other through that file system's view too
  (which can only matter where both are in `/proc`, which most such calls
  refuse). More are being implemented. `stat` through a `cwd` or
  `root` link that leads into another proc file system than the link's, or
  that has a slash after it, can show another device and inode than the
  directory's. In a proc file system `mount` made, a name after such a link
  (`/tmp/p/<pid>/cwd/tmp`) is `ENOENT`, where Linux goes on from where the
  link leads, or refuses it (`EACCES`) to one that may not read the process.
  And there a `..` after a file or a name that is not there
  (`/tmp/p/version/..`) opens the directory, where Linux gives `ENOTDIR` or
  `ENOENT`, as `/proc` itself does here; an open with `O_CREAT` tells
  `EISDIR` or `EEXIST` of it, and of a `.` after a file. So does `openat2`
  with `RESOLVE_*` flags by an absolute path, where `O_CREAT` can also open
  the file itself, and `RESOLVE_NO_SYMLINKS` does not refuse a link there
  (`/tmp/p/self`) with `ELOOP`. And a `..` out of
  such a file system, from a directory below its root (a process's `fd`), asks
  without those flags for no permission to search that directory (`EACCES`), but
  in `sysvipc`. With `RESOLVE_*` flags, from a descriptor of its root, it may
  find nothing (`ENOENT`). A path without
  those flags that leaves the kernel's own `/proc` by `..` for such a file
  system (`/proc/../tmp/p`) is `EACCES` where only the second refuses the
  caller (`EOPNOTSUPP` by way of `sysvipc`), and so is one through a bind
  mount of the caller's own `fd`, where Linux opens both. Where one proc file
  system is mounted on another at `/proc`, a covered one that is closed to the
  caller still refuses it (`EACCES`). An open without `RESOLVE_*` flags from a
  descriptor of a third, mounted elsewhere, may reach the one on `/proc`, and an
  open from a directory of such a file system, by a descriptor or as the working
  directory, goes on in what is mounted over its root since. With them, a file
  of another file system that is mounted in such a covered one is looked for by
  its path, which may lead to what the covering one has there. And with them, `..`
  from a descriptor of such a file system goes on by the file's path out of a
  mount that `MNT_DETACH` took away, where Linux stays at its root, or that is in
  another mount namespace, where Linux goes on in that one; a scoped walk
  (`RESOLVE_BENEATH`, `RESOLVE_IN_ROOT`) in one taken away that goes through
  `self/..` is not told `EAGAIN`, as Linux tells it. Where a file system of another
  kind is mounted on `/proc`, the names in it are looked for in the kernel's own
  (`ENOENT`), and `stat`, `chmod`, `chown` and `utimensat` of `/proc` itself reach
  the proc file system it covers.
  And a name or a slash after a `cwd` or descriptor link in `/proc` that
  leads into such a file system (`/proc/self/fd/N/uptime`) goes on in the
  kernel's own `/proc`.
- **A mount on a file in a process's `net`**: nothing is mounted there
  (`ENOENT`), as in Linux master (eeecea75ece2), where Linux 7.0 without that
  fix mounts on it and loses the mount at the next lookup. A unit test checks
  this; the differential tests do not compare it.
- **mount and umount2, in part**: `mount` makes only tmpfs, BPF and proc
  file systems and bind mounts, and mounts sysfs and the kernel's own
  devtmpfs again;
  any other type is `ENODEV`, as from a kernel without it, for `fsopen`
  too, but for devpts, which both make anew.
  In a devpts `mount` or `fsopen` made, a new
  directory or regular file is `EOPNOTSUPP`, as Linux master answers, where
  Linux 7.4 answers `EPERM` and `EACCES`; `rename` and `link` from one
  devpts to another are `EPERM`, where Linux answers `EXDEV`; and a
  `source` among the options of a `mount` that names no source is taken but
  not shown. The option `max=0` is `EINVAL`, as on Linux 7.4; the Linux 7.0
  of CI's runners takes it, so the differential test leaves it out and a
  unit test has it. Once its mount is detached, an open directory of it still lists
  its names, but `openat` and the other calls that take that directory's
  descriptor find none (`ENOENT`), where Linux opens them (in progress). `statmount` by a
  descriptor (`STATMOUNT_BY_FD`) of a file of a devpts `mount` or `fsopen`
  made describes the mount the descriptor keeps, but is `ENOENT` once that
  mount is detached, where Linux 7.4 still describes it, and before
  `move_mount` gives it a place (not measured; only unit tests have these). All devpts together have 4096 pairs, of which one mounted
  from another mount namespace than the first leaves 1024, as Linux's
  `kernel.pty.max` and `kernel.pty.reserve` start (not measured). A proc file system may be mounted, or moved
  with `move_mount`, on the generated `/proc` itself. Once Linux's checks
  before them pass, any other mount on or a move of the generated `/proc` or
  `/dev` (or a file in them, but for `/dev/shm`, the names root made in
  `/dev` and what is below these),
  a remount or `fspick` of `/dev/mqueue` (in progress; Linux 7.4 takes them),
  `pidns` on a new proc file system, `open_tree`'s copy
  of a link itself in `/proc` or `/dev`
  (`AT_SYMLINK_NOFOLLOW`), and a namespace with `/proc` or `/dev` as its
  root (`OPEN_TREE_NAMESPACE`, and `FSMOUNT_NAMESPACE` of a proc file
  system), give `EOPNOTSUPP`, so a program learns they are not supported, as
  does a mount of a file of another file system, or of a tmpfs, on a file or
  directory in a proc file system that `mount` made on `/proc`. Made at
  another place, such a mount shows there, but not by way of `self` or
  `thread-self` for a file of the caller's, nor once `pivot_root` or a move
  makes the place `/proc`. Not
  supported either is an idmapped mount (`mount_setattr`'s and `open_tree_attr`'s
  `MOUNT_ATTR_IDMAP`, after the checks of its user namespace's descriptor).
  The extended attributes of what a `cwd`, `root` or `map_files` link of `/proc`
  leads to are not reached by the link itself: reading one finds none, and a
  change is `EOPNOTSUPP`, where Linux takes those of the file (in progress).
  Three more differences of attributes in `/proc` are in progress. An extended
  attribute by a descriptor of a file of `/proc` asks the mode the file was
  opened with, not one changed since. `fstat` still shows an open file or directory of
  `/proc/sys` whose device, network or IPC namespace is gone, where Linux gives
  `ENOENT`. And
  `getxattrat` and its kind with an empty path, from a working directory in a
  `proc` mounted elsewhere than `/proc`, answer as for an ordinary directory.
  `fspick` through a link of `/proc` into another mount namespace
  (`/proc/PID/cwd`) is `EINVAL`, where Linux gives a context of that mount's
  superblock; this is being implemented.
  More differences of the calls that change mounts are being
  implemented. From a working directory outside of the process's root, a path
  that goes on after a link of `/proc` to a file outside of it too (`fd/3/.`)
  is `ENOENT`, where Linux finds the file, and `UMOUNT_NOFOLLOW` with a slash
  after the link (`fd/3/`) still takes the link itself. After a `cwd` link to
  a directory that a mount covers, names are those of the covering mount,
  where Linux's are the directory's; so a program that a mount covers is not
  bound by its `exe` link, nor is what `open_tree` copied by it attached (both
  `ENOENT`), nor is it linked by it (`EXDEV`), where Linux does all three.
  Where the mount is on the program itself, both take the file that covers it.
  `open_tree` of an `exe` link itself (`AT_SYMLINK_NOFOLLOW` with
  `OPEN_TREE_CLONE`) is `EOPNOTSUPP` in the kernel's own `/proc`, where Linux
  copies the mount of `/proc`. By a path without a link of `/proc`, `.` and
  `..` in another process's `fd` and `fdinfo` ask for no permission to look in
  them, where Linux gives `EACCES`.
  The differential test of `FSMOUNT_NAMESPACE`, new in Linux master, runs on
  the latest kernel alone ([The latest
  kernel](../design/quality#the-latest-kernel)). Unique mount IDs and
  namespace IDs count among this machine's alone, where Linux's are shared
  with the host's (the first namespaces' IDs are Linux's 1 to 8).
  `statmount`'s `propagate_from` is found from the namespace's root, as
  mountinfo's is; its `STATMOUNT_BY_FD` of a detached tree's mount is
  `ENOENT`, as Linux's is for one alone in its anonymous namespace, and
  finds a mount by where its file now is, in the caller's namespace, where
  Linux takes the file's own mount (one opened before a `setns` is looked
  for in the namespace the caller is in now). A file a bind mount of a
  generated file shows has, in `statx` and `/proc/self/fdinfo`, the mount
  ID of `/dev` or `/proc`, not the bind mount's. Of the mounts Linux has under
  `/proc` and `/dev`, the table has `/proc` and `/dev` themselves, devpts
  on `/dev/pts`, the tmpfs on `/dev/shm` and mqueue on `/dev/mqueue`, not
  `/proc/sys/fs/binfmt_misc`, and it has none of those its init mounts
  under `/sys` (such as cgroup2 on `/sys/fs/cgroup`). In a namespace of a less
  privileged owner a bind mount of `/proc` without `MS_REC` is made, where
  Linux refuses it (`EINVAL`) if it has a locked mount below, as
  `binfmt_misc`'s. A file system context makes only a tmpfs, a BPF, a
  proc file system, a devpts, and sysfs and the kernel's own devtmpfs again, as `mount` does,
  and logs no message but those of its parameters and of a
  reconfiguration; one of a superblock from start-up
  takes only the common flags (`ro`, `sync`, ...). A detached tree from
  `open_tree` belongs to the table of the mount namespace it was made in,
  where Linux gives it an anonymous namespace of its own: after an
  `unshare(CLONE_NEWNS)` its descriptor no longer reaches it, and only a
  tree from the caller's namespace attaches. Once `move_mount` attached it,
  a path from a descriptor opened in it before is `ENOENT`, and that
  descriptor and a program run from it keep the names they had in the tree,
  where Linux finds the files and names them where the tree is, or as removed
  once they are; a bind of either, and `move_mount` of a copy that `open_tree`
  makes of one, is `ENOENT`, where Linux makes the mount. Below a directory's
  descriptor whose mount was unmounted, names are looked up only while something
  else still uses that mount, from the namespace it was in and in a directory
  that is not removed; otherwise a path from it is `ENOENT`, where Linux still
  finds the names. A link in `/proc/<pid>/fd` to any of these directories that
  another link of `/proc` leads to (`/proc/self/root/proc/self/fd/3/name`) gives
  `ENOTDIR` for `ENOENT`. This is planned.
  `move_mount` of such a descriptor, or of one of a file removed in
  the tree, is `ENOENT` too, where Linux gives `EINVAL` for one that is no
  mount's root. Nor is a descriptor of a removed file, whose name another hard
  link of the file took since, told as removed: its link in `/proc/self/fd`
  reads the name without `(deleted)`, and the file is bound, and a copy of it
  attached, where Linux gives `ENOENT` (planned). It goes at the next change of
  the mounts after its descriptor's last close, not at the close. A detached
  tree gets no copy of a mount propagated to its peers. The mounts from
  start-up are private, where Linux's root is often shared (`shared:1`, and
  `master:1` in a mount namespace of another user namespace). Peer group
  numbers count from 1 among this machine's mounts alone, where Linux's are
  shared with the host's. `propagate_from:` is found from the namespace's
  root, not the reader's after `chroot`. `MS_RDONLY` (`EROFS`), `noexec`,
  `nodev` and `nosuid` are enforced, and so are a tmpfs mount's `size`,
  `nr_blocks` and `nr_inodes`, and a page a fault brings into a file of a
  tmpfs mount or a memfd counts in its blocks, as `shmem_fault` charges
  it, one past the mount's size being a `SIGBUS`, with a large folio's
  others on a mount with `huge=`. Not yet so: a large folio is mapped a
  page at a time, so `/proc/<pid>/smaps` and `/proc/meminfo` count no
  `ShmemPmdMapped`, `FilePmdMapped` or `ShmemHugePages` for it and a
  fault maps (and counts in `Rss`) only the pages around it, not the whole
  folio; a large folio always comes, where Linux
  takes a smaller one when memory has no free extent so large; and none
  is split under memory pressure but to make room for another. Its extended attributes
  take none of the inodes' room (`ENOSPC` from `setxattr` past it, as
  `shmem_xattr_handler_set` counts them, does not happen); the root from
  start-up has no limit but
  `fallocate`'s, the memory reported. Not enforced either are the atime
  flags, `sync`, `dirsync` and `mand`; no mount here holds a
  device node but a host directory's (`mknod` of one is `EPERM`), so
  `nodev` only refuses those;
  `mpol`, `noswap` and the quota options are taken, checked as
  Linux checks them (a remount that turns on `noswap` or quotas, or
  changes a quota limit, is `EINVAL`) and shown, but do nothing, and
  `casefold` and `strict_encoding` are not supported (`EINVAL`), where
  Linux's tmpfs can ignore case. A remount read-only of a whole file system
  from start-up (the root, a host folder, `/dev`, or `/dev/mqueue` by a bind mount of it) is not refused for a file that
  is unlinked but still open (Linux's `s_remove_count`); this is being implemented.
  Nor is one refused while a process has a removed directory of the file system
  as its root since `chroot` (`EBUSY` on Linux). A `chmod` or `chown` of a path,
  and an open with `O_TMPFILE`, may still go through just after the mount became
  read-only, where Linux's holds write access to the mount until it is through;
  so may any change by a path in the file systems from start-up where a host
  folder is one of them. An open of a FIFO, or of a program to run, whose name is
  replaced just as it is looked up can keep the new file in use; the FIFO then
  tells how many names that one has. These are being implemented.
  A path with a name longer than 255 bytes is `ENAMETOOLONG` at once, where
  Linux first comes to what is wrong before that name (`ENOENT`, `ENOTDIR`), as
  a walk through a symbolic link does here, and as `mkdir`, `symlink`, `mknod`,
  `link` and an `open` with `O_CREAT` do where the name too long is the last
  one, the name to make, and no symbolic link, `.` or `..` comes before what is
  wrong (after one, they may still answer `ENAMETOOLONG`); a
  `link` of one of the kernel's files may still answer `EXDEV` first, and so
  does a `link` of a file without a name to any new name in `/proc` or `/dev`,
  where Linux first tells what is wrong with that name (`EEXIST`, `ENOENT`,
  `ENOTDIR`). Where the walk also goes through a link
  of `/proc` (`/proc/self/cwd`), into `/proc` or `/dev`, or by an `openat2` with
  `RESOLVE_*`, the error may be another than Linux's there too: `ENAMETOOLONG` too
  early, or `ENOENT` in place of `ENAMETOOLONG` or `ENOTDIR`. Under a `chroot`, a path
  that would go up by `..` past its root can follow more than 40 links (`ELOOP` on
  Linux). These are being implemented.
  A remount of a mount from start-up changes only its superblock's common
  flags: a `hostfs` one takes no option but the common ones
  (`EINVAL`), and the root's tmpfs options are checked but keep nothing.
  `fchmod`, `fchown`, `futimens`, the same changes, `setxattr`, `removexattr`,
  `file_setattr` and an open by a link in `/proc/self/fd`, and `fsetxattr`, `fremovexattr`, `FS_IOC_SETFLAGS` and
  `FS_IOC_FSSETXATTR` (also of a file that keeps no flags, before `ENOTTY`)
  ask the mount the file was opened on for `EROFS`, `mmap` asks it for
  `noexec`, and `fstatfs` tells of it, wherever that mount is now, as on
  Linux. An open file keeps such a mount in use, so `umount2` of it is `EBUSY`.
  The terminal that `TIOCGPTPEER` opens does so where its master was opened by a
  `ptmx` in a devpts, but not by `/dev/ptmx` or by a `ptmx` that is mounted
  alone. Once the master's mount is moved, detached or covered by another file
  system, `TIOCGPTPEER` is `ENOENT`, where Linux opens the terminal (and names it
  from its devpts's root, `/0`, once detached); with another devpts in the
  place by then it is `ENODEV`, as on Linux for a master opened by a
  devtmpfs's `ptmx`, where Linux still opens the terminal of a master opened
  by the devpts's own. A mount on
  a terminal's name can still be unmounted by that name once the terminal's
  master is closed, where on Linux the name is gone (`umount2` is `ENOENT`) and
  the devpts below stays in use (`EBUSY`). These are being implemented.
  A descriptor that an open through the `cwd` or `root` link of a process's
  `/proc` directory gives is on the mount its path names now, where on Linux
  it is on the mount that directory is on: so with another mount on that
  place since, or for a process in another mount namespace, a call by the
  descriptor asks another mount. `access` with `W_OK` by the `cwd` or `root`
  link itself never finds a mount read-only (`EROFS`), where Linux asks the
  mount the directory is on. `access` with `X_OK` by the `map_files` link of
  a mapping of huge pages (a hugetlbfs memfd, `MAP_HUGETLB` memory, a
  `SHM_HUGETLB` segment) asks the mount of `/proc`, which runs nothing, and
  is `EACCES`; this was not compared with Linux, as the test machines have
  no huge pages. These are being implemented.
  `truncate` or an exec by a link in `/proc/self/fd` to a file that still has a
  name there finds the mount by the path the file was opened at, or by where it
  now is, so a remount or a mount on that path since the open counts, where
  Linux's keep the file's own mount. For `truncate` the kernel's own files of
  `/proc` are asked by the mount they were opened on, but for an `fdinfo` file
  and a thread's `comm`, which still go by the path, as a message queue does.
  So does an open by such a link of a file in a host folder where the host is
  not Linux, as such a host opens a file again only by its path. The link of an
  `O_PATH` descriptor of a symbolic link leads the calls on extended attributes
  and `file_getattr` and `file_setattr` to whatever has that symbolic link's
  path now, and, once that is another file, to the mount that path is on,
  where Linux's leads to the symbolic link itself. An open by the
  link of an `O_PATH` descriptor of a FIFO that was removed, or that no path
  shows, since its mount is detached or another file system covers it, gives a
  descriptor that is no pipe. A mode, owner or times given by the descriptor
  of an open FIFO show in its open ends, but reach its file only while the
  path it was opened at still names it: not once it was renamed or another
  mount covers it, where `stat` by another path shows the old ones. Those
  given by an `O_PATH` descriptor of a FIFO reach its file and do not show in
  its open ends, and a `chmod` or `chown` by a path gives the open ends both
  the mode and the owner its file has, so an earlier change that only they
  took is lost. An open FIFO of a host folder always tells of one name. On Linux
  the file and its open ends are one inode. This is being implemented.
  `MNT_EXPIRE`'s mark is cleared by a lookup that ends on the mount and by
  the close of a file on it, but not by a lookup that only passes through
  it, as Linux's every `mntput` does.
  A file given at start-up that is kept in memory shows in the `--mount` at
  its place, but a `rename` or `link` between it and a name among the host's
  files there gives `EXDEV`, where one Linux mount takes both. A bind mount of
  what that `--mount` covers shows the file too, where Linux shows the covered
  directory without it: the file has another device there, and one moved onto
  it there shows in the `--mount` as well. This is being implemented.
  A name opened from a directory that something has since been mounted on
  (`openat` with its descriptor, a relative path in it as the working
  directory) is looked up in what covers it, where Linux opens the file of the
  covered directory. With `RESOLVE_NO_XDEV` the open gives `EXDEV` where the
  name leads to a mount on what covers the directory. A name from a directory
  opened before the process took another mount namespace (`unshare`, `setns`),
  also as the working directory since `fchdir`, is looked up by its path in the
  new namespace, where Linux goes on in the mounts of the old one; so `mount`
  changes the new namespace's mount there, where Linux gives `EINVAL`. This is
  being implemented.
  A name opened from a descriptor of a bind mount of `/proc` that goes on past a
  link of a process's directory (`self/root/etc/passwd`) gives `ENOENT`, where
  Linux opens the file it leads to. This is being implemented.
  Where one `--mount` lies inside another, its place shows the outer one's own
  directory after `pivot_root` to another root and back, and in the namespace
  `open_tree` makes with `OPEN_TREE_NAMESPACE | AT_RECURSIVE`, where Linux shows
  the inner mount. This is being implemented.
  The mounts from start-up (the root and each `--mount`) cannot be
  unmounted: `umount2` gives `EINVAL` when one is locked (in a mount
  namespace a new user namespace made, where the root is locked too, as
  Linux's `/` is a locked mount on its rootfs) and `EBUSY` otherwise, and
  `MS_MOVE` of one gives `EOPNOTSUPP`: the lower filesystem shows each
  `--mount` itself, so taking one away would show it again, not the
  directory under it. For the same reason `move_mount` with
  `MOVE_MOUNT_BENEATH` beneath one gives `EOPNOTSUPP`, and so does one
  beneath the namespace's root on the mount below it (from start-up, or
  after `pivot_root`) of a source not in the root's tree, as that mount here
  takes no mounts, where Linux master (ccfac16e0be5) mounts the source on
  it. Beneath the mount on an empty namespace's nullfs it works, as on
  Linux. After `pivot_root` the old root can go, but a `--mount` under it
  still stays, and a new root that is a `--mount` shows its files at its old
  place under `put_old` too, where Linux shows the directory it covered. The
  generated `/proc` and `/dev` stay at the root's `/proc` and `/dev` after
  `pivot_root`, where Linux's go to `put_old` with the old root, and at
  `/proc` and `/dev` in a namespace from `open_tree`'s
  `OPEN_TREE_NAMESPACE`, where Linux has them only where the copy has their
  mounts, and in an empty namespace (`UNSHARE_EMPTY_MNTNS`,
  `CLONE_EMPTY_MNTNS`), where Linux has none, though a listing of its root
  shows neither. `umount2` of either gives `EINVAL`, where Linux unmounts
  it. A move or a `pivot_root` takes the roots and working directories
  along, but an open descriptor keeps the path it was opened at for what it
  does by path (`fchdir`, a lookup from it).
  A detached
  mount's open files keep working, and so does a working directory or a
  root on it, but a descriptor of a directory in it is used by its path,
  which no longer leads there (`fchdir` to it, a lookup from it). For the
  same reason a lookup from a working directory entered before a mount was put
  on top of it, or from one in a mount moved beneath another
  (`MOVE_MOUNT_BENEATH`), finds the files of the mount on top, where Linux
  finds those of the mount it entered; once `MNT_DETACH` takes the mount on
  top away, it is on the mount it entered again, as on Linux.
  `umount2`, `mount` and the calls beside them take a link in
  `/proc/<pid>/fd` by that path too: once the mount the file was opened on is
  moved or detached and another is in its place, they act on that one, where
  Linux acts on the moved one and gives `EINVAL` for a detached one. A mount on
  a directory that a rename in another mount namespace takes out of the
  directory a bind mount shows stays listed in `/proc/self/mountinfo` at its
  old place, also after a rename brings the directory back under another name;
  Linux lists it only while the bind shows its directory, at the place it has.
  A mount ID is the lowest free one
  from 21, and the root's parent is shown as 1. A bind mount keeps its source by
  path, not the file itself (being implemented for files in memory). Once the source is
  removed, `stat` of the mount's place still tells of it as it was then (as it was when
  bound, if a program outside the emulator removed it from a host directory) and `umount2`
  takes the mount away. That status stays as it was the first time the name was gone, also if
  the source gets the name back from another hard link and loses it again, and on a host that
  does not number its files it is that from when it was bound; Linux shows the file as it is.
  If a program outside put another file in the source's place and the host gave that the same
  number, and nothing looked at the mount in between, the mount shows that one's status once
  the guest removes it. And mountinfo marks its root `//deleted`, as Linux does (for one that a program outside removed, once
  the mount's place was looked at). But opening,
  `chmod`, `truncate` and `open_tree` give `ENOENT`, and opening with
  `O_CREAT` makes the source anew; Linux keeps the
  file with its contents, or the empty directory. Once another file or directory has the
  source's name, by a rename over it or made anew, the mount shows that one, without that
  mark, and can be bound, moved and mounted on: writes through
  the mount go into the new file, and names made there into the new directory. Linux still
  shows the old one, marked `//deleted`. A descriptor's mount ID (`statx` with
  `AT_EMPTY_PATH`, fdinfo) is found by the path it was opened by, and so
  is the mount of a descriptor's events for fanotify's mount marks
  (`FAN_MARK_MOUNT`); once that path no longer leads to the file's file
  system (renamed or replaced since), the event is the first mount's of
  that file system.
- **A poll of `mountinfo` and `mounts`, where Linux 7.0 differs**: as in
  Linux master (0ae44a20835e), a propagation type that `mount` gives and a
  peer group that `MOVE_MOUNT_SET_GROUP` gives are changes it tells of. Some
  of the CI runners' 7.0 kernels have that change too (7.0.0-1021-aws), and
  others tell only of a type `mount_setattr` gives (7.0.0-1018-aws). A
  differential test compares them on the latest kernel, and may match on the
  runners' kernels too ([The latest kernel](../design/quality#the-latest-kernel)).
- **`clone3`'s new flags, where Linux 7.0 differs**: the CI runners'
  Linux 7.0 refuses `CLONE_AUTOREAP`, `CLONE_NNP` and
  `CLONE_PIDFD_AUTOKILL` (`EINVAL`), which Linux master has (a2900f5aa4e7). A differential test compares them on the
  latest kernel alone ([The latest kernel](../design/quality#the-latest-kernel)).
- **Empty mount namespaces, where Linux 7.0 differs**: the CI runners'
  Linux 7.0 has no `UNSHARE_EMPTY_MNTNS` (`EINVAL`) or `CLONE_EMPTY_MNTNS`
  (`EINVAL`), which Linux master has (9d4e752a24f7), and refuses
  `MOVE_MOUNT_BENEATH` beneath a mount on the namespace's root (`EINVAL`),
  which master allows (ccfac16e0be5). A differential test compares them on
  the latest kernel alone ([The latest kernel](../design/quality#the-latest-kernel)).
- **A TCP window probe after `TCP_USER_TIMEOUT`, where Linux 7.0 differs**:
  an answer to a probe that comes once the timeout has passed leaves the
  probe timer 2 ms (`TCP_TIMEOUT_MIN`), as in Linux master (2b9f6f7065),
  where the CI runners' Linux 7.0 waits the whole probe time. Unit tests
  cover it, not the differential tests.
- **A TCP socket that has listened, where Linux 7.0 differs**: it connects
  no more, and one that has begun to connect, or was accepted, listens no
  more (`EINVAL`), also once shut down or dissolved (`AF_UNSPEC`), as on
  Linux 7.4, where the CI runners' Linux 7.0 allows both. Unit tests cover
  it, and a differential test compares it on the latest kernel alone
  ([The latest kernel](../design/quality#the-latest-kernel)).
- **`fchroot`, where Linux 7.0 differs**: the CI runners' Linux 7.0 has
  no `fchroot` (`ENOSYS`), which Linux master has (20370a5f5d9b). Unit tests
  cover it, and a differential test compares it on the latest kernel alone
  ([The latest kernel](../design/quality#the-latest-kernel)).
- **`close_range`, where Linux 7.0 differs**: the CI runners' Linux 7.0
  gives `EINVAL` for `CLOSE_RANGE_EXCEPT` and `CLOSE_RANGE_CLOEXEC_ONLY`, which
  Linux master has (6939539684ce, 06074fbbf092). Unit tests cover them, not
  the differential tests.
- **failfs, where Linux 7.0 differs**: the CI runners' Linux 7.0 gives
  `EBADF` for `fchdir(FD_FAILFS_ROOT)` and has no `fchroot` (`ENOSYS`),
  which Linux master takes (cdf930a00949, b1221afa31cc). Unit tests cover
  them, and differential tests compare them on the latest kernel alone
  ([The latest kernel](../design/quality#the-latest-kernel)).
- **When a pending signal goes, on the latest kernel alone**: what `SigPnd`
  and `ShdPnd` show of a signal as its action changes, as an ignored one is
  sent, and of a process that exited or stopped follows Linux master.
  Differential tests compare it on the latest kernel alone, as the CI
  runners' Linux 7.0 was not asked; unit tests cover it too
  ([The latest kernel](../design/quality#the-latest-kernel)). One thing
  differs still: a signal that is ignored, and queued as the thread it was
  sent through blocks it, shows until the thread that drops it runs: some
  milliseconds later, or, if that thread waits, not before its wait ends. A
  periodic timer's such signal is sent as the process ignores it no more,
  where Linux sends the next at the timer's next expiry.
- **Extended attributes, where Linux 7.0 differs**: as in Linux master,
  sockets keep `user.*` attributes (dc0876b9846d, edc664da652c), where the
  CI runners' Linux 7.0 gives `EPERM` and `ENODATA`, and an empty
  `security.capability` value is `EINVAL` (0f4a9e682f7f), which 7.0 stores.
  The differential tests compare a socket's attributes on the latest kernel
  alone; unit tests cover the empty value and who may change a socket's. Those
  of a pidfd differ too (see the pidfds above).
- **Landlock**: the version query gives 12, as in Linux master. Linux 7.0 has
  version 8, so unit tests cover what came later:
  version 9's `LANDLOCK_ACCESS_FS_RESOLVE_UNIX` (ae97330d1bd6), version 10's
  UDP rights (9a8ed15ce224, e61247a2e694) and quiet masks (29752205db5f),
  version 11's `LANDLOCK_RESTRICT_SELF_NO_NEW_PRIVS` (6887c03bf260) and
  version 12's namespace types (15dd86021b57) and capabilities
  (97c8386f1d74), and the differential tests compare them only on the latest
  tagged kernel, every night. The logging flags are taken, but nothing is
  logged. As in Linux master (c2fe8b60b8e4),
  `landlock_restrict_self` checks its flags (`EINVAL`) before the thread's
  privileges (`EPERM`), where Linux 7.0 does the opposite; the same tests cover
  it. A unit test also has the move to another
  directory under a layer that handles no file right and one that allows
  it: Linux 7.0 refuses that (`EXDEV`), master does not (0ad8ea7fa7dc,
  erratum 5). With `LANDLOCK_RESTRICT_SELF_TSYNC` the other
  threads take the new domain for their own checks when they next enter the
  kernel, where Linux waits until they all have. Signals to them meet it at
  once, and `/proc` shows it after each one's next system call; the
  keyrings in `/proc/keys` count their new credentials at once. An open
  checks the file its path reaches before it opens it (and the file it made
  after), so another thread renaming the name in between can make the two
  differ. An open by a link in `/proc/<pid>/fd`, or by a `cwd`, `root` or `exe` link,
  needs the rights on the link in `/proc` too, where Linux asks for the file it leads to alone. The link alone
  is asked for by `truncate`, by the links of `map_files`,
  and where nothing tells where the file is: for a working directory or a
  root that a rename took out of its mount, a
  file whose name or whose directory was removed, one that another file has the
  name of, one that a rename took out of its mount, one whose mount is in no mount
  namespace any more (detached with nothing left that uses it, or of a
  namespace that has ended), and one that another program of the host
  renamed or removed in a `--mount` folder. So it is, too, for every file of a
  mount namespace once a rename took a directory that a mount is on or below
  out of the mount that shows it; a namespace copied from it after that is the
  same. A file the kernel makes in `/proc`, `/dev` or `/sys` is still asked
  for on a detached mount, by its own path there. These are being implemented.
- **seccomp**: a call that `SECCOMP_FILTER_FLAG_WAIT_KILLABLE_RECV` keeps
  waiting for its listener looks for a fatal signal every 10 ms rather than
  waking for it. Nothing is logged (`SECCOMP_FILTER_FLAG_LOG`,
  `SECCOMP_RET_LOG`). After `SECCOMP_FILTER_FLAG_TSYNC`, `/proc` shows another
  thread's new filter only after its next system call.
- **Credentials**: the IDs and capabilities a thread takes are checked on
  files, signals, resource limits, priorities, socket credentials and core
  files but nowhere else yet.
  Of the files, those under `/proc` and `/dev` are
  not checked but for the `O_CREAT` opens in `/dev/shm` and `/dev/mqueue` that
  `fs.protected_fifos` and `fs.protected_regular` refuse, and the links in
  `/dev/shm` that `fs.protected_symlinks` does. These and
  `fs.protected_hardlinks` are 0 at first, the kernel's default, which many
  distributions raise.
- **Socket messages**: `sendmsg` and `recvmsg` pass descriptors with
  `SCM_RIGHTS` and credentials with `SCM_CREDENTIALS` as Linux does, with
  these differences:
  - The sockets only unread messages hold are closed at once when another
    socket goes, where Linux's garbage collector closes them a little
    later, from a work queue.
- **`IP_MINTTL` and ICMP errors**: a connecting TCP socket takes ICMP's host
  unreachable unless the error's own TTL is less than its `IP_MINTTL`, as
  Linux master does since 9fdd3fac63fb, where v7.0 compares the TTL of the
  SYN that the error quotes. They differ only where the socket's `IP_TTL`
  and the default TTL are on different sides of `IP_MINTTL`. IPv6's
  `IPV6_MINHOPCOUNT` is as in both. A reset of a TTL less than that, which
  Linux ignores, still refuses a connection where it answers the first SYN;
  one that answers a SYN sent again is ignored here too. This is being
  implemented.
- **The error queue**: `IP_RECVERR` and `IPV6_RECVERR` queue only ICMP's
  port unreachable and host unreachable (ICMPv6's address unreachable)
  and ICMPv6's no route, the ICMP errors made here, a local `EMSGSIZE`,
  and the transmit stamps
  of a UDP datagram and of a TCP connection through the loopback or a
  veth pair. A TCP connection queues none of those ICMP errors, where
  Linux queues those its SYN brings back (`tcp_v4_err`, `tcp_v6_err`);
  this is being implemented. `MSG_ZEROCOPY`'s notices and the stamps of a
  TCP connection through the host are never queued, `SOF_TIMESTAMPING_OPT_STATS` adds no
  `SCM_TIMESTAMPING_OPT_STATS` (`tcp_get_timestamping_opt_stats`), and a
  nonblocking TCP write cut short by a full buffer marks no byte, where
  Linux marks the last it took. A TCP stamp takes of `SO_RCVBUF` what a
  buffer of its bytes would, where Linux's takes what the packet's did,
  and the data waiting to be read does not count against it. An ICMP
  error holds up to 520
  bytes of an IPv4 datagram's payload, or 1,184 of an IPv6 one's, and
  takes of `SO_RCVBUF` for them, whatever the datagram's fragments and the
  route's MTU: Linux quotes only a datagram's first fragment, and of IPv4
  no more than a route's MTU under 576 bytes lets in, so there what a
  message from the queue holds and what the error takes of the buffer
  differ. An ICMP error's IPv6 name's flow information is 0 with
  `IPV6_FLOWINFO_SEND` too. A transmit stamp brings its time, as Linux's
  does, but not the packet's own control messages: Linux adds those an
  IPv4 socket asks for with `SOF_TIMESTAMPING_OPT_CMSG`, and those an IPv6
  one asks for.
- **Socket options**: `setsockopt` refuses, with `ENOPROTOOPT`, the options
  whose effect is not modelled, where Linux takes them: filters on sockets
  other than AF_UNIX and internet ones, and the options of the IP, IPv6,
  TCP and UDP levels that the [features](./features) do not list, such as
  `IP_RETOPTS` and every UDP one but `UDP_CORK`, `UDP_SEGMENT` and
  `UDP_GRO`, and `SO_RCVMARK`, which is being implemented. `SO_RCVLOWAT`
  is of a TCP connection of the loopback alone: a socket that is not
  connected, a listener, a connection the host carries and a UDP socket
  refuse it and do not tell it, and a connection that `connect` with
  `AF_UNSPEC` ends loses it. A blocking `MSG_PEEK` under it is not held
  back and takes what there is; with `MSG_WAITALL`, one that found nothing
  at first ends as soon as all it asks for has come. Whether Linux finds such a connection
  readable before its buffer is full was not compared. `IP_MTU`,
  `IPV6_MTU` and `IPV6_PATHMTU` are `ENOPROTOOPT` of a socket connected to
  the host's network, whose MTU is not known here, and the path MTU options
  do not reach a connection the host carries. `IPV6_MTU` is not set, and
  `IPV6_RECVPATHMTU` is not here (`ENOPROTOOPT`). The own MTU
  (`RTAX_MTU`) of a local route is what these tell, and does not cut what is
  sent there. Once the
  routes have changed, a UDP socket tells of the new one after its next
  send; Linux looks it up as any call that locks the socket ends, such as
  most `setsockopt`. What a closed
  side of a connection sends once its end has reached the other side always
  has the don't fragment bit; what Linux does where the other side
  acknowledges that end only together with its own was not measured, nor
  what a socket that set `IP_MTU_DISCOVER` sends between its close and
  then, which here follows the option as an open socket's does. An
  IPv4 corked datagram that a `connect` to another IPv4 destination moves
  there is sent without a new check of its length; what Linux does with
  it was not measured. An internet
  socket keeps some options and gives them back, and they have no effect
  here. These have one on Linux: `SO_BUSY_POLL`, `SO_PREFER_BUSY_POLL` and
  `SO_BUSY_POLL_BUDGET` make a wait poll the device, `SO_TXREHASH` lets a
  connection that gets no answer try another path, `SO_WIFI_STATUS` tells
  whether a wireless device's peer had a frame, `SO_DEBUG` and
  `SO_CNX_ADVICE` reach the protocol, `IP_PASSSEC` gives the sender's
  security label where a security module is loaded,
  `TCP_THIN_LINEAR_TIMEOUTS` retries a connection with little on its way at
  even intervals, and `TCP_RTO_MAX_MS`, `TCP_RTO_MIN_US` and
  `TCP_DELACK_MAX_US` bound the times until a segment is sent again and
  until one is acknowledged, which stay Linux's defaults here (this is
  being implemented).
  `SO_BSDCOMPAT`, `SO_NOFCS` and `TCP_THIN_DUPACK` do nothing for such a
  socket on Linux either. An internet
  socket's `SO_MARK` is kept, but its packets do not carry it: a socket
  filter reads 0 for a packet's mark (`SKF_AD_MARK`), where Linux's
  packets carry their sender's (`skb->mark`). `SO_DONTROUTE` keeps a
  socket's IPv4 lookups to routes of link scope or narrower, and these
  three of them are being implemented: a listener's answers, which take
  any route, where Linux's take only such (`inet_csk_route_req`); a
  connection on the guest's networks set to it once connected, which
  keeps the routes its segments took, where Linux's next segment looks up
  within link scope; and, in the first namespace, a destination off the
  guest's networks, which goes out by the host's routes. TCP
  Fast Open is not modelled: `sendto` and `sendmsg` with `MSG_FASTOPEN` of a
  socket that is not connected are `EPIPE`, as without the flag, where Linux
  connects it. Two TCP sockets bound to one address and port
  (`SO_REUSEADDR`) can both `connect` to the same peer, where Linux 7.4
  refuses the second (`EADDRNOTAVAIL`): this is being implemented. So is
  sharing a port of the ephemeral range between connections to different
  peers, as Linux does once none is free: here each takes one of its own, and
  with all 28,232 taken `connect` is `EADDRNOTAVAIL`. A socket that listened
  on 127.0.0.1 and was dissolved (`AF_UNSPEC`) gets two other errors from
  `connect` than on Linux 7.4 (being implemented too): behind a `prohibit`
  route an IPv4 group or 255.255.255.255 is `EACCES`, not `ENETUNREACH`, and
  a subnet's broadcast address `ENETUNREACH`, not `EINVAL`. A
  datagram's `sendmsg` checks the other control messages Linux takes but
  does nothing more with them: `IP_PKTINFO`, `IP_RETOPTS`, `IP_PROTOCOL`,
  `IPV6_PKTINFO`, `IPV6_FLOWINFO` and the extension headers
  (their lengths only), and `SOL_SOCKET`'s
  `SO_MARK` and `SO_PRIORITY`. A TCP socket's `sendmsg` checks those two
  as well. `SO_MARK`'s message, like the option, needs `CAP_NET_RAW` or
  `CAP_NET_ADMIN`, else it is `EPERM`, before its length is checked. A TCP connection the host carries reads, for an
  `IPV6_UNICAST_HOPS` of -1, the hop limit of the route its segments take
  now, where Linux reads the route it kept. No security module is modelled, so `SO_PASSSEC`
  brings no `SCM_SECURITY` and `SO_PEERSEC` is `ENOPROTOOPT`, as on a Linux
  without one; with SELinux, Linux gives the sender's or peer's context, and
  with AppArmor `SO_PEERSEC` gives the peer's label. `SO_RCVTIMEO` and
  `SO_SNDTIMEO` round to a 1000 Hz tick, where Linux rounds to its own
  `CONFIG_HZ`.
- **A peek for all of its buffer, in part**: a blocking `recv` with
  `MSG_PEEK` and `MSG_WAITALL` on TCP that asks for more than the receive
  buffer holds returns what there is once that is full, where Linux waits
  until its time is up, for good without one. One whose bytes another call
  reads as it waits returns those it had found, where Linux goes on with
  what comes next.
- **Signals ignored at the start**: in WebAssembly and on a Windows host no
  signal starts ignored, where Linux's `execve` keeps the ones the program
  was started with ignored.
- **A signal to a running thread**: Linux interrupts a
  task that runs user code as soon as a signal it takes is sent to it, or a
  timer of its process on a real-time clock (`setitimer`, `timer_settime`)
  is due. Here the thread that runs guest code looks for a signal at the end
  of each short block of instructions, and after each step of 4,096
  iterations of a repeated string instruction (`rep movsb`) that has more to
  run, so the signal comes up to that much later. The same holds for a kill
  of the emulator (`Session::kill`). On a native host a timer ends the run
  so too, as soon as a thread of the host wakes for it. In WebAssembly no
  timer does: the runs before its time are made shorter by how fast the last
  one was, so the signal is usually about a tenth of a millisecond late, and
  later where the code turns slower at once. A running thread learns of a
  timer that another thread has set only at its next system call or after
  100,000 instructions: usually within a few milliseconds, but up to about a
  second in a loop of long repeated string instructions that the native JIT
  runs, where a step counts as one instruction.
- **A signal that comes with what a call waits for, in part**: on Linux the kind
  of call decides which of the two it answers. These take or give what they
  waited for here too, as compared with Linux 7.4: a read of a pipe, TCP, UDP,
  an `AF_UNIX` datagram or sequenced-packet socket, a terminal, inotify,
  fanotify, an eventfd, a timerfd or a signalfd, an `accept`, a `splice`, `tee`,
  `vmsplice` or `sendfile` that waits for a pipe, `poll`, `select` and
  `epoll_wait`, `msgrcv`, `semop`, `mq_receive` and `mq_send`, and a write to a
  pipe, an eventfd or an `AF_UNIX` stream. Five kinds give `EINTR` on Linux: a
  read of an `AF_UNIX` stream, a `connect` to an `AF_UNIX` listener without room,
  a `msgsnd`, and a write to TCP or a terminal. Here they may do their work
  instead, and `SA_RESTART` does not make such a `connect` again, which on Linux
  it does where the socket has no time limit. Both are being implemented. A read
  of the guest's standard input gives `EINTR` here where a signal ends its wait,
  also if input came with it, which stays for the next read: on Linux a pipe or
  a terminal there gives the input. Other calls give `EINTR` as a signal ends
  their wait, or do their work if they had woken before it, and were not
  compared: such as a send of an `AF_UNIX` datagram, a TCP `connect`, a read or
  write of a netlink socket, a write to the guest's standard output, a read of a
  userfaultfd, an open of a FIFO, and a file lock.
- **A signal that comes as a call's own time is up**: calls with a time limit
  give `EINTR` here, but for a sleep on a CPU clock, which gives 0. On Linux 7.4
  a receive from an `AF_UNIX` datagram or sequenced-packet socket, TCP or UDP, an
  `accept` and a stream write of an `AF_UNIX` socket, all with a time limit of
  the socket, and a `semtimedop` give `EAGAIN`, and an `epoll_wait` gives 0. This
  is being implemented. Other calls were not compared, such as a TCP write or
  `connect`, a receive from a netlink socket, `io_uring_enter`, a terminal read
  with `VTIME`, a futex wait, `rt_sigtimedwait` and a sleep.
- **`O_NONBLOCK` set while a call waits**: most blocked calls on a file or
  socket look at the flag every 10 ms here, and end once it is set, mostly with
  `EAGAIN`, as reads, `accept`, `connect` and most writes do. A write or send
  that waits for room in the send buffer of its own `AF_UNIX` socket, and a send
  on a netlink socket, sleep on. On Linux time alone does not make a call look.
  With a signal, on Linux 7.4 a write to a pipe and a read of a terminal,
  inotify or fanotify looked at the flag again and gave `EAGAIN`, and the other
  kinds compared gave `EINTR`. This is being implemented.
- **Notification pipes**: there are no watch queues, so `pipe2` and
  io_uring's `IORING_OP_PIPE` with `O_NOTIFICATION_PIPE` give `EINVAL`,
  where Linux built with `CONFIG_WATCH_QUEUE` makes a pipe that key and
  device notifications are posted to.
- **Signal-driven I/O**: the host's standard input, looked at every 10 ms,
  sends `SIGIO` once each time input comes where there was none, where
  Linux's pipe or terminal sends one for every piece of input. Standard
  output and standard error, looked at the same way, send it once each
  time they have room again after being full, where Linux's pipe signals
  its writer at every read of its reader. A stream full or empty for less
  than those 10 ms can go unseen and send none, unless a read or write told
  the guest `EAGAIN`, which always gets its signal. In WebAssembly, which has
  no thread to look, they send none.
- **A POSIX timer's signal, in part**: a timer on a clock of real time
  sends to the thread that finds it expired at a checkpoint as it runs, and
  to the leader when a thread that waits finds it first. Linux's
  `posixtimer_get_target` sends to the thread of the process its interrupt
  finds running, which depends on the CPU the timer was armed on and the one
  each thread runs on.
- **A fault whose signal is blocked while one like it waits, in part**: where
  one sent to the thread waits, the process ends by that signal, as on Linux.
  In some cases, as of a traced thread, the thread may still go on, or run the
  instruction again, without the signal.
- **A descriptor closed or replaced under a wait**: Linux's `poll` and
  `select` wait for the files their descriptors named as they began, until one
  of those wakes them. Here a wait looks at what a descriptor names by then at
  every change, but for one that Linux passes by (see Features), and from the
  moment such a one names another file or none. So it can return for the new
  file, or with `POLLNVAL` for a closed descriptor, where Linux's sleeps on.
- **When a `poll` writes its array**: Linux's writes each `revents` as the
  call ends, and only then finds that it cannot (`EFAULT`). Here one that has to
  wait also writes zeros before it sleeps. So another thread or process can see
  those meanwhile, and a `poll` of an array that cannot be written fails at
  once.
- **A `poll` or a `select` as its process ends**: Linux's call looks at its
  files once more, and writes what is ready to its array or its sets, which
  another process can see in shared memory. Here it does not once the end is
  decided, as by a signal that dumps no core, the memory limit or another
  thread's exit, nor as another thread's `execve` ends its thread: a `poll`'s
  zeros and a `select`'s sets stay as they were.
- **A timer's signal and a tracer, in a `ppoll` or a `pselect6`**: a signal
  that only the call's mask lets in, and whose default is to end the process
  without a core dump, ends nothing as it is sent to a thread that is traced,
  which is the leader for `ITIMER_REAL`. Linux's call then looks at its files
  once more and returns one that is ready, such as a terminal after a change
  that did not wake the wait, and the signal stays blocked. Here the call gives
  `EINTR` without that look, and the thread that waits takes the signal: if it
  is traced, its tracer is told and may cancel the signal, and if it is not,
  the process ends.
- **When a timer's signal is decided, in part**: a timer's signal ends its
  process as it is sent, as any other, with these differences. The timers
  that one look finds run out are each decided as if alone, the process's
  before a thread's and not by their times: so of two that run out for a
  process asleep in `vfork`, the second ends it though the first waits there,
  where Linux chooses a thread that sleeps with a signal pending for no
  other; and one that comes with a timer's `SIGCONT` for a stopped process
  ends it only as a thread takes it. A signal is also left to the thread that
  takes it if one of its number waits already where it goes, where Linux does
  so for a POSIX timer only if that timer's own signal still waits.
  The waiting signal of a periodic
  timer that was then set anew or disarmed is gone if it is unblocked while
  ignored, where in Linux it ends the process as its action is the default
  again. A timer's `SIGCONT` that comes just as a thread begins the stop of a
  signal it has taken can come too early to end that stop, and takes the stop
  signal away too late to prevent it: the process stays stopped, where in
  Linux it goes on.
- **epoll's ready list, in part**: an epoll lists the files it watches in
  the order they woke, as Linux's ready list does, only for eventfds,
  pipes, `AF_UNIX` sockets, pseudo-terminals, signal files, timerfds, TCP
  and UDP sockets, and the `hostname` and `domainname` files of
  `/proc/sys/kernel`. Another file that woke since the epoll last looked
  goes on the list as the epoll finds it, after those, in descriptor
  order, where Linux lists it as it wakes; this is being implemented. A
  connection to the host wakes for its bytes on a Linux host when the
  host's network stack received the last of the segments the emulator read
  at once, where Linux wakes at the first; on macOS and Windows, when the
  thread that reads the connection gets them; in WebAssembly, when the
  worker gets them from Node.js or the relay, even when the guest's buffer
  has no room yet. Its opening and its end wake it when the emulator gets
  them, not when the host's network stack received the packets. So two
  such connections, or one and another file, can be listed in an order
  other than the one their packets came in. With more than one machine in
  a process, the bytes are not placed in time, and can put the connection
  before files that woke earlier. The receive stamp of such
  bytes (`SO_TIMESTAMP` and its kin) is the time the last segment the
  emulator read came to a Linux host's network stack, and elsewhere the
  time the last bytes the emulator's side had got came to it, even when
  the stream takes only some of them, where Linux gives the time the last
  segment the guest read came. On a Linux host and in WebAssembly, this is
  being implemented too; macOS and Windows hosts have an entry of their
  own below.
- **`POLLRDNORM` and `POLLWRNORM` of pipes and sockets**: `poll` and
  epoll give `POLLIN` and `POLLOUT` alone for a pipe, an `AF_UNIX`, a
  TCP or a UDP socket, where Linux sets `POLLRDNORM` and `POLLWRNORM` beside
  them, so a wait for one of those alone is not told.
- **The place of a host connection's bytes on an epoll's ready list**: bytes
  are placed at the time they came, as on Linux, but the emulator can take
  them in later, as when the socket's buffer was full. If the guest shut the
  socket down between the two, or a wait found the socket ready to write and
  left it on the list, the socket keeps the place that gave it, after files
  that woke in the meantime, where Linux lists it before them.
- **An epoll that watches another with `EPOLLET`**: while the other has a
  ready file, the outer one reports it again as an unrelated file changes,
  such as an eventfd that is written, where Linux reports it only as a file
  of the other wakes.
- **`EPOLLEXCLUSIVE`**: `epoll_ctl` takes the flag and ignores it: an event
  wakes every epoll that watches the file, where Linux wakes at least one
  of them, and the combinations and operations Linux refuses with `EINVAL`
  are accepted.
- **inotify, in part**: when a superblock goes, its files' watches hear
  `IN_UNMOUNT` in the order the files got their first mark of any group, as
  on Linux. `/proc/self/fdinfo` lists an epoll's files by
  descriptor where Linux's order follows the files' addresses, and numbers
  eventfds within the emulator, where Linux's `eventfd-id` counts the whole
  system's. Changes the host makes to a mounted directory are not seen, and
  a descriptor's place does not follow them. Being implemented: a second
  `inotify_add_watch` of a file of `/proc/<pid>/net` gives the first watch
  again, where Linux, whose name leads to a new inode by then, makes another;
  the close of a pseudo-terminal's master, which takes the slave's name, tells
  no watch of the removal, where Linux tells `/dev/pts`'s `IN_DELETE`, and the
  slave's `IN_DELETE_SELF` and `IN_IGNORED` at its last close; a slave that
  `TIOCCONS` gave the console's output tells its close with its last
  descriptor, where Linux's waits for the end of that too; a file of `/dev`
  opened by a bind mount after `pivot_root` to a root without that name has
  the device of the new root, so a watch by that place does not hear of one
  opened before, as on Linux it does; in a root without the
  queues' `/dev/mqueue`, a watch of a queue by another place of it hears only of
  the reads by a descriptor that a path opened, and one of that place's
  directory hears of nothing done with its queues; one by the link in
  `/proc/self/fd` of a descriptor that `mq_open` opened hears no more than that,
  and nothing at all elsewhere, nor does one of a descriptor that holds a new
  root's own `/dev/mqueue`; the end of an IPC
  namespace does not tell the watches of its queues `IN_UNMOUNT`; when another thread closes a
  descriptor that a call still uses, the close is told as that call ends, as
  on Linux, for `read`, `readv`, `vmsplice` and the FIFOs and
  pseudo-terminals of `poll` and `select` alone, and for other calls as soon
  as they let go of the file, or at once for `mq_timedsend` and
  `mq_timedreceive`, and such a call's own event may be lost or go
  to the file that took the number;
  and of the files the kernel makes in `/proc` and `/dev`, but for
  `/dev/mqueue` and the queues in it, a `truncate` by a
  path and a change of the mode, the owner or the times tell no watch, where
  Linux tells the file's and its directory's (`IN_MODIFY`, `IN_ATTRIB`, or
  `IN_ACCESS` for the access time alone).
- **`sendfile`, `splice` and `mmap` of the kernel's own files, in part**: being
  implemented. From `/proc/<pid>/stat`, `comm` and the files of
  `/proc/<pid>/net` they move bytes, where Linux gives `EINVAL`; `sendfile`
  from `/dev/zero` or `/dev/full` is `EINVAL`, where Linux sends zeros; and
  a `splice` from `/dev/null` gives 0, where Linux gives `EINVAL`. An `mmap` of
  `/proc/loadavg` or `/proc/<pid>/net/dev` is `ENODEV`, where Linux gives `EIO`.
- **`sendfile` from the end of a file that grows while the call waits for a
  pipe**: a `sendfile` that starts at or past the end of its file and waits for
  room in a pipe returns 0 once the pipe has room. Linux looks at the file
  after the wait, and sends what the file grew by meanwhile. (A file with no
  read to give is refused after the wait, as on Linux.)
- **`sendfile` into an eventfd**: bytes of a file are written to it, as by
  a `write`, where Linux gives `EINVAL`, as for a `splice` into one.
- **`O_ASYNC` of a netlink socket**: `F_SETFL` drops it, where Linux keeps
  it; no signal comes of it.
- **`sendfile` into `/proc/<pid>/mem` opened to append**: at a position
  with its top bit, it gives an `EINVAL` that is not counted in
  `/proc/<pid>/io`; Linux was not measured there.
- **Share of deadline tasks, in part**: there is no
  `sched/fair_server` in debugfs, which sets what each CPU keeps from
  deadline tasks: it is Linux's default, 5%.
- **Deadline tasks**: a `SCHED_DEADLINE` task's runtime and deadline
  move as in Linux. The CPU time it uses comes off its runtime. Each time
  the runtime runs out, the deadline moves on by a period. A wakeup too
  late for the runtime left starts a new period; past a deadline shorter
  than the period, it waits for the next one. A task that has used up
  its runtime waits until its next period, as Linux throttles it. Being
  implemented: Linux stops the task when the runtime runs out, by a
  high-resolution timer. The emulator arms a timer for the runtime left too,
  which ends the run at the next block of instructions. In WebAssembly the
  timer is the coordinator's `setTimeout`, which counts whole milliseconds at
  best and fires only while the coordinator's event loop is free. As a timer
  can come late, each run is also given only half the runtime left, at the
  rate the last run went at, and at least 5,000 instructions. A task whose
  code becomes much slower within a run can still go on past the end of its
  runtime, in WebAssembly by up to about a millisecond or more. Its wait
  counts as a voluntary context switch, where Linux counts an involuntary
  one. A task made another policy while it waits goes on up to 1 ms later,
  where Linux runs it at once.
  Being implemented too: only these blocked calls count their wakeup before
  they do their work, as Linux does: a read or write of a pipe, a `splice`,
  `tee` or `vmsplice` that waits for bytes in a pipe, a `splice` from a file or
  a socket, a `sendfile` or a `vmsplice` that waits for room in one, a read of
  an `AF_UNIX` stream, of TCP, of an eventfd, of inotify or of fanotify, and an
  `accept` on an `AF_UNIX` listener. Of `msgrcv`, `semop`, `mq_receive` and
  `mq_send`, the task that wakes them does the work, as on Linux. Any other
  blocked call may do its work first, and so may the calls named first where
  they end with an error or at the end of the file, or read a stream that has a
  byte sent with `MSG_OOB` in its queue or `SO_PEEK_OFF` set. A task that has to
  wait for its next period then waits after it took or gave something, or took a
  pending error, where Linux makes it wait before.
  Being implemented too: a blocked call for which something came that another
  task took first. On Linux only the task that waited longest wakes for a read
  or a write of a pipe and for an `accept` on an `AF_UNIX` listener, and the
  others of the calls named first wake with all that wait; a wakeup counts
  whoever gets what came. Here any of the tasks that wait may get it, and the
  wakeup of a call that got nothing may not count. For that read, write or
  `accept` it does not, unless the task's attributes change as it waits: where
  it waited alone and one that never waited took what came, Linux 7.4 makes the
  task wait for one more period for what comes past its new deadline, and here
  it goes at once. A `tee` that waited may also return 0 here, where another
  task takes the bytes while it waits for its next period.
- **Priority-inheritance futexes**: the locks and unlocks work (see
  Features), with these differences from Linux:
  - The raised priority shows only in `/proc/<pid>/stat`: the emulator
    does not schedule by priority, so the owner does not run sooner.
- **The vDSO's robust futex unlock functions**: they and the clearing of
  the pending operation of a thread stopped inside one are as in Linux
  master, which the differential tests compare on the latest kernel only:
  the test machines' 7.0 has neither, so a C library finds no such
  function there. Unit tests cover the clearing.
- **The wake an ending thread passes on**: a robust list's pending futex
  that another holds without `FUTEX_WAITERS` gets a wake as in Linux master
  (since 7.2), which the differential tests compare on the latest kernel
  only: the test machines' 7.0 wakes only when the word has no owner. Unit
  tests cover it too.
- **A requeue between words of one futex hash bucket**: a moved waiter goes
  behind the waiters of its priority at the other word. Linux does that
  when the two words hash to different buckets; when they share one, it
  leaves the waiter where it was in the bucket, ahead of the other word's
  waiters of its priority that came after it. Which words share a bucket
  depends on Linux's hash, so the differential test gives the waiters of
  its requeue different priorities, and unit tests cover the order.
- **The size of a futex hash**: `prctl(PR_FUTEX_HASH)` sets and reads the
  size Linux's would have (see Features), but the futexes here are not kept
  in buckets, so the size changes nothing else. Every power of two is
  taken as a size, where Linux gives `ENOMEM` for a hash it cannot
  allocate.
- **userfaultfd, in part**: missing pages, write protection, read-write
  protection and the minor faults of shmem are registered. Linux 7.0 does
  not have read-write protection at all, nor `UFFD_FEATURE_RWP_ASYNC`,
  `UFFDIO_SET_MODE` or that ioctl's bit in what `UFFDIO_API` and
  `/proc/<pid>/fdinfo` report, so these are compared only on the newest
  tagged kernel (a case marked `latest`), and unit tests cover them. Where Linux master differs from 7.0 elsewhere it is as
  master, which the differential tests do not compare: a range may lie below
  `vm.mmap_min_addr`, a registration with fewer modes takes the others away
  and ends the waits there but is `EBUSY` without a write-protect mode the
  range has, `UFFD_FEATURE_WP_ASYNC` registers no special mapping,
  `UFFDIO_UNREGISTER` ends the waits of every mode, a refused
  `UFFDIO_WRITEPROTECT` changes nothing, an unmap that fails makes no
  `UFFD_EVENT_UNMAP`, a `UFFDIO_CONTINUE` past the file's end is `EFAULT`
  and a fill of a shared mapping there `ENOMEM`, and a `UFFDIO_COPY` is
  `EAGAIN` when its range became other memory while its source was waited
  for, or a mapping of the same file through another open. Registered mappings of one
  `userfaultfd` that meet are one range of `UFFD_EVENT_REMOVE`, as when Linux's VMAs
  merge, though Linux keeps apart VMAs whose other flags differ; the
  checks before the event look at the range's first mapping, so that
  `MADV_REMOVE` of such a range whose later mapping is no shared file
  tells of all of it and fails as it drops that mapping, where Linux
  tells of the first VMA alone.
  Of shmem's files a memfd and a file of a tmpfs mount (one a guest
  mounted, or `/dev/shm`) are registered, but for write protection alone
  with `UFFD_FEATURE_WP_ASYNC`, which takes any file: a file of the
  in-memory file system from start-up (`/tmp` among them) is refused
  (`EINVAL`) though it says it is on a tmpfs, as it stands for the files a
  guest has on disk, and a host's tmpfs file is not kept here. A `UFFDIO_MOVE` source
  hole is `ENOENT` before the destination is looked at when nothing
  touched the 2 MiB around it here, as when Linux has no page table there,
  which Linux may also have freed or kept otherwise.
- **`/proc/locks`, in part**: a `flock` lock a
  program on the host holds on a file of the host is not listed, though it
  conflicts with the guest's, nor are those that wait for it alone. One that
  waits looks again every 10 ms, where Linux wakes it: until then it is not
  listed once the lock it waited for has gone.
- **File leases, in part**: delegations (`F_GETDELEG` and `F_SETDELEG`) are
  `EINVAL`.
- **fanotify, in part**: being implemented: of the files the kernel makes in
  `/proc` and `/dev`, a group hears only of reads and writes, and of the end of
  a message queue (`FAN_DELETE_SELF`), by a mark on the file itself, but not of a
  read of a queue that `mq_open` opened, nor of the end by a mark on such a
  descriptor, on its link in `/proc/self/fd`, or by another place of the queue in
  a root without the queues' `/dev/mqueue`; and a group that reports descriptors gets `ENOENT` as it reads the
  event, where Linux gives it the file. `FAN_PRE_ACCESS` is `EOPNOTSUPP` (no file system here
  allows it), and `FAN_FS_ERROR` never comes, as no file system here
  reports errors. Linux's ext4 reports them, and since 7.0 its XFS, Btrfs,
  F2FS, iomap's I/O and fsverity do too, through `fserror_report`; its
  tmpfs and procfs report none. An evictable mark on a
  directory is never evicted, where Linux's goes once none of the
  directory's children's dentries is in use; one on a file Linux would
  still write back, or one a mount is on, goes all the same. An open
  keeps the file its own look before the open found, so if the path names
  another file by the time the open is made, that other file's mark may go
  meanwhile; Linux's lookup and open see one file. Which events
  share a bucket of a group's merge hash follows a hash of the emulator's
  own where Linux's mixes in kernel addresses (of the process, and of a
  path in the non-FID modes), so only events of one task's names in one
  directory collide as on Linux. The file of a
  program that exec opened before any fanotify mark was made is opened again,
  for an event of its close, by the path it had: that fails once the path is
  gone, and gives another file once one has the path.
- **Namespaces, where Linux 7.0 differs**: paludarium follows Linux master,
  and the CI runners' Linux 7.0 has none of these changes. A chrooted
  thread enters a user namespace only with `CAP_SYS_CHROOT` in its own
  (2f5b01184af4); the securebits of exec's checks and their locks stay in a
  new or entered one (bf5ba73c9bdd, 7.0 clears them); a number in
  `uid_map`, `gid_map` or `projid_map` past 32 bits is `EINVAL`, and one
  `+` may come before it (09a71b58a25d, 7.0 cuts the number and refuses the
  `+`); `setns` with a pidfd into a mount namespace and others is `EINVAL`
  for a thread that shares its working directory (948e604aca8a, 7.0 enters
  them); and `pid_for_children` opens a PID namespace that has no process
  yet (a3bdc23ba8ea, 7.0 gives `ENOENT`). The differential tests do not
  compare these; unit tests cover them.
- **Limits on tasks and signals**: when one thread ignores a signal that is
  pending for another thread alone, it counts towards `RLIMIT_SIGPENDING`
  until that thread next looks at its signals, where Linux counts it no more
  at once. `RLIMIT_NPROC` and `kernel.threads-max` count the guest's
  tasks only. On Linux the threads the kernel makes for io_uring count for
  their user too: the workers that run requests, of which there are none here,
  and the one `IORING_SETUP_SQPOLL` asks for, a flag refused here (`EINVAL`).
  The kernel's own threads take some of `kernel.threads-max` there.
- **Namespaces**: a file of `/proc/sys` that each network, IPC, user or PID
  namespace has of its own has one inode for all of them, so a watch on it
  hears of what is done in the others, where Linux's does not; and opened
  again by its descriptor's link in another namespace it gives the value
  there, where Linux gives that of the one it was opened in. This is being
  implemented. `/proc/sys/user` has no `max_binfmt_misc_interpreters`, as
  there is no binfmt_misc. The first user namespace's limits start from
  the 4 GiB `sysinfo` reports, not the host's memory, as do the first
  process's `RLIMIT_NPROC` and `RLIMIT_SIGPENDING`; Linux starts them from
  the memory free as it boots, which is a little less. A network, PID or user
  namespace stops counting as soon as nothing keeps it, where Linux may take
  a moment more; a file opened with the credentials of a user namespace does
  not keep that namespace counted, as it does on Linux. The `/proc` files
  of a process that is not dumpable belong to root of the first namespace,
  where Linux gives them to root of the process's own when it maps one. A network
  namespace has no interface but its loopback and the veth ends requests
  make. A veth end takes IPv4 addresses and routes, and TCP and UDP go
  across a pair to an address of the peer's namespace; it takes IPv6
  addresses, makes its link-local one and its routes, and takes IPv6
  routes a request adds, with a gateway too, as IPv4's, and IPv6's TCP
  and UDP and its neighbours, but no proxy entry (`EOPNOTSUPP`). An IPv6
  gateway's neighbour state does not steer a lookup, as Linux's
  `rt6_check_neigh` does among routes of one metric, nor does it choose
  among a multipath route's hops, where Linux passes by one whose neighbour
  has failed; both are being implemented. Of an IPv6 multipath
  route's hops through the device asked for, the first is taken, as Linux
  master does (d25e7e9d8a6c), where 7.0 takes the one of the flow's hash;
  the nightly comparison with [the latest kernel](../design/quality#the-latest-kernel)
  has a case of it. Under
  `fib_multipath_hash_policy` 0 an IPv6 connection takes a multipath
  route's hop by a random hash of its own, and its answers by one of
  theirs, as Linux master does (`ip6_ecmp_set_mp_hash`), where 7.0 takes
  the hash of their addresses and protocol; unit tests check it, as the
  differential tests run on 7.0. A SYN sent again after a timeout draws
  a new hash and looks its route up anew, as Linux master's does
  (`__sk_rethink_txhash_reset_dst`), so that a connection whose first SYN
  was lost through one hop may open through another; unit tests check that
  too. An IPv4 SYN sent again looks its route up anew as well, without a new
  hash. Of either, none is sent again while one waits for its neighbour.
  A SYN sent again whose route by then leads to an address of its own
  namespace, or off the guest's networks, is not sent. A SYN that a
  listener's full queue dropped is sent again by the hop that reached it,
  whatever its route is by then, of IPv4 too, and an open connection keeps its path, where Linux
  master's SYN or segment sent again after a timeout may take another
  hop in either case, and duplicate data that
  comes with a new flow label draws a new hash
  (`tcp_rcv_spurious_retrans`). A socket sets
  no flow label of its own (`IPV6_FLOWINFO_SEND` and
  `IPV6_FLOWLABEL_MGR` are `ENOPROTOOPT`). A connection with no port of
  its own yet hashes a random source port, as on Linux
  (`FLOWI_FLAG_ANY_SPORT`): one in each of its lookups, where Linux's IPv4
  one draws a new one at each (`ip_route_connect`, `ip_route_newports`);
  IPv6's looks its route up once (`tcp_v6_connect`). A UDP
  connect whose route fails puts the socket's device back, as Linux
  master does since "ipv6: fix device binding after failed datagram
  connect"; a CI kernel without that fix keeps the device the scope ID
  gave. Neighbour discovery sends no advertisement unasked, and no
  redirect; the
  probe a delaying neighbour sends teaches the peer nothing, where
  Linux's, from the end's link-local address, makes it a neighbour of
  that address. Its duplicate address detection finds no duplicate and
  ends 1.5 seconds after it begins (half of `rtr_solicit_delay`, then its
  probe and a retransmit time), where Linux's
  ends 1 to 2 seconds on after a random delay; its link-local address is always made from its
  Ethernet address (EUI-64, `addr_gen_mode` 0). What IPv6 sends of
  itself, its MLD reports, duplicate address detection's probes and the
  router solicitation, makes the neighbours of the groups it goes to
  (`ff02::16`, the solicited-node ones, `ff02::2`), but only the router
  solicitation reaches the peer, which learns from it if it forwards.
  A report goes at once,
  where Linux's goes two ticks on (`mld_ifc_start_work`); none is sent
  again as Linux's timers send them (`mld_ifc_work`, `mld_dad_work`,
  `addrconf_rs_timer`), so a neighbour of one that is deleted is not made
  again by those; and a
  change of a group's sources sends none (`ip6_mc_add_src`,
  `ip6_mc_del_src`). IGMPv3's report makes its neighbour at once, where
  Linux's goes from its timer a tick on (`igmp_ifc_start_timer`), and is
  not sent again (`igmp_ifc_timer_expire`). Traffic through
  an end moves no counters; a namespace forwards nothing
  on to another. A multicast group is one of the guest's namespaces alone:
  the first has no device to the host's network, so no route to one, and
  joining one there without naming a device is `ENODEV`.
  No IGMP or MLD packet reaches anything: nothing in the guest would see
  one, as raw sockets are `EPERM` and there are no packet sockets
  (`AF_PACKET`).
  An end's neighbour is answered or
  not as the peer would answer when it begins to resolve or to delay,
  where Linux asks again with each probe, and so a packet waiting for one
  never goes once it is answered later. What waited, a datagram or a TCP
  SYN, goes to the link-layer address the neighbour has as its resolution is
  told, where Linux sends it to the one it resolved to: they differ only
  where the address changes in between, and this is being implemented.
  `NTF_MANAGED` ones are never
  probed again; no traffic confirms one (`dst_confirm`, `MSG_CONFIRM`), so
  a delaying one is always probed. The addresses of an end that goes tell
  their lifetimes as of the last netlink request, read or poll in its
  namespace, where Linux takes the time it goes. Making one takes
  only a name, an address and an MTU for each end (`EOPNOTSUPP` for the
  other attributes) and none of the `ifinfomsg`s' flags; changing one,
  only `IFF_UP`, its MTU and its namespace. A veth end's address without one asked
  comes from a sequence of the emulator's own, not the kernel's random
  numbers; its link watch comes at once, where Linux's may come a second
  later, and so its operational state is found as it is told of; it has one
  queue each way, where Linux's has one for each possible CPU, and no
  `IFLA_AF_SPEC`. The interface requests and netlink change no other flag
  than `IFF_UP`, and not `lo`'s MTU (`SIOCSIFMTU` is `ENOTTY`, `IFLA_MTU`
  `EOPNOTSUPP`). A connection keeps to the MTU its devices had as it was
  made, where Linux's segments follow a change, and a veth end takes a
  packet longer than its MTU lets in, which Linux drops. The
  interface requests that set or delete an address (`SIOCSIFADDR`,
  `SIOCSIFBRDADDR`, `SIOCSIFNETMASK`, `SIOCSIFDSTADDR`, `SIOCDIFADDR`) are
  `ENOTTY` too: netlink sets the addresses. So are those that set a name, a
  hardware address, a queue's length or a map, and `SIOCETHTOOL`, and
  `SIOCSIFFLAGS` takes no address's label (`ENODEV`), by which Linux
  deletes the address. The first namespace shows `lo` alone too, where Linux
  shows the host's interfaces. Netlink has only `NETLINK_ROUTE`,
  `NETLINK_SOCK_DIAG` and `NETLINK_GENERIC` (`EPROTONOSUPPORT` for the
  rest). Socket diagnostics tell only of AF_UNIX, TCP and UDP sockets:
  AF_NETLINK and AF_PACKET have no handler (`ENOENT`), nor have raw
  sockets, SCTP and MPTCP, whose handlers Linux loads as modules, and
  `SOCK_DESTROY` is `EOPNOTSUPP`. A dump lists the sockets oldest first,
  where Linux's order follows its hash tables, and what an AF_UNIX socket
  sent that waits is counted as its send buffer is charged here, where
  Linux counts its buffers' true sizes. Of a TCP socket they tell its
  memory but for its buffers as 0; its keepalive timer ends a whole
  `TCP_KEEPIDLE` from now, and a connection the host made shows
  no retransmission's, probe's or acknowledgement's. A delayed
  acknowledgement's (`IDIAG_TIMER_DELACK`, 5) shows as on Linux master,
  where v7.0 shows none. A connection the host made has no
  `TIME_WAIT` after it, and a closed socket whose bytes still wait to go
  shows as a hold in `FIN_WAIT1`, where Linux keeps the socket itself.
  Every socket's cgroup is the root, 1, and its traffic class 0. A request
  that names BPF maps (`INET_DIAG_REQ_SK_BPF_STORAGES`) is `EINVAL` for an
  open descriptor, as no map here is a socket's storage
  (`BPF_MAP_TYPE_SK_STORAGE`). Generic netlink has no family but `nlctrl`, where Linux has those
  of the host's kernel and modules (`ethtool`, `nl80211`, `devlink` and
  others), so a lookup of one is `ENOENT` and a socket has 64 groups
  however many those take. Of `NETLINK_ROUTE` there
  are only the link, address, route and neighbour requests and the
  neighbour table dump: setting a neighbour table (`RTM_SETNEIGHTBL`), MCTP's
  neighbours (an `AF_MCTP` `RTM_NEWNEIGH` or `RTM_DELNEIGH`), a bridge's
  forwarding database (an `AF_BRIDGE` `RTM_GETNEIGH`, `RTM_NEWNEIGH` or
  `RTM_DELNEIGH`), rules, netconf requests (`RTM_GETNETCONF`), queueing disciplines and the rest are
  `EOPNOTSUPP`, as are renaming `lo` and setting any other attribute of
  it. An input route lookup (`RTA_IIF`) starts with forwarding and
  reverse path filtering off, as Linux is built, where a new namespace of
  Linux takes the first one's for IPv4, which a host may have changed
  (Docker turns forwarding on, Ubuntu reverse path filtering to 2); it
  takes `accept_local`, `send_redirects`, `shared_media` and
  `route_localnet` to be as built, which have no files. A guest that uses the
  host's sockets has no `/proc/sys/net` in its first network namespace, and a
  `..` after that name in `/proc` is `ENOENT`, as after any that is not there. Elsewhere
  `/proc/sys/net` has only `ip_forward`,
  the four buffer files of `core`,
  `fib_multipath_hash_seed`, `fib_multipath_hash_policy`,
  `fib_multipath_hash_fields`, `fib_multipath_use_neigh`,
  `tcp_shrink_window`, `tcp_notsent_lowat`, `auto_flowlabels`, `ip_default_ttl`,
  `ip_nonlocal_bind`, the
  neighbour tables' parameters of `ipv4/neigh` and `ipv6/neigh`, ICMP's limits (whose
  `icmp_msgs_per_sec` and `icmp_msgs_burst` start at Linux master's 10000,
  where 7.0's start at 1000 and 50; unit tests check them, as the
  differential tests run on 7.0) and the `forwarding`,
  `rp_filter`, `accept_dad`, `disable_ipv6` and `hop_limit` of `all`, `default`,
  `lo` and the veth ends, where Linux has many more; their first namespace's values are as
  Linux is built, not a host's, so a new namespace starts from those.
  A netconf notification gives
  the settings that have no file (proxy ARP and NDP, multicast and
  broadcast forwarding, ignoring routes with their link down) as 0, as
  Linux is built. A veth end whose MTU is below 1280 still has the files
  of `ipv6/conf/<device>`, where Linux's has none, as it has no IPv6
  (it makes no IPv6 address, as Linux's does not).
  A route goes through `lo` or a veth end, or rejects;
  encapsulations, nexthop objects, realms, expiries, source prefixes, router preferences and the
  anycast, multicast and NAT kinds (and broadcast for IPv6) are
  `EOPNOTSUPP`, and so are policy rules (`RTM_NEWRULE`), so no lookup
  reaches a table but the local, main and default ones.
  A route's metrics (`RTA_METRICS`) are kept and shown, but change
  nothing a socket does but its hop limit: its MTU, window and congestion
  control are their defaults whatever its route holds. A route may name no
  congestion control but `cubic` and `reno` (`EINVAL`), where Linux, for a
  caller with `CAP_NET_ADMIN`, loads the module of another first.
  An address runs out as its lifetime ends, where Linux's checks are
  deferrable work, which comes up to a second later (`round_jiffies_up`)
  and, on an idle machine, may wait seconds more, unless an address of the
  family is added or changed, which has them run at once. What a socket
  that binds or sends finds run out is told of when a netlink socket of
  the namespace next reads, polls or writes, where Linux tells of it as
  its check runs. An IPv6 route that has run out goes from its table at
  once, where Linux's, which lookups pass over, stays in dumps until its
  garbage collection (`gc_interval`, 30 seconds), and from 7.3 marks its
  notification of that with `RTA_DEL_REASON`. A change that gives a
  permanent IPv6 address a lifetime gives its prefix route the same, as
  Linux does from 7.3; before it, one that has already run out. No
  temporary addresses are made for `IFA_F_MANAGETEMPADDR`, and
  `IFA_F_MCAUTOJOIN` joins no group. A peer address is
  not a point-to-point one, and an IPv6 address of `lo` is never
  tentative, where Linux's is until its duplicate address detection work,
  which ends at once on a loopback, has run. A connection or datagram to an address of
  the namespace's own, of `lo` or a veth end, while `lo` is down is
  `ENETUNREACH`, where Linux's goes out and is
  dropped, and so is one to an IPv6 address in a prefix that is not one
  of `lo`'s, which Linux's prefix route sends to it and drops; an IPv6
  lookup while `lo` is down is `ENETUNREACH` too. A
  lookup's `rta_cacheinfo` counts one reference, where Linux counts the
  other users of the cached route too. A lookup sent with a plain `write`
  keeps its route, and so its `RTM_F_NOTIFY` mark, as on the first CPU,
  where Linux keeps it for the CPU the caller runs on; this is being
  implemented.
  Notifications go out for the link, its IPv6 information, addresses,
  routes, neighbours and namespace IDs alone, not for the other groups;
  IPv4's routes through `lo` go without one when it goes down, as on
  Linux. Traffic makes a neighbour through UDP, TCP's handshakes and ICMP's
  port unreachable back alone, which are the only packets paludarium sends
  through `lo` or a veth end (a TCP handshake retried into a full backlog
  makes none of its answer), and none times
  out (`gc_thresh1` is never reached). A dump gives a family's neighbours
  the newest first, where Linux gives them in the order of its hash
  table, which a random key sets. Proxy entries of one hash bucket come
  the newest first, as `pneigh_create` puts each at its head, but one
  x86-64 runner's Linux gave two of them the other way. One without a
  device goes with its namespace, where Linux 7.0, whose proxy table is
  every namespace's, keeps it, for a namespace made later where that one
  was to see (Linux's master gives each namespace its own). Of a loopback neighbour's
  timers only a reachable one's runs: once its reachable time since it
  was confirmed has passed, it goes stale, or delays if it was used
  within the delay before a probe (5 seconds), and its going stale is
  told of when a netlink socket of the namespace next reads, polls or
  writes, as an address that runs out is. One delaying or probing never
  probes nor becomes reachable or failed, and one `NTF_USE` or
  `NTF_MANAGED` makes incomplete counts its first probe but never sends
  another nor fails;
  `NTF_EXT_MANAGED` ones are not probed from time to time. A loopback
  neighbour's state and link-layer address change nothing traffic does, where Linux's
  `lo` holds a packet for one that is not valid until it resolves. Its
  references count only those of the request and of its timer. An IPv6
  proxy entry joins no solicited-node group (`pndisc_constructor`), and
  no request is refused for IPv6 disabled on `lo` (`ndisc_allow_add`). A
  neighbour table dump gives the parameters `net.ipv4.neigh.*` and
  `net.ipv6.neigh.*` set, the first namespace's as Linux is built, which
  a new one copies, not the host's (its garbage collection's thresholds are 128, 512 and 1024, where
  an AWS runner's Linux has its second and third raised to 15360 and
  16384): a reachable time of the base one as it was last set, where
  Linux's is random from half to one and a half times it and is drawn
  anew every 300 seconds, so after a write of IPv6's `default` base
  reachable time it stays the old one here; an entry's size and the
  queue's length in packets of x86-64's `struct neighbour` and
  `SKB_TRUESIZE`. The neighbours' timers keep the built times (a
  reachable time of 30 seconds, a delay of 5 before a probe, a second
  between probes), not those the parameters set (being implemented), and
  a write of a veth end's IPv6 `retrans_time` or `base_reachable_time`
  tells `RTNLGRP_IPV6_IFINFO` nothing, where Linux tells of the end (being
  implemented), as no IPv6 link message of a veth end is made here; nor
  does it log that the two are deprecated, as Linux does. A table counts the namespace's
  neighbours, as Linux master's does, where 7.0's counts every namespace's
  (cda2962b6e2b); its statistics are 0, its hash key and mask those of a
  new table, and the times since its flush and new key are since the
  machine's boot, where master's are since the namespace was made, or in
  WebAssembly since the emulator began. Its own parameters' references are 1.
  Each namespace has its own `default` under `ipv4/neigh` and
  `ipv6/neigh`, as Linux master's does, where the CI runners' Linux 7.0
  has them only in the first one; the differential tests compare these
  files only on the newest tagged kernel (a case marked `latest`), and
  unit tests cover them.
  The options not listed in the features are `ENOPROTOOPT`. A namespace
  ID is given by `RTM_NEWNSID`, by telling of a veth end whose peer is in
  another namespace and by moving a veth end there: Linux's `peernet2id_alloc` gives one on its own
  for a queue lease, a devlink instance, a PSP device, an ovpn peer and
  an openvswitch vport too, none of which is here; the `RTM_DELNSID` of a
  namespace that goes is sent as its last holder lets it go, where
  Linux sends it a little later, from a work queue. MCTP is as Ubuntu's kernel,
  built with `CONFIG_MCTP`, has it: a link's `IFLA_AF_SPEC` carries
  MCTP's settings and `AF_MCTP` address and route dumps have their own
  answers, where a kernel without it gives no MCTP settings, dumps
  IPv4's and IPv6's addresses and routes for those dumps, and takes no
  MCTP address or route. MCTP messages go between the loopback's own
  endpoint IDs alone, as there is no other interface; a tag's key runs out
  by the host's monotonic clock. An `AF_MCTP` socket has `SO_SNDBUF`,
  `SO_RCVBUF`, `SO_RCVTIMEO` and, to set, `SO_SNDBUFFORCE` and
  `SO_RCVBUFFORCE` alone of the `SOL_SOCKET` options (the
  others are `ENOPROTOOPT`), no timestamps, and of the `ioctl` requests
  Linux answers for every socket only those paludarium has for any. A send
  by hardware address while the loopback has no MCTP address goes from
  `MCTP_ADDR_NULL`, as on Linux master (8af20defc4ed), where the CI runners'
  Linux 7.0 gives `EHOSTUNREACH`; that comparison has a case
  of it. A link message's IPv4 and IPv6 settings are those of a kernel
  whose sysctls are as built, where Linux's new namespace copies the
  host's, and IPv6's creation time is 0, even after a write of
  `ipv6/neigh/lo`'s times, and its reachable time the base one as it was
  last set (30 seconds as built), where Linux's is random. The first namespace's `127.0.0.1`
  and `::1` were made at 0, where Linux's were made as it booted.
  With `NETLINK_EXT_ACK`, a request refused for a feature paludarium does
  not have (a route's encapsulation, say, or a link of a kind) carries no
  message, as Linux would take it; an IPv6 route replaced without
  `NLM_F_CREATE` that is not there is told of
  ("Can not replace route - no match found") only where its prefix has
  no route, where Linux looks for a node of its tree; and no answer
  carries a missing attribute (`NLMSGERR_ATTR_MISS_TYPE`) or a cookie, as
  no request taken asks for one. `NLM_F_BULK` is refused ("Bulk delete is
  not supported") for address and route removals alone. A link dump's `IFLA_LINKINFO` is taken without effect,
  where Linux shows only the devices of a kind its modules know. The
  least `IFLA_GSO_MAX_SIZE` and `IFLA_GSO_IPV4_MAX_SIZE` the link policy
  takes is 321, as for Ubuntu's kernel (`MAX_TCP_HEADER` + 1), where
  another build's may differ. Links and policies answer as Linux master's do,
  where 7.0's have no `IFLA_PACING_OFFLOAD` and no `RTEXT_FILTER_NAME_ONLY`,
  give `IFLA_TARGET_NETNSID` before the name and leave a big-endian
  attribute's byte order and range out of its policy; the differential
  tests, which run on 7.0, leave these out and unit tests check them. A socket
  whose receive buffer is full drops an answer with `ENOBUFS` without
  waiting. The other namespaces keep nothing apart
  that paludarium has, but for the System V shared memory, semaphores and
  message queues and the POSIX message queues of an IPC namespace and the
  mounts of a mount namespace: there are no control groups, so
  `/proc/<pid>/cgroup` shows every task in the root of one hierarchy whatever
  cgroup namespace it is in. In a time namespace with offsets
  (`/proc/<pid>/timens_offsets`) in WebAssembly, the monotonic and
  boot-time clocks start near 0 when the emulator starts, where Linux's
  count from the machine's boot, so a negative offset larger than the time
  since then moves a clock below 0 and is `ERANGE`, where Linux takes it;
  the uptime is that time too. The boot-time clock counts the time the
  host was suspended only on Linux and macOS: on Windows and in
  WebAssembly it is the monotonic clock. An absolute io_uring time
  (`IORING_TIMEOUT_ABS` and its updates, and `IORING_ENTER_ABS_TIMER` for
  `io_uring_enter`) is on the caller's time namespace's clock, as in Linux
  master since 9cc6bac1bebf and 45d2b37a37ab (an update's on the clock of
  the timeout it updates since dad82eb1805d). Linux 7.0, the kernel the
  differential tests run on, takes it on the first namespace's clocks, so
  only unit tests and the comparison on the latest kernel check it.
  The first PID namespace's `pid_max` starts at 4194304,
  Linux's highest, whatever the host's is. A message queue that goes with
  a registration its process left (it ended while another shared its
  descriptors) tells the registration's `SIGEV_THREAD` socket
  `NOTIFY_REMOVED`, as Linux master does since eb85469f0dd6, a fix for stable
  kernels, where Linux 7.0 without it tells it nothing. A
  `SIGEV_THREAD_ID` timer whose thread has ended shows `none/pid.0` in
  `/proc/<pid>/timers`, as Linux master does since 0a27f795030c, where 7.0
  shows the number the thread had; the unit tests alone check both.
  `clone3` checks the capability for each number of `set_tid`
  before it refuses one other than 1 in a PID namespace with no init, as
  Linux master does since 39c8806e2d88, where 7.0 gives `EINVAL` before
  `EPERM`; and a PID namespace with no init yet takes no task once the init
  of one above it has exited (`ENOMEM`), as master does since b64a9f67e082,
  where 7.0 looks at the namespace itself alone. The unit tests alone check
  both. The inode numbers of new namespaces are not Linux's, which
  reuses freed ones. `listns` leaves out an IPC namespace that only
  attached shared memory or an open file of `/proc/sysvipc` still keeps. It
  lists a namespace of any other kind but user as long as anything holds
  it, and with it the user namespace that owns it: a netlink socket holds
  its network namespace so, and an open message queue the PID namespace of
  the one that opened it. It also lists a user namespace while something
  holds a task that was in it, as an open `/proc/<pid>/comm` does. Linux
  counts only tasks and the files and mounts of a namespace's link, for it
  and for the user namespace that owns it (its active reference count); it
  was not measured for these holders.
- **Files of a mounted host directory on hosts other than Linux and macOS**:
  `lseek` with `SEEK_DATA` or `SEEK_HOLE` treats the whole file as data,
  where Linux finds the holes. On Windows `st_blocks` is also the size
  rounded up to 512-byte blocks, where Linux counts what the host's
  filesystem allocated; other Unix hosts give their own. On Linux and macOS
  hosts both come from the host. `FIOQSIZE` gives `st_blocks` in bytes on
  every host, where Linux gives what the filesystem has allocated so far,
  which some (ext4 with delayed allocation, overlayfs) count later than
  `st_blocks`.
- **Mounts in a host directory that ignores case**: where a directory of a
  mounted host directory takes `old` and `OLD` for one name (macOS and Windows
  by default, `chattr +F` on Linux), a mount in it is found by each spelling
  the host takes, as on Linux. The host is asked name by name, and what
  follows stays different:
  - Where the host cannot be asked, such as in a directory that may not be
    listed, the spellings are told apart: a mount is found only by the one it
    was made with, and another leads to the host's file under it, which
    `rmdir` or `unlink` can then remove. So it is for a file with several
    links in one directory on hosts other than macOS, as they do not tell
    which link another spelling is.
  - A directory of a Linux host with names that are not ASCII is asked for its
    `+F` flag, and one whose names have no letters is taken to tell them apart.
  - A rename that only changes the case of a name changes the host's file on
    macOS and Windows, and the mounts on it and below it go to the new
    spelling. Linux keeps the old one, as does a directory of a Linux host with
    `+F`, but working directories, roots and open files take the new one there
    too.
  - A mount, a working directory, a root and an open file keep the spelling
    they were made, entered or opened by, which `mountinfo`, `getcwd` and
    `/proc/<pid>` give, where Linux gives the names the directories list. A
    working directory, a root or an open file by another spelling than the
    mount's or a rename's may not follow when a directory above it is renamed
    or a mount it is on is moved or unmounted. `getcwd` and the links of
    `/proc/<pid>/fd` then give the old path or end in `(deleted)`, a relative
    path may lead to the host's file under the mount or to none (`ENOENT`), and
    `mountinfo` may leave out the mounts below such a root.
  - A bind mount whose source and place name one directory by two spellings, as
    `/data/Dir` on `/data/DIR/m`, is found by the spelling of its place alone.
  - A host whose files have no number (inode) tells the spellings apart too, as
    a mount is found by its file's number and by the name the host lists.
    When another program of the host renames a directory, the mounts on it and
    below it stay at their paths. When it puts another file in the place of
    one with a mount, only the spelling the mount was made with finds it.
  - A host directory mounted at start-up inside another is found by the
    spelling its own path was given alone. The directories above it tell their
    spellings apart for the other mounts in them too. Once another mount goes
    by the same name to the same directory, as a bind mount of `/data/Dir/n`
    where one of `/data/Dir` shows it, `/data/Dir/N` leads into the mount from
    start-up as well, and no longer once that other mount is gone. On Linux it
    always does (being implemented).
- **A lookup beside a rename above a mount**: while one thread renames a
  directory above a mount, a lookup in another thread by the new path may for a
  moment find the file that the mount covers, where Linux leads to the mount or
  to nothing. Once the rename has returned, each lookup finds the mount.
  Fixing this is planned.
- **A host directory that cannot be listed, on macOS**: in a directory of a
  mounted host directory that the user may search but not read (such as mode
  `0300`), each call on a name in it gives `EACCES` on a macOS host
  (`stat`, `open`, `mkdir`, `unlink`, `rename`). Linux needs no read
  permission for them.
- **Errors of a mounted host directory on macOS and Windows**: a macOS
  host's `EPERM` (a locked file, or a directory its privacy settings
  protect) reaches the guest as `EACCES`. A name with a character Windows
  does not allow, such as `?`, is `EIO` on a Windows host, where Linux
  takes any but `/` and NUL.
- **An append from a position near the largest, on macOS**: a write of at
  most 64 KiB with `O_APPEND` to a file of a mounted host directory, or to a
  standard output that is a file, whose end would pass the largest position
  from where the position is, appends on a macOS host. Linux refuses it
  (`EINVAL`), though it too writes at the file's end. Only an `lseek` takes the
  position there, and to ask for it would slow every append on macOS.
- **Block size**: `st_blksize`, `stx_blksize` and `FIGETBSZ` are 1024 for
  `/proc` and terminals, pseudo-terminals' slaves included, as on Linux
  ([System calls](./features#system-calls)), and 4096 for every other
  file, where Linux gives a mounted directory its host filesystem's (4096
  for most), whose `statfs` here does report the host's. A host terminal
  is taken for a pseudo-terminal (devpts), where a Linux console
  (`/dev/tty1`, devtmpfs) gives 4096. `FIGETBSZ` on a filesystem without a
  block size, such as overlayfs in most containers, is `EINVAL` on Linux.
- **Standard input on Windows**: `poll`, `select` and `epoll` see the host's
  standard input as always readable, as the Windows host cannot tell whether
  input is waiting, and a read of it waits on the host: with `O_NONBLOCK`
  it waits for input rather than being `EAGAIN`, and a signal does not end
  the wait (no `EINTR`); on Linux and macOS hosts and in WebAssembly it is
  readable only with input or at its end.
- **Nonblocking standard output**: with `O_NONBLOCK`, a write to standard
  output or standard error is `EAGAIN` only when the host has no room at
  all; with some room it goes whole, waiting on the host for the rest, where
  Linux writes what fits and returns that count. Only the host descriptor's
  own `O_NONBLOCK` could stop it short, and the host's other processes
  share that flag. A Windows host cannot tell, so there it is never
  `EAGAIN`.
- **Standard output on Windows**: a write to standard output may reach the
  host as two writes, split after its last newline (the Rust standard
  library's line buffering), so another writer of the same pipe can land
  between them, where Linux keeps a pipe write of at most `PIPE_BUF` bytes
  whole. Linux and macOS hosts write it in one.
- **Pseudo-terminals, in part** ([features](./features#system-calls)):
  One side's write reaches the other's line discipline at once, where Linux
  passes it on from a work queue, so a reader here never finds only part of
  a write, and `O_ASYNC` signals once for each write (or echo) where Linux
  signals once for each piece its work queue passes on, which a queued
  `F_SETSIG` signal counts; each side holds up to Linux's default flip
  buffer of 640 KiB, without Linux's memory accounting behind it. Once that
  is full, a flush of the slave's own output (`TCOFLUSH`, `TCIOFLUSH`)
  leaves it full, where Linux makes room; and as the slave's termios turns
  `ECHO` on, a wait for the master's output is told of room and nothing is
  echoed of what waited, where Linux echoes it and tells only a wait for
  input. As `TCOON` starts the slave's stopped output, the echoes it held go
  out at once, where Linux still holds them; and a `TIOCVHANGUP`
  of either side tells an edge-triggered wait for the other's output, which
  Linux does not (of the slave, unless the master is in packet mode). There is
  no `/dev/console`, so a `TIOCCONS` redirect is never written to, and
  `vhangup` does nothing when the controlling terminal is the host's, which
  Linux would hang up. The host's own terminal is not one of
  these: the guest's standard streams on it answer only `TCGETS` and
  `TIOCGWINSZ`.
- **`FIONREAD` after an urgent byte**: once a read of an `AF_UNIX` stream has
  passed over a byte sent with `MSG_OOB`, Linux's `FIONREAD` still counts that
  byte. Here it does not. Linux's count is being implemented.
- **`FIONREAD` and `SIOCOUTQ` on the host's standard streams**: both return
  `ENOTTY`, where Linux answers for what is behind them: `FIONREAD` for a
  pipe, terminal, socket or regular file, `SIOCOUTQ` for a terminal or
  socket. A guest's own pipes, sockets and regular files are counted as on
  Linux.
- **Reopening the host's standard streams**: `open` of `/dev/fd/<n>` or
  `/proc/self/fd/<n>` for one of them succeeds only for the access the
  stream has (reading for standard input, writing for standard output and
  error); any other access, such as `creat("/dev/fd/0")`, is `ENXIO`. Linux
  opens the file behind the stream again, so there it succeeds for
  `/dev/null`, a regular file, a terminal or a pipe, and only a socket gives
  `ENXIO`. A guest's own pipes reopen for either access, as on Linux.
- **The file behind the host's standard streams**: its `st_dev` and
  `st_ino` are the stream's own, not the host file's, so a host directory
  mounted in the guest shows that file under other numbers, and a device's
  `st_rdev` is 0, as a host device's number is not passed on. `tee` and
  `vmsplice` take no stream, even one with a pipe behind it (`EINVAL` and
  `EBADF`), where on Linux that stream is the pipe itself. A Windows host
  shows only a regular file's or a directory's type, with size, owner and
  time 0, and no position (`lseek`, `pread64` and `pwrite64` are `ESPIPE`,
  and an offset for it in `splice` is `EINVAL`).
- **A standard stream given with `O_PATH`**: being implemented. A guest whose
  parent opened one so, such as standard input on `/dev/null`, is not told:
  reads of it give 0 bytes, a wrong `lseek` its own error (`EINVAL`, `ENXIO`),
  `pread64` and `pwrite64` `ESPIPE`, and `ftruncate` and `copy_file_range`
  `EINVAL`, where Linux gives `EBADF` to them all. A valid `lseek` and a
  `write` are `EBADF`, as on Linux.
- **When a connection's bytes came, on macOS and Windows**: neither host
  tells the emulator when a TCP connection's bytes came to its network
  stack, so their time is when the thread that reads the connection got
  them. That thread does nothing else. On a heavily loaded Mac, over the
  loopback, it had the bytes within about 0.1 ms of the send for half of
  them and 0.4 ms for 99 in 100, and 49 ms at worst (three runs of 2000).
  Windows was not measured.
- **Core files**: a core is written as with the kernel's default
  `core_pattern` (`core` in the working directory); a host that pipes cores to
  a crash handler (systemd-coredump, apport) is not modelled.
- **Memory limit**: a write beyond the limit ends the process that made it,
  where Linux's OOM killer picks the process using the most memory. With it
  end the processes that share its memory (`CLONE_VM`), as measured in Linux
  7.4. The same goes for an `AF_UNIX`, UDP or TCP send that does not fit: in Linux
  7.4, with one process holding pages asleep and another filling `AF_UNIX`
  sockets in a cgroup, both were ended; in which order was not measured. The
  bytes `AF_MCTP` and `AF_NETLINK` sockets hold count here, though Linux
  counts neither. At the limit a send to an `AF_MCTP` or another
  `AF_NETLINK` socket fails with `ENOMEM`; what the kernel sends a netlink
  socket is lost, and no process is ended. The next receive tells of it with
  `ENOBUFS`: for a notification that of the socket it was for, unless that
  has `NETLINK_NO_ENOBUFS`; for an answer that of the socket that asked, even
  with it. A dump goes on with the next receive while something of it is
  queued, and else ends with `ENOBUFS`, even with `NETLINK_NO_ENOBUFS`, for
  the program to ask again. The transmit timestamps of a UDP socket
  (`SO_TIMESTAMPING`) count until they are read; one that does not fit beside
  its datagram is lost, as one that finds the receive buffer full is, and no
  process is ended. A datagram a socket sends to itself finds the place of
  such a timestamp taken all the same, as where the timestamp is kept: it is
  dropped where the receive buffer has no room for both. Whether Linux counts
  them was not measured. A TCP
  connection between two of the guest's sockets counts whole pages of the
  bytes each side has to read and to send, and a transmit timestamp of its
  own counts, or is lost, as that of a UDP socket. A connection to the DNS
  server may hold 16 KiB and an answer more than fits: the guest asked, but no
  process sends the answer. What the host has for a TCP connection waits there
  until it fits, where Linux 7.4 let a cgroup limited to 16 MiB grow to 67 MB
  with data from outside it: this is stricter on purpose, since the limit
  protects the host. So that its reader always goes on, each such connection
  may hold 16 KiB past a full limit, and no more; its data then comes that
  much at a time. The guest hears that the peer ended its side, or reset the
  connection, once it holds all that came before. The bytes received count from
  when paludarium has them from the host until the guest reads them, and those
  to send from the guest's write until the host's socket has them. The storage
  they are kept in counts whole, also what a flowing connection keeps for the
  bytes to come, which is given back near the limit and once none came for
  10 ms. Not counted is what each connection to the host costs whatever it
  carries: the 64 KiB its receiving thread reads into, and the stacks of its
  threads. So with many connections
  under a small limit a program can end as it next needs a page of memory. So
  it does in a small cgroup on Linux 7.4, but not at the same limit. A program
  that let 1000 connections wait with 100 bytes each ran to its end under
  3.9 MiB here and needed 7.1 MiB there, where Linux counts the connections
  themselves too; with 64 KiB each it needed 70 MiB here and 50 MiB there. Not
  counted yet are, in the WebAssembly package, what waits outside the guest's
  sockets for each connection to the host: up to about 192 KiB that came and
  find no room, at the limit or in a full receive buffer, and 128 KiB that the
  host's socket has not taken yet, or through a [relay](./relay) about 384 KiB
  and 320 KiB. As the peer resets the connection, what came and waits there
  goes into the guest's socket at once, still not counted, so that a poll shows
  the reset with all there is to read. A connection the guest closed sends what
  still waits. What waits in the package is dropped as the runtime is disposed
  of, after the end of the run once the peer has taken nothing for 30 seconds
  (looked at every 30 seconds, so within 60) or 5 minutes in all, and through
  a relay once the relay has credited nothing for 30 seconds, as with a peer
  that reads nothing or very slowly. Without a relay, too, a peer that reads
  very slowly can be cut off then: the package sees only what the host's
  kernel takes from it, which comes in large steps, and not what the peer
  reads. What the relay itself holds is
  dropped 60 seconds after the package closed the connection to it (the 30
  seconds the package itself used to wait first, and the relay's own 30). Linux
  goes on sending in all of these cases. Nor are the messages of a netlink dump
  still to come, those `mq_notify` queues on a netlink socket,
  and what a UDP socket gathers with `UDP_CORK` or `MSG_MORE`; this is being
  implemented.
- **Netlink dumps beside other data**: as in Linux master, the next part of
  a dump goes whenever the receive buffer is not full, however large the
  part is. The CI runners' older kernel gives `ENOBUFS` for a part that does
  not fit beside what the buffer holds, so the differential tests compare
  this only on the latest kernel's job (`netlink-dump-full-latest`), and a
  unit test checks it.
- **What fits in a netlink receive buffer**: an answer, a notification or
  another socket's message is taken here whenever the receive buffer is not
  full, and counts with its length. In Linux 7.4 an answer that does not fit
  beside what `mq_notify` has reserved gives `ENOBUFS` though the buffer is
  not full, as the `EBUSY` of a second dump does beside two reservations in
  the least buffer. This is being implemented, and the differential test
  leaves that row out.
- **A netlink answer to another namespace's socket that is full**: an
  `RTM_GETADDR` of one IPv6 address with `IFA_TARGET_NETNSID` is answered to
  the socket of the same port in the namespace it names. Where that socket's
  receive buffer is full, Linux 7.4 acknowledges the request with `EAGAIN`;
  here the acknowledgement is 0. This is being implemented, and the
  differential test leaves that row out.
- **An `execve` that closes a socket with `SO_LINGER`**: while the close waits
  for what the socket still has to send, for at most the time `SO_LINGER`
  gives, the memory of the program before goes on counting against the memory
  limit here. When Linux gives it back was not measured; this is being
  implemented.
- **The native JIT**: only Linux on x86-64 hosts has it, where it is on
  unless `--no-jit` turns it off; the other native builds use the
  interpreter. It compiles only the instructions with a simple form at the
  start of a block ([Architecture](../design/architecture#the-native-jit)).
- **The WebAssembly build with stable Rust**: it needs a nightly Rust. The
  native crates build with the latest stable Rust, but not with older stable
  releases ([Supported platforms](platforms#rust-toolchain)).

## Not verified

- What is verified are the programs listed under
  [Supported features](./features) and the per-instruction tests. Other
  programs are not yet guaranteed to behave exactly the same.
- Where Linux master and the kernel of the differential tests differ, what
  follows master is checked by unit tests written from master's source, not
  against a running kernel.
- Fuzzing shows that no problem was found in a fixed time. It is not a proof
  that every input is safe.
- Differential references were taken on some recorded AMD and Intel CPUs. On a
  CPU profile not observed yet, the tests stop on purpose.
- Unless the embedder sets limits, memory has none, and tasks (threads and
  processes) and open files have only the guest's own, which its root can
  raise (`/proc/sys/kernel/threads-max`, `/proc/sys/fs/nr_open`). An embedder
  that runs an untrusted program has to set them, or it could use up the
  host's memory. The memory limit counts the guest's pages, the
  bytes waiting in its sockets, the extended attributes of the kernel's own
  files (the nodes of `/dev`, `/sys` and pidfds) and what a `poll` of more
  than 8 entries keeps while it waits, not file contents, other files'
  attributes, pipe buffers or the rest of the emulator's own memory. Such a
  `poll` that keeps more than 16 KiB and does not fit is `ENOMEM`, where Linux
  gives it only once the machine has no memory left; one that keeps no more
  than 16 KiB in all counts past a full limit, so that a program which waits
  for its connections with a `poll` still reads them ([command line](./cli), [Rust](./rust),
  [JavaScript](./javascript#run-options)).
- Automated Safari tests on CI sometimes fail to start a session: safaridriver
  times out launching Safari, or the launched Safari never becomes ready. The
  test driver waits, up to 15 seconds, until a Safari told to quit has exited
  before it asks for a session; on CI it logs a Safari still running then,
  with its process ID, and kills it. It asks once more after either failure,
  never for a third time. It retries nothing else, no test and no result, and
  each retry is logged with its error and timing. These failures come and go,
  so a run that passes does not show they are gone.
- Ending a WebDriver session leaves running the Safari that safaridriver
  launched for it. So after each session, and after a failed request for one,
  the test driver asks each Safari that was not running before the request to
  quit, and waits up to 15 seconds for it to exit. A Safari already running,
  such as your own, is never asked. A Safari that does not quit is logged, not
  killed.
- safaridriver exits at startup, with no message, if it starts while the
  previous driver's helper process is still connected to `webinspectord`, or
  while `webinspectord` is exiting after its last client left. So after
  safaridriver stops, the test driver waits up to 15 seconds for that helper
  and each `webinspectord` to exit. One that keeps running, such as a
  `webinspectord` serving another client, is logged, not killed.

## Found a problem?

When a CPU fault kills the guest, the command prints the signal, the address
and the instruction bytes. Run it again with `--report-enosys` to list the
system calls that returned `ENOSYS` ([Command line](./cli#finding-what-is-missing)).
Please include both in an
[issue](https://github.com/aletheia-works/paludarium/issues).
