# 対応している機能

paludarium が目指すのは、実際のプログラムを本物の Linux と同じ結果で動かすことです。
再現する相手は最新の Linux、つまり torvalds/linux の master です。
ここに挙げたものは、差分テストで本物の x86-64 Linux（CI のランナーのもの）と比べて
確かめています。そのカーネルが master より古くて動作が違うところは、代わりに単体テストで
master の動作を確かめており、本物のカーネルとは比べていません。まだ Linux 7.0 に従っている
項目もあり、master へ移しているところです
（[どの Linux を再現するか](../design/quality#which-linux-it-reproduces)）。

## 命令

- **整数命令とフラグ**：算術・論理・シフト・ビット操作、`lock` 付きの原子的な命令、
  `REP` の文字列命令（途中で止まったときの再開を含む）、`CMPXCHG8B`／`CMPXCHG16B`、
  BMI 系（`ADCX`／`ADOX`、`ANDN`、`BZHI`、`MULX`、`PEXT`、`RORX`、`SHLX`／`SHRX`）、
  `MOVBE`、`ENTER`／`LEAVE` など。
- **セグメントレジスタ**：`%ds`、`%es`、`%fs`、`%gs`、`%ss` への、またはそこからの `mov` と、
  `%fs` と `%gs` の `push` と `pop` は、特権レベル 3 の 64 ビットの CPU と同じ検査をして
  セレクタを読み込みます。セレクタは Linux の GDT（`__USER32_CS` の 0x23、`__USER_DS` の
  0x2b、`__USER_CS` の 0x33、CPU 番号のセグメント 0x7b は読み込めます。カーネルのセグメント、
  システムディスクリプタ、空のスレッドローカルのエントリは読み込めません）か、`modify_ldt`
  が書くテーブルから引きます。CPU が拒む読み込みは、Linux と同じく、#GP なら `SIGSEGV`、
  #NP（`%ss` なら #SS）なら `SIGBUS` で、`SI_KERNEL`、`trapno` にベクタ、`err` に RPL を
  除いたセレクタが入ります。`%cs` への `mov` は `SIGILL` です。`m16:16`、`m16:32`、
  `m16:64` のポインタを通す far の `jmp` と `call`、far の `ret` は、コードセグメントの同じ
  検査をして `%cs` を読み込みます。`__USER_CS` へは、ジャンプとコールならセレクタの RPL に
  よらず（リターンは RPL 3 が要ります）移り、コールは `%cs` と戻り先をオフセットの大きさの
  スロットに積みます。null のセレクタ、データ、システムディスクリプタ、カーネルのコード、
  カノニカルでないオフセットへのリターンは #GP の `SIGSEGV`、存在しないコードセグメントは
  #NP の `SIGBUS` で、何も動きません。飛び先をレジスター、メモリー、スタックから取る
  near の `jmp`、`call`、`ret` も、飛び先がカノニカルでなければ #GP の `SIGSEGV` です。
  Linux 7.4 と同じく、命令ポインターはその命令のままで、何も動きません。カノニカルでない
  アドレスを読み書きする命令は、ページフォールトになりません。スタックセグメントを通る
  読み書き（`push`、`pop`、`call`、`ret`、`leave`、`enter`、`pushf`、`popf` のスタックと、
  `%fs` や `%gs` を前に付けない `%rsp` か `%rbp` をベースにしたメモリーオペランド）は #SS の
  `SIGBUS`、それ以外は #GP の `SIGSEGV` です。どちらもコードは `SI_KERNEL`、アドレスは 0 で、
  Linux 7.4 と同じく、命令ポインターはその命令のままで、何も動きません。null でないセレクタは
  `%fs` や `%gs` にディスクリプタの 32 ビットのベースを与え、null のセレクタはベースを
  消します。Intel の CPU と Zen 2 以降の AMD の CPU と同じです。64 ビットモードでは、ほかの
  セグメントにベースはありません。`arch_prctl` の `ARCH_SET_FS` と `ARCH_SET_GS`、
  `PTRACE_ARCH_PRCTL`、`CLONE_SETTLS` は、ベースを設定したセグメントのセレクタを null に
  します。`arch_prctl` と `CLONE_SETTLS` を付けた `clone` は `TASK_SIZE_MAX`（ビット 47 の
  1 ページ下）より下のベースを受け付け、ほかは `EPERM` で断ります。`clone` がそれを調べるのは、上限と新しい名前空間のあとです。スタックはどこでもかまいません。システムコールは `%cs` と `%ss` を `__USER_CS` と `__USER_DS` に戻します。
  シグナルのフレームはタスクの `%ss` を示し、ハンドラはそれがまだ読み込める間はその上で
  動きます（`force_valid_ss`）。`rt_sigreturn` はそれを戻し、もう読み込めないものへ戻ると、
  Linux の `iret` と同じくそこでフォールトします。fork はセレクタを保ち、exec は Linux と
  同じものから始め、ptrace とコアダンプはそれを示します。
- **ヒントの命令**：`PAUSE` と、プリフェッチの `PREFETCHNTA`／`PREFETCHT0`／`T1`／`T2`。
  状態を何も変えず、フォールトも起こしません。
- **トラップ**：トラップフラグでシングルステップします。`TF` が立っている間（`popf`、
  `rt_sigreturn`、トレーサーが立てられます）、各命令の後に `TRAP_TRACE` の `SIGTRAP` が
  来て、アドレスは命令の次です（トラップ 1）。`syscall` だけは、カーネルの中でフラグが
  消され、Linux が `iret` で戻るので来ません。`rep` 付きの文字列命令は 1 回ごとにトラップし、
  最後の回までは `rip` がその命令のままです。シグナルハンドラーはフラグを消して始まります。
  `int3` は、カーネルからの（`SI_KERNEL`、トラップ 3）`SIGTRAP` で、`rip` はその次です。
- **SSE 系**：MMX レジスタを使うものを除く SSE と SSE2 のすべての命令（エンコーディング
  ごとにテストで動かしています。フェンスの `MFENCE`／`LFENCE`／`SFENCE` を含みます）。
  それより後の命令セットは、実際のプログラム（probe、aube、pitchfork、ripgrep、coreutils）が使う命令と、
  AES・PCLMUL・SHA などの暗号の命令です。浮動小数点はソフトウェアで計算します。
- 命令のデコードには [iced-x86](https://github.com/icedland/iced) を使っています。
- `CPUID` はホストの値を見せません。glibc は知っているベンダーの機能しか読まないので、
  ベンダーには AMD を名乗ります。glibc が必須とするので、すべての x86-64 の CPU にある機能も
  示します。HotSpot が必須とするので、`CLFLUSH` とその 64 バイトの行も示します。
  そのうち FPU と MMX は実装していませんが、それ以外に実装していない機能は広告
  しません。名乗りが変えるのはここだけです。`REP` のフォルト後のフラグなど、ベンダーで
  CPU の動きが違うところは、仮想 CPU 自身の動きのままです。`/proc/cpuinfo` もこの CPU を
  示します。
- `RDTSC` と `RDTSCP` は仮想 CPU のカウンタを読みます。カウンタは時間ではなく読むたびに
  進みます。ホストのプロセス内のすべてのゲストがこのカウンタを共有するので、値は他のゲストが
  読んだ回数によって変わります。`PR_SET_TSC` の `PR_TSC_SIGSEGV` や seccomp の strict
  モードでカウンタを止めたスレッドは、Linux の `TIF_NOTSC` と同じく、どちらの命令でも
  `SIGSEGV`（`SI_KERNEL`、アドレスなし）を受けます。`fork`、新しいスレッド、`execve` でも
  止めたままで、`PR_GET_TSC` で読めます。vDSO の時刻の関数はシステムコールを呼び、
  カウンタを読まないので、そのときも例外になりません。vDSO が読めない clocksource の
  マシンの Linux と同じです（制限事項を見てください）。シャドウスタックがないので、`RDSSP` は何もせず、`map_shadow_stack` は `EOPNOTSUPP` を返します。`FXSAVE` と `FXRSTOR` は
  x87 の状態、MXCSR、XMM レジスタを保ちます。
- x87 の命令は、すべての丸めモードで、値の移動、変換、比較と、制御ワード、状態ワード、
  環境、スタックの操作を行います。すべての丸めモードと精度で、加減乗除と平方根を計算し、
  `FPREM`、`FPREM1`、`FSCALE`、`FRNDINT`、`FXTRACT`、`FCOM` の仲間、`FLD` の定数、
  `FCMOV` と、glibc と musl の `long double` の数学関数が使う超越関数の命令
  （`FSIN`、`FCOS`、`FSINCOS`、`FPTAN`、`FPATAN`、`F2XM1`、`FYL2X`、`FYL2XP1`）も
  正しく丸めて実行します。これは実際の CPU の最後のビットと同じとは限りません
  （[制限](./limitations)）。10 進数を読み書きし（`FBLD`、`FBSTP`）、`FNSAVE`、
  `FRSTOR`、`FNSTENV`、`FLDENV` で、16 ビット形式（`0x66` プレフィックス付き）も
  含めて、ユニットを保存して戻します。シグナルハンドラは、Linux と同じく x87 と
  SSE の状態をリセット直後にし、`rax` を 0 にして始まります。割り込まれた時の
  `rax` はフレームに残ります。
- AVX、AVX-512、MMX は対象外です。glibc が必須とするので `CPUID` は MMX を示しますが、
  その命令は `SIGILL` で止まります。

ゲストが実行できない命令に当たったときは、本物の Linux と同じようにゲストに
`SIGILL` を送ります。ページフォールトは `SIGSEGV`、整数の 0 除算は `SIGFPE` になります。
マスクされていない浮動小数点の例外も `SIGFPE` になります。MXCSR でマスクを外した SSE の
例外は、その命令のところで起きます。書き込み先は元のままで、MXCSR には命令の例外の
フラグが残り、シグナルハンドラからはそれが見えます。x87 の例外は CPU と同じく、次の
待つ x87 の命令のところで起き、元の命令の結果も CPU と同じになります。無効な演算、
0 除算、演算の非正規化数のオペランドはレジスタを変えず、オーバーフローとアンダーフローは
レジスタの結果の指数を 2²⁴⁵⁷⁶ ずらし、メモリには何も書きません。

## システムコール {#system-calls}

実装したシステムコールだけを、明示した表で扱います。それ以外はすべて `ENOSYS` を返し、
ホストに渡すことはありません。次の表には実装したシステムコールをすべて載せていて、
`lint:all` がカーネルと照らし合わせます。

| 分類 | システムコール |
|---|---|
| プロセスとスレッド | `clone`、`clone3`、`fork`、`vfork`、`execve`、`execveat`、`wait4`、`waitid`、`pidfd_open`、`pidfd_send_signal`、`pidfd_getfd`、`kcmp`、`process_vm_readv`／`process_vm_writev`、`ptrace`（スレッドとプロセスを参照）、`exit`、`exit_group`、`getpid`、`getppid`、`gettid`、`set_tid_address`、`futex`、`futex_waitv`、`futex_wake`／`futex_wait`／`futex_requeue`、`set_robust_list`、`get_robust_list`、`sched_setaffinity`／`sched_getaffinity`、`getcpu`、`sched_yield`、`sched_setscheduler`／`sched_getscheduler`、`sched_setparam`／`sched_getparam`、`sched_setattr`／`sched_getattr`、`sched_get_priority_max`／`sched_get_priority_min`、`sched_rr_get_interval`、`ioprio_set`／`ioprio_get`、`personality`、`unshare`、`setns`、`membarrier`、`rseq`、`setpgid`／`getpgid`／`getpgrp`、`setsid`／`getsid`、`getpriority`／`setpriority`、`prlimit64`／`getrlimit`／`setrlimit`、`prctl` |
| メモリ | `mmap`（anonymous と、プライベートまたは共有のファイル）、`munmap`、`mremap`、`mprotect`、`pkey_mprotect`／`pkey_alloc`／`pkey_free`、`mseal`、`madvise`、`process_madvise`、`process_mrelease`、`mincore`、`cachestat`、`mlock`／`mlock2`／`munlock`／`mlockall`／`munlockall`、`mbind`、`set_mempolicy`／`get_mempolicy`、`set_mempolicy_home_node`、`migrate_pages`、`move_pages`、`map_shadow_stack`、`msync`、`remap_file_pages`、`brk`、`arch_prctl`、`modify_ldt`、`userfaultfd`（下を参照） |
| System V IPC | `shmget`、`shmat`、`shmdt`、`shmctl`（共有メモリ）、`semget`、`semop`、`semtimedop`、`semctl`（セマフォー）、`msgget`、`msgsnd`、`msgrcv`、`msgctl`（メッセージキュー） |
| POSIX メッセージキュー | `mq_open`、`mq_unlink`、`mq_timedsend`、`mq_timedreceive`、`mq_notify`、`mq_getsetattr` |
| 鍵 | `add_key`、`request_key`、`keyctl` |
| システムの情報 | `uname`、`sethostname`、`setdomainname`、`sysinfo`、`getrusage`、`times`、`acct`、`iopl`、`ioperm`、`syslog`、`sysfs`、`perf_event_open`（下を参照） |
| 資格情報 | `getuid`、`geteuid`、`getgid`、`getegid`、`getresuid`／`getresgid`、`setuid`／`setgid`、`setreuid`／`setregid`、`setresuid`／`setresgid`、`setfsuid`／`setfsgid`、`getgroups`／`setgroups`、`capget`／`capset` |
| シグナル | `rt_sigaction`、`rt_sigprocmask`、`rt_sigreturn`、`sigaltstack`、`kill`、`tkill`、`tgkill`、`getitimer`／`setitimer`、`alarm`、`rt_sigtimedwait`、`rt_sigqueueinfo`、`rt_tgsigqueueinfo`、`rt_sigpending`、`rt_sigsuspend`、`pause`、`restart_syscall` |
| 時刻 | `clock_gettime`、`clock_getres`、`gettimeofday`、`time`、`nanosleep`、`clock_nanosleep`、`timer_create`／`timer_settime`／`timer_gettime`／`timer_getoverrun`／`timer_delete`、`adjtimex`、`clock_adjtime`、`settimeofday`、`clock_settime` |
| ファイル | `open`／`openat`／`openat2`／`creat`、`read`、`write`、`readv`／`writev`、`pread64`／`pwrite64`、`preadv`／`pwritev`、`preadv2`／`pwritev2`、`copy_file_range`、`sendfile`、`splice`、`tee`、`vmsplice`、`setxattr`／`lsetxattr`／`fsetxattr`、`getxattr`／`lgetxattr`／`fgetxattr`、`listxattr`／`llistxattr`／`flistxattr`、`removexattr`／`lremovexattr`／`fremovexattr`、`setxattrat`、`getxattrat`、`listxattrat`、`removexattrat`、`file_getattr`、`file_setattr`、`close`、`close_range`、`lseek`、`stat`／`fstat`／`lstat`／`newfstatat`、`statx`、`name_to_handle_at`、`open_by_handle_at`、`getdents`／`getdents64`、`mkdir`／`mkdirat`、`mknod`／`mknodat`、`rmdir`、`unlink`／`unlinkat`、`rename`／`renameat`／`renameat2`、`link`／`linkat`、`symlink`／`symlinkat`、`readlink`／`readlinkat`、`truncate`／`ftruncate`、`fallocate`、`memfd_create`、`memfd_secret`、`flock`、`fcntl`、`dup`／`dup2`／`dup3`、`pipe`／`pipe2`、`chdir`／`fchdir`、`getcwd`、`chroot`／`fchroot`、`mount`、`umount2`、`pivot_root`、`open_tree`、`move_mount`、`fsopen`、`fsconfig`、`fsmount`、`fspick`、`mount_setattr`、`open_tree_attr`、`statmount`、`listmount`、`listns`、`umask`、`chmod`／`fchmod`／`fchmodat`／`fchmodat2`、`chown`／`fchown`／`lchown`／`fchownat`、`utimensat`、`utime`／`utimes`／`futimesat`、`fsync`／`fdatasync`、`sync_file_range`、`sync`、`syncfs`、`fadvise64`、`readahead`、`access`／`faccessat`／`faccessat2`、`statfs`／`fstatfs`、`ustat` |
| Landlock | `landlock_create_ruleset`、`landlock_add_rule`、`landlock_restrict_self` |
| セキュリティモジュール | `lsm_list_modules`、`lsm_get_self_attr`、`lsm_set_self_attr` |
| プローブ | `uprobe`、`uretprobe` |
| 管理 | `reboot`、`swapon`／`swapoff`、`init_module`／`finit_module`／`delete_module`、`kexec_load`／`kexec_file_load`、`quotactl`／`quotactl_fd` |
| seccomp | `seccomp`（下に書きます） |
| BPF | `bpf`、マップと、検証器つきのソケットフィルターの `BPF_PROG_LOAD`。インタープリタで動き、AF_UNIX、UDP、TCP のソケットにアタッチするか、`BPF_PROG_TEST_RUN` で走らせます（下を参照） |
| 入出力 | `poll`、`ppoll`、`select`、`pselect6`、`vhangup`、`ioctl`（`TCGETS`、`TIOCGWINSZ`、`FIOCLEX`、`FIONCLEX`、`FIONBIO`、`FIOASYNC`、`FIOQSIZE`、`FIGETBSZ`、ソケットの `FIOSETOWN`・`SIOCSPGRP`・`FIOGETOWN`・`SIOCGPGRP`、`SIOCATMARK`、`FIONREAD`/`SIOCINQ`、`SIOCOUTQ`、ループバックと veth の端の `SIOCGIFFLAGS`・`SIOCSIFFLAGS`・`SIOCGIFINDEX`・`SIOCGIFNAME`・`SIOCGIFMTU`・`SIOCSIFMTU`・`SIOCGIFHWADDR`・`SIOCGIFTXQLEN`・`SIOCGIFMETRIC`・`SIOCGIFMAP`、その IPv4 アドレスの `SIOCGIFADDR`・`SIOCGIFNETMASK`・`SIOCGIFBRDADDR`・`SIOCGIFDSTADDR`・`SIOCGIFCONF` と、それを設定する `SIOCSIFADDR`・`SIOCSIFNETMASK`・`SIOCSIFBRDADDR`・`SIOCSIFDSTADDR`・`SIOCDIFADDR`、`INOTIFY_IOC_SETNEXTWD`、seccomp のリスナーの `SECCOMP_IOCTL_NOTIF_*`（後述の seccomp を見てください）、`FS_IOC_GETFLAGS`、`FS_IOC_SETFLAGS`、`FS_IOC_FSGETXATTR`、`FS_IOC_FSSETXATTR`、後述の疑似端末のリクエスト） |
| イベント | `eventfd`／`eventfd2`、`timerfd_create`／`timerfd_settime`／`timerfd_gettime`、`signalfd`／`signalfd4`、`inotify_init`／`inotify_init1`、`inotify_add_watch`、`inotify_rm_watch`、`fanotify_init`、`fanotify_mark`、`epoll_create`／`epoll_create1`、`epoll_ctl`、`epoll_wait`、`epoll_pwait`、`epoll_pwait2`、`io_uring_setup`、`io_uring_enter`、`io_uring_register`（下を参照） |
| 非同期 I/O | `io_setup`、`io_destroy`、`io_submit`、`io_cancel`、`io_getevents`、`io_pgetevents`（下を参照） |
| ソケット | `socket`（AF_UNIX のストリーム、パケット、データグラムのソケット。[ネットワーク](#network)があるか新しいネットワーク名前空間の中なら `AF_INET`、`AF_INET6`、`AF_NETLINK`（`NETLINK_ROUTE`、`NETLINK_USERSOCK`、`NETLINK_SOCK_DIAG`、`NETLINK_GENERIC`）、`AF_MCTP` のデータグラム、なければ `EAFNOSUPPORT`）、`connect`、`getsockname`、`getpeername`、`bind`、`listen`、`accept`、`accept4`（AF_UNIX のストリームとパケットのソケット、ゲスト自身の[ループバック](#loopback-servers)の上の TCP）、`socketpair`（AF_UNIX、`SOCK_STREAM`、`SOCK_SEQPACKET`、`SOCK_DGRAM`。`SOCK_RAW` もデータグラムを作ります。ほかのファミリーのソケットは `EOPNOTSUPP`）、`sendto`、`recvfrom`、`sendmsg` と `recvmsg`（`SCM_RIGHTS` でのディスクリプタ、`SCM_CREDENTIALS` での資格情報、`SCM_PIDFD` での送り手の pidfd、`SCM_PIDFD_THREAD` での送り手のスレッドの pidfd の受け渡し）、`sendmmsg` と `recvmmsg`、`setsockopt` と `getsockopt`（`SOL_SOCKET`）、`shutdown` |
| 乱数 | `getrandom` |

- `readv`・`writev` とその位置指定版、`vmsplice`、`sendmsg`、`recvmsg` の `struct iovec` の配列は、
  Linux の `import_iovec` と同じ順で確かめます。要素がなければ何も動かさず、1024 を超えれば
  `EINVAL`、配列がユーザー空間をはみ出せば `EFAULT` です。次に、どのバッファーを見るよりも先に
  全要素を読み、負の長さは `EINVAL` です。その後で各バッファーがユーザー空間に収まるかを確かめ
  （`EFAULT`）、要素が複数なら長さ全体で、1 つなら `MAX_RW_COUNT` までで確かめます。長さは、
  合計が `MAX_RW_COUNT` を超えないように切り詰めます。

- `read`・`write`・`pread64`・`pwrite64` は、Linux 7.4 と同じ順で確かめます。まず
  ディスクリプタ、`pread64` と `pwrite64` では次に負の位置（`EINVAL`）と位置のない
  ファイル（`ESPIPE`）、そしてアクセスモード（`EBADF`）、ファイルに読み込みや書き込みが
  そもそもあるか（`EINVAL`。epoll のインスタンス、pidfd、名前空間のファイルにはどちらも
  ありません）、範囲全体がユーザー空間に収まるか（`EFAULT`）です。範囲は、バイト数を
  `MAX_RW_COUNT` に切り詰める前に、0 バイトのときも確かめます。次に、終わりが最大の
  位置を越えないか（`EINVAL`。`/proc` や `/sys` のファイルでも同じです）を確かめ、
  ファイルはその後です。ソケットからの 0 バイトの読み込みは、そのあと 0 を返します。
  `readv` と `writev` も終わりを確かめ、0 バイトならディレクトリでも 0 を返します。

- `pread64`・`pwrite64`・`preadv`・`pwritev` はファイルの位置を動かさず、パイプとソケットでは
  `ESPIPE` を返します。`O_APPEND` のファイルでは、Linux と同じく位置を指定した書き込みも
  末尾に足します。

- `writev`、`pwritev`、`pwritev2`、`IORING_OP_WRITEV` は、`/proc/sys` を除く `/proc` の
  ファイルには、Linux と同じくバッファごとに別の書き込みをします。`/proc/self/comm` に 2 つ
  書くと、スレッドの名前は 2 つめになります。空のバッファが書き込みになるのは、最初の
  ときだけです。`pwritev2` は、そこでは `RWF_HIPRI` のほかのフラグを受け付けません
  （`EOPNOTSUPP`）。`pagemap` のような、書き込みをまったく持たないファイルは、空のバッファだけの
  書き込みも断ります（`EINVAL`）。

- `/proc` のファイルは、書き込みのうち必要な分だけを読みます。`comm` では、最初の 15 バイトの
  中のフォルトは `EFAULT` で、その後ろのフォルトは結果を変えません。

- `/proc` のファイルへの io_uring の書き込みは、Linux のワーカーと同じく、リクエストの資格情報を
  持つ別のスレッドとして動きます。`loginuid` への書き込みは `EPERM` で、`comm` を変えると、
  リクエストを出したスレッドを数えるイベントのうち、新しいスレッドが引き継ぐもの（`inherit`）で、
  ワーカーが始まる前に開いたものにだけ伝わります。登録したバッファからの書き込みは、
  Linux と同じく、そのときそのアドレスにあるものを書きます。ファイルの位置に書くもの
  （オフセットが -1）が途中で終わると、`/proc` のファイルと通常のファイルの位置は動きません。

- `preadv2` と `pwritev2` は、指定した位置で読み書きし、位置が -1 なら `readv` と `writev` と
  同じくファイルの位置で読み書きします。フラグは、ベクターと範囲を確かめた後、動かすバイトが
  あるときだけ、Linux の `kiocb_set_rw_flags` と同じく確かめます。知らないフラグは
  `EOPNOTSUPP`、`RWF_APPEND` と `RWF_NOAPPEND` の両方は `EINVAL`、`RWF_ATOMIC` は不可分に
  書けるファイルがないので `EOPNOTSUPP` です。`RWF_NOWAIT` は待たずに読み書きできるファイル
  （パイプ、ソケット、eventfd、signalfd、timerfd、`/dev/null`、`/dev/zero`、`/dev/random`、
  `/dev/urandom`、それを持つファイルシステムの通常のファイル。ほかは `EOPNOTSUPP`）で使え、
  待つところで `EAGAIN` を返します。`RWF_DONTCACHE` は `FOP_DONTCACHE` を持つファイル
  システムの通常のファイルが必要で、何も変えません（何もキャッシュしません）。通常のファイルの
  ファイルシステムは、そのファイルがあるもの（`fstatfs` の名前）で、Linux master と同じく
  どちらも決めます。ext4 は NOWAIT を受け付けますが書き込みでは断り、DONTCACHE も受け付け
  ます。xfs はどちらも、書き込みの NOWAIT も受け付けます。btrfs と f2fs は NOWAIT を
  書き込みでも受け付け、DONTCACHE は断ります。tmpfs（メモリ上のファイルシステムと memfd）、
  overlayfs、`/proc`、そのほかのファイルシステムはどちらも断ります。Linux が番号を持たない
  ファイルシステムの macOS と Windows のホストでは、ホストのファイルを ext4 のものとして
  扱います。`RWF_NOSIGNAL` は、Linux 6.18 からと同じく、読む側のない
  パイプやソケットへの書き込みで `SIGPIPE` を送りません（`EPIPE` は返します）。
  パイプの最後の読む側が書き込みの途中でいなくなり、書いた分を返すときも送りません。
  `RWF_NOAPPEND` は、その呼び出しのあいだ `O_APPEND` の追記を止めます。書き込みは指定した
  位置へ行き（末尾より先ならファイルを伸ばします）、-1 ならファイルの位置へ行って位置が進みます。
  追記専用のファイル（`FS_APPEND_FL`）は、読み込みでも `EPERM` です。
  `RWF_APPEND` は通常のファイルの末尾に書き、`RWF_DSYNC` と
  `RWF_SYNC` は `fdatasync` と同じく書き出し、`RWF_HIPRI` は何も変えません。

- `copy_file_range` は、同じマウントにある 2 つの通常のファイルの間でコピーし（マウントを
  またぐと `EXDEV`）、入力の末尾で止まります。確かめる順番は Linux と同じです（`EISDIR`、
  `EINVAL`、`EBADF`、`EOVERFLOW`、ファイルの大きさの上限の 2⁶³ - 1 バイト（`/proc` では
  2³¹ - 1 バイト）から先へは `EFBIG`、
  同じファイルの中で範囲が重なると `EINVAL`、負のオフセットは `EINVAL`）。コピーはその上限でも
  止まります。`RLIMIT_FSIZE` とこの上限を確かめるのは、コピーするものがあるときだけです。`sendfile` は、通常のファイル（メッセージキューのファイルは除きます。`EINVAL`）を、`splice` で書き込める任意のファイルに送ります。
  ほかの種類のファイルからパイプへは、`splice` と同じものを送ります。ソケットや端末のバイトがそうで、
  パイプが空きと読み手を先に答えます。パイプや eventfd のように `splice` で読めないファイルは `EINVAL` です。
  パイプでないファイルへ送れるのは、`/dev/zero` のように位置を動かせて `splice` で読めるものだけです
  （`splice_direct_to_actor`）。パイプ、ソケット、端末からは、送るものが無くても `EINVAL` です。
  名前空間のファイル、pidfd、秘密の memfd、`/proc/<pid>/clear_refs` には、`sendfile` に渡す読み出しが
  ありません。送り先のパイプが読み手と空きを先に答え、そのあと呼び出しは `EINVAL` になって、読み出しと
  書き込みを 1 回ずつ数えます。ただし 0 バイトの求めは、パイプへは 0 で、`clear_refs` からはどの
  ファイルへも 0 です。名前空間のファイルと pidfd は、オフセットを受け付けます。パイプでない送り先の
  位置のあとにバイトが入らないとき（`EINVAL`）と、`clear_refs` を読むか `/proc` のファイルへ書く
  ときに、2³¹ - 1 以上のオフセットからのバイトがそこを超えて終わるとき（`EOVERFLOW`。追記で開いた送り先を
  断るより前です）は数えません。それより前のオフセットからは、2³¹ - 1 までに切ります。その位置にバイトの
  ないふつうのファイルにバイトを求めたときも、同じ 2 つの場合に同じように断り、数えません。
  `/proc/<pid>/mem` の最後の位置を越えるバイトは `EOVERFLOW` で、これも数えません。追記で開いた
  `/proc/<pid>/mem` が最上位ビットの立った位置にあるときの `EINVAL` も数えません。パイプへは Linux の
  `splice_file_to_pipe` と同じく `splice` として送り、空きができたら入る分だけを送って、それ以上は
  待ちません。最初に空きを待つのは、パイプが `O_NONBLOCK` でないときだけです。送るものが無いときも、パイプの空きと読み手を先に確かめます。どちらも、渡されたオフセットかファイルの位置を進めます。`sendfile` は、
  失敗したときもオフセットを書き戻します。

- `splice` は、パイプ（または FIFO）と、通常のファイル、デバイス、ソケット、別のパイプの
  間でバイトを動かします。`tee` は、あるパイプにあるものを取り出さずに別のパイプへ
  コピーし、`vmsplice` は、ゲストのバッファーを書き込み用に開いたパイプへ入れるか、
  パイプのバイトをバッファーへ取り出します。確かめる順番は Linux の `fs/splice.c` と
  同じです。`splice` はバイト数が 0 なら何よりも先に 0 を返し、`tee` は先にフラグを
  確かめます。そのあと、フラグ（`EINVAL`）、ディスクリプタ（`EBADF`、`O_PATH` も）、
  パイプへのオフセット（`ESPIPE`）、オフセットの読み込み（`EFAULT`）、アクセスモード
  （`EBADF`）、ソケットのように位置のないファイルへのオフセットか `O_APPEND` の出力
  （`EINVAL`）、範囲（`EINVAL`）、splice できない種類のファイル（ディレクトリ、eventfd。
  `EINVAL`）の順です。同じパイプの 2 つの記述は `EINVAL`、パイプでないファイルへの
  `vmsplice` は `EBADF` です。読み手のいないパイプは `SIGPIPE` を伴う `EPIPE` で、入力より
  先に、入力が終わりにあっても確かめます。`SPLICE_F_NONBLOCK` かパイプの `O_NONBLOCK`
  （`vmsplice` はフラグだけ）が待たないと言わない限り、データか空きを待ち
  （`EAGAIN`）、書き手のいなくなったパイプは 0 を返し、いくらか動かした呼び出しは、
  また待たずにその数を返します。1 回で動かすのは、パイプにあるか空いている分までです。
  unix のストリームソケットからの読み込みも `SPLICE_F_NONBLOCK` で待ちません。
  ソケットへの送信は、`splice_to_socket` と同じく、ほかのファイルと同様にそれ自身の
  `O_NONBLOCK` のとおりに読み書きします。
  バイトはコピーするので、`SPLICE_F_MOVE`、`SPLICE_F_GIFT`、`SPLICE_F_MORE` は何も
  変えません。呼び出しは、Linux のパイプのロックと同じく、同じパイプのほかの読み手や
  書き手に対して不可分です。コピーが（`userfaultfd` やソケットの空きを）待つ間は、その
  パイプの読み込み、書き込み、`FIONREAD`、`F_GETPIPE_SZ`、`F_SETPIPE_SZ`、片方の端の
  クローズも、Linux の `mutex_lock` と同じく、どんなシグナルが来ても待ちます。poll は
  待ちません。同じパイプを使わないとページを埋められないなら、Linux と同じく埋まることは
  ありません。致命的なシグナルは、コピーの待ちを終わらせます。`read`、`readv`、`write`、`writev` と、その io_uring と
  aio の要求も、パイプを押さえたまま、パイプのバッファーを 1 つずつコピーします
  （`anon_pipe_read`、`anon_pipe_write`）。read や `vmsplice` がすべてはコピーできない
  バッファーはパイプに残り、write がコピーできないバッファーは、それまでの分で write を
  終わらせます。read のバッファーは、そこにあるバイトの分だけ書ければ足ります。
  ホストの標準のストリームは、`splice` のどちらの端にもなれます。先が通常のファイルなら、
  Linux と同じくオフセットを受け付け、位置を動かしません。先がパイプか、ホストに分からない
  ものなら、パイプの代わりです（オフセットを渡すと `ESPIPE`）。`tee` と `vmsplice` は
  ゲスト自身のパイプだけを受け付け、標準のストリームは受け付けません（[制限](./limitations)）。

- ホストの標準のストリームは、Linux がシェルのリダイレクトで開いたファイルを見せるのと同じく、
  ホストのディスクリプターの先にあるものです。`fstat` は、通常のファイル、ディレクトリ、
  ソケット、デバイスの種類、許可ビット、大きさ、所有者、変更時刻を返し、inode 番号だけは
  ストリーム自身のものです。端末は文字デバイスです。通常のファイル、ディレクトリ、端末でない
  デバイスには位置があります。`lseek` はホストのディスクリプターの位置を動かし、読み書きは
  そこから続き、`pread64` と `pwrite64` は位置を変えません。通常のファイルとディレクトリの
  `read`、`write`、`lseek` は、ほかのディスクリプターが共有しているあいだ、位置のロック
  （`f_pos_lock`）を握ります。WebAssembly のストリームのように、ホストが何か分からないときは
  パイプです。ゲストに端末（`tty`）を渡したときは、どのストリームも文字デバイスです。

- `lseek` は、まずディスクリプター（`EBADF`）、次に `whence`（ない値は `EINVAL`）を確かめ、
  そのあとで位置を動かせるファイルかどうか（`ESPIPE`）を見ます。eventfd、timerfd、epoll の
  位置は動かせますが、いつも 0 です。

- `getdents64` は返したエントリーの続きから読むので、それらを `unlink` しても
  読み飛ばしません。ディレクトリが変わらない間は、`d_off` への `lseek` で同じ
  エントリーに戻ります。`dup` と `fork` は読んでいる位置を共有します。`getdents`
  も同じで、古い `linux_dirent` を書きます（型は各エントリーの最後のバイトです）。
  どちらも Linux と同じく大きさを `int` で持つので、2 GiB 以上ではどのエントリーも
  入りません（`EINVAL`）。各エントリーは `filldir` の順にフィールドごとに書き、詰め物はもとのまま
  残します。なので、マップされていないページにかかるバッファーには、その前に入るエントリーが
  書かれ、フォールトしたエントリーは次に読む分として残ります。それが最初のエントリーなら `EFAULT` です。

- `getrandom` はフォールトするページの前まで書き、書けた量を返します（何も書けなければ `EFAULT`）。
  `GRND_INSECURE` と `GRND_RANDOM` を一緒に頼むと `EINVAL` です。`readlink` と `readlinkat` は、
  パスより先に、大きさ（`int`）が 0 より大きいかを確かめ（`EINVAL`）、フォールトするページの
  前まで書いてから、`readlink_copy` と同じく `EFAULT` を返します。

- 通常のファイル（`/proc` のものも含む）の `read`、`readv`、`pread64`、`preadv` は、
  `filemap_read` と `seq_read_iter` と同じく、フォールトするページの前まで書き、書けた量を
  返します（何も書けなければ `EFAULT`）。`read` と `readv` はファイル位置をその分だけ進め、
  seq ファイルは残りを次の読み込みのために取っておきます。終わりでの読み込みは、バッファーが
  どこを指していても 0 です。

- `write`、`pwrite64`、`writev`、`pwritev` と、呼び出し元のメモリからの aio と io_uring の
  書き込みは、通常のファイルと `/dev/random`、`/dev/urandom` には、フォールトするページの前までの
  バイトを渡します（何もなければ `EFAULT`）。`/dev/null` と `/dev/zero` はバッファーがどこを
  指していても 1 バイトも読まずにすべてを受け取り、`/dev/full` はすべてを拒みます（`ENOSPC`）。
  ただし `/dev/full` には `write_iter` がないので、aio の書き込みは `EINVAL` になります。

- tmpfs、`/dev/shm`、ホストのディレクトリ、memfd の通常のファイルと、`/dev/zero`、`/dev/full`、
  `/dev/random`、`/dev/urandom` の 1 MiB を超える読み込みは、Linux の `filemap_read` がページを
  まとめて、`read_iter_zero` が 1 ページずつコピーするのと同じく、1 MiB ずつ進みます。
  `read`、`pread64`、`readv`、`preadv`、`preadv2`、aio、io_uring のどれでも、要るメモリは
  読み込みの長さではなく 1 MiB です。Linux と同じく書き込みに対するロックは取らないので、
  その間の長い書き込みの一部が見えることがあります。途中の 1 MiB の後でエラーになったときは、
  その前までのバイト数を返します。

- 通常のファイルとディレクトリの `read`、`write`、`readv`、`writev`、`lseek`、`getdents`、
  `getdents64` と、位置を使う `preadv2` と `pwritev2` は、Linux の `fdget_pos` が
  `f_pos_lock` を取るのと同じく、呼び出しのあいだオープンファイル記述の位置のロックを握ります。
  tmpfs、`/dev/shm`、ホストのディレクトリ、memfd のもの、`/proc` と `/proc/sys` のもの、
  名前空間のファイル、`/dev`、`/dev/pts`、`/dev/mqueue` のディレクトリ、キューのファイル、
  `/sys` のファイルとディレクトリと、
  すべての通常のファイルとディレクトリが握ります。同じ記述を使う 2 つのスレッドは互いを待つので、
  何回かに分けて書く書き込みの途中の位置も、残りがあるかを知るために 1 バイト読んで戻す `/proc`
  のファイルの読み込みで位置が戻るところも、どちらにも見えず、読み込みと書き込みはそれぞれ自分の
  範囲を取ります。

- 拡張属性はメモリ上のファイルとともに保持し、ハードリンクや名前の変更のあとも、
  最後の名前がなくなったあとも残ります。Linux と同じく、`user.*` は通常のファイル、
  ディレクトリ、ソケット用で（ほかでは読むと `ENODATA`、書くと `EPERM`）、ソケットと
  スティッキーディレクトリでは、その持ち主か `CAP_FOWNER` のある呼び出し元だけが
  変えられます（`EPERM`）。`trusted.*` は `CAP_SYS_ADMIN` があるときだけ見えます。
  `trusted.*`、`security.*`、`system.*` にはファイルのアクセス権を求めず、
  `security.*` の変更には `CAP_SYS_ADMIN` が必要です。名前は 1〜255 バイト
  （`ERANGE`）、値は 64 KiB まで（`E2BIG`）で、ほかの名前空間は `EOPNOTSUPP`
  です。Linux 6.13 以降と同じく、名前はファイルを探す前に読みます。

- カーネル自身のファイルは、Linux と同じく種類ごとに答えます。`/proc` のファイル、
  メッセージキュー、`memfd_secret` のファイル、ヒュージページの memfd、名前空間の
  ファイルは拡張属性を持ちません（読むと `EOPNOTSUPP`）。eventfd、epoll のディスクリプタ、
  pidfd のように種類を持たないファイルの `fchmod`、`fchown`、`futimens` は `EOPNOTSUPP` です。
  所有者でもなく書き込みもできない呼び出し元が `futimens` で現在時刻にすると `EACCES` です。
  パイプとソケットは 3 つとも受け付けます。
  `/dev` のノードと、`/sys` とそのファイルは、`trusted.*` と `security.*` の属性を保ち、
  マシン全体で同じものを見せます。`/dev` そのものは `user.*` も保ちます。pidfd は `trusted.*` をそのプロセスの
  ものとして保ちます。同じプロセスの pidfd はどれも同じ属性を見せ、開いたままの pidfd は、
  プロセスが回収されたあとも見せます。

- ファイルケーパビリティ（`security.capability`）は、Linux のケーパビリティモジュールと
  同じように確かめて変換します。書く値はリビジョン 2（20 バイト）か 3（24 バイト）の
  `vfs_cap_data` でなければならず（`EINVAL`）、呼び出し元には、ファイルの持ち主とグループを
  マップするユーザー名前空間での `CAP_SETFCAP` が必要です（`EPERM`）。取り除くときも
  同じです。最初のユーザー名前空間で `CAP_SETFCAP` のある呼び出し元はリビジョン 2 の値を
  そのまま保ちます。それ以外の値は、呼び出し元の名前空間で値が示す root のカーネル ID を
  持つリビジョン 3 として保存し、その名前空間はその root をマップしていなければなりません
  （`EINVAL`）。読むときは、読み手の名前空間がその root を 0 以外の ID にマップしていれば
  リビジョン 3、その名前空間かその上で root ならリビジョン 2 の値を返し、どちらでも
  なければ `EOVERFLOW` です。ファイルへの書き込みと切り詰め、ディレクトリ以外の
  `chown` は、誰がしてもファイルケーパビリティを取り除きます。ただし `/sys` のファイルへの
  書き込みは残します。`execve` は、実行する
  プログラムにそれを与えます（下の資格情報を見てください）。

- `user.*` の属性は、通常のファイル、ディレクトリ、ソケットが持てます（ほかのファイルでは
  `EPERM`、読むときは `ENODATA`）。ソケットは、バインドしたファイルも、ディスクリプタで指す
  ソケット自身も持ちます。ソケット自身にはほかの名前空間の属性がなく（`EOPNOTSUPP`。ただし
  `security.*` を消すと `EAGAIN`、名前が `security.` だけなら `EINVAL`）、
  128 個、値の合計 128 KiB までです（`ENOSPC`）。ソケットと sticky ディレクトリの属性を変えられる
  のは、持ち主か `CAP_FOWNER` を持つ呼び出し元だけです（`EPERM`）。ソケットの属性は
  Linux master にあり、7.0 にはありません（制限事項を参照）。ソケットは、7.0 と同じく
  `system.sockprotoname` も持ちます。値は作ったときのプロトコルの名前（`TCP`、`UDP`、`TCPv6`、
  `UDPv6`、`UNIX-STREAM`、`UNIX`、`NETLINK`、`MCTP`）と NUL で、だれでも読めます。一覧では
  `user.*` の後に並び、設定も削除もできません（`EOPNOTSUPP`）。

- `setxattrat`、`getxattrat`、`listxattrat`、`removexattrat`（Linux 6.13）は、
  ディレクトリのディスクリプタからファイルを探し、受け付けるフラグは
  `AT_SYMLINK_NOFOLLOW` と `AT_EMPTY_PATH` だけです（`EINVAL`）。`AT_EMPTY_PATH` では、
  NULL または空のパスはディスクリプタのファイルを指します（ディスクリプタがないか
  `O_PATH` のものなら `EBADF`）。このとき `setxattrat` と `getxattrat` は `AT_FDCWD` を
  作業ディレクトリとして扱い、残りの 2 つは `EBADF` です。値とその大きさ、フラグは
  `struct xattr_args` で渡し、`copy_struct_from_user` と同じように確かめます。16 バイト
  未満は `EINVAL`、1 ページを超えるか 16 バイトより後ろに 0 でないバイトがあれば
  `E2BIG` で、`getxattrat` はフラグを受け付けません（`EINVAL`）。

- メモリ上のディレクトリと `/dev` のサイズは tmpfs と同じで、40 に名前 1 つごとに 20 を足した値です
  （BPF ファイルシステムのディレクトリとシンボリックリンクは Linux と同じく 0）。ブロックは使わず
  （`st_blocks` は 0）、そこにあるシンボリックリンクは、指す先が 128 バイト以上のときだけ
  1 ページを使います（BPF ファイルシステムのリンクは、長くてもブロックを使いません）。
  カーネルが `/proc`、`/sys`、POSIX メッセージキューに作るものも、示すサイズによらず
  ブロックを使いません。
  `lseek` で動かせるのは先頭か今の位置からだけで、`SEEK_END`、`SEEK_DATA`、`SEEK_HOLE` は
  tmpfs と同じく `EINVAL` です。

- メモリ上のディレクトリの更新時刻は、その中の名前を作る、消す、変える、リンクで増やすたびに
  変わります。別のディレクトリへの `rename` や名前の交換では、両方のディレクトリが変わります。
  呼び出しが失敗したときと、`rename` の 2 つの名前が同じファイルのときは変わりません。
  ファイルの更新時刻は、サイズが変わらないときも含めて `ftruncate` と `fallocate` のたびに
  変わり、パスの `truncate` では、サイズが変わるかページがあるときに変わります。どれも tmpfs
  （`shmem_setattr`、`shmem_fallocate`）と同じです。

- メモリ上の通常のファイルとディレクトリは、tmpfs と同じ inode フラグを保持します。
  `FS_IMMUTABLE_FL`、`FS_APPEND_FL`、`FS_NODUMP_FL`、`FS_NOATIME_FL` の 4 つです。
  `file_getattr` と `file_setattr`（Linux 6.17）、`FS_IOC_GETFLAGS`・
  `FS_IOC_SETFLAGS`・`FS_IOC_FSGETXATTR`・`FS_IOC_FSSETXATTR` の ioctl は、Linux の
  `vfs_fileattr_set` と tmpfs の `shmem_fileattr_set` と同じようにこれを読み書きします。
  - 変えられるのは所有者か `CAP_FOWNER` を持つスレッドだけで（`EPERM`）、最初の 2 つには
    `CAP_LINUX_IMMUTABLE` も必要です（`EPERM`）。
  - プロジェクト ID の -1 と、種類の合わないファイルへのエクステントサイズのフラグは
    `EINVAL` です。tmpfs は保持しないので、それ以外のフラグ、プロジェクト ID、
    エクステントサイズは `EOPNOTSUPP` です。
  - `file_getattr` と `file_setattr` は `setxattrat` と同じようにファイルを探し、24 バイト
    以上の `struct file_attr` を `copy_struct_from_user` と同じように確かめます。Linux の
    知らないフラグは、ここでは `EINVAL`、`FS_IOC_FSSETXATTR` では `EOPNOTSUPP` です。
  - 新しいファイルやディレクトリは、親ディレクトリの `FS_NODUMP_FL` と
    `FS_NOATIME_FL` を受け継ぎます。`statx` は `STATX_ATTR_IMMUTABLE`、
    `STATX_ATTR_APPEND`、`STATX_ATTR_NODUMP` を返します。
  - マウントしたホストのディレクトリのファイル、`/proc` の下、シンボリックリンク、
    特殊ファイルは保持しません。システムコールは `EOPNOTSUPP`、ioctl は `ENOTTY` です。
  - 設定すると `IN_ATTRIB` が生じます。

- フラグは、Linux が `IS_IMMUTABLE` と `IS_APPEND` を確かめるところで、root にも
  適用します。
  - 変更不可のファイルへの書き込みは、ほかのどの権限確認よりも先に `EPERM` です
    （`inode_permission`）。書き込みや切り詰めのための open、`truncate`、`W_OK` の
    `access`、変更不可のディレクトリでの名前の作成と削除がこれにあたります。
  - 変更不可か追記のみのファイルは、削除も、名前の変更の元や上書き先になることも、
    ハードリンクもできず、モード、所有者、拡張属性、時刻も変わりません
    （`EPERM`）。例外は、追記のみのファイルの 2 つの時刻を、両方とも現在時刻にすることだけです。
  - 追記のみのディレクトリからは何も削除できません。
  - 追記のみのファイルは、書き込むなら `O_APPEND` 付きでしか開けず、`O_TRUNC` では
    開けません。`O_APPEND` は外せません（`F_SETFL`、`RWF_NOAPPEND`：`EPERM`）。
    `ftruncate` はできず、`fallocate` は事前割り当てだけです（`EPERM`）。書き込み用に
    開いたものは共有でマップできません（`EACCES`）。
  - `copy_file_range` は変更不可のファイルに書き込みません（`EPERM`）。
  - tmpfs と同じく、フラグを設定する前に開いたものからは書き込めます。
    アクセス時刻は保持しないので、`FS_NOATIME_FL` と `FS_NODUMP_FL` はほかに何も変えません。

- `statx` は、`stat` にある項目（`STATX_BASIC_STATS`）と、デバイス番号としてマウントの
  `st_dev` を返します。flags と mask は Linux と同じように確かめます（`EINVAL`）。
  mask が何を求めても、Linux と同じくマウントの ID も返します。`/proc/self/mountinfo`
  が示す ID（`STATX_MNT_ID`）か、`STATX_MNT_ID_UNIQUE` を求めたときはその代わりに、
  マシンが終わるまで一意な 64 ビットの ID（`statmount` と `listmount` が使うもの）です。内部のファイルシステムのファイル（パイプ・ソケット・memfd
  など。後の `statfs` を参照）は、mountinfo に出ない小さな ID のマウントにあります。
  mountinfo の ID は 21 から始まり、Linux の内部のマウントも mountinfo に出ません。
  `AT_EMPTY_PATH` はディスクリプタを、`AT_FDCWD` なら作業ディレクトリを指し、Linux 6.11
  からと同じく、それとともに渡した空ポインタのパスも同じ扱いです。
  `stx_attributes_mask` には、Linux master がどのファイルにも知っているとする属性
  （`STATX_ATTR_AUTOMOUNT`、`STATX_ATTR_MOUNT_ROOT`、`STATX_ATTR_VERITY`、
  `STATX_ATTR_DAX`。ここでファイルが持つのは 2 番目だけです。Linux 7.0 は
  `STATX_ATTR_VERITY` を入れません。制限事項を参照）が入ります。tmpfs と devtmpfs のファイル（シンボリック
  リンク・特殊ファイル・memfd も）は、`shmem_getattr` と同じく `STATX_ATTR_IMMUTABLE`、
  `STATX_ATTR_APPEND`、`STATX_ATTR_NODUMP` を加えます。`STATX_ATTR_MOUNT_ROOT` は、
  マウントのルートなら、どのパス（`.`、`..`、途中のリンク、そのディスクリプタ）で指しても
  立ちます。シンボリックリンク、マウントのルートでない chroot のルート、パイプやソケットの
  ファイルには立ちません。`/proc/<pid>` のディレクトリは inode が `S_IMMUTABLE` でも、
  Linux の proc の `getattr` が返さないのと同じく、`STATX_ATTR_IMMUTABLE` を持ちません。

- `name_to_handle_at` はファイルのハンドルを返し、Linux（6.13 以降）と同じ順に確かめます。
  まずフラグ（`EINVAL`。`AT_HANDLE_CONNECTABLE` と `AT_HANDLE_FID` か `AT_EMPTY_PATH` を
  合わせたときも）、次にパス（`AT_SYMLINK_FOLLOW` がなければ最後のリンクそのもの。空の
  パスと `AT_EMPTY_PATH` ではディスクリプタか作業ディレクトリ）、ファイルシステム、渡した
  大きさ（128 バイトを超えると `EINVAL`、ハンドルより小さいと `EOVERFLOW` で、要る大きさと
  `FILEID_INVALID` を書き戻します）、最後に `statx` と同じマウントの ID
  （`AT_HANDLE_MNT_ID_UNIQUE` では 64 ビットの ID）です。tmpfs のファイル（と memfd）は
  tmpfs と同じ 12 バイトで型 `FILEID_INO32_GEN` のハンドルを持ちます。世代、inode の下位と
  上位の半分の順です。pidfd は pidfs と同じ 8 バイトで型 `FILEID_KERNFS` のハンドル
  （その inode）を持ちます。ほかのファイルシステム（eventfd の匿名 inode、パイプ、
  `/proc` など）は NFS のエクスポートがないものとしてハンドルを断り（`EOPNOTSUPP`）、
  `AT_HANDLE_FID` には型 `FILEID_INO64_GEN` の識別子を返します。inode、世代の順です。
  接続できるハンドルは、tmpfs も pidfs も作れないので `EOPNOTSUPP` です。

- `open_by_handle_at` はハンドルが指すファイルを開き、Linux と同じ順に確かめます。
  まずハンドルの見出し（`EFAULT`）、その大きさ（0 か 128 バイトを超えると `EINVAL`）と
  型のフラグ（接続できるハンドルとディレクトリのハンドルのもの以外は `EINVAL`）、
  ハンドルを読み解くマウント（`EBADF`。ディスクリプタのファイルシステム、`AT_FDCWD` では
  作業ディレクトリのもの、または `FD_PIDFS_ROOT` と `FD_NSFS_ROOT`）、そこでハンドルを
  読み解いてよいか、ハンドルのバイト列（`EFAULT`）、最後にファイルです。見つからない
  ときや、ハンドルを断るとき（ファイルにディレクトリのハンドルの印があるとき、接続できる
  ハンドルのファイルがマウントのディレクトリの外にあるとき）は `ESTALE` です。pidfs の
  ハンドルは、pidfd か `FD_PIDFS_ROOT` から、誰でも開けます。フラグは pidfd が開くときの
  ものだけを受け付けます（ほかは `EINVAL`）。プロセスやスレッドが回収されておらず、呼んだ側の PID
  名前空間がそれに番号を付けている間は、その pidfd になります。ただし、始まってから一度でも
  pidfd、ソケットの資格情報、fanotify のイベントがそれを指したことが要ります（一度も指されて
  いなければ `ESTALE`）。いつも
  読み書きできるように開き、`O_NONBLOCK` と `O_CLOEXEC` は指定のとおりで、`F_GETFL` にも
  表れます。Linux の master と同じく、`O_EXCL` を付ければ `PIDFD_THREAD` が付きます。ほかの場所で読み解くには `CAP_DAC_READ_SEARCH` が要ります
  （`EPERM`）。メモリー上のルートの tmpfs のハンドルは、そのファイルそのものを開くのと
  同じようにファイルを開きます。`O_CREAT` はそのファイルを見つけ（`O_EXCL` では
  `EEXIST`、ディレクトリでは `EISDIR`）、シンボリックリンクはたどりません。

- `fallocate` は、Linux の `vfs_fallocate` と同じ順に引数を確かめます（`EINVAL`、
  `EOPNOTSUPP`、`EBADF`、通常のファイルでなければ `ESPIPE`・`EISDIR`・`ENODEV`、
  そして `EFBIG`）。そのあとは tmpfs と同じふるまいです。通常の確保は範囲の
  ページを確保し、`FALLOC_FL_KEEP_SIZE` がなければファイルを大きくします。
  `FALLOC_FL_PUNCH_HOLE` は範囲が覆うページを解放し、残りを 0 にします
  （`O_APPEND` のファイルでも）。ほかのモードは `EOPNOTSUPP` です。
  `RLIMIT_FSIZE` を超えて大きくすると `SIGXFSZ` を起こして `EFBIG` で失敗し、
  メモリ上のファイルシステムの 4 GiB を超える `fallocate` は、何も確保せずに
  `ENOSPC` で失敗します（書き込みにはこの上限はありません。
  [制限](./limitations) を見てください）。

- メモリ上のファイルシステムのファイルは、tmpfs と同じく中身を 4 KiB のページで
  持ちます。書き込みは触れたページを確保し、それ以外は 0 として読める穴で、
  メモリを使いません。そのため `ftruncate` で大きくしたファイルは、書くまで何も
  使いません。`st_blocks` は確保したページを数え、ファイルを小さくすると末尾より
  後ろのページを解放します。`SEEK_DATA` と `SEEK_HOLE` の `lseek` は、書いたページと
  穴を見つけます。`fallocate` で確保したページは書くまで穴で、ファイルの末尾も
  穴です。末尾以降や負のオフセットは `ENXIO` です。

- マウントしたホストのディレクトリのファイルでは、Linux と macOS のホストなら
  `SEEK_DATA`、`SEEK_HOLE`、`st_blocks` をホストから得ます（`st_blocks` は Unix の
  ホストすべてで）。ホストのファイルシステムが穴の場所を答えられないときと、ほかの
  ホストでは、Linux の `generic_file_llseek` が穴のないファイルシステムで扱うのと
  同じく、ファイル全体をデータとします。

- `memfd_create` は、リンクのないメモリ上のファイル（モード 0777、
  `MFD_NOEXEC_SEAL` なら 0666）を作り、flags と名前を Linux と同じく確かめます
  （`EINVAL`、`EFAULT`）。`MFD_HUGETLB` は hugetlbfs のファイルを作ります（下の
  `MAP_HUGETLB` を参照）。`fcntl` の `F_ADD_SEALS`・`F_GET_SEALS` で扱うシールは、
  `MFD_ALLOW_SEALING` がなければ `F_SEAL_SEAL` から始まり（`MFD_NOEXEC_SEAL` なら
  `F_SEAL_EXEC`）、tmpfs と同じくファイルを制限します。`F_SEAL_WRITE` と
  `F_SEAL_FUTURE_WRITE` は書き込み・穴あけ・書き込める共有マッピングを、
  `F_SEAL_SHRINK` と `F_SEAL_GROW` は大きさを（tmpfs には最大の folio の分ずつ
  求めるので、書き込みはファイルの中の最後の 2 MiB の境で止まり、`sendfile` と
  `copy_file_range` は入力の 16 ページずつのうち収まる最後の分の後で止まります）、`F_SEAL_EXEC` は実行ビットを、どれも `EPERM` で拒みます。
  memfd のマッピングのフォールトは、`shmem_fault` と同じようにそのページをファイルに
  持ち込み（プライベートマッピングの読み込みやコピーオンライトのフォールトも同じ）、
  `st_blocks` はそれを数えます。tmpfs マウントのファイルも同じです。
  memfd どうしは、Linux の内部の tmpfs マウントと同じく専用のファイルシステムを
  共有するので、memfd とマウント上のファイルの間の `copy_file_range` は `EXDEV` です。
  ほかのファイルにシールはありません（`EINVAL`）。本物の tmpfs のファイルなら
  `F_SEAL_SEAL` を返すところですが、メモリ上の `/tmp` のファイルも同じです。
  Linux と同じく、書き込める共有マッピングが memfd を見せている間の `F_SEAL_WRITE` は
  `EBUSY` になり、書き込みを封じた memfd の共有マッピングは書き込めるようにできません
  （`EACCES`）。実行できる memfd への `F_SEAL_EXEC` も書き込みを封じるので、そのときは
  Linux 7.1 以降と同じく `EBUSY` になります（それより前のカーネルはシールを加えます）。
  memfd は tmpfs のファイルとして、時刻を実時間の時計から取り、`user.*`・`trusted.*`・
  `security.*` の拡張属性を持ちます。カーネル自身のマウントには上限がないので、その容量にも上限はありません。
  `/proc/self/fd` のリンクを通した `truncate` や属性の呼び出しは、その memfd 自身に
  届きます。

- `memfd_secret` は、Linux の secretmem と同じファイルを作ります。中身のない通常の
  ファイルで、モードは 0600、リンクは 1 つ、読み書き用に開いていて、`/proc/self/fd` と
  `/proc/self/maps` では `/secretmem (deleted)` と見え、専用のファイルシステム
  （`SECRETMEM_MAGIC`）にあります。フラグは `O_CLOEXEC` だけです（`EINVAL`）。サイズは
  `ftruncate` で一度だけ決められ（その後は `EINVAL`）、見せられるのは共有マッピング
  だけで（`EINVAL`）、終わりより先は `SIGBUS` です。`read`、`write` とその位置指定や
  ベクタの形はなく（`EINVAL`）、`lseek`（`ESPIPE`）、`fsync`（`EINVAL`）、`fallocate`
  （`EOPNOTSUPP`）、シール（`EINVAL`）もありません。`/proc/self/fd` から開き直すと
  `ENXIO` です。Linux の `get_user_pages` と同じく、カーネルはそのマッピングのページに
  触れられません。`MADV_POPULATE_READ` と `MADV_POPULATE_WRITE` は `EINVAL`、
  `process_vm_readv` と `process_vm_writev` は `EFAULT`、`PTRACE_PEEKDATA` と
  `PTRACE_POKEDATA` は `EIO`、`mlock` は `ENOMEM` です。`mlock_fixup` がその VMA に `VM_LOCKONFAULT` を付けないので、
  `MLOCK_ONFAULT` でも同じです。ファイルに `fsync` がないので、`MS_SYNC` の `msync` も、
  範囲に穴があってもそのマッピングに着けば `EINVAL` です。ページフォールトでページを
  割り当てるのは、そのユーザーが作ったファイルのページが、フォールトしたプロセスの
  `RLIMIT_MEMLOCK` に収まる間だけです（超えると `CAP_IPC_LOCK` の有無によらず `SIGBUS`）。
  Linux master の secretmem が作ったユーザーの `locked_vm` に数えるのと同じく、ページは
  マップしているかによらず、ファイルがなくなるまで数えます。ページはエミュレータのものなので、
  ゲストのほかのメモリと同じだけしか秘密になりません。

- `openat2` は `openat` と同じように開き（FIFO も）、`struct open_how` を Linux と同じく
  より厳しく調べます。24 バイトに満たない大きさは `EINVAL`、1 ページを超えるものや、
  最初の版より後ろに 0 でない未知のバイトがあるものは `E2BIG` です。構造体とその大きさを
  受け取るほかの呼び出し（`clone3`、`mount_setattr`、`listmount`、
  `landlock_create_ruleset`、`perf_event_open`、`sched_setattr`、seccomp の `ADDFD` など）と
  同じく、このバイトは前から順に、知っている部分より先に調べます。0 でないバイトがあれば、
  その後ろのページが読めなくても `E2BIG`、その手前に読めないページがあれば `EFAULT` です。未知のフラグや
  `RESOLVE_*` フラグ、`O_CREAT` も `O_TMPFILE` もないのに付けたモードや許可ビットを
  超えるモード、`O_CREAT | O_DIRECTORY`、`O_DIRECTORY`・`O_NOFOLLOW`・
  `O_EMPTYPATH`・`O_CLOEXEC` 以外のフラグを伴う `O_PATH` は `EINVAL` です。
  `OPENAT2_REGULAR` を付けると通常のファイルだけを開きます。ほかのファイルは、その
  許可を調べる前に、FIFO の相手も待たずに `EFTYPE` になり、`O_DIRECTORY` や `O_PATH` と
  一緒なら `EINVAL` です。`RESOLVE_NO_SYMLINKS` はシンボリック
  リンクを、`RESOLVE_NO_MAGICLINKS` は `/proc/self/fd` のリンクや `exe`・`cwd`・`root` を
  たどりません（`ELOOP`）。`RESOLVE_NO_XDEV` は `/proc` や `/dev` も含めてマウントを
  越えません（`EXDEV`）。`RESOLVE_BENEATH` では絶対パスや絶対パスへのリンク、
  ディレクトリの外に出る `..`、マジックリンクが `EXDEV` になり、`RESOLVE_IN_ROOT` は
  ディレクトリをルートとして扱うので、それらはその中にとどまります（マジックリンクは
  `EXDEV`）。両方のスコープのフラグを付けると `EINVAL` です。`RESOLVE_CACHED` は
  `O_CREAT`、`O_TRUNC`、`O_TMPFILE` と一緒なら `EAGAIN` です。たどるはずのマジックリンクでも
  `EAGAIN` です。Linux の探索はそこで必ず待つからです（リンクが多すぎるときの `ELOOP` より後、
  `RESOLVE_NO_MAGICLINKS` が断るより前、たどってよいかを確かめるより前）。それ以外は、
  すべての名前がキャッシュにあるものとして常にファイルを見つけます
  （[制限](limitations.md)）。

- `O_TMPFILE` は、メモリ上のファイルシステムのディレクトリ（`/tmp` と、ホストからマウントして
  いないすべてのディレクトリ）に、名前のない通常ファイルを作ります。Linux と macOS のホストでは、
  ホストからマウントしたディレクトリにも作ります。フラグは書き込みを求め、
  `O_CREAT` を含まない必要があります（`EINVAL`）。パスは、スレッドが書き込みと検索をできる
  （`EACCES`）ディレクトリでなければなりません（`ENOTDIR`）。
  `/dev/shm` には作れますが、`/proc`、`/sys`、`/dev/pts`、`/dev/mqueue` には
  作れません（`EOPNOTSUPP`）。その前に権限を確かめるので、変更できないディレクトリである
  プロセスのディレクトリは `EPERM`、`/proc/sys` は root でも `EACCES` です
  （[違うパスがあります](limitations.md)）。
  `O_PATH` も付けた `open` と `openat` は、ファイルを作らず、そのパス自体を開きます。
  ファイルの許可ビットは umask を除いたもので、持ち主はスレッドのファイルシステムのユーザーとグループです（set-group-ID のディレクトリではそのグループ）。リンクの数は
  0 で、ディレクトリに項目はなく、`/proc/self/fd` のリンクは
  `<ディレクトリ>/#<inode> (deleted)` と読めます。`linkat` は、`AT_EMPTY_PATH` か、
  `AT_SYMLINK_FOLLOW` でそのリンクを通して名前を付けます。`O_EXCL` で作ったものと、付けた名前を
  また消したものは `ENOENT` です。`linkat` は、名前を付ける前に、
  ファイルを作ったディレクトリから新しいディレクトリへのリンクを Landlock が許すか、その
  ディレクトリの許可、ファイル自身のフラグを、この順に確かめます。
  `AT_EMPTY_PATH` では、今のスレッドと違う資格情報で開いた
  ディスクリプタ（`fork` の前の親や、資格情報を変える前のスレッドが開いたもの）は、
  `CAP_DAC_READ_SEARCH` がなければ `ENOENT` です。Linux が開いたファイルの資格情報と
  スレッドの資格情報を比べるのと同じです。ホストのディレクトリでは、Linux のホストはホスト自身の
  `O_TMPFILE` でファイルを作り（ファイルシステムが作れなければ Linux と同じく `EOPNOTSUPP`）、
  ホスト自身の `linkat` で名前を付けます。macOS のホストは、最後に閉じるまで、そのディレクトリに
  ゲストからは見えない隠した名前をファイルに付けておきます。`io_uring` の `IORING_OP_OPENAT` と
  `_OPENAT2` も、同じエラーで同じように作ります。ワーカーが送った側の資格情報で開くので、
  `AT_EMPTY_PATH` の `linkat` は送った側自身のファイルとして扱い、`IORING_OP_LINKAT` でも
  名前を付けられます。

- `O_EMPTYPATH` を付けた `open`、`openat`、`openat2` と `io_uring` のオープンは、空のパスを、
  ディレクトリのディスクリプタが持つファイルそのもの（種類は問わず、`O_PATH` で持つものも）、
  `AT_FDCWD` なら作業ディレクトリとして開きます。`/proc/self/fd` のそのリンクを開くのと
  同じですが、`/proc` は要らず、どの `RESOLVE_*` フラグにも拒まれません。新しい
  ディスクリプタのリンクは、`chroot` したあとも元のディスクリプタのリンクと同じに読めます。
  読む側のルートの下にあるファイルはそのルートから、外にあるファイルはマシンのルートからの
  パスです。このフラグがなければ、空のパスは `ENOENT` です。

- `close_range` は `first` から `last` までの開いているディスクリプタを閉じ、
  `CLOSE_RANGE_CLOEXEC` なら閉じずに close-on-exec を付けます。`CLOSE_RANGE_UNSHARE`
  は先に、`CLONE_FILES` のスレッドと共有している表をそのスレッド専用の写しにします。
  共有していたスレッドのディスクリプタはそのまま残ります。Linux master（6939539684ce、
  06074fbbf092）と同じく、`CLOSE_RANGE_EXCEPT` は代わりに範囲の外のディスクリプタを扱い、
  `CLOSE_RANGE_CLOEXEC_ONLY` は close-on-exec のものだけを閉じます。後者を
  `CLOSE_RANGE_CLOEXEC` と一緒に渡すと `EINVAL` です。未知のフラグや `last` より
  大きい `first` は `EINVAL` です。ファイルは Linux と同じく、番号の大きいディスクリプタから
  順に閉じます。表を使う最後のタスクが終わるときと、`execve` が close-on-exec のものを
  閉じるときも同じです。

- どのシステムコールも、引数を Linux が宣言している C の型の幅で読みます。Linux の
  システムコールの入口が、呼び出しの前にレジスタをその型にキャストするのと同じです。
  `int`・`pid_t`・`clockid_t` は下位 32 ビットを符号拡張して、`unsigned int`・`uid_t`・
  `u32` は下位 32 ビットを、`umode_t` は下位 16 ビットを読みます。レジスタの残りを
  0 にせずに呼ぶもの（fish の `fcntl`）でも、Linux と同じ結果になります。ポインタと
  `long`・`unsigned long`・`size_t`・`loff_t` の引数はそのまま全体を読むので、`prot` の
  32 ビットより上が立っている `mprotect` は `EINVAL` のままで、`readv`
  などの iovec の数が 32 ビットを超えるときも同じです。システムコールの番号も、
  Linux の `do_syscall_64` が `int` で受け取るのと同じく `rax` の下位 32 ビットから読み、
  負の番号は `ENOSYS` です。

- `futex` は `WAIT`・`WAKE`・`WAIT_BITSET`・`WAKE_BITSET`・`REQUEUE`・`CMP_REQUEUE`・
  `WAKE_OP` を扱います。ワードは Linux の
  `get_futex_key` と同じように見分けます。共有マッピング（共有の無名メモリかファイルのもの）では、
  shared の操作はそのメモリとその中のオフセットを指すので、wake はそのメモリをマップしている
  どのプロセスの待ち手にも、どこにマップしていても届きます。それ以外のワードと private の操作は、
  このプロセスのアドレス空間とアドレスを指すので、private の wake はほかのプロセスに届きません。
  プロセス間で共有する mutex とセマフォ（Python の `multiprocessing`）も、持ち主が終わった
  robust futex の wake も、こうして動きます。読み込み専用の無名ページへの shared の操作は
  `EFAULT` です。まだファイルのものであるページ（共有マッピング、読み込み専用のプライベートな
  マッピング、execve が写したプログラムのセグメントのもの）では、そのファイルをデバイスと
  inode とその中のオフセットで指します。Linux がファイルのページキャッシュのページを inode で
  指すのと同じで、ファイルのどのマッピングからの wake も、ほかのどのマッピングの待ち手にも
  届きます。ほかのプロセスの同じプログラムのセグメントでも同じです。書けるプライベートなページは、
  操作の書き込みのフォールトでまず写しになり、そのあとはアドレス空間を指します。wake は、0 以下の数を頼まれても待ち手を 1 つ起こします
  （Linux は比べる前に数えるからです）。private の wake はワードのページを見ません。Linux の
  ナノ秒に収まらない長さのタイムアウトは `KTIME_MAX` まで待ちます。requeue は、`val` 個の待ち手を
  起こし、さらに最大 `val2` 個（Linux と同じくタイムアウトの引数から読みます）を `uaddr2` の
  キューに移して、扱った数を返します。負の数は `EINVAL` です。`CMP_REQUEUE` は、両方のワードを
  確かめた後で、1 つめのワードが `val3` でなければ `EAGAIN` を返します。待ち手は、待ち始めたときの
  優先度の順に起こし、移します。Linux の `__futex_queue` が並べるのと同じく、リアルタイムと
  デッドラインのものが先で、高いものほど先です。ほかのタスクは nice 値やポリシーにかかわらず
  同じ扱いです。同じ優先度なら、ビットセットにかかわらず来た順です。移した待ち手は、移した先の
  ワードで同じ優先度の待ち手の後ろに入ります。同じワードへの requeue は、Linux が 1 つのハッシュバケットの中で
  そうするのと同じく、待ち手を動かさず、それぞれ 1 回だけ数えます。`WAKE_OP` は、`val3` が
  表す演算（代入・加算・論理和・否定との論理積・排他的論理和。引数は 1 のシフトにもできます）で
  `uaddr2` を不可分に変え、`uaddr` の待ち手を最大 `val` 個起こします。続けて、`uaddr2` の元の
  値を符号付きの `int` として比べた結果が真なら、`uaddr2` の待ち手を最大 `val2` 個起こし、
  起こした数を返します。x86 の Linux と同じく、知らない演算はワードに触れる前に `ENOSYS`、
  知らない比較はワードを変えた後で `ENOSYS`、書けないワードは `EFAULT` です。

- 優先度継承のロック `LOCK_PI`・`LOCK_PI2`・`TRYLOCK_PI`・`UNLOCK_PI` は、ワードに持ち主の
  スレッド ID を置き、ほかのスレッドがカーネルの中で待つ間は `FUTEX_WAITERS` も立てます。
  ID のないワードのロックは、そのワードを取ります。呼び出し元の ID を入れ、`FUTEX_OWNER_DIED` は
  残し、`FUTEX_WAITERS` は消します。持たれているワードのロックは `FUTEX_WAITERS` を立て、
  ID が指すスレッドを待ちます。呼び出し元自身の ID は `EDEADLK`、生きているスレッドのない ID は
  `ESRCH` です。待てば、持ち主がそれぞれ次の持ち主のロックを待つ輪ができるときも、Linux の
  チェーンの走査と同じく `EDEADLK` です。このとき `FUTEX_WAITERS` は立ったままです。待っている
  持ち主を `kernel.max_lock_depth`（最初は 1024）より多くたどるときも `EDEADLK` です。0 以下なら、
  待っている持ち主の後ろではいつも `EDEADLK` です。
  持ち主がほかのアドレス空間にいるときは、Linux master と同じく private のワードなら
  `EPERM` です。shared のワードなら待ちます。ほかのスレッドがもう待っているときに、ワードが
  その待っている持ち主を指していなければ `EINVAL` です。ただし、ID のない
  `FUTEX_OWNER_DIED` のワードなら、その持ち主を待ちます。持ち主自身なら、Linux が待ちを拒まれた
  あとでロックを持っていると気づくのと同じく、ワードはそのままでロックをすぐに持ちます。
  `TRYLOCK_PI` は待ちません（`EAGAIN`）。その持ち主の `TRYLOCK_PI` は、持ち主の ID を
  `FUTEX_WAITERS` と `FUTEX_OWNER_DIED` とともにワードへ戻します。
  呼び出し元の ID のないワードの `UNLOCK_PI` は `EPERM` です。`UNLOCK_PI` はロックを最初の
  待ち手に渡します。リアルタイムの優先度が高い順、同じなら来た順です。優先度が変わった待ち手は、
  新しい優先度で並んでいる待ち手の後ろへ回ります。その待ち手の ID と
  `FUTEX_WAITERS` がワードに入り、その待ち手は持ち主として戻ります。待ち手がいなければ、
  ワードは 0 になります。ほかのスレッドが待っているロックを持ったまま終わるか `execve` を
  呼んだスレッドは、robust list を走査した後で、それぞれのロックを最初の待ち手に渡します。
  その待ち手は自分の ID・`FUTEX_WAITERS`・`FUTEX_OWNER_DIED` をワードに入れ、持ち主として
  戻ります。ほかのスレッドが待つ間、持ち主の優先度は、Linux の `rt_mutex_setprio` と同じく、
  最初の待ち手のほうが高ければその優先度まで上がります。その待ち手の優先度も、それを待つ
  スレッドによって上がっていればその値です。`/proc/<pid>/stat` はそれを示します（`priority`）。
  `sched_setattr` と `sched_setscheduler` は上がった優先度を残し、そのタスク自身が待っていれば
  その待ちを並べ直します。リアルタイムでもデッドラインでもないタスクへの `setpriority` は、
  Linux の `set_user_nice` と同じく、リアルタイムでない優先度への引き上げを、貸される優先度が
  変わるまで取り消します。`LOCK_PI` は `CLOCK_REALTIME` の絶対時刻まで待ちます。`LOCK_PI2` は
  呼び出し元の時間名前空間の `CLOCK_MONOTONIC`、`FUTEX_CLOCK_REALTIME` 付きならその時計の
  絶対時刻まで待ちます。どちらも、その時刻を過ぎると `ETIMEDOUT` です。シグナルは、Linux の
  `ERESTARTNOINTR` と同じく、ハンドラーの後でも呼び出しをもう一度行わせます。ロックの待ち手に
  行き当たった wake・requeue・`WAKE_OP` は `EINVAL` です。ほかの待ち方の待ち手が先にいるときの
  ロックも `EINVAL` です。

- `FUTEX_WAIT_REQUEUE_PI` は、優先度継承の mutex の条件変数と同じように、ワードで待ちます。
  `FUTEX_CMP_REQUEUE_PI` に指定のロックへ移されるのを、呼び出し元の時間名前空間の
  `CLOCK_MONOTONIC`、`FUTEX_CLOCK_REALTIME` 付きならその時計の絶対時刻まで待ちます。
  requeue は、ワードが `val3` のとき（違えば `EAGAIN`）、1 つを起こし、タイムアウトの引数が
  示す数まで移します。空いたロックは最初の待ち手のものになり、さらに移すときは
  `FUTEX_WAITERS` も付きます。その待ち手はロックを持って 0 を返します。ほかの待ち手は、頼まれた
  数だけ、ロックが持たれていれば 0 でも 1 つ移り、`LOCK_PI` の待ち手と同じく引き上げも込みで
  ロックを待ち、渡されると 0 を返します。requeue は起こした数と移した数の合計を返します。
  起こす数が 1 以外、0 未満の数、同じワードを 2 つ、ほかの待ち方やほかのロックの待ち手は
  `EINVAL` です。ロックを持っている待ち手や自分を待つことになる待ち手は `EDEADLK` で、その
  待ち手は元のワードに残り、それより前に移したものは移ったままです。この待ち手に行き当たった
  wake や requeue は `EINVAL` です。シグナルは、移されるまではハンドラーの後でも待ちを
  もう一度行わせ、移された後は `EWOULDBLOCK` を返させます。

- futex2 の呼び出しは、32 ビットのワードと `FUTEX2_PRIVATE`・`FUTEX2_NUMA`・`FUTEX2_MPOL` を
  Linux と同じ順に確かめて受け付けます。ほかの大きさやフラグは `EINVAL` です。`futex_wake` と
  `futex_wait` は、`FUTEX_WAKE_BITSET` と `FUTEX_WAIT_BITSET` に、`CLOCK_REALTIME` か
  `CLOCK_MONOTONIC` の絶対時刻のタイムアウトを付けたものです。数 0 の `futex_wake` は何も
  起こしません。`futex_waitv` は最大 128 個のワードを一度に待ち、起こされたワードの添字を返します。
  値を比べる前にすべてのワードのアドレスを確かめ、その後で最初に違ったワードで `EAGAIN` を
  返します。`futex_requeue` は、`struct futex_waitv` の 2 つのワードに対する `CMP_REQUEUE` で、
  6.12 より後のカーネルと同じく、2 つのフラグは同じでなければなりません。比べるのは 1 つめの
  値です。`FUTEX2_NUMA` のワードの後ろにはノードが続き、ただ 1 つのノード 0 か、`-1` で
  なければなりません。`-1` は、Linux がスレッドのノードを書くのと同じく 0 になります。待ちを
  シグナルで中断すると `ERESTARTSYS` になるので、停止の後と `SA_RESTART` のハンドラの後にやり直します。

- `prctl(PR_FUTEX_HASH)` は、Linux master と同じく、アドレス空間自身の futex ハッシュの
  大きさを読み、設定します。スレッドか、ほかに `CLONE_VM` で作るタスクができるまでは
  ハッシュがありません（`PR_FUTEX_HASH_GET_SLOTS` は 0）。そうしたタスクを作るたびに、
  作るプロセスのスレッド数（CPU の数までしか数えません）の 4 倍のバケットまで、2 の冪に
  切り上げて、少なくとも 16 に大きくします。小さくはしません。`PR_FUTEX_HASH_SET_SLOTS` は
  大きさを `unsigned int` として受け取り、2 以上の 2 の冪でなければなりません（ほかの数や
  4 つめの引数は `EINVAL`）。そのあとで作るタスクは、その大きさを変えません。大きさ 0 は、
  アドレス空間自身のハッシュをやめてマシンのハッシュを使い続けるもので、そのあとの
  `PR_FUTEX_HASH_GET_SLOTS` は 0、大きさの設定は `EBUSY` です。アドレス空間を共有する
  タスクはハッシュも共有します。`fork` と `execve` は、ハッシュのない新しいアドレス空間で
  始めます。

- `set_robust_list` と `get_robust_list` は、スレッドごとの robust futex のリストを
  持ちます。glibc と musl の robust mutex に必要です。スレッドが終わるときと `execve`
  のときに、Linux の `exit_robust_list` と同じようにリストをたどります。スレッドが
  持っていたワードに `FUTEX_OWNER_DIED` を付け、`FUTEX_WAITERS` があれば shared の
  wake をします。使えないものに当たるか 2048 個たどると止まり、コアダンプはその前に
  書きます。保留中の操作のワードは、スレッドが持っておらず PI の futex でもなければ、
  ほかのスレッドが `FUTEX_WAITERS` 付きで持っているときを除いて、shared の wake を
  1 つします。Linux master（7.2 以降）と同じです。unlock に起こされたただ 1 つの
  待ち手が、そのスレッドだったかもしれないからです。新しいスレッドとプロセスのリストは空です。`get_robust_list` は、ほかの
  プロセスのスレッドの先頭も、Linux の `ptrace_may_access` が
  `PTRACE_MODE_READ_REALCREDS` で読めるとする呼び出し元には返します（`EPERM` は
  アドレスに書く前です）。ゾンビなら 0 です。この検査と、`kcmp`、`pidfd_getfd`、
  `migrate_pages`、`move_pages` の検査では、Linux 7.1 以降と同じく、ゾンビもダンプ
  できるかどうかを持ち続けます。そのメモリーにまだいるプロセスがそのあと決めた値も、
  ゾンビの値になります（それより前は、メモリのなくなったプロセスでは
  この判定を飛ばしていました）。

- `WAKE` か `WAKE_BITSET` に `FUTEX_ROBUST_UNLOCK`（Linux master）を付けると、ワードの
  アドレスを確かめた後でワードを 0 にし、第 5 引数が指す robust list の保留中の操作を
  消してから起こします。こうすると、ロックを外した直後に持ち主が終わっても、印を付ける
  ものは残りません。`FUTEX_ROBUST_LIST32` を付けると保留中の操作は 4 バイトです。`UNLOCK_PI` に
  付けると、アンロックが済んでから保留中の操作を消します。アンロックが失敗したときは何も
  消しません。ほかのコマンドに付けると `ENOSYS` です。書けないワードと保留中の操作は `EFAULT` で、それが
  呼び出し元のリストの先頭のものなら、Linux と同じくリストを手放します。待つ者がいないときは、
  vDSO の unlock 関数が呼び出しなしで同じことをします（下の vDSO を見てください）。その中で
  入れ替えが成功した後に、割り込みか例外（ptrace のシングルステップなど）で止まったスレッドは、
  master の `futex_fixup_robust_unlock` と同じく、シグナルを受け取る前か終わる前に保留中の
  操作を消してもらえます。そのため、終わるときのリストの走査が、そのころには別のものに
  なっているかもしれないワードに印を付けることはありません。

- `futex`・`epoll`・`eventfd` は paludarium の中で実装していて、ホストの同じ機能には
  頼りません。そのため、macOS・Windows・WebAssembly でも同じように動きます。eventfd への書き込みは
  8 バイトだけを受け付け、`writev` の各部分は、リングからのものも含めて、それぞれ 1 回の書き込みです。eventfd への
  `sendfile`、`splice`、aio と、`RWF_HIPRI` 以外のフラグを付けた `pwritev2` は、単純な `write` しか
  持たないファイルと同じく断ります。

- [ネットワーク](#network)がなければ、新しいネットワーク名前空間の外では、`socket()` は `AF_INET`、`AF_INET6`、`AF_NETLINK`、`AF_MCTP` に
  `EAFNOSUPPORT` を返します。

- `socket` と `socketpair` は、まず種類に付いたフラグ（`EINVAL`）、次にファミリーの番号が
  `AF_MAX` より小さいか（`EAFNOSUPPORT`）、次に種類（`EINVAL`）、最後にそのファミリーが
  あるかを確かめます。`connect` は、ファイルがソケットでないとわかる（`ENOTSOCK`）前に
  アドレスを読みます（`EINVAL`、`EFAULT`）。

- `epoll_wait`・`epoll_pwait`・`epoll_pwait2` は、Linux 6.12 より後のカーネルと同じ順番で引数を
  確かめます（6.12 は記述子より先に `maxevents` を確かめていました）。
  `epoll_pwait2` はまずタイムアウト（`struct timespec`。なければいつまでも待ちます）を読み
  （`EFAULT`）、Linux が受け付けない値なら `EINVAL` を返し、大きすぎる値は上限で止めます。次に
  シグナルマスクを設定し（大きさが 8 でなければ `EINVAL`）、記述子（`EBADF`）、`maxevents`
  （`EINVAL`）、イベントがユーザー空間にあること（`EFAULT`。`access_ok`）、epoll であること
  （`EINVAL`）の順に確かめます。イベントのメモリーがマップされているかは、イベントをそこへ写すときに
  はじめてわかります。準備のできたものがなければ待ち、写せないイベントは準備ができたまま残ります。
  そのときは、それより前に写したものを返し、なければ `EFAULT` を返します（`ep_send_events`）。
  マップの終わりをまたぐイベントは、`epoll_put_uevent` と同じく、データで失敗する前にマスクを書きます。

- epoll は、見張るファイルを Linux の `rdllist` と同じ順に準備リストに並べます。ファイルは、
  `epoll_ctl` が準備できていると見たときと、ファイルが起こしたときにリストの最後に入り、
  ポーリングされるまでその場所にいます。`epoll_wait` は前から取ります。準備できていないものは
  リストから外れ、レベルトリガーで知らせたものは最後に戻り、取らなかったものは前に残ります
  （`ep_send_events`）。epoll 自身のポーリングも、準備できたものが見つかるまでこの順に見て、
  準備できていないものをリストから外します（`__ep_eventpoll_poll`）。eventfd、パイプ、`AF_UNIX`
  ソケット（listen 中のものは接続が来たとき）、疑似端末、signalfd（Linux の `signalfd_notify` と同じく、追加したスレッドのシグナル処理を共有する
  プロセスへのシグナルごとに起きます）、timerfd（満了した時刻に）、TCP と UDP のソケット（Linux のソケットのコールバックと同じく、
  データ、接続、空き、接続が開いたこと、エラーが来たときと、送ったデータグラムが送信バッファから出たときに。epoll がホストとの接続を見ている間は、ホストから来たバイトを、
  ゲストのバッファにまだ空きがなくても、timerfd の満了と同じく、着いた時刻に置きます。Linux のホストではホストのネットワークスタックが受け取った時刻、ほかではエミュレータに着いた時刻です）、`/proc/sys/kernel` の `hostname`・`domainname` は、前にポーリングされてから、epoll が待つことのために最初に起こしたときの
  場所に入り、そのあと起こしても、`EPOLL_CTL_MOD` で変えても動きません。shutdown、close、エラー、シグナル、`termios` の
  変更は待つものすべてを起こすので、エッジトリガーで出力だけを待つ場合も、ファイルをもう一度報告します。slave 自身の `write` も同じです。
  疑似端末の片側での呼び出しが反対側の何を起こすかも、Linux と同じです。それ以外の起床は入力か出力のためのもので、
  それを待っていない登録には影響しません。ほかの
  ファイルは、起こしたことを epoll が見つけたときに入ります（[制限](./limitations)）。

- `pipe` と `pipe2` は、フラグを確かめ（`EINVAL`）、パイプを作り、空いている最小の記述子を 2 つ取り
  （`EMFILE`）、それから番号を書きます。書けなければ `EFAULT` を返し、どちらも置きません（`do_pipe2`）。

- `poll` は、どれかの記述子が準備できるか、ミリ秒のタイムアウトが過ぎるか（負の値なら
  過ぎません）、シグナルが届くまで（そのとき準備のできた記述子がなければ `EINTR`）待ちます。配列を読むのは最初の 1 度だけなので、その間に
  ほかのスレッドが書きかえても何も変わりません（`do_sys_poll`）。
  ホストの標準入力は、パイプ、ソケット、端末なら、読むバイトがあるときか、入力が
  終わったとき（WebAssembly では `Guest.stdin` を閉じたとき、Unix のホストでは記述子が
  終わったとき）だけ読めるとします。終わったときは切断（`POLLHUP`）を示し、`read` は
  0 を返します。読むものがない `read` はカーネルの中で待つので、Linux と同じく、
  シグナルが来ると `EINTR` で終わり、`SA_RESTART` なら始め直します。
  `poll` と `ppoll` が受け取る記述子の数は、`RLIMIT_NOFILE` のソフトリミットまでです（超えると `EINVAL`）。
  `poll`・`ppoll`・`select`・`pselect6` と、標準入力を監視できる `epoll`
  は、どれもそう見ます。それを見分けられないホスト（Windows）では、いつも読めると
  します。出力は、ホスト側の読み手が遅れていない限り書けます。普通のファイルや `/dev/null` の標準ストリームは、
  そのファイルとしてポーリングします。パイプの読み出し側は、読まれていないデータがあるときだけ読めるとし、書き手が
  いなくなると切断だけを示します。Linux の `pipe_poll` と同じです。
  自身のポーリングを持たないファイル（普通のファイル、ディレクトリ、`/dev/null`、`/dev/zero`、
  `/dev/full`、`/dev/urandom`、プロセスの `/proc` のディレクトリのファイル）は `POLLIN`、
  `POLLOUT`、`POLLRDNORM`、`POLLWRNORM` を返し（`DEFAULT_POLLMASK`）、`epoll_ctl` は拒みます
  （`EPERM`）。`/dev/random` は `POLLIN` と `POLLRDNORM` を返します。
  パイプ、ソケット、POSIX メッセージキュー、inotify、fanotify、epoll は、`POLLIN` とともに
  `POLLRDNORM`、`POLLOUT` とともに `POLLWRNORM` を返し、
  TCP のほかのソケットは `POLLWRBAND` も返します（`pipe_poll`、`tcp_poll`、`unix_poll`、
  `datagram_poll`）。どれか 1 つだけを待っても、それで待ちが終わります。

- `epoll_ctl` が確かめる順は、Linux 7.4 の `do_epoll_ctl_file` と同じです。`EPOLL_CTL_DEL` のほかで
  読むイベント（`EFAULT`）、2 つの記述子（`EBADF`）、ファイルをポーリングできるか（`EPERM`）の
  あとで、1 つ目が epoll で、ファイルがそれ自身でないことと、操作（`EINVAL`）を見ます。

- `ppoll`・`select`・`pselect6` も同じように待ちます。Linux と同じく、残りの時間を
  タイムアウトの引数に書き戻し（0 のタイムアウトには書き戻しません）、`ppoll` と
  `pselect6` は一時的なシグナルのマスクを受け取り、ハンドラはそのマスクで動きます。
  `select` は、集合の中の閉じた記述子に `EBADF` を返し、プロセスの記述子の
  表に入る数までを見ます。その大きさは `/proc/<pid>/status` の `FDSize` が示し、64 から始まって、
  それより大きい番号を使うと次の 2 の累乗になります。

- `fcntl` の `F_GETFL` は、Linux が持つのと同じ状態フラグを返します。開いたときの
  フラグから `O_CLOEXEC`、`O_CREAT`、`O_EXCL`、`O_NOCTTY`、`O_TRUNC` を除き、パスで
  開いたファイルと memfd には `O_LARGEFILE` を加えます。`O_PATH` のファイルは
  `O_DIRECTORY`、`O_NOFOLLOW`、`O_PATH` だけを持ちます。パイプ、ソケット、カーネル
  自身のファイルには、パスで開いたとき（`/proc/self/fd` のリンク、`/dev/stdout`）を
  除いて `O_LARGEFILE` がありません。`/proc` と `/dev` のファイルも、開いたときの
  `O_DIRECTORY`、`O_NOFOLLOW`、`O_SYNC` を持ち、ディレクトリでないものに `O_DIRECTORY` を
  付けると `ENOTDIR` です。
  `F_SETFL` が変えるのは `O_APPEND`、`O_NONBLOCK`、`O_DIRECT`、`O_NOATIME` と、
  シグナルを送れるファイルでの `O_ASYNC` だけで、アクセスモードとほかのフラグは
  Linux の `setfl` と同じく残ります。開いて作るのではないファイル（パイプ、ソケット、
  eventfd、pidfd など）も同じです。追記にすると、`write` は前と同じで、パイプのほかは
  `sendfile` と `splice` の送り先にすると断ります（`EINVAL`）。

- `O_PATH` のディスクリプタはパスだけを持ち、Linux の `fdget` と同じく受け付けません。
  読み書き、`lseek`、`flock`、`getdents`、`getdents64`、`sendfile`、`copy_file_range`、`splice`、`tee`、`vmsplice`、`fsync`、
  `fdatasync`、`syncfs`、`sync_file_range`、`fadvise64`、`readahead`、`ftruncate`、`fallocate`、`mmap`、`ioctl`、`f*xattr` の
  呼び出し、`epoll_ctl`（epoll のディスクリプタとしても対象としても）、`epoll_wait`、ソケットへの呼び出し、`fcntl`（`F_DUPFD`、`F_DUPFD_CLOEXEC`、`F_DUPFD_QUERY`、
  `F_GETFD`、`F_SETFD`、`F_GETFL` を除く）は `EBADF`、`poll` は `POLLNVAL` で、
  `select` はどの集合でも準備ができたものとみなします。`fstat`、`fstatfs`、`fchdir`、`dup`、
  `close` は受け付け、`*at` の呼び出しではディレクトリになります。これを付けて開くときに効く
  フラグは `O_DIRECTORY`、`O_NOFOLLOW`、`O_CLOEXEC` だけです（`build_open_how`）。アクセス
  モードは何も求めず（`EISDIR`、`EROFS`、`ETXTBSY`、`EACCES` になりません）、`O_CREAT` と
  `O_TRUNC` は何もしません。

- アクセスモード 3（`O_WRONLY | O_RDWR`）は、Linux と同じく、開くときに読み込みと書き込みの
  両方の許可を求め、開いたディスクリプターにはどちらも許しません。読み込み、書き込み、
  `splice`、`copy_file_range`、`flock`、レコードロックは `EBADF`、`mmap` は `EACCES`、
  `ftruncate` は `EINVAL` です。`fstat`、`lseek`、`ioctl`、`fchmod`、リースは使えます。
  ファイルの書き手には数えないのでそのファイルは実行でき、マウントの書き手にも数えないので
  マウントは読み込み専用にできます。ディレクトリーは `EISDIR`、FIFO とパイプは `EINVAL` です。

- `O_DIRECT` と `O_NOATIME` は、Linux の `open` と `F_SETFL` と同じく確かめます。
  `O_DIRECT` には、ディスクのファイルシステムか tmpfs の通常のファイル、またはパスで開き直した
  memfd が要ります（ディレクトリ、デバイス、FIFO、ソケット、匿名 inode、`/proc` のファイルは
  `EINVAL`）。`F_SETFL` はパイプと FIFO の `O_DIRECT` も受け付けます。`O_NOATIME` には、
  `open` のときと `F_SETFL` で新たに付けるときに、ファイルの所有者か `CAP_FOWNER` が要ります
  （`EPERM`）。

- `fcntl` のバイト範囲のロックを、Linux の `fs/locks.c` と同じく扱います。記述子の表
  （Linux の `files_struct` と同じく、プロセスのもので、そのスレッドと `CLONE_FILES` で
  clone した子が共有します）が持つレコードロック（`F_SETLK`、`F_SETLKW`、`F_GETLK`）と、開いたファイルの記述が持つ OFD ロック
  （`F_OFD_SETLK`、`F_OFD_SETLKW`、`F_OFD_GETLK`）で、互いにぶつかります。ある範囲のロックは、
  `posix_lock_inode` と同じく、そこにある持ち主自身のロックを置き換え、分け、まとめます。
  `F_GETLK` は、最初にぶつかるロックを掛けたプロセスの PID（記述のロックは -1）とともに返し、なければ
  `F_UNLCK` を返します。`F_OFD_GETLK` に `F_UNLCK` を渡すと、代わりに、そこにある記述自身の最初のロックを
  返します（`posix_test_locks_conflict`）。引数は `fcntl_getlk` と `fcntl_setlk` の順に確かめます（whence、
  `EINVAL` か `EOVERFLOW` になる範囲、種類、記述子のアクセスで許されない種類の `EBADF`、
  OFD ロックの `l_pid`）。表のレコードロックは、その表を使うタスクがそのファイルの記述子を
  どれか閉じるか、表を使う最後のタスクが終わると外れ、`fork` や `execve` では外れません。
  ほかのタスクと共有する表で exec、`unshare(CLONE_FILES)`、`CLOSE_RANGE_UNSHARE` をすると、
  呼んだ側はそのロックを持たない写しを得ます。記述のロックは、最後の記述子が
  閉じると外れます。`F_SETLKW` は範囲が空くまで待ち、互いのレコードロックを待つ持ち主が
  輪になるなら `EDEADLK` を返します（`posix_locks_deadlock`、11 個の待ちまでたどる）。待ちがこの判定に
  数えられるのは、待っているロックがある間だけです。そのロックを外す、削る、閉じると、
  `locks_wake_up_blocks` と同じく、待つ側がまだ動き出す前でもその待ちはすぐ数えられなく
  なります。レコードロックや `flock` のロックの待ちは、同じロックを先に待つものとぶつかるなら
  その後ろに付き、先のものが先にロックを取ります（`__locks_insert_block`）。`flock` はどの種類のファイルにも
  掛けられ、同じ inode を開いた 2 つのファイル記述は互いにぶつかります。パイプの両端、`/dev/null` を
  2 回開いたもの、eventfd や epoll のように 1 つの inode を分け合うカーネルのファイルどうしがそうです。
  ロックはゲストだけのもので、ホストの
  プログラムからは見えず、ゲストからもホストのロックは見えません。`/proc/locks` は、
  レコードロック、`flock` のロック、リースを `locks_show` と同じ形で並べます。CPU
  （ロックを掛けたところで `getcpu` が返す番号）の順で、それぞれ新しいものからです。まとめた
  ロックは最初のものの場所に残り、分けたロックの左側は新しいものになります
  （`posix_lock_inode`）。それぞれの下に、それを待つものを並べます（`-> `、ほかの待ちの後ろの
  ものは一段深く）。リースを破って待つオープンも並びます。プロセスの番号は、だれが読んでも、読んだ
  proc ファイルシステムの PID 名前空間でのものです（`locks_translate_pid`）。その外の
  プロセスのロックは、それを待つものも含めて並べません。並んだロックを待つ外のプロセスは 0 です。
  `/proc/<pid>/fdinfo` はその記述のものを並べ、リースは最後です（`show_fd_locks`）。ここでは
  外のプロセスのロックも 0 で並びます。

- ファイルのリース（`fcntl` の `F_SETLEASE` と `F_GETLEASE`）を、Linux の `fs/locks.c` と
  同じく取り、返します。通常のファイル（マウントしたファイルシステムのファイルか memfd）の
  開いた記述に、読み込みか書き込みのリースを、`F_UNLCK` かその記述の最後のクローズ
  （`locks_remove_file`）まで掛けます。リースは `fcntl_setlease` の順に断ります。
  ディレクトリか知らない種類（`EINVAL`）、持ち主が呼んだ側のファイルシステムのユーザー ID で
  なく `CAP_LEASE` もないファイル（`EACCES`）、パイプや `/proc` のファイルのようにリースを
  取れないファイル（`EINVAL`）、ぶつかる open（`lease_open_conflict`、`EAGAIN`。読み込みの
  リースには書くために開いたどの記述も、書き込みのリースにはほかの読み書きのために開いた
  記述か、そのファイルから動くプログラムがぶつかります）、書き込みのリースのときのほかの
  記述のリース（`EAGAIN`）、`/proc/sys/fs/leases-enable` が 0 の間の新しいリース（`EINVAL`）
  です。同じ記述からもう一度頼むと、リースの種類が変わります。リースを取ると、持ち主の
  ない記述は呼んだプロセスを持ち主にし、`F_UNLCK` は持ち主と `F_SETSIG` のシグナルを
  外します（`f_delown`）。リースがないときの `F_UNLCK` は `EAGAIN` です。`F_GETLEASE` は
  その記述のリースの種類（破られている間は、これからなる種類）か `F_UNLCK` を返します。
  リースとぶつかる open や `truncate` は、`__break_lease` と同じくリースを破ります。開く側
  自身のリースも破ります。読み込みだけの open は書き込みのリースを破って読み込みのリースに
  させ、ほかはどちらのリースも破って外させます。破るときは持ち主に一度だけシグナル
  （`SIGIO` か、`F_SETSIG` のシグナルと `POLL_MSG`）を送り、開く側は、読み書きの数に
  先に数えられてから持ち主を待ちます。`/proc/sys/fs/lease-break-time` 秒（0 以下なら
  終わりはありません）待つと、リースを読み込みのリースにするか外します。`O_NONBLOCK` なら
  待たずに `EWOULDBLOCK` で、シグナルは待ちを終わらせます（`ERESTARTSYS`）。`execve` が
  プログラム、スクリプト、そのインタープリターを読むために開くときも同じです。そのファイルの
  `FAN_OPEN_EXEC_PERM` と `FAN_OPEN_PERM` が許された後、`IN_OPEN` を伝える前、書くために開かれていると分かる（`ETXTBSY`）前に破ります。fanotify のイベントを
  読むときのディスクリプターも、`fanotify_init` に渡したフラグで開き、同じくリースを破ります。
  そのエラーは read のエラーになってイベントは失われ、`FAN_REPORT_FD_ERROR` ではディスクリプターの
  値になります（シグナルなら -512、`ERESTARTSYS`）。ゲスト自身の open は `FAN_OPEN_PERM` が
  許されてからリースを破り、`truncate` は Landlock の検査の前に破ります。
  `/proc/sys/fs/leases-enable`（最初は 1）と
  `/proc/sys/fs/lease-break-time`（最初は 45）は root のモード 0644 のファイルで、どの `int`
  も受け取ります（`proc_dointvec`）。

- 書き込みの寿命のヒント（`fcntl` の `F_GET_RW_HINT` と `F_SET_RW_HINT`）を、Linux master の
  `fs/fcntl.c` と同じく扱います。ヒントは inode ごとに 1 つなので、同じファイルのどのオープン
  ファイル記述からも、パイプの両端からも同じものが見え、新しいファイルでは
  `RWH_WRITE_LIFE_NOT_SET`（0）です。`F_SET_RW_HINT` はどの記述からでも 0 から
  `RWH_WRITE_LIFE_EXTREME`（5）までを受け取り、次の順に断ります。immutable のファイル（`EPERM`。
  master で加わりました）、ファイルの持ち主でも `CAP_FOWNER` を持つのでもない呼び出し元
  （`EPERM`）、読めないアドレス（`EFAULT`）、5 より大きいヒント（`EINVAL`）です。
  `F_GET_RW_HINT` はヒントを `u64` で書き出します。`O_PATH` のディスクリプタではどちらも
  `EBADF` で、Linux からなくなった `F_GET_FILE_RW_HINT` と `F_SET_FILE_RW_HINT` は `EINVAL`
  です。ヒントによって書き込みの仕方は変わりません。

- `/proc/sys/fs/nr_open` と `/proc/sys/fs/pipe-max-size`（どちらも最初は 1048576）は
  マシン全体のもので、`unsigned int` を受け取る root のモード 0644 のファイルです
  （`proc_douintvec_minmax`）。`nr_open` は 64 から 2147483584 まで（それ以外は `EINVAL`）、
  `pipe-max-size` は 32 ビットに切ってから、`round_pipe_size` と同じく 1 ページ以上の
  2 のべき乗に切り上げ、2³¹ を超えると `EINVAL` です。`nr_open` は、ハードの
  `RLIMIT_NOFILE`（超えると `EPERM`）と、Linux の表と同じように伸びる記述子の表を
  縛ります。表は最初 64 個の記述子の場所を持ち、場所を超える番号は、その番号の入る
  いちばん小さい 2 のべき乗まで表を伸ばします。ただし `nr_open`（64 の倍数に切り下げた
  もの）も 2²⁷ 個も超えません。伸ばせない番号は `EMFILE`（`dup2` と `dup3` では
  `EBADF`）です。伸びた表は、`nr_open` が下がっても場所を保ちます。表の写し（`fork`、
  `CLONE_FILES` のない `clone`、`unshare(CLONE_FILES)`、`CLOSE_RANGE_UNSHARE`、表を
  共有するスレッドの exec）は、使っているいちばん大きい番号の分の場所を 64 刻みで持ち、
  `close_range` が閉じる番号は数えません。`nr_open` がそれだけの場所を許さなくなって
  いれば `EMFILE` で失敗し、exec は後戻りできない点を過ぎているので `SIGSEGV` で
  終わります。埋め込む側が決めた開けるファイルの天井は、root が `nr_open` に何を書いても、
  `nr_open` とは別にハードの上限を縛ります。

- `/proc/sys/fs/suid_dumpable`（最初は 0）はマシン全体のもので、0 から 2 の `int` を
  受け取る root のモード 0644 のファイルです（`proc_dointvec_minmax`、それ以外は
  `EINVAL`）。Linux の `commit_creds` と `begin_new_exec` と同じく、実効 ID か
  ファイルシステム用の ID が変わったあと、ケーパビリティが増える変更（ユーザー名前空間への
  `setns` は、その名前空間がスレッド自身の名前空間の下に、その実効ユーザーがそこで作った
  名前空間を通してつながっていないときだけ、これに当たります）のあと、読めないプログラムや ID の違う `execve`、許可された
  ケーパビリティが増える `execve` のあとに、プロセスがどれだけダンプできるかを決めます。0 ならダンプできず、1 なら
  でき、2 なら root としてだけできます（`SUID_DUMP_ROOT`）。2 は `PR_GET_DUMPABLE`
  が 2 と返し、ほかの確認はすべてダンプできないものとして扱います。`/proc` の
  ファイルは root のもので、読むのもトレースするのも `CAP_SYS_PTRACE` が要り、
  コアも書きません。Linux はそのようなコアを絶対パスかパイプにしか書かず、`core` は
  どちらでもないからです。

- `/proc/sys/fs/protected_hardlinks`（0 か 1）、`protected_fifos`、`protected_regular`
  （0 から 2）はマシン全体のもので、`int` を受け取る root のモード 0644 のファイルです
  （`proc_dointvec_minmax`、それ以外は `EINVAL`）。最初はカーネルの既定値の 0 です。
  `protected_hardlinks` が 1 なら、ほかのユーザーのファイルへの `link` は、`CAP_FOWNER` が
  なければ `EPERM` です。ただし、呼んだ側が読み書きでき、set-user-ID のビットがなく、
  グループの実行ビットと set-group-ID のビットがそろっていない通常のファイルは
  リンクできます。Linux の `may_linkat` と同じく、新しい名前が空いていると分かったあと、
  そのディレクトリへの書き込み権限より前に確かめます。ほかのユーザーが書ける sticky な
  ディレクトリにすでにある FIFO か通常のファイルを `O_CREAT`（`O_EXCL` なし）で開くと、
  その sysctl が 1 で、持ち主が開く側でもディレクトリの持ち主でもなければ `EACCES` です。
  2 なら、ディレクトリのグループだけが書ける場合も同じです。Linux の
  `may_create_in_sticky` と同じです。デバイスとソケットは、ほかのユーザーが書ける場合、
  値が 0 でも何でもこのように断ります。どのケーパビリティがあっても、root でも開けません。

- `/proc/sys/fs/protected_symlinks`（0 か 1、最初は 0）も同じ形のファイルです。1 なら、
  ほかのユーザーが書ける sticky なディレクトリにあってパスの最後に来るシンボリックリンクを
  たどれるのは、その持ち主だけです。ディレクトリの持ち主が作ったリンクは誰でもたどれ、
  ほかは root でも `EACCES` です。Linux の `may_follow_link` と同じです。そのリンク先の
  最後に来るリンクも同じく確かめ、ほかの名前へ行く途中のリンクは確かめません。
  リンク先を引くより前、`nosymfollow` のマウントと `openat2` の `RESOLVE_NO_SYMLINKS` の
  `ELOOP` より前に確かめます。`connect`、`execve`、スクリプトのインタープリターも含めて、
  リンクをたどるすべての呼び出しで同じです。

- `/proc/sys/fs/pipe-user-pages-soft`（最初は 16384）と
  `/proc/sys/fs/pipe-user-pages-hard`（0 で制限なし）はマシン全体のもので、
  `unsigned long` を受け取る root のモード 0644 のファイルです（`proc_doulongvec_minmax`）。
  パイプと FIFO は、Linux の `user_struct` が `pipe_bufs` を数えるのと同じく、作った
  実ユーザーのページ数に、なくなるまで自分のページを数えます。`CAP_SYS_RESOURCE` も
  `CAP_SYS_ADMIN` も持たないユーザーでは、`alloc_pipe_info` と `pipe_set_size` と同じく、
  数がソフトの上限を超える新しいパイプは 2 ページになり、ハードの上限を超えるものは
  作られず（`pipe2` は `ENFILE`、FIFO の open は `ENOMEM`）、どちらかを超えるように
  `F_SETPIPE_SZ` で伸ばすこともできません（`EPERM`）。縮めるのはいつでもできます。

- パイプは Linux と同じく 1 ページのバッファーを 16 個（64 KiB）持ちます。`fcntl` の
  `F_SETPIPE_SZ` と `F_GETPIPE_SZ` は、`pipe_set_size` と同じように大きさを変えて返します。
  大きさは 1 ページ以上の 2 のべき乗で、使っているバッファーより少なくすると `EBUSY`、
  2³¹ を超えると `EINVAL` です。`CAP_SYS_RESOURCE` がなければ、`alloc_pipe_info` と
  `pipe_set_size` と同じく、新しいパイプや FIFO は `/proc/sys/fs/pipe-max-size` までしか
  持たず、`F_SETPIPE_SZ` でそれを超えて伸ばすこともできません（`EPERM`）。書き込みのうちページに満たない分は、`anon_pipe_write`
  と同じく、空きのある最後のバッファーに加わり、残りは新しいバッファーに入ります。
  `splice`、`tee`、`vmsplice` は、書き込みの加わらない自分のバッファーを作ります。

- パイプのパケットモード：`O_DIRECT` の書き込み端（`pipe2`、または `F_SETFL`。
  `F_GETFL` にも表れます）は、1 ページごとに 1 つのパケットとして書き、読み込みは
  パケットの終わりで止まって、残りを捨てます。パケットは 1 つで 1 バッファーを使うので、
  どれほど小さくても 16 個でパイプはいっぱいになります。別のパイプへの `splice` と `tee`
  はパケットを保ち、ファイルへの splice はパケットをまたいでバイトを取ります。

- `SOCK_DGRAM` の組は、`SOCK_SEQPACKET` と同じくメッセージの区切りを保ちますが、
  ファイルの終わりがありません。相手が閉じると、読み込みは待ち続け、次の送信は
  `ECONNREFUSED`、その後は `ENOTCONN` になります。その送信は、下と同じく、その端が
  読んでいないものを捨てます。`EPIPE` で `SIGPIPE` を送るのは、
  Linux と同じく `SOCK_STREAM` だけで、何も送れなかったときだけです。パイプは、書き込みの
  一部のあとで最後の読み手がいなくなったときも送り、その書き込みは書いた分を返します。

- `socket(AF_UNIX)` は、Linux の `af_unix.c` と同じく、`SOCK_STREAM` か
  `SOCK_SEQPACKET` のソケットを作ります。抽象名前空間の名前（0 で始まる `sun_path`）に
  `bind` し、ファミリーだけなら空いている 5 桁の 16 進の名前に `bind` し、待ち受けて
  受け付け、または同じ種類の待ち受けへ接続します。使われている名前は `EADDRINUSE`、
  待ち受けがなければ `ECONNREFUSED`、いっぱいの列へのノンブロッキングの接続は
  `EAGAIN`（ブロッキングなら `SO_SNDTIMEO` まで待ちます）、名前のない、または接続済みのソケットの `listen` と、
  待ち受けていない `accept` は `EINVAL`、もう一度の接続は `EISCONN` です。接続する前は、
  `poll` には書けて切れているように見え、何も送りません（`ENOTCONN`）。待ち受けは、
  接続が待っている間は読めて、`SO_ACCEPTCONN` を示します。`getsockname` と
  `getpeername` は名前を返し、受け付けたソケットは待ち受けの名前を持ちます。まだ受け
  付けていない接続も、もうデータを運びます。待ち受けを閉じるとその接続はリセットされ、
  クライアントの次の読み込みは `ECONNRESET` です。接続したあとは、ほかのすべてで
  ソケットのペアの端と同じです。Linux が種類と一緒にハッシュするのと同じく、名前は
  ソケットの種類ごとに持つので、ストリームとデータグラムのソケットは同じ名前に
  `bind` できます。

- AF_UNIX のソケットは、Linux の `unix_bind_bsd` と同じく、パスにも `bind` します。
  `bind` はそこにソケットファイル（`S_IFSOCK`、モードは 0777 から umask を引いたもの）を
  作ります。Linux のホストからマウントしたディレクトリにも作ります（[制限](./limitations)）。
  そのため、すでにあるパスは、宛先のないシンボリックリンクでも `EADDRINUSE` です。
  `getsockname` は、0 で終えたパスを返します。パスへの接続と送信は、`unix_find_bsd` と
  同じく、ファイルの inode でソケットを見つけます。シンボリックリンクや `/proc` のリンク
  （`/proc/self/fd/3`、`/proc/<pid>/cwd/name`）を通しても、`rename` のあとでも見つかります。
  ファイルを `unlink` したあとは、それを持つディスクリプタを通したときだけ見つかります。
  ソケットのファイルでないもの、ソケットが閉じたファイル（ファイルは残ります）は
  `ECONNREFUSED`、種類の違うソケットは `EPROTOTYPE` です。ソケットファイルを開くと
  `ENXIO` で、`readdir` はそれを `DT_SOCK` と示します。

- `socket(AF_UNIX, SOCK_DGRAM)`（と、Linux が同じものを作る `SOCK_RAW`）は、
  Linux の `unix_dgram_*` と同じく、上と同じように `bind` し、名前のソケットへ
  `sendto` で、または接続したソケットへ送るデータグラムのソケットを作ります。その名前の
  ソケットがなければ `ECONNREFUSED`、接続していないのにアドレスがなければ `ENOTCONN`、
  ほかのソケットに接続している（なくなったソケットでも）ソケットへは `EPERM`、自分の書き
  込みか受け手の読み込みを止めたあとは `EPIPE` です。受け手のキューは、送り手自身のもの
  か送り手に接続しているものでなければ、`net.unix.max_dgram_qlen` の 10 個を超えると
  いっぱいです。そのときノンブロッキングの送信は `EAGAIN`、ブロッキングの送信は
  `SO_SNDTIMEO` まで待ち、接続している送り手は `poll` に書けないように見えます。
  待っているデータグラムは、読まれるか捨てられるか受け手がなくなるまで、x86-64 の
  Linux 7.0 がその `sk_buff` の `truesize` として数える分（`sk_wmem_alloc`）を送り手の
  送信バッファから取り、`SIOCOUTQ` はその合計を返します。それが `SO_SNDBUF` 全体に
  達している間は、送信は `EAGAIN` になるか待ちます。送り手が `poll` に書けるように
  見え、待っている送信が起きるのは、その 4 分の 1 が空いてから（`unix_writable`）か、
  待ちの `SO_SNDTIMEO` が過ぎたときで、そのとき送信はもう 1 度確かめます。`SO_SNDBUF` から
  32 バイト引いた長さを超えるデータグラムは `EMSGSIZE` です。4263616 バイトを超えるものは、
  Linux にそれを収める頭がないので、空きができたところで `ENOBUFS` になります。受け手が読んでいない
  バイト数では抑えません。パケットのソケット（`SOCK_SEQPACKET`）のメッセージも、
  Linux の `unix_seqpacket_sendmsg` が `unix_dgram_sendmsg` で送るのと同じく、同じ分を
  取り、同じく待ちます。長さは送信の停止（`EPIPE`）より先に確かめます。
  `AF_UNSPEC` のアドレスへの `connect` は接続を切り、何度でも接続し直せます。接続している
  ソケットがなくなると、次の送信は `ECONNREFUSED`、その後は `ENOTCONN` です。ほかの
  ソケットか `AF_UNSPEC` への接続や、その拒まれた送信で接続が切れると、Linux の
  `unix_dgram_disconnected` と同じく、そのソケットが読んでいないデータグラムを捨て、
  それが渡すディスクリプタを閉じます。捨てたものがあり、前の相手が接続し返していれば、
  前の相手は `ECONNRESET` を受けます。それは次の読み込み（キューにあるものより先）か
  送信か `SO_ERROR` が 1 度だけ返し、それまでは `poll` に `POLLERR` として見えます。資格情報を
  受け渡すソケットは、接続するときか送るときに自動で `bind` されます。`listen` と
  `accept` は `EOPNOTSUPP` で、`unix_dgram_connect` は何も記録しないので、接続していても
  いなくても `SO_PEERCRED` はどのプロセスも示さず（プロセス 0、ID は -1）、`SO_PEERPIDFD`
  は `ENODATA` です。データグラムのソケットのペアの端は、ほかのペアと同じく組を作った
  プロセスを示します。ソケットのペアのデータグラムの端も名前へ送れます。

- `socketpair(AF_UNIX)` は、Linux の `unix_socketpair` と同じく、名前がなく互いに
  接続した 2 つのソケットを作ります。そのほかは、それぞれその種類のソケットと同じです。
  どちらも上と同じく `bind` でき、そのあとは相手の `getpeername` と、そのソケットが
  送ったものがその名前を返します。ペアのストリームとパケットのソケットは、もう接続
  しません（その名前で待ち受けがあれば `EISCONN`）。データグラムのソケットは、ほかの
  データグラムのソケットと同じく、別のソケットや `AF_UNSPEC` へ接続し直し、上と同じく
  もう一方の端との接続を切ります。Linux の master の `__sys_socketpair` と同じく、種類のフラグを
  確かめ（`EINVAL`）、2 つのディスクリプタを取り（`EMFILE`）、ソケットを作ってから、その番号を
  1 つずつ書きます（`EFAULT`。1 つ目は書かれていることがあります）。なので、ソケットの
  ないファミリーやプロトコル、種類では、配列は元のままです。プロトコルは 0 か `PF_UNIX` です。

- `shutdown(SHUT_RD)` のあとも、ストリームとパケットのソケットは、中で待っている
  ものを渡し、そのあとは、待つはずの呼び出しにも終わりを返します
  （`unix_stream_read_generic`、`__skb_wait_for_more_packets`）。もう一方の端の送信は
  `EPIPE` です。

- `recvmsg` と `recvfrom` は、Linux の AF_UNIX のソケットと同じくフラグを扱います。
  `MSG_PEEK` はデータを残し、受け渡すディスクリプタの写しを渡します。`MSG_WAITALL` は、
  ストリームの終わりやディスクリプタが来るまで、またはデータを受け取ったあとにシグナルが
  来るまで、ストリームのバッファを満たします。ただし `MSG_PEEK` と一緒なら、見つけた分を
  返し、続きを待ちません。`MSG_TRUNC` はメッセージの全体の長さを
  返します。`sendmsg` と `sendto` は `MSG_NOSIGNAL` と `MSG_DONTWAIT` を扱います。
  データグラムとパケットのソケットへの `MSG_OOB` は `EOPNOTSUPP` です。ただし、接続して
  いないパケットのソケットでの送信は `ENOTCONN` です。ほかのフラグは、
  Linux と同じく何もしません。これらが返すアドレスは、Linux の `unix_copy_addr` と
  同じく、読んだときに送ったソケットが持っている名前で、そのソケットがなくなったあとも
  同じです。渡された場所に収まる分だけ書き、長さは全体の長さです。名前のないソケットの
  アドレスの長さは 0 です。`move_addr_to_user` と同じく、長さをアドレスより先に書くので、
  マップされていないページにかかるアドレスは、全体の長さを書いたあとでその前まで書き、
  データを受け取ったうえで `EFAULT` を返します。制御メッセージは `put_cmsg` と同じく、
  フィールドごとに、続いて 1 ワードずつ、フォールトする書き込みの前まで書きます。
  フォールトしたメッセージは `msg_controllen` に数えません。データは
  `skb_copy_datagram_msg` と同じく、フォールトするページの前まで写します。マップされて
  いないページがデータより後ろにあるバッファーには全部を写します。そのページにかかる
  データグラムやパケットはそれでも受け取られ、その前までのバイトを書き、ディスクリプタは
  閉じます。呼び出しは `EFAULT` を返し、ほかには何も書きません（名前、フラグ、
  `msg_controllen` も）。覗き見ではそのまま残り、`SO_PEEK_OFF` も動きません。ストリームは
  `unix_stream_read_generic` と同じく送信 1 回分ずつ写します。フォールトがかかる送信は
  その前までのバイトを書きますがキューに残り、呼び出しはその前の送信の分を返します。
  ひとつもなければ `EFAULT` です。

- `sendmmsg` と `recvmmsg` は、Linux の `__sys_sendmmsg` と `do_recvmmsg` と同じく、ベクターの
  メッセージを 1 つずつ `sendmsg` と `recvmsg` と同じように送受信し（どのソケットでも）、
  それぞれのバイト数を `msg_len` に書きます。`MSG_CMSG_COMPAT` は `EINVAL` です。`sendmmsg` は
  最大 1024 個を送り、一部しか送れなかったメッセージのあとで止まります。どちらもエラーで
  止まり、1 つも送受信できなかったときだけエラーを返し、それ以外は数を返します。
  `MSG_WAITFORONE` は最初のメッセージだけを待ち、`recvmmsg` は帯域外データのあとで止まります。
  タイムアウトは記述子より先に読み（`EFAULT`）確かめます（`EINVAL`）が、Linux と同じく各
  メッセージのあとにしか見ないので、最初のメッセージはそれなしに待ちます。メッセージが
  届いたら、残りの時間を書き戻します。`recvmmsg` は、`MSG_ERRQUEUE` でエラーキューを
  求めないかぎり、まずソケットに残っているエラーを返します。いくつかのメッセージのあとの
  `EAGAIN` 以外のエラーは、そのソケットのエラーとして残り、次の呼び出しか `SO_ERROR` が
  返します（シグナルでやり直す待ちなら、Linux と同じく `ERESTARTSYS` の 512 が残ります）。
  データグラムやパケットのソケットの受信もキューより先にそれを返し、AF_UNIX のストリームは、
  Linux の `unix_stream_read_generic` と同じく、キューが空になってから返します。

- 読まれていないメッセージだけが持っているソケットは、Linux のガベージコレクタ
  （`unix_gc`）がソケットのなくなるときに閉じるのと同じく閉じられます。自分のキューで
  ディスクリプタが待っているソケットや、そうして互いを持ち合うソケットは、ディスクリプタが
  どれも持たなくなれば、キューの中のディスクリプタと一緒に閉じられます。開いている
  ソケットのキューが持っているものは残ります。Linux の `unix_edge_successor` と同じく、
  待ち受けのまだ受け付けていない接続が持っているものは、待ち受けが持っているものとして
  数えます。そうした接続だけが持っている待ち受けはゴミとして、接続が持っているものと
  一緒に閉じられ、その接続のクライアントはリセットされます。

- ストリームへの書き込みは、Linux の `unix_stream_sendmsg` と同じく、いくつかの部分に
  分けて送ります。1 つの部分は最大 36544 バイト（1 ページの先頭部分と 32 KiB のページ）、
  または送信バッファの半分から 64 バイトを引いた大きさです。送信バッファは `SO_SNDBUF` が
  2 倍にして設定し、読み出す値なので、`SO_SNDBUF` を 10000 にすると 1 つの部分は 9936 バイトです。
  ディスクリプタは最初の部分と一緒に渡るので、それを受け取る読み込みはそこで止まります。
  部分ごとに `O_ASYNC` の持ち主へシグナルを送ります。データグラムとパケットのメッセージは
  分けません。部分は送るときにひとつずつコピーするので、読めないページにかかるバッファからの
  `write`、`writev`、`send`、`sendto`、`sendmsg` は、フォールトがかかる部分より前の部分を送って
  そのバイト数を返し、そうした部分がなければ `EFAULT` になります（相手が閉じたか読み込みを
  止めていれば、コピーの前に `EPIPE` です）。`MSG_OOB` 付きで最後のバイトだけがフォールトする
  ときは、データを送り、送信バッファにそのバイトの空きができてからそのバイトをコピーするので、データのバイト数を返します。フォールトする
  データグラムとパケットのメッセージは `EFAULT` で、送られません。部分と帯域外のバイトは、すべて読まれるまで、データグラムと同じく x86-64 の
  Linux 7.0 がその `truesize` として数える分（3776 バイトまでの先頭部分と、残りの
  ページ単位の分）を送り手の送信バッファから取ります。部分はバッファに空きがある間だけ
  送るので、ノンブロッキングの送信は一部だけを送ることがあります。満杯の送り手は待ち、データのあとの
  帯域外のバイトも空きを待ちます（待ちが終わればデータのバイト数を返します）。満杯の送り手の待ち方、
  `poll` での書ける条件、`SIOCOUTQ` もデータグラムのソケットと同じです。相手が読んで
  いないバイト数では抑えません。

- ストリームは、Linux 7.0 の AF_UNIX と同じく帯域外のデータを持ちます。`MSG_OOB` を
  付けた送信では、ほかのデータのあとに、最後の 1 バイトが帯域外のバイトになります
  （空の送信は `EOPNOTSUPP`）。まだ読まれていない前のバイトは、ふつうのデータになります。
  読み込みは印の手前で止まり、印は `SIOCATMARK` でわかります（データグラムとパケットの
  ソケットでは `EOPNOTSUPP`）。`poll`、`select` の例外の
  集合、`epoll` には `POLLPRI` が出ます。`MSG_OOB` を付けた `recv` がそのバイトを取り
  （ないときは `EINVAL`）、`MSG_PEEK` なら残します。何も読まないうちに印に着いた読み込みは、
  そのバイトを捨てて先を読みます。`SO_OOBINLINE` なら、そのバイトをふつうのデータとして
  読みます（そのとき `MSG_OOB` を付けた `recv` は `EINVAL`）。1 バイトの帯域外の送信が
  受け渡すディスクリプタは、渡されずに閉じられます。帯域外のバイトは、受け取る側の
  持ち主に `SIGURG` を送ります（下のシグナル駆動の入出力を見てください）。

- Linux と同じくシグナル駆動の入出力を扱います。`fcntl` の `F_SETOWN` で、どのファイルにも
  持ち主を決められます。
  - プロセス、または負の値でプロセスグループ
  - `F_SETOWN_EX` では、1 つのスレッドも

  Linux と同じく ID で探すので、どの種類の持ち主でも、その ID のスレッド、プロセス、
  グループ、セッションがなければ `ESRCH` です。`F_GETOWN` と `F_GETOWN_EX` で
  読み出し、その役割のもの（たとえばプロセスのいないグループ）がない間は 0 です。
  `F_SETSIG` で送るシグナルを選びます。ソケットの `ioctl` の `FIOSETOWN` と `SIOCSPGRP` は
  `F_SETOWN` と同じく `int` から持ち主を決め、`FIOGETOWN` と `SIOCGPGRP` は `F_GETOWN` と
  同じく `int` へ読み出します。ほかのファイルにはどれもありません（`ENOTTY`）。`O_ASYNC` を持てるのはパイプ、ソケット、
  疑似端末、inotify のインスタンス、それにパイプ、ソケット、端末のどれかであるときの
  ホストの標準のストリームだけで、ほかのファイルでは
  `F_SETFL` が落とし、`FIOASYNC` で付けようとすると `ENOTTY` です。`O_ASYNC` を付けた
  パイプ、ソケット、疑似端末（疑似端末は後述のとおり）は、持ち主にカーネルから
  `SIGIO` を送ります。inotify のインスタンスは、`fsnotify_insert_event` の
  `kill_fasync` と同じく、溜めたイベント 1 つごとに `POLL_IN` を送ります（直前の
  イベントにまとめたものでは送りません）。`F_SETSIG` があれば代わりにそのシグナルを送り、`si_code`
  （`POLL_IN`、`POLL_OUT`、`POLL_ERR`、`POLL_PRI`、`POLL_HUP`）、`si_band`、`si_fd`（`O_ASYNC` を
  付けたディスクリプタ）を付けます。

  持ち主を決めると、`sigio_perm` が確かめるとおり、決めた側を覚えます。`F_SETOWN`、
  `F_SETOWN_EX` のほか、持ち主のいないファイルに dnotify、リース、端末の `O_ASYNC` が
  呼び出した側を持ち主にするときも同じです。ファイルのシグナルとソケットの `SIGURG` が
  プロセス（`F_OWNER_TID` ではそのスレッド）に届くのは、覚えた実効ユーザー ID が root の
  ものか、覚えたどちらかのユーザー ID がそのプロセスの実 ID か保存 ID のときだけです。
  ファイルにシグナルを送らせた側や、後の `F_SETSIG` は関係しません。持ち主を決めた側の
  Landlock のドメインがシグナルをスコープしていれば、そのドメインの外のプロセスには
  届きません。ただし、決めた側自身のプロセスには届きます。持ち主を決めた後に入った
  ドメインは関係しません。
  - **パイプ**：書き込みは、終わるときに読む側へ送ります（いっぱいで書けなかったときも
    送ります）。待つときは、待つたびに、その前にも送ります。読み込みは、データがあってもなくても、
    終わるときに書く側へ送ります。どちらかの端を閉じると、もう一方へ送ります。
  - **ソケット**：送信すると相手へ送ります。ストリームとパケットのソケットでは、書き込みの
    `shutdown` でも、閉じたときも送り、閉じたときは切断（ハングアップ）になります。データグラムの
    ソケットでは、どちらでも送りません。バッファが
    いっぱいで送れなかった側には、読み込みでバッファの 4 分の 3 が空いたときに 1 回送ります。
    データグラムとパケットのソケットでは、いっぱいのときに `poll`、`select`、`epoll_ctl` で
    書き込めるかを尋ねた側にも同じように送ります。`epoll_wait` で尋ねた側にも送りますが、
    Linux と同じく、尋ねるのは準備ができた一覧にあるものだけです。一覧に載るのは、追加した
    ときに準備ができていたもの、起こされたもの、レベルトリガーで報告したあとのものです
    （エッジトリガーで報告したものは載り直しません）。どちらも、`O_ASYNC` が付いている間に
    起きたものだけが対象です。
    帯域外のバイトは `POLL_PRI` のシグナルも送ります。
  - **ホストの標準のストリーム**：エミュレーターの外で変わるので、`O_ASYNC` が付いている
    間はスレッドが 10 ms ごとに見て、準備ができていなかったものが準備できるたびに送ります。読み書きが
    `EAGAIN` を返したあとなら、どんなに早くても送ります。それ以外で、それより短い間だけ満杯や空
    だったストリームは見逃され、シグナルが出ないことがあります。
    標準入力は入力や終わりを見つけたときに `POLL_IN`、標準出力と標準エラーは、いっぱい
    だったところに空きができたときに `POLL_OUT` です。`F_SETFL` は標準のストリームそれぞれの状態フラグ
    （`O_NONBLOCK`、`O_APPEND` など）を持ち、ホストのディスクリプタには届けません。
    `O_NONBLOCK` を付けると、何もない標準入力の読み込みは `EAGAIN` で、ホストに空きの
    ない標準出力や標準エラーへの書き込みも `EAGAIN` です。読み手のいなくなった標準出力や
    標準エラー（終わった `head` へのパイプなど）への書き込みは、読み手のいないどのパイプへの
    書き込みとも同じく、`SIGPIPE` を送って `EPIPE` を返します。一部を書いたあとで読み手が
    いなくなった書き込みも、Linux の `pipe_write` と同じく `SIGPIPE` を送り、書いた分を返します。
  - **TCP と UDP のソケット**（[ネットワーク](#network)）：Linux の TCP と同じように
    送ります。接続が開くと `POLL_OUT`、失敗すると `POLL_ERR`、データが届くと
    `POLL_IN` です。相手の終わりが届くと `POLL_IN`（こちらも閉じていれば `POLL_HUP`）を
    送り、続けて `POLL_IN` を送ります。送信や `poll` がバッファをいっぱいと見たあとは、
    空きができたときに `POLL_OUT` を 1 回送ります。DNS の代わりの答えは、用意できた
    ときに `POLL_IN` を送り、ゲストのソケットからのデータグラムも、届いたときに
    `POLL_IN` を送ります。接続した UDP のソケットへのループバックの ICMP の答えは
    `POLL_ERR` を送ります。ループバックの緊急のバイトは、`SIGURG` のあとに `POLL_PRI` を
    送ります。
  - **待っている読み手**：ストリームで読み込みが待っているときは、その待ちを終わらせるデータ、
    終わり、切断のシグナルを送りません。Linux もそのときは送りません
    （`SOCKWQ_ASYNC_WAITDATA`）。分けて送る送信では、送らないのは最初の分だけです。
    ただし Linux が送らないのは読み手がまだ動いていないときだけです（読み手を起こしてから
    確かめるため）。そのため送信でも、相手が `shutdown` したときや閉じたときでも、Linux では
    送ることがありますが、エミュレータは送りません。データグラムとパケットの
    ソケットの読み手には送ります。

- `setsockopt` と `getsockopt` は、Linux の `sk_setsockopt` と `sk_getsockopt` と同じく、
  既定の値やチェックも含めて `SOL_SOCKET` のオプションを扱います。4 バイトに満たない
  `int` の値は `EINVAL`、読み出す値は渡された長さで切り、ほかのレベルは `EOPNOTSUPP`、
  知らないオプションは `ENOPROTOOPT` です。`SO_TYPE`、`SO_DOMAIN`、`SO_PROTOCOL`、
  `SO_ERROR`、`SO_ACCEPTCONN`、`SO_PEERCRED` と `SO_PEERPIDFD`（相手のプロセス。下を参照）は
  読むだけです。
  `SO_SNDBUF` と `SO_RCVBUF` は 2 倍にして、Linux の下限と上限に収め、`SO_LINGER` は
  `struct linger` を受け取ります。`SO_COOKIE` はソケットの cookie（最初に尋ねられたときに
  作るもので、`sock_diag` と `bpf_get_socket_cookie` が渡すもの）を 8 バイト以上に読みます
  （足りなければ `EINVAL`）。`SO_NETNS_COOKIE` はソケットを作ったネットワーク名前空間の
  cookie をちょうど 8 バイトに読みます。名前空間の ID で、最初のものは 7
  （`NET_NS_INIT_ID`）、新しいものは 10 から数える続きの番号（`__ns_tree_gen_id`）です。
  `bpf_get_netns_cookie` も同じものを渡します。

- `SO_PASSCRED` を設定すると、Linux の AF_UNIX と同じく、メッセージが資格情報を運びます。
  どちらかの端に設定があるときや、待ち受けがまだ受け付けていない接続へ送った
  メッセージは、送り手のプロセス ID、実ユーザー、実グループを運びます。`SCM_CREDENTIALS` を渡したときは、その値を運びます。設定のある
  受け手は、それを `SCM_CREDENTIALS` のメッセージで、ディスクリプタより先に受け取ります。
  資格情報なしで送ったメッセージは、プロセス 0、ユーザーとグループ 65534 として読めます。
  そのような受け手のストリームの読み込みは、`read` と `MSG_WAITALL` も含めて、資格情報の
  違う書き込みをまとめて読みません。`SCM_CREDENTIALS` は `struct ucred` をちょうど 1 つ
  持つ必要があり（違えば `EINVAL`）、どちらの ID も -1 にはできません（`EINVAL`）。
  呼び出し側のプロセス以外を示すには `CAP_SYS_ADMIN`、自分の実、実効、保存ユーザー ID
  以外を示すには `CAP_SETUID`、自分のグループ ID 以外を示すには `CAP_SETGID` が要ります
  （なければ `EPERM`）。そのあとでプロセスを探し、なければ `ESRCH` です。

- `SO_PASSPIDFD` を設定すると、`SO_PASSCRED` と同じようにメッセージが資格情報を運び、
  設定のある受け手は、送り手のプロセスの pidfd（close-on-exec）を `SCM_PIDFD` の
  メッセージで受け取ります。Linux 7.0 と同じく、ディスクリプタのあとに来ます。pidfd を
  作るのは、そのメッセージ全体が制御のバッファに入るときだけです。入らないときは
  メッセージを失い（`MSG_CTRUNC`）、ディスクリプタも作りません。どちらの端も資格情報を
  渡していないときに送ったメッセージは、待ち受けが受け付ける前に送ったものを除いて、
  何も運びません。それでも、Linux が先に残りの大きさを見るのと同じく、`SCM_PIDFD` の
  メッセージが入らない大きさで読むと `MSG_CTRUNC` になります。
  `SO_PEERCRED` と `SO_PEERPIDFD` は、Linux が記録するのと同じく
  相手のプロセスを示し、`SO_PEERCRED` は
  そのときの実効 ID も示します。ペアでは、
  両方の端で組を作ったプロセスです。`socket()` で作ったソケットでは、待ち受けるか接続する
  までは何も示しません（プロセス 0、ID は -1、`SO_PEERPIDFD` は `ENODATA`）。待ち受けでは
  `listen` を呼んだプロセス（`init_peercred`）、受け付けたソケットでは接続したプロセス、
  クライアントでは待ち受けのプロセス（`copy_peercred`）です。`SO_PEERPIDFD` は、その
  プロセスの新しい pidfd を読み出します。渡した長さに番号が入らなければ
  `EINVAL` で、pidfd は作りません。読み出すだけのオプションで、`setsockopt` は `ENOPROTOOPT` です。
  `SCM_CREDENTIALS` と `SO_PEERCRED` のプロセスは、読む側の PID 名前空間での番号です。
  Linux が `struct pid` を持つのと同じくメッセージとソケットが番号を持つので、プロセスが
  回収された後も変わりません（読む側の名前空間に番号がなければ 0 です）。
  `SCM_PIDFD` と `SO_PEERPIDFD` は、Linux が `PIDFD_STALE` で作るのと同じく、すでに回収された
  プロセスの pidfd も渡します。ソケットが資格情報を取ったときから終了の情報を持つので、
  その pidfd の `PIDFD_GET_INFO` は終了を示します。

- Linux の master と同じく、ソケットはプロセスに加えて、メッセージを送った、または
  相手として記録されたスレッドを持ちます。呼んだスレッドです。送り手が
  `SCM_CREDENTIALS` で渡した資格情報では、自分のプロセスを指すときは呼んだスレッド、
  そうでなければ指したプロセスです。`SO_PASSPIDFD_THREAD` を設定すると、
  `SO_PASSCRED` と同じようにメッセージが資格情報を運び、設定のある受け手は、
  そのスレッドの pidfd（close-on-exec、`PIDFD_THREAD`）を `SCM_PIDFD_THREAD` の
  メッセージで受け取ります。`SCM_PIDFD` があればそのあとに来ます。ストリームでは、
  そうした受け手は 1 つのスレッドの書き込みまでしか読みません。`SO_PASSCRED` や
  `SO_PASSPIDFD` だけなら、1 つのプロセスのスレッドは 1 つの書き手です。
  `SO_PEERPIDFD_THREAD` は、`SO_PEERPIDFD` がプロセスについてするのと同じく、
  ペアを作った、待ち受けた、または接続したスレッドの新しい pidfd を読み出します。
  inet のソケットは、どちらも `EOPNOTSUPP` で断ります。Linux 7.0 にはどれもありません
  （`ENOPROTOOPT`）。

- `SO_PASSSEC` は Linux と同じく設定でき、読み出せます。設定のある受け手が制御の
  バッファなしで受け取ると `MSG_CTRUNC` になります。`SCM_SECURITY` のメッセージは
  来ません。AF_UNIX に送り手のコンテキストを渡すセキュリティモジュールのない Linux
  （モジュールなし、または AppArmor）と同じです。

- `SO_PASSRIGHTS` は、Linux 6.16 以降と同じく、新しい AF_UNIX のソケットでは
  有効です。0 にするとソケットはディスクリプタを受け取らず、それを渡す送信は
  `EPERM` になります。シャットダウンの `EPIPE` よりあと、キューが満杯の `EAGAIN`
  より先です。ストリームで 0 バイトを送るときは何も渡さないので、0 を返します。
  すでに待っているディスクリプタは読めます。

- どの AF_UNIX のソケットも、Linux master と同じく `SO_RIGHTS_NOTRUNC` を
  ちょうど 4 バイトの `int` の 0 か 1 で受け付けます。ほかの長さは値を読む前に
  `EINVAL`、ほかの値も `EINVAL` で、読み出しはできません（`ENOPROTOOPT`）。Linux では、
  セキュリティモジュールが断ったディスクリプタの場所に受け手がそのエラーを受け取り、
  ディスクリプタがそこで切られなくなります。ここではディスクリプタを断るものがないので、
  どのメッセージも変わらず、値も持ちません。

- `SO_INQ` は AF_UNIX のストリームだけのもので（ほかの種類では `ENOPROTOOPT`）、
  ちょうど 4 バイトの `int` の 0 か 1 で受け付け（ほかは `EINVAL`）、読み出しはできません
  （`ENOPROTOOPT`）。有効なら、読んだ、またはストリームの終わりを見つけた `recvmsg` は、
  制御メッセージの最後に `SCM_INQ` を付けます。中身は読み残りのバイト数の `int` で、帯域外の
  バイトも数えます。場所が足りなければほかのメッセージと同じく切られます。帯域外のバイトの
  読み出しと、失敗した読み出しには付きません。

- 待ち受けが受け付けたソケットは、クライアントが接続したときの待ち受けの
  `SO_PASSCRED`、`SO_PASSPIDFD`、`SO_PASSPIDFD_THREAD`、`SO_PASSSEC`、
  `SO_PASSRIGHTS` と `SO_INQ` を引き継ぎます。inet のソケットでは、Linux が AF_UNIX でしか
  受け付けないので、`SO_INQ` を除く 5 つは設定も読み出しも `EOPNOTSUPP` です。

- AF_UNIX のソケットのオプションには、そのネットワーク名前空間を持つユーザー名前空間での
  ケーパビリティが要るものがあり、なければ `EPERM` です。`SO_MARK` と、0 から 6 までにない
  `SO_PRIORITY` には `CAP_NET_ADMIN` か `CAP_NET_RAW` が要ります。`SO_SNDBUFFORCE` と
  `SO_RCVBUFFORCE` は、どの種類のソケットでも、最初のユーザー名前空間での `CAP_NET_ADMIN` が
  要り（なければ `EPERM`、ほかのユーザー名前空間の root も同じ）、負の大きさは 0 とみなします。
  `SO_DEBUG` を有効に
  するには最初のユーザー名前空間での `CAP_NET_ADMIN` が要り、なければ `EACCES` です。負の
  `SO_BUSY_POLL` は `EINVAL` です。

- Linux で AF_UNIX のソケットには何もしないオプションは、覚えておいてそのまま返します。
  `SO_RXQ_OVFL`、`SO_WIFI_STATUS`、`SO_NOFCS`、`SO_RCVMARK`、`SO_RCVPRIORITY`、
  `SO_MAX_PACING_RATE`、`SO_TXTIME`、`SO_BINDTODEVICE`、`SO_BINDTOIFINDEX`、
  `SO_PREFER_BUSY_POLL` と `SO_BUF_LOCK` です。`SO_BUF_LOCK` は、`SO_SNDBUF` か
  `SO_RCVBUF` で大きさを決めたときにも有効になります。`SO_BUSY_POLL_BUDGET` と
  `SO_CNX_ADVICE` は受け付けますが、読み出せません（`ENOPROTOOPT`）。
  `SO_PREFER_BUSY_POLL` を有効にすることと `SO_BUSY_POLL_BUDGET` を上げることには、
  インターネットのソケットでも、最初のユーザー名前空間での `CAP_NET_ADMIN` が要ります。
  `SO_TXTIME` に単調時計でない時計を使うには、ソケットのネットワーク名前空間に対する
  `CAP_NET_ADMIN` が、すでにデバイスに結び付いたソケットを結び付け直すには `CAP_NET_RAW` が
  要ります（なければ `EPERM`）。`SO_SELECT_ERR_QUEUE` を有効にすると、データグラムと
  パケットのソケットのエラーは `POLLPRI` にもなります。Linux が TCP にだけ許すものは
  断ります。`SO_ZEROCOPY`、`SO_TXREHASH`、`SO_RESERVE_MEM` は `EOPNOTSUPP`、
  `SO_DEVMEM_DONTNEED` は `EBADF` です。`SO_REUSEPORT` の組のプログラムは、確かめたうえで
  断ります（`EINVAL`）。このソケットはどの組にも入らないからです。

- AF_UNIX のソケットの `SO_PEERNAME` は `getpeername` と同じアドレスを返し、それより広い
  場所は受け付けません（`EINVAL`）。`SO_PEERGROUPS` は、相手のプロセスが待ち受け、接続、
  または組の作成をしたときの補助グループを返します（相手がなければ `ENODATA`、場所が
  足りなければ必要な長さとともに `ERANGE`）。`SO_MEMINFO` は、`ss` が示すのと同じ、メモリーの
  大きさと使用量を、`SO_INCOMING_NAPI_ID` は 0 を返します。

- `SO_RCVTIMEO` と `SO_SNDTIMEO`（と `_NEW` の形）は、Linux と同じく、そのソケットでの
  `recv`、`read`、`send`、`write` が待つ時間を限ります。限りを過ぎると `EAGAIN`、または
  そこまでに動かした分を返し、`MSG_WAITALL` もそこで止まります。0 の `timeval` は
  いつまでも待ち、負の値は待ちません。1 秒を超えるマイクロ秒は `EDOM` です。値は
  1000 Hz の時計の刻みで持つので、読み出すとミリ秒に切り上がっています。そのような待ちを
  シグナルが終わらせると `EINTR` になり、Linux の `sock_intr_errno` と同じく
  `SA_RESTART` でもやり直しません。

- `SO_RCVLOWAT` を設定すると、Linux の `sock_rcvlowat` と同じく、ブロックするストリームの
  `recv` や `read` は、その量のバイトが揃うか、バッファが一杯になるまで待ちます。ストリームの
  終わり、時間切れ、ディスクリプタの到着では、それより少なくても返します。`MSG_PEEK`、
  ブロックしない読み込み、`poll`、データグラムとパケットのソケットは待たせません。0 は 1、
  負の値は `INT_MAX` として扱います。

- `SO_PEEK_OFF` は、Linux の `sk_peek_off` と同じく、`MSG_PEEK` が読み始める位置を決めます。
  覗くたびに読んだ分だけ進み、読み込むたびに取った分だけ戻ります（0 より下には戻りません）。
  データグラムとパケットのソケットでは、メッセージ単位で先へ進み、一度覗いた空のメッセージも
  飛ばします。`MSG_TRUNC` は、そこから先のメッセージの長さを返します。どんな値も受け付け、
  負の値（既定は -1）では位置を使いません。

- `SO_TIMESTAMP` と `SO_TIMESTAMPNS`、それに `_NEW` の形は、Linux の AF_UNIX と同じく、
  メッセージにタイムスタンプを付けます。設定したデータグラムやパケットのソケットは、
  メッセージごとに実時間を制御メッセージで受け取ります。資格情報やディスクリプタより先に並び、
  `SO_TIMESTAMP` では `timeval`、`SO_TIMESTAMPNS` では `timespec` です。ほかの制御メッセージと
  同じく、制御バッファに収まる分に切ります。時刻は、受け手がそのときタイムスタンプを
  取っていれば送った時刻、そうでなければ最初に読むか覗いた時刻です。ストリームには付きません。
  `getsockopt` は、それぞれ自分の形で設定したときだけ 1 を返します。どれかを切っても、次に
  どれかを設定するまで `_NEW` の選択は残ります。

- `SO_TIMESTAMPING` とその `_NEW` の形は、Linux の知るフラグを受け付け、Linux の
  `sock_set_timestamping` と同じものを断ります。知らないフラグ、`OPT_ID` のない
  `SOF_TIMESTAMPING_OPT_ID_TCP`、`OPT_TSONLY` のない `OPT_STATS` は `EINVAL` です。
  PTP クロックは、デバイスに結び付けたソケットにしか結び付かないので `EOPNOTSUPP` です。
  `getsockopt` はフラグをクロックなしで返し、`_NEW` の形はそれで設定したときだけ返します。
  どちらを設定しても、`SO_TIMESTAMP` の `_NEW` の選択も決まります。Linux の AF_UNIX と同じく、
  `SO_TIMESTAMP` などが付けるタイムスタンプに足すもので、単独では何も付けません。
  その制御メッセージのあとに `SCM_TIMESTAMPING` が並び、フラグがソフトウェアの
  タイムスタンプを報告し、受信したものを除いていなければ、最初の `timespec` が同じ時刻です。
  ローカルのソケットどうしのメッセージには、ハードウェアのタイムスタンプは付きません。

- `mmap` と `shmat` は、マッピングを作り、ファイル、共有メモリ、セグメントを付ける
  までを、アドレス空間のロックを一度取る間に行います。Linux が `mmap_lock` の下で
  するのと同じです。`MAP_FIXED` や `SHM_REMAP` では、範囲にあったマッピングを外すのも
  同じ間に行います。そのため、ほかのスレッドがその間に範囲を取ることも、中身を付ける前の
  新しいマッピングを見ることもありません。ページキャッシュは、その前にロックの外で
  読みます。`MAP_FIXED_NOREPLACE` は、何かがマップされていれば、ファイルに尋ねる前に
  `EEXIST` になります。中身を付けられなかったときは、新しいマッピングを外し、置き換えた
  マッピングは戻りません。

- `mmap` は `do_mmap` の種類（`MAP_TYPE`、4 ビット）を受け付けます。ファイルと
  `/dev/zero` は `MAP_SHARED`、`MAP_SHARED_VALIDATE`、`MAP_PRIVATE`、匿名メモリは
  `MAP_SHARED`、`MAP_PRIVATE`、`MAP_DROPPABLE` でマップでき、ほかの値は `EINVAL` です。
  読むためだけに開いた `/dev/zero` の共有のマッピングは、Linux master と同じく shmem の
  メモリで、同じように開いたファイルのものと同じく、書き込めるようにはなりません。
  `PROT_WRITE` はその場で断られ、あとからの書き込みへの `mprotect` と `MADV_REMOVE` は
  `EACCES` です。`VmFlags` は `ms` を示し、`sh` と `mw` は示しません（Linux 7.0 はここに
  匿名メモリをマップします。制限のページを見てください）。
  `MAP_SHARED_VALIDATE` は、Linux の `LEGACY_MAP_MASK` にないフラグを断る
  `MAP_SHARED` です（`EOPNOTSUPP`。ファイルの大きさを確かめたあと、アクセスの前）。
  `MAP_FIXED_NOREPLACE`、2 MiB にも 1 GiB にもないヒュージページの大きさのビット 31、
  ビット 31 より上も含む知らないビット、ext4 と xfs（`FOP_MMAP_SYNC`。Linux に番号のない
  ホストのファイルシステムは ext4 とみなします）以外での `MAP_SYNC` がそうで、
  `MAP_SHARED` はこれらを捨てます。ext4 か xfs のファイルでは、DAX のファイルがないので、
  どの種類でも `MAP_SYNC` はほかの確認のあとで `EOPNOTSUPP` です
  （`daxdev_mapping_supported`）。`MAP_DROPPABLE` のメモリは、`VM_DROPPABLE`
  （`VmFlags: dp`）、`VM_NORESERVE`、`VM_WIPEONFORK`、`VM_DONTDUMP` を持つプライベートな
  匿名メモリです。`fork` した子はページのない状態で受け取り、コアには何も入らず、
  これは変えられません（`MADV_KEEPONFORK` と `MADV_DODUMP` は `EINVAL`）。`MAP_LOCKED`、
  `MAP_GROWSDOWN`、`MAP_HUGETLB` とは使えず（`EINVAL`）、`mlock` も `mlockall` の
  `MCL_FUTURE` もロックしません（Linux master の `vma_supports_mlock` と同じです。v7.0 の
  ソースならロックするところで、CI のランナーのカーネルは master に従います）。
  `MADV_MERGEABLE` は素通りし、`userfaultfd` は登録しません（`EINVAL`）。Linux はメモリが
  足りないときにそのページを捨てますが、エミュレーターにはそういうときがないので残ります。

- ファイルの `MAP_SHARED` のマッピングは、Linux と同じくファイルのページキャッシュを
  見せます。どのプロセスのものでも、そのファイルの共有マッピングはみな同じページを
  持ちます。そこへの書き込みは `read` にも、そのファイルのプライベートなマッピングにも
  見え、`write`、`ftruncate`、穴あけはマッピングに見える中身を変えます。ファイルの
  終わりより先への書き込みは、ファイルに入りません。このマッピングが書き込めるのも、
  `mprotect` で書き込めるようにできるのも、Linux と同じく、ファイルを読み書きの両方で
  開いたときだけです（ほかは `EACCES`）。

- ファイルの `MAP_PRIVATE` のマッピングは、まだ書いていないページでは同じページ
  キャッシュを見せます。そのため、そこではファイルの後の変更も見えます。ページに初めて
  書き込むと、Linux と同じく、そのページをそのプロセスだけのために写し取ります。`fork`
  した子とは、どちらもまだ書いていないページを共有します。ファイルを縮めて、写しが
  ファイルの終わりより完全に先になると、その写しは捨てられます。そのため、ファイルが
  また伸びればファイルを読み直します。Linux も同じく写しを捨てます。

- ファイルのマッピングで、ファイルの終わりより完全に先にあるページに触れると、
  プライベートでも共有でも、Linux と同じく `SIGBUS`（`BUS_ADRERR` とそのアドレス）に
  なります。そのようなメモリを渡したシステムコールは `EFAULT` で失敗します。終わりは
  ファイルに合わせて動きます。ファイルが伸びれば先のページも読めるようになり、縮めば
  前に読んだページでも `SIGBUS` になります。ファイルが一部だけを覆うページは、
  ファイルの終わりより先が 0 として読めます。

- `mincore` は、どのページがメモリにあるかを返します。プライベートなページと共有の
  無名メモリは読むか書いたあとから、ファイルのページはファイルの範囲内ならメモリに
  あるとします。Linux と同じく、マップされていない最初のページの手前まで書いて
  `ENOMEM` を返します。

- `cachestat`（Linux 6.5）は、バイト範囲（長さ 0 ならファイルの終わりまで）のうち、
  ファイルのページキャッシュにあるページを数えます。メモリ上のファイルは、tmpfs と同じく
  割り当て済みのページを持ち、tmpfs は印を付けないので dirty や書き戻し中のページはなく、
  スワップアウトしないので追い出されたページもありません。パイプ、ディレクトリ、`/proc`、
  マウントしたホストのディレクトリのファイルは、ここでは何も持ちません。Linux と同じく、
  ディスクリプタは `O_PATH` でなく（`EBADF`）、2 つの構造体は読み書きでき（`EFAULT`）、
  読み込み専用で開いたものは、呼び出し元がファイルの所有者か書き込めることが必要で
  （`EPERM`）、そのあとで未知のフラグが `EINVAL` です。

- `mlock`、`mlock2`、`munlock` は、Linux と同じように範囲を確かめます。長さはページ単位に
  切り上げ、アドレスの終わりを越える範囲は `EINVAL`、マップされていないページを含む範囲は、
  その前の VMA に新しい状態を付けてから `ENOMEM` です。ロック（`VM_LOCKED`、
  `MLOCK_ONFAULT` なら `VM_LOCKONFAULT` も）した部分は、`/proc/<pid>/maps` に見えるとおり
  別の VMA になります。ロックには 0 より大きい `RLIMIT_MEMLOCK`（`EPERM`）と、まだ
  ロックしていないページの分の空き（`ENOMEM`）が要ります。`CAP_IPC_LOCK` があれば
  要りません。`mlock` と、`MLOCK_ONFAULT` なしの `mlock2` は、そのあとページを
  割り当て、割り当てられないページ（`PROT_NONE`、ガードページ、ファイルの終わりより
  先）があれば `ENOMEM` を返します。書き込めるプライベートなマッピングのページは、
  Linux の `populate_vma_page_range` と同じく書き込んで取り込みます（`FOLL_WRITE`）。
  そこにあるファイルのページは自分だけのコピーになり、そのあとのファイルへの書き込みは
  見えなくなります。ほかのマッピングのページは読んで取り込みます（`FOLL_FORCE`）。
  shmem のファイル（memfd、tmpfs マウントのファイル）のページはそれでファイルのものになり、
  すぐにそのブロックに数えます。`MAP_POPULATE`（`MAP_NONBLOCK` なし）、`MAP_LOCKED`、
  `MCL_CURRENT` の `mlockall`、ロックしたマッピングを広げる `mremap` も同じように取り込み
  ますが（`mm_populate`）、取り込めないページは無視します。そのページでそのマッピングの分を
  やめるので、tmpfs マウントの大きさを超える `mmap` も、入るページだけで成功します。
  ロックしたプライベートなマッピングを書き込めるようにする `mprotect` は、ページを書き込んで
  取り込みます。`MLOCK_ONFAULT` や `MCL_ONFAULT` のロックは何も取り込まず、アクセスの
  できないマッピング、`memfd_secret` のファイルのもの、`VM_IO` か `VM_PFNMAP` のもの
  （perf のリング）も取り込みません。`mlockall` は `MCL_CURRENT` ですべてのマッピングを
  （マップしているもの全部が収まらなければ `ENOMEM`）、`MCL_FUTURE` で新しいマッピングを
  ロックします。そのあとの `mmap`、`brk`、広がる `mremap` には、`MAP_LOCKED` と同じく
  空きが要ります（`EAGAIN`。`brk` は区切りを変えません）。`munlockall` はどちらも
  外します。`mmap` は、Linux の `do_mmap` と同じく、マッピングの場所を見つけてから
  （`ENOMEM`、`MAP_FIXED_NOREPLACE` では `EEXIST`）、ファイルを確かめる前に、この空きと、
  `MAP_LOCKED` なら 0 より大きい `RLIMIT_MEMLOCK`（`EPERM`）を確かめます。`mremap` は、
  VMA を作り直せると分かってから（seal されていれば `EPERM`、範囲が VMA の終わりを
  超えれば `EFAULT`）、伸ばす分の空きを確かめます。ロックした VMA を短くして移すときは
  確かめません。ロックした VMA は、`MADV_DONTNEED`、`MADV_FREE`、`MADV_COLD`、
  `MADV_PAGEOUT`、`MADV_REMOVE`、`MADV_GUARD_INSTALL` を断り（`EINVAL`。前の VMA は
  指定を受けたあとです）、`MS_INVALIDATE` の `msync` も断ります（`EBUSY`）。
  `MADV_DONTNEED_LOCKED` は受け付けます。`fork` の子と、`MREMAP_DONTUNMAP` が残す元の
  範囲はロックされず、AIO、`io_uring`、perf イベントのリングもロックされません。`mlock2` と
  `mlockall` の未知のフラグは `EINVAL` です。スワップアウトは起きないので、ほかに
  何もしなくてもメモリはそのまま残ります。

- 読めても実行できないメモリを実行しようとすると、Linux がそのフォールトを読み込みとして扱うのと
  同じく、先にページを載せます。`SIGSEGV` は載っているページのもの（`err` は 0x15）になり、
  ファイルの終わりより後ろなら `SIGBUS` です。

- `madvise`：`MADV_DONTNEED` を受けたプライベートなページは空になり、エントリーも
  なくなります。無名のページはそのあと 0 として読め、ファイルのマッピングのページは、
  Linux がファイルから読み込み直すのと同じく、次のアクセスでそのときのファイルの中身を
  読みます。`mremap` で動かしたあとも、`fork` した子でも同じです。プログラム自身の
  セグメントは Linux と同じ形で置きます。ファイルのデータを持つページはファイルの
  マッピングで、実行ファイルを読み直します。`mprotect` で書き込めるようにして
  書き換えた読み込み専用のセグメント（コード）も同じです。残り（`.bss`）は無名の
  メモリで、0 として読めます。共有メモリは自分の中身を保ち、Linux の zap と同じく
  エントリーを外します。shmem、System V 共有メモリ、ファイルの共有マッピングの
  ページは、次のアクセスでまたマップされます。`MADV_FREE` では
  中身を残します。メモリが足りているときの Linux と同じです。そして Linux の
  `madvise_free_pte_range` と同じく、中身のあるページ（`fork` で共有したものも）を
  古く、きれいにして、遅れて解放してよいものにします。`smaps` では、次に書き込まれて
  汚れるまで、`Referenced` に数えず、`Private_Dirty` ではなく `Private_Clean` に、そして
  `LazyFree` に数えます。
  `MADV_WILLNEED` を受け付けます。`MADV_COLD`（1 つのエントリーだけがマップするページを
  古くし、次にアクセスされるまで `Referenced` から外します）と `MADV_PAGEOUT`（回収するものが
  ないので、ヒントです）も受け付け、どれも範囲がマップされていることが要ります
  （`ENOMEM`）。あとの 2 つは、ロックしたメモリ、ヒュージページ（`MAP_HUGETLB`）、Linux が
  `VM_PFNMAP` でマップするメモリを受け付けません（`EINVAL`）。
  `MADV_DONTNEED_LOCKED` は `MADV_DONTNEED` と同じく捨てます。`MADV_POPULATE_READ` と
  `MADV_POPULATE_WRITE` は、読み込みや書き込みと同じようにページを割り当てます
  （ゼロページ、自分のページ）。どのマッピングにもないページ（`ENOMEM`）、マッピングが
  読めないか書けないページ（`EINVAL`）、ファイルの終わりより先のページ（`EFAULT`）で
  止まります。`MADV_DONTFORK` と `MADV_DOFORK`、`MADV_WIPEONFORK` と `MADV_KEEPONFORK`、
  `MADV_DONTDUMP` と `MADV_DODUMP`、アクセスの仕方のヒント（`MADV_NORMAL`、
  `MADV_SEQUENTIAL`、`MADV_RANDOM`）、`MADV_HUGEPAGE` と `MADV_NOHUGEPAGE`、KSM の
  `MADV_MERGEABLE`（共有メモリ、hugetlbfs のメモリ、コア mm が支えないメモリ、
  破棄できるメモリといった、KSM が統合できないものはそのままにします）と `MADV_UNMERGEABLE` は、範囲の
  VMA のフラグを付けたり外したりします（あとのものでページは変わりません）。
  VMA は、Linux と同じように前後の VMA から分かれたり、つながったりします
  （`/proc/<pid>/maps`）。VMA を順に処理し、受け付けない VMA があればそこで `EINVAL`
  で止まります（`MADV_WIPEONFORK` はプライベートの匿名メモリだけです。AIO、`io_uring`、
  perf イベントのリングのような、コアの mm が支えないメモリは `MADV_DOFORK` と
  `MADV_DODUMP` を受け付けません。ただしヒュージページは `MADV_DODUMP` を受け付け、
  `MADV_HUGEPAGE` を受け付けません。perf のリングバッファは一部だけの変更を受け付けません）。範囲に穴が
  あれば、残りを処理してから `ENOMEM` を返します。`fork` の子は、`MADV_DONTFORK` の
  マッピングを受け継がず、`MADV_WIPEONFORK` のマッピングはページなしの、0 で埋まった
  新しいメモリとして受け継ぎます。そのフラグと `MADV_DONTDUMP` は子にも残ります。
  `MADV_DONTDUMP` のマッピングは、コアダンプに何も書きません。`MADV_REMOVE` は、
  共有メモリを、そのファイルに穴を開けて（`FALLOC_FL_PUNCH_HOLE` の `fallocate`）
  解放します。範囲は、そのメモリのどのマッピングでも 0 として読めるようになります。
  対象は、共有の匿名メモリ、System V の共有メモリ、書き込めるように開いたファイルの
  共有マッピング（読み込みだけのマッピングでも構いません。`VM_MAYWRITE`）です。
  ファイルのないメモリには `EINVAL`、プライベートか読み込みだけのファイルの
  マッピングには `EACCES` を返し、ファイルの確認で失敗すればそのエラーを返します。
  ほかの指定と同じく、VMA を順に処理します。`MADV_GUARD_INSTALL` は、Linux の
  ガード PTE マーカーと同じように、範囲のページをガードページにします。ページの
  内容はなくなり（ファイルのマッピングはファイルを読み直します）、ガードページに
  触れると、マッピングのない場所と同じく `SEGV_MAPERR` の `SIGSEGV` になります
  （マッピングが許さないアクセスなら `SEGV_ACCERR` です）。
  システムコールのコピーは `EFAULT` になり、`MADV_POPULATE_READ` と
  `MADV_POPULATE_WRITE` も `EFAULT` を返します。ページを割り当てられない `mlock` は
  `ENOMEM` を返します。ガードは VMA を分けず、`MADV_DONTNEED` や重ねての指定の後も
  残ります。`fork` の子に受け継がれ（`MADV_WIPEONFORK` のマッピングを除きます）、
  `mremap` でページと一緒に移り、`munmap` でなくなります。`MADV_GUARD_REMOVE` は
  ガードを外し、内容のないページを残します。ページを捨てられない封印したメモリには
  ガードを置けません（`EPERM`）。Linux が `VM_DONTEXPAND` でマップする AIO と
  `io_uring` のリング、ヒュージページ、vDSO のデータは、どちらの指定も受け付けません
  （`EINVAL`）。プライベートな匿名メモリでないメモリでは、uffd-wp マーカーがガードの
  設定を止めます。Linux の `madvise_guard_install` が、エントリーを外す（zap）ときに
  残るマーカーに出会うのと同じです（zap は書き込み保護したページにもマーカーを残します）。
  マーカーより前のページはガードになり、残りのページはエントリーを失い、呼び出しは
  シグナルを受け取るまで、そしてそのハンドラーの後もやり直します（`ERESTARTNOINTR`）。
  そのため、マーカーがある間は戻りません。`process_madvise` は、Linux の
  `vector_madvise` と同じく致命的なシグナルまでその範囲をやり直し、その間ハンドラーを
  実行しません。プライベートな匿名メモリでは、マーカーは
  ガードに置き換わります。
  `MADV_COLLAPSE` は、Linux の `madvise_collapse` と同じく VMA ごとにプライベートな
  anonymous メモリと shmem のページキャッシュをまとめます。`MADV_NOHUGEPAGE` の VMA や
  `PR_SET_THP_DISABLE` がすべての VMA で止めた空間の VMA、
  揃った 2 MiB の区間が入らない VMA、どのページも書かれていないプライベートな
  anonymous の VMA、アドレスとファイルのオフセットが 2 MiB 単位で揃っていない shmem の
  VMA、通常のファイルのマッピングは断り（`EINVAL`）、そのうえで揃った区間をまるごと
  含まない範囲は成功します。プライベートな anonymous メモリのまるごとの区間はそれぞれ、
  そのすべてのページを持つ huge page になるので、`mincore` と常駐の数は 2 MiB すべてを
  示します。ただし、区間のどのページにも触れていない（ページテーブルがない）か、
  ガード、毒、uffd-wp のマーカーがあれば `EINVAL`（ほかの区間を済ませてから）、
  `userfaultfd` が登録した範囲にあって空のページがあれば `EBUSY`（すぐに）です。
  shmem のページキャッシュは、ファイルのない共有メモリ、memfd、tmpfs マウント
  （ゲストがマウントしたものか `/dev/shm`）のファイル、System V の共有メモリの
  もので、共有でもプライベートでもマップできます。ページキャッシュがどのページも
  持たない区間はまとめるのを終わらせ（`EINVAL`）、`userfaultfd` が欠けたページに
  ついて登録した VMA で穴のある区間も同じです（`EBUSY`）。そうでなければ区間の
  うちファイルの中にあるページはすべてページキャッシュに入り、穴はゼロになります。
  memfd と tmpfs マウントのファイルは穴の分を割り当てられ、マウントの大きさを
  超えれば `EINVAL`（すぐに）です。そのうえで区間はまとめられます。ただし、VMA が
  書き込みの保護について登録されているかページに
  マーカーがあれば `EINVAL`（ほかの区間を済ませてから）、プライベートなマッピングが
  ページの自分のコピーを持っていれば `EINVAL`（すぐに）です。`MADV_HWPOISON` と
  `MADV_SOFT_OFFLINE` は、範囲の引数を確かめ、
  次に `CAP_SYS_ADMIN` を確かめます（`EPERM`）。アドレスの上限やマッピングより先です。
  `CAP_SYS_ADMIN` があれば、ページを順に読んで持ち込みます。どのマッピングにもない
  ページ、読めないページ、持ち込めないページは `EFAULT`、毒のあるページは
  `EHWPOISON` です。`MADV_SOFT_OFFLINE` は、ページをほかのページへ移しても何も
  見えないのでそのままにしますが、ゼロページには `ENOTRECOVERABLE` を返します。
  `MADV_HWPOISON` は、プロセス自身のプライベートなページに毒を入れます。内容は
  なくなり、呼んだ側はすぐに SIGBUS（`BUS_MCEERR_AR`、最初のページ）を受け、その
  ページは `UFFDIO_POISON` が毒を入れたページと同じになります（下を参照）。ゼロ
  ページには `EBUSY` を返します。ほかの指定には `EINVAL` を返します。

- `process_madvise` は、iovec の範囲を順に指定どおりにします。呼んだプロセス自身の
  メモリ（`PIDFD_SELF_THREAD`、`PIDFD_SELF_THREAD_GROUP`、自身かメモリを共有する
  プロセスの pidfd）には `madvise` と同じようにします。結果は、最初に失敗した範囲より
  前の範囲のバイト数で、それがなければその失敗のエラーです。ほかのプロセスのメモリに
  使えるのは `MADV_COLD`、`MADV_PAGEOUT`、`MADV_WILLNEED`、`MADV_COLLAPSE` だけで
  （`EINVAL`）、`CAP_SYS_NICE` が要ります（`EPERM`）。その範囲は、マップされていれば
  足ります（`ENOMEM`）が、`MADV_COLLAPSE` は `madvise` と同じくまとめます。確かめる順は Linux と同じで、`flags`、iovec、pidfd（`EBADF`、
  `ESRCH`）、`/proc/<pid>/maps` と同じくプロセスのメモリを見る権利（`EACCES`）、指定の順です。

- `process_mrelease` は、`process_madvise` と同じようにプロセスを探します（`flags` は
  0 で、そのあと `EBADF`、`ESRCH`）。終わったプロセス（ゾンビ）には、もうメモリが
  ありません（`ESRCH`）。そのメモリが解放されるところなら成功します。つまり、プロセスが
  終わりかけていて（命取りのシグナルを送られたか、終わり始めていて、コアダンプを書いていない）、
  そのメモリで動くほかのプロセスもみな同じときです。
  それ以外は、呼んだプロセス自身も含めて `EINVAL` です。Linux の `complete_signal` が
  送ったときにグループの終了を始めるのと同じく、次のシグナルは送ったときに命取りに
  なります。SIGKILL か、既定の動作がコアを書かずにプロセスを終わらせるシグナル
  （受け取った側がコアを書く SIGQUIT、SIGILL、SIGTRAP、SIGABRT、SIGBUS、SIGFPE、
  SIGSEGV、SIGXCPU、SIGXFSZ、SIGSYS を除きます）で、Linux の `wants_signal` が問うとおりに
  それを受け取るスレッドがあり（送り先のスレッドか、プロセスのほかのスレッドで、それをブロック
  せず、終わりかけておらず、グループの停止にも ptrace の停止にもなく、ほかのシグナルを保留した
  まま眠っていないもの）、プロセスが止まっておらず（壊れたパイプへの書き込みのように、スレッドが
  自分で起こすシグナルは、止まっていても構いません）、SIGKILL のほかは送り先のスレッドが
  トレースされていないときです。メモリはプロセスの最後のスレッドが終わるときに解放されるので、
  それより早く解放するものはありません。

- `mremap` は、後ろが空いていればその場で広げ、空いていなければ `MREMAP_MAYMOVE` で
  中身ごと動かします。`MREMAP_FIXED` と `MREMAP_DONTUNMAP` も使えます。共有のメモリは、
  動かしても `fork` した相手と共有したままです。共有の匿名メモリと System V の共有メモリの
  大きさは作ったときのままで、それより先まで広げたマッピングや、`remap_file_pages` で
  先を映したマッピングは、そこで `SIGBUS` になります。ファイルのマッピングは、ファイルの
  続きの上へ広げられ、そのページは初めて触れたときに読み込みます。
  `MREMAP_FIXED` で長さを変えずに動かすときは、複数のマッピングにまたがる範囲も
  まとめて動かせます（Linux 6.17）。互いの間隔はそのままで、移った先でその間にあったものは
  残ります。マッピングのない所から始まる範囲は `EFAULT` です。`userfaultfd` に登録した
  マッピングと、`io_uring` のリング、BPF マップのマッピングが混じるときも `EFAULT`、
  `mseal` で封じたマッピングが混じると `EPERM` で、それより前のものは移ったあとです。
  AIO、`io_uring`、perf イベントのリングは固定のマッピング（`VM_DONTEXPAND`）で、広げられず
  （`EFAULT`）、動かして元を残すこともできません（`MREMAP_DONTUNMAP`、`EINVAL`）。
  AIO のリングは、Linux master の `aio_ring_mremap` と同じく丸ごとでなければ動かせず
  （行き先を空け、縮めて落とす分を外したあとで `EINVAL`）、コンテキストも一緒に移ります。

- `msync` は、引数と範囲を確かめ、`MS_SYNC` か `MS_ASYNC` なら共有のファイルの
  マッピングへの書き込みをファイルに書き戻します。

- `userfaultfd` は、登録したメモリでほかのスレッドが起こすフォールトをスレッドが
  さばくためのファイルを、Linux の `fs/userfaultfd.c` と同じに作ります。カーネル自身の
  フォールトも届くもの（`UFFD_USER_MODE_ONLY` なし）には、`vm.unprivileged_userfaultfd`
  が 1 でなければ `CAP_SYS_PTRACE` が要り（`EPERM`）、これはフラグ（`EINVAL`）より
  先に確かめます。そのフォールトは命令のときと同じく届きます。システムコール自身の
  登録したページとのコピーはページを待ち、Linux がカーネルのフォールトをやり直すので
  （`fault_signal_pending`）、致命的でないシグナルでは待ち終わらず、ページが埋まると
  コピーが進みます。コンテキストの解放でも進みます。SIGKILL とプロセスの終了は待ちを `EFAULT` で
  終わらせ、`UFFD_USER_MODE_ONLY` と `UFFD_FEATURE_SIGBUS` はすぐに `EFAULT` です。futex の
  ワードの読み出しは、futex のキューを空けて待ちます。プログラムに戻る途中でカーネルが書く
  シグナルのフレームと `rseq` の領域も待ち、`rseq` の領域はスレッドを CPU から降ろして
  待ちます。終了するスレッドの `clear_child_tid` のワードと robust リストは待ちません
  （`PF_EXITING`）。`get_user_pages` も、アドレス空間の
  ロックを手放せるところでは待ちます。`process_vm_readv` と `process_vm_writev`（相手のタスクの
  メモリで待ち、バッファーのページをすべて先にフォールトさせてからコピーします）、
  `MADV_POPULATE_READ`、`MADV_POPULATE_WRITE`、`mlock` などのロックしたページの用意、共有の
  futex のキーです。手放せないところでは失敗します。`ptrace` と `/proc/<pid>/mem` は `EIO`、
  コアダンプはホール、`FUTEX_WAKE_OP` のワードは `EFAULT`、`mprotect` によるページの用意は
  （エラーを無視して）そこまでです。root のモード 0600 の misc デバイス `/dev/userfaultfd`
  （`userfaultfd_misc`。マイナー番号は Linux が起動時に決めます）は、ただ一つの操作である
  ioctl `USERFAULTFD_IOC_NEW` で、引数の下位 32 ビットのフラグのものを、ケーパビリティ
  なしで作ります。デバイスを開ける者は作れるからです。ほかの ioctl、`read`、`write` は
  `EINVAL` です。ファイルは読み出し用の `anon_inode:[userfaultfd]` で、誰が持っていても
  作られたアドレス空間のものです。読み出しが渡すフォークのファイルと同じく、自分だけの無名
  inode です（`anon_inode_create_getfile`）。`fstat` は新しい inode 番号、ファイルの型のない
  モード 0600、作ったスレッドの `fsuid` と `fsgid` を返します。`UFFDIO_API` はバージョンと機能を一度だけ受け取り
  （2 度目は `EINVAL`）、提供する機能と ioctl を書き戻します。失敗したときは 0 を
  書きます。提供する機能は `UFFD_FEATURE_PAGEFAULT_FLAG_WP`、`UFFD_FEATURE_SIGBUS`、
  `UFFD_FEATURE_THREAD_ID`、`UFFD_FEATURE_MINOR_SHMEM`、
  `UFFD_FEATURE_MINOR_HUGETLBFS`、
  `UFFD_FEATURE_EXACT_ADDRESS`、`UFFD_FEATURE_MISSING_SHMEM`、
  `UFFD_FEATURE_MISSING_HUGETLBFS`、`UFFD_FEATURE_WP_HUGETLBFS_SHMEM`、
  `UFFD_FEATURE_WP_UNPOPULATED`、`UFFD_FEATURE_POISON`、`UFFD_FEATURE_WP_ASYNC`、
  `UFFD_FEATURE_MOVE`、`UFFD_FEATURE_RWP`、`UFFD_FEATURE_RWP_ASYNC`（`UFFD_FEATURE_RWP` が
  要ります。なければ `EINVAL`）、それにイベントの `UFFD_FEATURE_EVENT_FORK`、
  `UFFD_FEATURE_EVENT_REMAP`、`UFFD_FEATURE_EVENT_REMOVE`、
  `UFFD_FEATURE_EVENT_UNMAP` で（`HUGETLBFS` の
  ものは Linux と同じく示しますが、`UFFDIO_REGISTER` は hugetlb のマッピングを受け付けないので、
  hugetlbfs のメモリは登録できません）、`UFFD_FEATURE_EVENT_FORK` には
  `CAP_SYS_PTRACE` が要ります（`EPERM`）。`UFFDIO_REGISTER` はプライベートな anonymous
  メモリ、共有の anonymous メモリ、shmem の memfd と tmpfs マウントのファイル（Linux
  が VMA を shmem のものと数えない System V の共有メモリは除きます）の共有または
  プライベートなマッピングを、ないページについて登録し
  （`UFFDIO_REGISTER_MODE_MISSING`）、shmem（共有の anonymous メモリとそれらの
  ファイルのマッピング）をマイナーフォールトについて登録し（`UFFDIO_REGISTER_MODE_MINOR`。示す
  ioctl に `UFFDIO_CONTINUE` が、`smaps` に `ui` が加わります）、プライベートな anonymous メモリと shmem を書き込み保護に
  ついて登録します（`UFFDIO_REGISTER_MODE_WP`。示す ioctl に `UFFDIO_WRITEPROTECT`
  が加わります）。`UFFD_FEATURE_WP_ASYNC` では、書き込み保護だけなら、
  `vma_can_userfault` と同じくどのメモリも登録します（ファイルのプライベートまたは
  共有のマッピングや System V の共有メモリも。vDSO などの特別なマッピングは登録しません）。
  `UFFD_FEATURE_RWP` では、プライベートな anonymous メモリと shmem を読み書きの保護に
  ついても登録します（`UFFDIO_REGISTER_MODE_RWP`。後述）。確かめることと順は Linux と同じで（範囲、次に各 VMA。登録できない
  ものは `EINVAL`、ファイルに書き込めない共有のものは `EPERM`、ほかの `userfaultfd` の
  ものと、書き込み保護か読み書きの保護のモードがなくなるものは `EBUSY`）、モードは VMA のモードに
  置き換わり、なくなるモードがあれば範囲の待ちを終わらせます。範囲は
  `vm.mmap_min_addr` より下でもかまいません。登録した部分は
  `/proc/<pid>/maps` に見えるとおり VMA に分かれ、`smaps` に `um` と `uw` が
  つきます。`fork` した子と、`mremap` が動かしたマッピングには引き継がれず、
  `UFFDIO_UNREGISTER` とファイルを閉じることで外れます。ないページについて登録した
  ページでまだないもの（shmem では、そのページキャッシュにないもの。どのマッピングも
  持ち込んでおらず、ファイルも書き込みや割り当てで持っていないページで、ファイルの
  終わりより先のページは先に SIGBUS です）に命令が触れるか、
  書き込み保護について登録した範囲の保護されたページに書き込むと待ち、ファイルは
  そのフォールトを古い順に `uffd_msg` として読みます。書き込みかどうか、保護された
  ページなら `UFFD_PAGEFAULT_FLAG_WP`、ページのアドレス
  （`UFFD_FEATURE_EXACT_ADDRESS` ではアドレスそのもの）、`UFFD_FEATURE_THREAD_ID`
  ではスレッドの ID が入ります。待ちは、`UFFDIO_COPY` か `UFFDIO_ZEROPAGE` がページを
  埋めたときか `UFFDIO_WRITEPROTECT` が保護を解いたとき（`DONTWAKE` でなければ）、
  `UFFDIO_WAKE` がその範囲を取ったとき、`UFFDIO_UNREGISTER` か、モードを減らす登録が
  その範囲を取ったとき、ファイルが閉じられたとき、シグナルが来たときに
  終わり、命令は、Linux がフォールトをやり直すのと同じくもう一度動きます。
  先に受け取るシグナルがなければ、このやり直しは、ページを取り込んだかどうかに関わらず
  スレッド自身のコードのマイナーフォールト（`ru_minflt`、`page-faults`、`minor-faults`）
  として数えます。最初の試みは VMA のロックの下で動き、そのやり直しは
  `FAULT_FLAG_TRIED` にならないからです。受け取るシグナルが終わらせた待ちはやり直さず、
  Linux がフォールトを始めるときに数えるのと同じく `page-faults` にだけ数えます。命令は
  シグナルのハンドラの後でもう一度フォールトします。上に書いたように待つカーネルのアクセスの
  フォールトはメジャーフォールトです。カーネルモードのフォールトは先に VMA のロックの下で
  動かないので、そのやり直しは `FAULT_FLAG_TRIED` になり、やり直しがページを取り込んだか
  どうかに関わらず一度だけ数えます（`ru_majflt`、`page-faults`、`major-faults`。マイナー
  フォールトには数えません）。`mm_account_fault` と同じく、やり直しが終わるときに
  数えます。（何も埋めない `UFFDIO_WAKE` の後に）もう一度待つやり直しは何も足さず、
  そのあと致命的なシグナルなどで失敗したものは数えません。`get_user_pages` のものは
  ページがあるのを見つけ、何も数えません。
  `UFFD_FEATURE_SIGBUS` では待たずに SIGBUS（`BUS_ADRERR`）にします。
  `UFFDIO_WRITEPROTECT` は、`mwriteprotect_range` と同じく VMA ごとに、範囲のページを
  保護するか保護を解きます。どの VMA も書き込み保護について登録したものでなければ
  ならず（`ENOENT`。どの VMA も変わりません）、保護するときは
  `DONTWAKE` を受け付けません（`EINVAL`）。プライベートな anonymous メモリの
  エントリーのないページは、Linux に present の PTE がないので、
  `UFFD_FEATURE_WP_UNPOPULATED` のときだけ保護します。読んだだけのページは Linux の
  ゼロページで、保護します。shmem のエントリーのないページはいつも保護します。
  そうしたページには Linux の uffd-wp マーカーがつき、`/proc/<pid>/pagemap` は
  ビット 57 のついたスワップエントリーとして示します。アクセスがそのページに作る
  エントリーは書き込み保護されるので、書き込みはページが入ってからフォールトします。
  `MADV_DONTNEED` は、ほかの共有マッピングと同じく、ページキャッシュにページを残したまま
  shmem のエントリーを外し、
  `zap_install_uffd_wp_if_needed` と同じく、保護されていたものにはマーカーを残します。
  プライベートな anonymous メモリの `MADV_DONTNEED` はマーカーを消します。埋める操作と
  `UFFDIO_CONTINUE` はマーカーに置き換わり、保護は自分のモードによるものだけです。
  プライベートなメモリ（shmem のファイルのものも）の `UFFDIO_ZEROPAGE` と `UFFDIO_POISON` はそこでは
  `EEXIST` です。`mprotect` は保護を残し、許さない書き込みはこれまでどおり SIGSEGV です。
  （そのイベントの機能がないときの）`fork` した子と `mremap` による移動、
  `UFFDIO_UNREGISTER`、ファイルを閉じることで保護は外れます。書き込み保護のモードを
  持つ範囲をそのモードなしで登録し直すのは `EBUSY` なので、ほかの操作でモードが外れることはありません。
  `UFFDIO_REGISTER_MODE_RWP`（Linux 7.0 にはありません）は、Linux の master と同じく、範囲を
  読み書きの保護について登録します。`UFFD_FEATURE_RWP` が要り、書き込み保護のモードとは
  一緒に使えず、アクセスを許さないマッピングには登録できません（どれも `EINVAL`）。示す ioctl に
  `UFFDIO_RWPROTECT` が、`smaps` に `ur` が加わります。`UFFDIO_RWPROTECT` は、
  `UFFDIO_RWPROTECT_MODE_RWP` があれば範囲のページのうちエントリーのあるものを保護し、
  なければ保護を解き、`DONTWAKE` でなければそこの待ちを終わらせます。エラーは
  `UFFDIO_WRITEPROTECT` と同じです。保護されたページへのアクセスは、読み出しも書き込みも、
  そこからの命令の取得（先にデコードや翻訳をした命令も）も、書き込み保護されたページへの
  書き込みと同じく待ちます。メッセージには、`do_uffd_rwp` と同じく `UFFD_PAGEFAULT_FLAG_RWP`（8）が
  入ります。`get_user_pages` は、どの保護を無視できるときでも、上に書いたように待つか失敗します。
  マッピング自身の保護が許さないアクセスは、先に SIGSEGV です。保護されたページは常駐した
  ままで、`/proc/<pid>/pagemap` でビット 57 を持ちます。この保護にマーカーはありません。エントリーの
  ないページは保護されず、`MADV_DONTNEED`、切り詰め、穴あけで保護は終わります。`mprotect` は
  保護を残し、`fork`、`mremap`、`UFFDIO_UNREGISTER`、ファイルを閉じることは書き込み保護と同じに
  扱います。`UFFDIO_MOVE` がそのような範囲に移したページは保護され、ほかの操作が埋めたページは
  保護されません。`UFFD_FEATURE_RWP_ASYNC` では、保護されたページへのアクセスは待たず、
  `do_uffd_rwp` と同じくそのページの保護を外して進みます。命令のアクセスもカーネルのアクセスも、
  SIGBUS より先にそうなり、ユーザーのフォールトだけの `userfaultfd` でも同じです。そのため
  `PAGEMAP_SCAN` の `PAGE_IS_ACCESSED`（後述）で、アクセスされたページがわかります。
  `UFFDIO_SET_MODE`（Linux 7.0 にはなく、`UFFDIO_API` が示します）は、これをいつでも
  オンやオフにします。アクセスはフォールトのときに `userfaultfd` の機能を読むからです。
  `struct uffdio_set_mode` は全体を読み（`EFAULT`）、オンとオフの両方にする機能と、
  `UFFD_FEATURE_RWP_ASYNC` 以外の機能は受け付けず（`EINVAL`）、オンにできるのは
  `UFFD_FEATURE_RWP` を持つ `userfaultfd` だけで（`EINVAL`）、アドレス空間がまだ
  なければなりません（`ESRCH`）。オンにするとすべての待ちが終わり、そのアクセスはやり直すときに
  ページの保護を外します。`/proc/<pid>/fdinfo` は今の機能を示します。
  `UFFD_FEATURE_WP_ASYNC`（`/proc/<pid>/fdinfo` が示すとおり
  `UFFD_FEATURE_WP_UNPOPULATED` を伴います）では、書き込み保護されたページへの
  書き込みは、命令のものもシステムコールのものもフォールトせず、`do_wp_page` と
  同じくページの保護を外して進みます。そのため `/proc/<pid>/pagemap` のビット 57 で、
  `UFFDIO_WRITEPROTECT` から書き込まれたページがわかり、`PAGEMAP_SCAN`（後述）で
  それらを探して保護し直せます。ファイルのプライベートなマッピングや共有
  マッピング、System V 共有メモリの `MADV_DONTNEED` は、shmem と同じく、まだ保護されているページに
  マーカーを残します。そこを埋める操作は、anonymous メモリでも shmem でもないので
  `EINVAL` です。`UFFDIO_COPY` と
  `UFFDIO_ZEROPAGE` は `mfill_atomic` と同じく 1 ページずつ埋めます。1 つの登録した
  VMA に収まらない範囲は `ENOENT`、ページのあるところは `EEXIST`、読めないコピー元は
  `EFAULT` です。shmem のファイルの終わりより先のページは、プライベートなマッピングでは
  `EFAULT`、共有のマッピングでは `ENOMEM` です。途中で止まったときと、コピー元を待って
  読むあいだに範囲が別のメモリになったときは、埋めた分を構造体の最後のフィールドに入れて
  `EAGAIN` です。`UFFDIO_COPY_MODE_WP` は書き込み保護したページを埋め、範囲は書き込み保護に
  ついて登録したものでなければなりません（`EINVAL`）。shmem のファイルの共有の
  マッピングを埋めるときは、ファイルのページキャッシュにページがあれば `EEXIST` で、
  ページはファイルに入り、`read` からも見えます。プライベートなマッピングを埋めると、
  マッピングが自分のページを持ち、ファイルは変わりません。`UFFDIO_POISON`
  （`UFFD_FEATURE_POISON`）は、登録した範囲のページを同じやり方で poison にします。
  モードは `DONTWAKE` だけで、このマッピングにページかガードがあるところは `EEXIST`
  です。poison にしたページへのアクセスは、Linux の poison マーカーが
  `VM_FAULT_HWPOISON` を返すのと同じく、保護の確認の後、範囲がまだ登録されているか
  どうかにかかわらず、`BUS_MCEERR_AR` と `si_addr_lsb` 12 の SIGBUS を起こします。
  そこへのシステムコールのコピーは `EFAULT`、`MADV_POPULATE_READ` は `EHWPOISON` で、
  `/proc/<pid>/pagemap` はスワップエントリーとして示します。
  `UFFDIO_COPY` は、Linux の `mfill_atomic_install_pte` がマーカーを受け付けるのと同じく、
  poison にしたページを代わりに埋め、shmem の共有のマッピングの `UFFDIO_ZEROPAGE` も
  同じです。プライベートなメモリの `UFFDIO_ZEROPAGE` はそこでは `EEXIST` です。
  プライベートなメモリでは、shmem のファイルのものでも、`UFFDIO_ZEROPAGE` はゼロページを
  対応付けます。Linux の `mfill_atomic_pte_zeropage` が共有でないどの VMA にもそうするのと
  同じです。
  poison は `mprotect` と `UFFDIO_UNREGISTER` では残り、`mremap` では一緒に動き、
  `fork` した子には、プライベートなメモリでは引き継がれ、共有メモリでは引き継がれず、
  `MADV_DONTNEED`、`MADV_FREE`、`MADV_GUARD_INSTALL`（ガードに置き換わります）、
  `munmap` で消えます。マイナーフォールトは、Linux の `shmem_get_folio_gfp` が
  フォリオを見つけて `handle_userfault` が `VM_UFFD_MINOR` を取るのと同じく、ページ
  キャッシュにあるのにマッピングにエントリーのない shmem のページへのアクセスです。
  メッセージには `UFFD_PAGEFAULT_FLAG_MINOR` が入り、範囲がないページについても
  登録されていなければ、穴はそのまま取り込みます。`UFFDIO_CONTINUE` は
  `mfill_atomic_pte_continue` と同じく、ページキャッシュのページを 1 ページずつ範囲に
  対応付けます。shmem でないメモリ、`DONTWAKE` と `WP`（書き込み保護のモードが要ります）
  以外のモードは `EINVAL`、ページキャッシュにないページとファイルの終わりより先の
  ページは `EFAULT`、マッピングにあるページは `EEXIST` です。プライベートな
  マッピングは、`mfill_atomic_install_pte` が読み出し専用で対応付けるので、書き込む
  までそのページを見せ、`UFFDIO_CONTINUE_MODE_WP` は書き込み保護して対応付けます。
  `MADV_DONTNEED` は shmem のマッピングのエントリーを外すので、そのページはまた
  マイナーフォールトになります。`UFFDIO_MOVE` は、Linux の `move_pages` と同じく、
  コンテキスト自身のアドレス空間（ほかの空間からは `EINVAL`）のプライベートな
  anonymous のページを、登録した範囲へ動かします。`UFFD_FEATURE_MOVE` を求めたか
  どうかは問いません。それぞれの先頭が VMA にあること（`ENOENT`）、どちらの VMA も
  共有でなく、それぞれの範囲を丸ごと持ち、保護が同じで書き込めること、どちらも
  ロックしているかどちらもしていないこと、動かし先がこの `userfaultfd` に登録した
  もので、どちらも anonymous のメモリであること（`EINVAL`）を確かめます。そのあと
  1 ページずつ、動かし先にページかマーカーがあれば `EEXIST`、動かし元にページが
  なければ `ENOENT`（`UFFDIO_MOVE_MODE_ALLOW_SRC_HOLES` では動かしたものとして
  数えます）、動かし元の poison、ガード、uffd-wp マーカーは `EFAULT`、`fork` が共有していて、書き込みで
  自分のものになっていないページは `EBUSY`（`PageAnonExclusive`）です。ゼロページは
  ゼロページのまま動き、ほかのページは動かし先の保護で書き込めるようになり、書き込み
  保護は外れ、動かし元にはページがなくなります。動かした分かエラーは構造体の最後の
  フィールドに入り、`DONTWAKE` でなければ動かしたページの待ちが終わり、途中で止まると
  `EAGAIN` です。read はメッセージを丸ごと取り（1 つも入らないバッファーと `UFFDIO_API` の前は
  `EINVAL`）、ノンブロッキングでなければ待ちます。`poll` は、Linux と同じく
  `UFFDIO_API` の前とブロックするファイルでは `POLLERR`、それ以外ではまだ読まれていない
  フォールトかイベントがあれば `POLLIN` です。`/proc/self/fdinfo` は `userfaultfd_show_fdinfo` と
  同じく、読まれていないフォールトの数、待っているもの全部の数、API を示します。
  イベントは、Linux の non-cooperative モードと同じく、アドレス空間の変化を
  `userfaultfd` に知らせます。`UFFD_FEATURE_EVENT_FORK` では、`fork` した子が登録と、
  そのページとマーカーの書き込み保護や読み書きの保護を、子自身の新しい `userfaultfd` で引き継ぎます。
  `UFFD_EVENT_FORK` はそれを、read が入れるファイル（古いものの `O_CLOEXEC` と
  `O_NONBLOCK` つき）として渡し、メッセージにはその番号が入ります。
  `UFFD_FEATURE_EVENT_REMAP` では `mremap` が動かしたマッピングも登録を引き継ぎ、
  `UFFD_EVENT_REMAP` が元の場所、移った先、長さを示します。
  `UFFD_FEATURE_EVENT_REMOVE` は、`MADV_DONTNEED`、`MADV_DONTNEED_LOCKED`、
  `MADV_FREE`、`MADV_REMOVE`（と呼んだ側自身のメモリへの `process_madvise`）が
  落とそうとする範囲を、マッピングごとに知らせます（`UFFD_EVENT_REMOVE`）。Linux の
  `madvise_walk_vmas` と同じく、マッピングのイベントは、前のマッピングがページを失った後、
  自分のページを落とす前に読まれます。確かめを通らないマッピング（封印したもの、共有の
  ファイルでない `MADV_REMOVE` のもの）は、イベントなしで操作を終えます。
  `UFFD_FEATURE_EVENT_UNMAP` は、`munmap`、`brk`、`MAP_FIXED` の `mmap`、`mremap` が
  外した範囲全体を、その一部を登録した `userfaultfd` ごとに一度知らせます
  （`UFFD_EVENT_UNMAP`）。`mremap` は Linux の `notify_uffd` と同じく、`MREMAP_FIXED` が
  置き換えた範囲、移動、残した範囲と縮めた分の順に知らせます。変化を起こしたスレッドは、
  イベントが読まれるか、ファイルが閉じられるか、致命的なシグナルが来るまで待ちます
  （`TASK_KILLABLE`）。`fork` は子が動く前に待ち、イベントが読まれなかった子の
  `userfaultfd` は子のマッピングから外れます。read はイベントより先にフォールトを取り、
  イベントが読まれるまで `UFFDIO_COPY`、`UFFDIO_ZEROPAGE`、`UFFDIO_POISON`、
  `UFFDIO_CONTINUE`、`UFFDIO_MOVE` は（先に最後のフィールドへ書いてから）
  `EAGAIN`、`UFFDIO_WRITEPROTECT` と `UFFDIO_RWPROTECT` も `EAGAIN` です（`mmap_changing`）。

- `remap_file_pages` は、共有のマッピングの範囲を、そのファイルや共有メモリの別の
  ページに張り直します。Linux がマッピング自身のファイルを `mmap` し直すのと同じで、
  保護はそのままです。Linux と同じく、`prot` は 0 でなければならず、範囲は、ファイルを
  書き込み用に開いた（`VM_SHARED`。memfd の封印は外しません）同じメモリの共有の
  マッピングの中に隙間なく収まっていなければなりません（`EINVAL`）。
  ファイルが届かないページは `EOVERFLOW` です。

- System V の共有メモリ（`shmget`、`shmat`、`shmdt`、`shmctl`）は、スレッドの IPC
  名前空間のものです。確かめる内容とその順序は Linux と同じで、上限はその名前空間の
  `/proc/sys/kernel` のファイル（後述）です。大きさは 1 から `shmmax` まで（`EINVAL`）、
  ページの数が桁あふれする大きさは `ENOSPC`、全セグメントのページは `shmall` まで、
  セグメントの数は `shmmni` まで（どちらも `ENOSPC`）です。新しい IPC 名前空間には
  セグメントがなく、上限は Linux の既定値です。
  セグメントの ID は添字とシーケンス番号からなり、Linux と同じ順に割り当てます。
  `/proc/<pid>/maps` は、つないだ領域をデバイス 00:01 の `/SYSV<key> (deleted)` と示し、
  inode は ID です。つないでいる数（`shm_nattch`）は、Linux と同じく、どのプロセスでも
  セグメントを映す VMA ごとに数えます。`fork` はそれを写します。`munmap` と、一部を
  変える `mprotect`、`mlock`、`madvise`、`mseal`、`userfaultfd` の登録はそれを分け、
  分かれたものは 1 つに戻りません。VMA ができるたびに（分割、`fork` の写し、`mremap` での
  移動）セグメントの `shm_atime` と `shm_lpid` が、VMA が閉じるたびに（アンマップ、`shmdt`、
  終了、`exec`）`shm_dtime` と `shm_lpid` が変わります。Linux の `shm_open` と
  `shm_close` と同じです。`shm_lpid` は、Linux の `current` と同じく、実際にしたプロセスの
  ものです。スレッドではないのに親のメモリを共有する子（`CLONE_VM`、`vfork`）がマップや
  アンマップをすると、その子のものとして記録します。終了や `exec` で VMA が閉じるのは、
  ほかにそのアドレス空間を使うプロセスがないときだけで、最後のプロセスのものとして記録します。
  `shmdt` は、`munmap` などが残したその領域のかけらをすべて
  外します。スレッドがもう出た IPC 名前空間のセグメントでも同じです。つながったまま `IPC_RMID`
  したセグメントは、ID はそのままで、どのキーでも見つからなくなり、最後に外れたとき
  消えます。`SHM_LOCK` は Linux と同じく所有者と `RLIMIT_MEMLOCK` を確かめます。
  `SHM_HUGETLB` は、`newseg` と同じく、プールが空の hugetlbfs のセグメントを作ります（下の
  `MAP_HUGETLB` を参照）。2 MiB 以外のヒュージページの大きさは `EINVAL`、`CAP_IPC_LOCK` がなく
  グループ 0（`vm.hugetlb_shm_group`）にも入っていないプロセスは `EPERM`、`SHM_NORESERVE`
  がなければ予約が `ENOMEM` です。このセグメントの大きさ（`shm_segsz`）はそのままですが、
  `shmat` は 2 MiB のページ単位で 2 MiB の境目にマップし（境目にない固定の番地は `EINVAL`）、
  アクセスすると `SIGBUS` になる `MAP_HUGETLB` のマッピングと同じです。`SHM_LOCK` と
  `SHM_UNLOCK` は何も変えません。

- System V のセマフォー（`semget`、`semop`、`semtimedop`、`semctl`）も、スレッドの IPC
  名前空間のものです。確かめる内容とその順序は Linux の `ipc/sem.c` と同じで、上限は
  その名前空間の `/proc/sys/kernel/sem`（Linux の既定値は `SEMMSL` 32000、`SEMMNS`
  1024000000、`SEMOPM` 500、`SEMMNI` 32000。`SEMVMX` 32767 は固定）です。`semget`、
  全セットのセマフォーの数、`semop` がこれに従います（`semopm` は符号なしで比べるので、
  負の値は何も制限しません）。上限が許しても、セットや 1 回の操作の列が Linux で `INT_MAX` バイトを
  超えれば `ENOMEM` で、ホストにメモリがないときも同じです。セットの ID はセグメントと同じように割り当てます。`semctl` には
  `IPC_STAT`、`IPC_SET`、`IPC_RMID`、`IPC_INFO`、`SEM_INFO`、`SEM_STAT`、`SEM_STAT_ANY`、
  `GETVAL`、`SETVAL`、`GETALL`、`SETALL`、`GETPID`（呼び出し元の PID 名前空間の番号。セマフォーがその `struct pid` を持ち続けるので、
  そのプロセスが回収された後も返します。終了時の取り消しで変わったものも同じです）、
  `GETNCNT` と `GETZCNT`（待ちがどの操作で待っているかで数えます）があります。1 回の
  呼び出しの操作は、すべてまとめて行うか、どれも行いません。すぐに通らない操作は、待つ
  ことになる操作に `IPC_NOWAIT` があれば `EAGAIN` で、なければ変更で通れるようになるか、
  セットが消える（`EIDRM`）か、シグナルが来る（`EINTR`。Linux と同じく再開しません）か、
  `semtimedop` の時間切れ（`EAGAIN`）まで待ちます。待ちは Linux と同じ待ち行列に入ります。
  1 つのセマフォーだけへの操作はそのセマフォーの待ち行列に、複数のセマフォーへの操作はセットの
  待ち行列に入り、後者が待っている間は、1 つのセマフォーを変える待ちもセットの待ち行列に
  加わります。変更のたびに、Linux の `do_smart_update` と同じく、まず 0 にしたセマフォーで
  0 を待つものを、次に値を変える待ちを、どの待ち行列も待ち始めた順に試します。
  `SEM_UNDO` の調整値はプロセスの undo リストに持ちます。このリストは `CLONE_SYSVSEM` で
  共有し（`pthread_create` はこれを渡します）、`fork` では共有しません。`SETVAL` と
  `SETALL` は調整値を消します。セットが断った呼び出しも、すべて 0 の調整値を残します
  （`find_alloc_undo`）。リストを共有する最後のスレッドが、終わるとき、または
  `unshare`（`CLONE_SYSVSEM` か `CLONE_NEWIPC`）やほかの IPC 名前空間への `setns` で
  リストを離れるときに、Linux と同じく 0 と `SEMVMX` の間に収めて値に足し、セットの
  `sem_otime` を書きます。

- System V のメッセージキュー（`msgget`、`msgsnd`、`msgrcv`、`msgctl`）も、スレッドの
  IPC 名前空間のものです。確かめる内容とその順序は Linux の `ipc/msg.c` と同じで、上限は
  その名前空間の `/proc/sys/kernel` のファイル（Linux の既定値は `MSGMAX` 8192、`MSGMNB`
  16384、`MSGMNI` 32000）です。メッセージの大きさ、新しいキューが持つバイト数（
  `CAP_SYS_RESOURCE` なしの `IPC_SET` が与えられる上限でもあります）、キューの数が
  これに従います。メッセージを置くメモリがホストになければ `ENOMEM` です。キューは
  `msg_qbytes` のバイト数まで、同じ数のメッセージまで持ちます。いっぱいのキューへの送信は、
  `IPC_NOWAIT` があれば `EAGAIN` で、なければキューの送信者の列で、受信か `IPC_SET` で
  そのメッセージが入る空きができるか、キューが消える（`EIDRM`）か、シグナルが来るまで
  待ちます。Linux の `ss_wakeup` と同じく、キューが変わると、メッセージが入るように
  なった送信者だけを起こし（起きた送信者は権限を確かめ直します）、ほかの送信者は順序を
  保ったままその後ろに回します。`msgrcv` は、最初のメッセージ、ある型の
  最初のもの、ほかの型の最初のもの（`MSG_EXCEPT`）、ある値までのいちばん小さい型のもの
  （負の `msgtyp`）を取ります。バッファーより長いものは `E2BIG` で、`MSG_NOERROR` が
  あれば切り詰めます。`IPC_NOWAIT` を付けた `MSG_COPY` は、その位置のメッセージを写して
  残します。何もなければ、`IPC_NOWAIT` があれば `ENOMSG` で、なければキューの受信者の
  列で待ちます。送られたメッセージは、Linux の `pipelined_send` と同じく、それを取る最初の
  受信者に渡り、バッファーが小さすぎる受信者は `E2BIG` を受けます。どちらの待ちも
  シグナルで `EINTR` になり、ハンドラーを走らせないシグナルなら再開します
  （`ERESTARTNOHAND`）。`msgctl` には、`IPC_STAT`、`MSG_STAT`、`MSG_STAT_ANY`（プロセスは
  呼び出し元の PID 名前空間の番号）、`IPC_SET`（`MSGMNB` を超えるには
  `CAP_SYS_RESOURCE`）、`IPC_RMID`、`IPC_INFO`、`MSG_INFO` があります。

- POSIX メッセージキュー（`mq_open`、`mq_unlink`、`mq_timedsend`、`mq_timedreceive`、
  `mq_notify`、`mq_getsetattr`）は、スレッドの IPC 名前空間が持つ `mqueue` ファイル
  システムのファイルです。確かめる内容とその順序は Linux の `ipc/mqueue.c` と同じです。
  ルートはスティッキーで誰でも書き込めます。名前はそこで引き（`.`、`..`、`/` を含む名前は
  `EACCES`、255 バイトを超えれば `ENAMETOOLONG`）、既存のキューを開くときはその
  パーミッションを確かめ、キューを消せるのは、持ち主、ルートの持ち主（IPC 名前空間を
  作った者。そのときのファイルシステム ID です）、`CAP_FOWNER` を持つ者だけです（`EPERM`）。名前空間の
  上限はその `/proc/sys/fs/mqueue` のファイルで、新しい名前空間は Linux の既定値で始まります。
  キューは 256 個まで（`queues_max`、`ENOSPC`）、メッセージは 10 個まで（`msg_max`）、
  1 つ 8192 バイトまで（`msgsize_max`）で、既定値（`msg_default`、`msgsize_default`）も
  同じです。属性なしで作るキューは、それぞれ既定値と上限の小さいほうを取ります。
  `CAP_SYS_RESOURCE` があれば上限を超えられ、16 MiB のメッセージを 65536 個まで持てます。キューは、消されて閉じられるまで、その
  バイト数と Linux がメッセージごとに使う管理領域（x86-64 で 48 + 48 バイト）を、Linux の
  `inc_rlimit_ucounts` と同じく課します（どれかの上限を超えれば `EMFILE`）。作った者の
  ユーザー名前空間でのその実ユーザー ID に、作った者の `RLIMIT_MSGQUEUE` に対して課し、
  作った者がいるユーザー名前空間のそれぞれについて、親の名前空間でのその名前空間の持ち主に、
  持ち主が名前空間を作ったときの `RLIMIT_MSGQUEUE` に対して課します。`mq_open` は close-on-exec の
  記述子を返し、`fork` はそれを `O_NONBLOCK`（`mq_getsetattr` でも `fcntl` でも設定
  できます）ごと共有します。`poll`、`select`、`epoll` では、アクセスモードによらず、
  メッセージがあれば読め、空きがあれば書けます。メッセージが入るたびに、エッジトリガーの
  `epoll` はまた起きます。`read` はファイル位置から Linux と同じ状態の行（`QSIZE`、
  `NOTIFY`、`SIGNO`、`NOTIFY_PID`）を返し、`fstat` は 80 バイトの通常ファイルを示し、
  その更新時刻は最後の送信か受信（なければ作成）のときです（失敗したもの、`mq_notify`、
  `mq_getsetattr`、`read` では変わりません）。`mqueue` ファイルシステムは `s_time_gran` を
  設定しないので、時刻は秒単位です。`fchmod`、`fchown`、`futimens` はそれを変えます（時刻は
  秒単位にします）。`ftruncate` は、Linux の `simple_setattr` と同じく、示すサイズと更新時刻を
  変えます（`mq_open` は `O_LARGEFILE` を付けないので 2^31 − 1 バイトを超えると `EINVAL`、
  書き込みのアクセスがなくても `EINVAL`）。`lseek` の終わりはそのサイズです。`fstatfs` は
  `mqueue` ファイルシステム（`MQUEUE_MAGIC`、ブロックは 1 ページ、名前は 255 バイトまで）を
  示します。`/proc/self/fd` のリンクを開くと同じキューになり、アクセスモードと `O_TRUNC` の
  権限を確かめます（`EACCES`。`O_DIRECTORY` では `ENOTDIR`）。`/proc/self/fd` のリンクは `/<名前>` で、消された
  あとは空白と `(deleted)` が後ろに付きます。メッセージは優先度の高い順（32768 未満。それ以外は
  `EINVAL`）に、同じ優先度なら送った順に出てきます。`mq_msgsize` より小さいバッファーへの
  受信は `EMSGSIZE` で、それより長い送信も同じです。空のキューからの受信といっぱいの
  キューへの送信は、`O_NONBLOCK` があれば `EAGAIN` で、なければ `CLOCK_REALTIME` の
  絶対時刻の時間切れ（`ETIMEDOUT`。時刻は最初に読んで確かめます：`EFAULT`、`EINVAL`）か
  シグナル（`EINTR`。`ERESTARTSYS` と同じく、`SA_RESTART` とハンドラーを走らせない
  シグナルなら再開します）まで待ちます。待っている受信者は、待ち始めた順に、Linux の
  `pipelined_send` と同じく送信者から直接メッセージを受け取ります。待っている送信者の
  メッセージは、受信でできた空きに入ります（`pipelined_receive`）。`mq_notify` は呼び出した
  プロセスを登録し（ほかのプロセスが登録している間は `EBUSY`。通知なしで呼ぶと、自分の
  登録だけを外します）、受信者が待っていないときに空のキューへメッセージが来たことを 1 回
  知らせます。`SIGEV_SIGNAL` は、`si_code` が `SI_MESGQ` で、送ったプロセスとその実
  ユーザー ID、`sigev_value` を持つシグナルを送ります（登録したあとに `execve` した
  プロセスには送りません。シグナル 0 は、Linux の master と同じく `EINVAL` です）。`SIGEV_NONE` は登録を終える
  だけです。`SIGEV_THREAD` は `sigev_value` から 32 バイトを写し、`sigev_signo` が示す
  netlink ソケット（`EBADF`、`ENOTSOCK`、ほかのソケットなら `EINVAL`）へ、最後の
  バイトが 1（`NOTIFY_WOKENUP`）のデータグラムとして送ります。メッセージなしで登録が
  終わるときは 2（`NOTIFY_REMOVED`）です。C ライブラリーの補助スレッドはこれを読んで
  `sigev_notify_function` を始めます。クッキーは、Linux の `netlink_attachskb` と同じく、
  登録のときから受け取られるまで、そのソケットの受信バッファーの空きを取ります。ソケットに
  何かがあり、クッキーの空きがないか、ソケットが混んでいる（`NETLINK_S_CONGESTED`。下の netlink ソケットを参照）とされていれば、
  `mq_notify` はキューを引く前に、受信で空きができるか空になるまで待ちます（シグナルで待ちは終わり `EINTR`。`SA_RESTART` なら再開します）。そのあと失敗すれば
  空きを返します。キューのどの記述子を閉じても、またはプロセスが
  終わっても、Linux の `mqueue_flush_file` と同じくそのプロセスの登録は外れます。
  ほかのプロセスと記述子を共有したまま（`CLONE_FILES`）終わったプロセスは、どれも
  閉じないので、その登録はプロセス ID とともに、メッセージが来るか、キューがなくなる（名前が
  消え、最後に閉じられる）まで残ります。

- `/dev/mqueue` は、Linux の起動時に systemd がマウントするのと同じく、呼び出し元がどの IPC
  名前空間にいても、最初の IPC 名前空間の `mqueue` ファイルシステムです。誰でも書ける
  スティッキーなディレクトリ（01777。作った者のもの）で、`/dev` に並び、中にはキューが通常
  ファイルとして並びます。ファイルの `stat` は `mq_open` が作るとおりです。開くと `mq_*` の
  呼び出しが受け付ける記述子になり、確かめる内容は同じです（`EACCES`）。`O_CREAT | O_EXCL`
  では `EEXIST`、`O_CREAT` がなければ `ENOENT`、`O_DIRECTORY` では `ENOTDIR` です。
  `O_CREAT` は名前空間の既定の属性でキューを作ります（`mqueue_create`）。`O_TRUNC` は、
  アクセスモードによらず書き込みの権限が要り、すでにあったキューのサイズを 0 にして更新時刻を
  変えます（`handle_truncate`）。`/proc/self/fd` の
  リンクは `/dev/mqueue/<名前>` です。`unlink` は `mq_unlink` と同じくキューを消します
  （キューへの `rmdir` と、末尾にスラッシュのある `unlink` や `rename` は `ENOTDIR`）。
  キューのパスへの `chmod`、`chown`、`utimensat`、`utimes`、`truncate` は、記述子への呼び出しと同じくそのファイルを変え、確かめる権限も
  同じです（`EPERM`、`EACCES`）。ただし、パスへの truncate は更新時刻を変えず、2^31 − 1
  バイトまで伸ばせます（それを超えると、スーパーブロックの `s_maxbytes` のとおり `EFBIG`）。
  `statfs` は `mqueue` ファイルシステムを示します。ルートのサイズはエントリー（`.`、`..`、
  それぞれのキュー）ごとに 20 バイト（`DIRENT_SIZE`）で、更新時刻は名前空間を作ったとき、
  またはそこで最後にキューを作ったか消したときです。`/dev/mqueue` への `chmod`、`chown`、
  `utimensat` と、それを開いたものへの `fchmod`、`fchown`、`futimens` はルートを変えます
  （`truncate` は `EISDIR`）。そのモードが、ほかの者にできることを決めます。そこで名前を
  引くには検索の権限が要り（`EACCES`）、開くには読む権限が要ります。キューを作るとき
  （`mq_open` も）と消すときは書き込みと検索の権限が要ります（`may_create`、`may_delete`）。
  スティッキービットがあれば、消せるのはキューの所有者、ルートの所有者、`CAP_FOWNER` を
  持つ者だけです。すでにあるキューの `mq_open` は検索しません（`lookup_noperm`）。`mq_open` と `mq_unlink` が見るのは、
  マウントではなくファイルシステムです。ファイルシステムが読み出し専用の間は、作ることも、書き込みで開くことも、
  消すこともできず（`EROFS`）、書き込みで開いたキューがある間は読み出し専用にできません（`EBUSY`）。
  マウントだけが読み出し専用なら、何も変わりません。`/dev/mqueue` の中での
  `link` と `rename` は、ルートが断る前に Landlock が確かめます（`EACCES`）。ルートにある操作は、名前を引くこと、キューを作ること、消すことだけ
  です。そこで空いている名前（使われていれば `EEXIST`。`/dev/mqueue` 自身も同じ）への `mkdir`、
  `symlink`、通常ファイル以外の `mknod` は、Landlock の確認のあとで `EPERM` です。通常ファイル
  （型 0 も）の `mknod` は、`vfs_create` と同じく既定の属性のキューを作ります。`link` と
  `rename` は `do_linkat` と `do_renameat2` と同じく名前を引き（`ENOENT`、`EEXIST`。
  `RENAME_NOREPLACE` と `RENAME_EXCHANGE` もそのとおり）、ほかのマウントとの間では、両方の
  パスをたどったあと（途中の各ディレクトリを検索でき、なければ `EACCES`）で `EXDEV`
  （`rename` は名前を引く前）、その中では `EPERM` です。ただし、名前をそれ自身へ `rename`
  すると何もせずに成功します。

- 鍵の保管サービス（`add_key`、`request_key`、`keyctl`）は Linux の `security/keys`
  と同じです。`keyring`、`user`、`logon` の鍵があり、それぞれに通し番号、所有者、グループ、
  許可（所持者、ユーザー、グループ、その他）、期限があります。スレッドはスレッド、
  プロセス、セッションのキーリングを持ちます（`fork` と `exec` はセッションのものを残し、
  新しいスレッドは、作ったスレッドが持っていれば自分のスレッドのキーリングを持ちます。
  スレッドのキーリングはファイルシステムの ID に従います）。ユーザーはユーザー名前空間に
  `_uid.<uid>`、`_uid_ses.<uid>`、`_persistent.<uid>` のキーリングを持ちます。検索は
  `search_nested_keyrings` と同じく入れ子のキーリングを 6 段までたどり、エラーの順
  （`EKEYREVOKED`、`EKEYEXPIRED`、`EACCES`、否定の鍵のエラー）もそのとおりです。スレッドの
  キーリングから見つかった鍵は所持しているものとします。ユーザーごとに Linux と同じ割り当て
  （鍵 200 個と 20000 バイト。ルートは 100 万個と 25 MB）があり、キーリングのリンクも
  そこに数えます。これらは Linux の `security/keys/sysctl.c` と同じく、マシンの
  `/proc/sys/kernel/keys` のファイルです。`maxkeys`、`maxbytes`、`root_maxkeys`、
  `root_maxbytes` は 1 から、`gc_delay`（300。期限の切れた鍵がリンクされたままでいる秒数）と
  `persistent_keyring_expiry`（259200。永続キーリングが最後に使われてから残る秒数）は 0 から、
  どれも `INT_MAX` までを取り（ほかは `EINVAL`）、ルートの持つモード 0644 のファイルで、
  書くために開けるのはルートだけです（`EACCES`）。ルートが書いた値を、それからの鍵の呼び出しが
  守ります。`/proc/key-users` には、鍵を持つユーザーのうち読み手のユーザー名前空間が対応づける
  ものごとに、Linux の `proc_key_users_show` と同じ形で 1 行があります。ユーザー、その鍵の数
  （記録を保つものの数、すべての鍵、インスタンス化された鍵として 3 回）、割り当てに数える鍵と
  そのバイト数、それぞれの割り当てです。`/proc/keys` には、読み手が見てよい鍵ごとに、
  通し番号の順に、Linux の `proc_keys_show` と同じ形で 1 行があります。通し番号、フラグ
  （インスタンス化、取り消し、割り当てに数える、否定、無効）、使用数、残り時間（`perm`、
  `expd`、または秒から週の単位）、権限、読み手のユーザー名前空間での所有者とグループ、型、
  型がその鍵について示すもの（user や logon の鍵の長さ、キーリングのリンクの数か `empty`）です。
  Linux と同じく、鍵が所持者に表示を許していて、読み手のキーリングを探してその鍵が見つかれば
  所持者として、そうでなければ所有者、グループ、その他として見ます。使用数は、その鍵を持つもの、
  つまりそれをリンクするキーリングと、それをキーリングに持つ資格情報の数です。Linux と同じく、
  新しいスレッドは、作ったスレッドがスレッドのキーリングを持たなければその資格情報を共有し、
  資格情報を変えたスレッド（`setuid`、`capset`、ケーパビリティの `prctl`、自分のキーリングなど）は
  自分の資格情報を持ちます。何も変えない `setresuid` や `setresgid` は、資格情報を変えません。
開いたファイルは、Linux の `f_cred` と同じく、開いたときの資格情報を、つまりそのキーリングを、
最後に閉じるまで持ち続けます。記述子のコピー（`dup`、`SCM_RIGHTS`）は、それを共有します。
記述子を閉じたあともファイルを持つもの（そのマッピング、io_uring のスロットや要求、aio の poll）も、
それを持ち続けます。aio のコンテキストのリングのファイルと、プロセスが実行しているプログラム
（exec の前の資格情報が開いたもの）も同じです。
共有メモリのためにカーネルが作るファイルは、作ったときの資格情報を持ちます。共有の無名メモリ
（`/dev/zero` やヒュージページのものも）はマッピングがある間、System V のセグメントはそれがある間です。
アタッチも、アタッチした資格情報が開いたファイルとして、それを持ちます。
io_uring に登録した personality と、ワーカーに渡した要求も資格情報を持ち続け、その要求が開くファイルは
それを持ちます。`AF_UNIX` ソケットは `SO_PEERCRED` が示す資格情報を、両端がなくなるまで持ちます。
トレースは、トレーサーの（`PTRACE_TRACEME` ではスレッド自身の）資格情報を、終わるまで持ちます。
  `LANDLOCK_RESTRICT_SELF_TSYNC` は、Linux のタスクワークと同じく、戻る前にすべてのスレッドに
  新しい資格情報を持たせます。呼んだスレッドと資格情報を共有していたスレッドは、その新しい資格情報を共有します。
  鍵を取り消すと、`revoked_at` が期限と同じ場所に入る Linux と同じく、その時点で期限が切れます。
  `/proc/keys` には `expd` と出て、ガベージコレクターが `gc_delay` 秒後にリンクを外します。
  `keyctl` は、big key、Diffie-Hellman、非対称鍵、通知のないカーネルの
  すべてのオプションを受け付けます。`GET_KEYRING_ID`、`JOIN_SESSION_KEYRING`（名前付きの
  セッションも）、`UPDATE`、`REVOKE`、`CHOWN`、`SETPERM`、`DESCRIBE`、`CLEAR`、`LINK`、
  `UNLINK`、`SEARCH`、`READ`、`SET_REQKEY_KEYRING`、`SET_TIMEOUT`、`GET_SECURITY`、
  `SESSION_TO_PARENT`、`INVALIDATE`、`GET_PERSISTENT`、`RESTRICT_KEYRING`（これ以上リンクを
  取らないものだけ。ここの型には制限がなく `ENOENT`）、`MOVE`、`CAPABILITIES` です。ほかは `EOPNOTSUPP` です。呼び出し情報つきの
  `request_key` は、`/sbin/request-key` が失敗したときと同じく鍵を 60 秒の否定の鍵にして
  `ENOENT` を返します。そのため `INSTANTIATE`、`NEGATE`、`REJECT`、`INSTANTIATE_IOV` は
  権限を見つけられず（`EPERM`）、鍵の `ASSUME_AUTHORITY` は `ENOKEY` です。

- `sched_getaffinity` では、ゲストのどのスレッドもホストのすべての CPU で動けるとします。
  そのため、ゲストにはホストと同じ数の CPU が見えます（WebAssembly では 1 つ）。
  `sched_setaffinity` は、プロセスのスレッドのマスクを Linux と同じように読んで持ちます。
  CPU マスクの大きさまで読み（短ければ残りは空とみなします）、ホストの CPU だけを残し、
  何も残らなければ `EINVAL` です。その後の `sched_getaffinity` はそのマスクを返し、新しい
  スレッドとプロセスはそれを継ぎます。ただし、ホストはそのスレッドをどの CPU でも動かします。
  どちらも、root と同じくほかのプロセスのスレッドも見つけ、その ID の生きているスレッドが
  なければ `ESRCH` です。`getcpu` は NUMA ノード 0 と、`rseq` を登録したスレッドなら
  その仮想 CPU を返します。ほかのスレッドには、マスクが許すいちばん小さい番号の CPU を返します。

- Linux と同じく、スレッドごとにスケジューリングの属性があります。ポリシー
  （`SCHED_OTHER`、`SCHED_BATCH`、`SCHED_IDLE`、`SCHED_EXT`、`SCHED_FIFO`、`SCHED_RR`、
  `SCHED_DEADLINE`）、リアルタイムの優先度、`SCHED_RESET_ON_FORK`、デッドライン
  タスクのランタイム・デッドライン・周期、通常のポリシーのスライス、使用率のクランプ
  です。`sched_setscheduler`、`sched_setparam`、`sched_setattr` は、Linux と同じ確認を
  同じ順に行って設定します。引数、ポリシーと優先度、デッドラインの値、それから権限です。
  `CAP_SYS_NICE` がなければ、リアルタイムのポリシーには `RLIMIT_RTPRIO` が、nice 値を
  下げるには `RLIMIT_NICE` が要り、ユーザーは `SCHED_DEADLINE` を取れず、`SCHED_IDLE`
  からも戻れず、リセットのフラグも外せません。`sched_setattr` は Linux と同じように
  `struct sched_attr` を読み（大きさを書き戻して `E2BIG`）、`SCHED_FLAG_KEEP_POLICY` と
  `SCHED_FLAG_KEEP_PARAMS` ではポリシーや値を保ちます。使用率のクランプは 0 から 1024 までか、
  既定に戻す -1 を受け付け、ほかは Linux master と同じく `EINVAL` です。デッドラインのタスクは Linux master と
  同じく受け入れます。特権のある呼び出し元でも、スレッドのマスクがすべての CPU を含むこと
  （でなければ `EPERM`）、fair server が 5% を取るので、全部のタスクで各 CPU の 95% までに
  収まること（でなければ `EBUSY`）です。この割合は `/proc/sys/kernel/sched_rt_runtime_us` と
  `sched_rt_period_us` で変わり、runtime が -1 ならどちらも調べません。
  デッドラインのタスクは、終わるかほかのポリシーに変わっても、Linux master と同じく、使った
  runtime が取り分の時間に見合う時刻（0-lag 時刻）まで数えられます。その時刻の後、寝ている間に
  ほかのタスクが通常のタスクに戻したものは、この 2 つのファイルのどちらかを何かが読むか書くまで
  数えられます。読み書きのたびに、いるタスクだけを数え直します。やめたタスクの 0-lag 時刻より
  前に数え直すと、その時刻に取り分がもう一度引かれ、次に数え直すまで続きます。
  `sched_getscheduler`、`sched_getparam`、`sched_getattr` は、どのプロセスのスレッドでも
  それを返します。`sched_getattr` は、通常のポリシーなら nice 値と、スライスを
  `sched_runtime` として返します。構造体より大きいバッファーの残りは、Linux 6.13
  以降と同じく 0 で埋めます。`SCHED_GETATTR_FLAG_DL_DYNAMIC` を付けると、デッドラインの
  タスクなら（ほかは `EINVAL`）、残りの runtime と、モノトニック時計での絶対的なデッドラインを
  返します。新しいスレッドとプロセスは Linux の `sched_fork` と
  同じくそれを継ぎます。リセットのフラグがあれば、リアルタイムやデッドラインのタスクの
  子は通常のタスクになり、nice 値は 0、フラグはなくなります。デッドラインのタスクは
  fork できません（`EAGAIN`）。`sched_setaffinity` は、デッドラインのスレッドには
  すべての CPU を残させます（`EBUSY`）。ただし、上の runtime が -1 なら残させません。ホストはどのゲストのスレッドも通常のスレッドと
  して動かします。`sched_get_priority_max` と `sched_get_priority_min` は、Linux と同じく
  `SCHED_FIFO` と `SCHED_RR` で 99 と 1、ほかのポリシーで 0 です。
  `sched_rr_get_interval` は、`SCHED_RR` なら 100 ms、`SCHED_FIFO` と `SCHED_DEADLINE` なら
  0、それ以外ならスレッドのスライスをティック単位に切り捨てて返します。スライスは、
  `sched_setattr` で求めたもの（0.1 ms から 100 ms）か、Linux のホストではホストの
  スケジューラーがそのスレッドに与えるものです。ゲストのスレッドはホストのスレッドで
  動くからです。ほかのホストでは Linux 6.12 の 1000 Hz での既定値、つまり 0.75 ms に
  1 + log2(CPU の数、最大 8) を掛けた値です。

- `ioprio_set` と `ioprio_get` は、`getpriority` と同じようにスレッドを見つけます
  （`IOPRIO_WHO_PROCESS`、`IOPRIO_WHO_PGRP`、`IOPRIO_WHO_USER`）。`ioprio_set` は、まず
  Linux の `ioprio_check_cap` と同じく優先度を確かめ（知られたクラスであること、
  リアルタイムは `CAP_SYS_NICE` か `CAP_SYS_ADMIN` があること）、実ユーザー ID が呼んだ
  側の実または実効ユーザー ID であるスレッドにそれを与えます（`CAP_SYS_NICE` が
  なければ、ほかは `EPERM`）。`ioprio_get` は、スレッドに与えた優先度を返し、一度も
  持たなかったスレッドやクラスなしを与えたスレッドには、nice 値にかかわらず 0 を返します。複数の
  スレッドなら、Linux の `ioprio_best` と同じように比べていちばんよいものです（クラスの
  ないものはベストエフォートのレベル 4 とみなします）。クラスのある優先度は、新しい
  スレッドとプロセスに渡ります。

- `kcmp` は、呼んだ側の PID 名前空間の番号でそれぞれのスレッドを見つけ（`ESRCH`）、実 ID で
  判断する読み取りモードの `ptrace_may_access` と同じく、両方を読めることを求めます（`EPERM`）。
  そのうえで Linux の `kernel/kcmp.c` と同じく、ディスクリプタで指したそれぞれの開いたファイル
  （`EBADF`）、メモリ、ディスクリプタ表、作業ディレクトリと umask（`CLONE_FS`）、シグナルの
  処理、`ioprio_set` が与える I/O コンテキスト、System V セマフォの undo リスト、または
  2 つめのスレッドの epoll インスタンスが見張るファイルとの比較（`KCMP_EPOLL_TFD`：`EFAULT`、
  `EBADF`、epoll でないファイルは `EINVAL`、`ENOENT`）を比べます。同じものなら 0、違うものなら、
  Linux がアドレスを隠すのと同じく、ランダムなクッキーで決まる順の 1 か 2 を返します。それを
  持たないスレッド（終わったプロセス、I/O コンテキストや undo リストのないスレッド）どうしは
  等しいとみなします。

- `process_vm_readv` と `process_vm_writev` は Linux の `mm/process_vm_access.c` と同じ順に
  確かめます。`flags` は 0 でなければならず（`EINVAL`）、次に手元の iovec 配列を `readv` と
  同じく読み、次に相手側の配列を読みます（1024 を超える要素や負の長さは `EINVAL`、読めない
  配列は `EFAULT`。バッファはまだ見ません）。どちらかの側に写すバイトがなければ、スレッドを
  探す前に 0 を返します。`pid` は呼んだ側の PID 名前空間の番号でスレッドを指し（`ESRCH`。
  ゾンビも同じ）、自分のメモリでない限り、実 ID で判断するアタッチモードの
  `ptrace_may_access` と同じく、そのメモリにアタッチできることを求めます（`EPERM`）。
  手元のバッファに空きがある間、相手側のバッファを順に写します。マップされていない相手側の
  ページ、`PROT_READ` なしのページ（読む場合。Linux の `VM_READ` と同じく `PROT_WRITE` や
  `PROT_EXEC` だけでは足りません）、`PROT_WRITE` なしのページ（書く場合）、または書けない・
  読めない手元のバイトで写すのをやめ、それまでに写したバイト数を返します。1 バイトも
  写せなければ `EFAULT` です。

- `pidfd_getfd` はフラグを取らず（`EINVAL`）、pidfd を取り（`EBADF`）、そのプロセスに上と
  同じくアタッチできることを求めます（`EPERM`）。終わったプロセス（回収の前でも後でも）と、
  ほかのスレッドを残して先頭のスレッドが終わったプロセスは `ESRCH`、そのプロセスにないディスクリプタは `EBADF` です。写しは開いたファイル記述を
  共有し、空いている最小の番号を close-on-exec で得ます（`RLIMIT_NOFILE` に達すれば
  `EMFILE`）。ほかのスレッドを残して先頭のスレッドが終わったプロセスの pidfd での `setns` も、
  どの名前空間を頼んでも `ESRCH` です。残っているスレッドの pidfd（`PIDFD_THREAD`）なら、
  そのスレッドの名前空間に入ります。

- ほかのプロセスのスレッドを読めるか、アタッチできるかは、Linux の `__ptrace_may_access` が
  ケーパビリティモジュールと Yama を合わせて決めるのと同じく決めます。読む場合（`kcmp`、`get_robust_list`、
  `/proc/<pid>/environ` など、`move_pages`、`migrate_pages`、pidfd を渡した `setns`）は、
  相手のユーザー名前空間での `CAP_SYS_PTRACE` か、次のすべてを求めます。相手がダンプでき、
  相手のユーザー ID とグループ ID がすべて呼び出し元のもの（呼び出しに応じて実 ID か
  ファイルシステム ID）と同じで、同じユーザー名前空間にいて、呼び出し元の許可された
  ケーパビリティ（ファイルシステム ID の場合は実効ケーパビリティ）が相手の許可された
  ケーパビリティを含むことです。そのうえで Landlock が、ドメインの中の呼び出し元を外の
  タスクから遠ざけます。アタッチする場合（`process_vm_readv`、`process_vm_writev`、
  `pidfd_getfd`）は、Linux の `yama_ptrace_access_check` と同じく、Yama の `ptrace_scope`
  （下の `/proc/sys/kernel/yama/ptrace_scope`）も通す必要があります。Debian や Ubuntu、
  CI のランナーの最初の値と同じ 1 では、相手が呼び出し元の子孫であるか、`PR_SET_PTRACER` で
  呼び出し元を入れているか、呼び出し元が相手のユーザー名前空間で `CAP_SYS_PTRACE` を持つことを
  求めます。0 ではそれ以上何も求めず、2 ではそのケーパビリティだけが通し、3 では何も通しません。

- `personality` は、Linux と同じくどんな値でもスレッドに持ち、前の値を返します
  （`0xffffffff` は問い合わせだけです）。新しいスレッドとプロセスはそれを継ぎ、
  `execve` は `READ_IMPLIES_EXEC` を、set-ID のプログラムなら `PER_CLEAR_ON_SETID` も
  落として保ちます。Linux と同じく、3 つの設定はゲストに見えるものを変えます。
  `PER_LINUX32` なら `uname` は `i686` と、`UNAME26` なら 2.6 のリリース（`2.6.N`。
  N はマイナーバージョンに 60 を足した数で、`2.6.64`）と答え、`READ_IMPLIES_EXEC` なら `mmap` と `mprotect` は読めるマッピングを実行もできる
  ようにします。Linux の `load_elf_binary` と同じく、さらに 2 つは次の `execve` で
  効きます。`ADDR_COMPAT_LAYOUT` なら、アドレスを決めないマッピング（インタープリターも）
  を、上から下ではなく `TASK_UNMAPPED_BASE`（アドレス空間の 3 分の 1）から上に置きます。
  `MMAP_PAGE_ZERO` なら、新しい資格情報に `CAP_SYS_RAWIO` があればページ 0 を読み取りと
  実行のできるようにマップします。`ADDR_NO_RANDOMIZE` は持つだけです。もともと何も
  ランダムにしないからです。x86-64 の Linux でも何もしないフラグ（`ADDR_LIMIT_32BIT`、
  `SHORT_INODE`、`WHOLE_SECONDS`、`STICKY_TIMEOUTS` など）も持つだけです。

- `mprotect` は引数を Linux と同じ順で確かめます。`PROT_GROWSDOWN` と `PROT_GROWSUP` の
  両方、そろっていない先頭、空の範囲（ビットが何でも成功します）、あふれる終わり（`ENOMEM`）、
  そのあと未知のビットの順です。`PROT_GROWSDOWN` は範囲を、その中の最初の VMA の先頭まで
  下に広げます。その VMA は下に伸びるもの（メインのスタックか、`MAP_GROWSDOWN` の
  マッピング）でなければならず、そうでなければ
  `EINVAL` です。`PROT_GROWSUP` は、x86-64 には上に伸びる VMA がないので、先頭がマップ済みなら
  `EINVAL` です。範囲に VMA がなければ、どちらも `ENOMEM` です。

- 下に伸びるマッピング（メインのスタックか、`mmap` が `MAP_GROWSDOWN` で作った
  プライベートな匿名メモリで、`VmFlags` は `gd` を示します）は、Linux の
  `expand_downwards` と同じように伸びます。その下のマップされていないページへの
  アクセスや、そこへのシグナルフレームの書き込み、システムコール自身のそこへのコピー
  （`do_user_addr_fault` はカーネルのアクセスも同じに扱います）、`ptrace` や
  `/proc/<pid>/mem` のそこへのアクセス（`__access_remote_vm`。アクセスする側の上限の
  中で）で、そのページまで下に伸び、アクセスはやり直されます。
  `/proc/sys/vm/mmap_min_addr`（最初は 64 KiB）より下、下に伸びずアクセスできるマッピングの
  上の 256 ページの guard gap（`stack_guard_gap`）の中、VMA 全体で `RLIMIT_STACK` を
  超えるところ、ロックされていれば `CAP_IPC_LOCK` なしで `RLIMIT_MEMLOCK` を超える
  ところへは伸びず、そのアクセスは `SIGSEGV` になります。その下の gap には、ヒントでも、
  `mmap` が空きを探すときでも、マッピングを置きません。ファイルのマッピング
  （`/dev/zero` も含みます）と共有メモリは下に伸ばせません（`EINVAL`）。メインの
  スタックの VMA は、`execve` のあと Linux の `setup_arg_pages` が残す大きさで始まります。
  引数と環境変数の文字列を持つページと、さらに 128 KiB です（プログラムが始まるときの
  `RLIMIT_STACK` の範囲内）。そこから伸びます。

- `mmap` がヒントなしで置く、2 MiB の倍数のプライベートな anonymous メモリは、Linux の
  `thp_get_unmapped_area_vmflags` と同じく 2 MiB の境目に置きます。`mmap` が 2 MiB 多く
  空きを見つけたところで、上から下に置くレイアウトではその空きの始まりが境目なら一つ上の
  境目に（そのため、そういうマッピングは前のもののすぐ下に来ます）、そうでなければ次の
  境目に置きます。ヒントなしの `mremap` が 2 MiB の倍数の長さに動かすものも同じです。
  `/dev/zero` のプライベートなマッピングは、長さにかかわらず、最初の境目を 2 MiB 以上
  越えるなら、オフセットのそろう境目に置きます（`get_unmapped_area_zero`）。長い空きが
  ヒントに入るならヒントに置きます。

- `MAP_32BIT` は、Linux の `find_start_end` と同じく、どちらのレイアウトでもマッピングを最初の
  2 GiB に置きます。空いていて 2 GiB までに終わるヒントならそこに、そうでなければ 1 GiB から上の
  いちばん低い空き（Linux は最大 32 MiB 上から、ランダムに始めます）に置き、そこでも 2 MiB の境目
  への配置に従います。空きがなければ `ENOMEM` です。`MAP_FIXED` はこれより優先し、`mremap` は
  これに従いません。`/proc/sys/vm/mmap_min_addr`
  （最初は 64 KiB）より低いヒントは、それをページに切り上げたアドレスとして扱い
  （`round_hint_to_min`）、どちらのレイアウトでも、固定のアドレスのないマッピングは
  それより下に置きません。それより下への固定のマッピングと、`mremap`
  によるそこへの移動（移動先をアンマップし、元を縮めたあと。`MREMAP_DONTUNMAP` だけで求めた空き
  アドレスへも）と、そこへの `shmat` は、`CAP_SYS_RAWIO` がなければ `EPERM` です。

- `MAP_HUGETLB` は、ヒュージページのプールが空（`vm.nr_hugepages` が 0）の Linux と同じように
  マップします。Linux が先にする確認のあと `ENOMEM` で、固定のマッピングはそのとき置き換える
  範囲をすでにアンマップしています。`MAP_NORESERVE` があれば成功し、アクセスすると `SIGBUS`
  になります。このマッピングは 2 MiB の境目に置かれ、分割、`mremap`、破棄も境目でだけできます
  （ほかは `EINVAL`）。広げることはできず、`smaps` には `ht` と 2 MiB のページが出ます。
  `madvise` は `MADV_FREE`、`MADV_COLD`、`MADV_PAGEOUT`、`MADV_HUGEPAGE`、ガードを受け付けず、
  2 MiB の境目にない番地からの `MADV_DONTNEED` も受け付けません（`EINVAL`）。仮想 CPU に
  1 GiB のページはないので、大きさは 2 MiB だけです（ほかは `EINVAL`）。このフラグを付けたファイルの
  マッピングは、hugetlbfs のファイルでなければ `EINVAL` です。メモリーは hugetlbfs のファイルの
  ものなので、ファイルの種類を取ります。`MAP_SHARED_VALIDATE` でマップでき（受け付けない
  フラグは `EOPNOTSUPP`）、`MAP_DROPPABLE` は `do_mmap` と同じく置き場所とロックの確認のあと
  `EINVAL` です。
  `MFD_HUGETLB` の `memfd_create` はそういうファイルを 2 MiB のページで作ります（ほかの大きさは
  `ENODEV`）。`write` はなく（`EINVAL`）、大きさはヒュージページの倍数で（ほかへの `ftruncate` は
  `EINVAL`）、`fallocate` に渡すページはなく（`ENOSPC`）、読むとゼロです。`fstat` のブロックは
  2 MiB でブロック数は 0、`fstatfs` は hugetlbfs の種類とブロックを返します。マッピングは上と
  同じで、長さはフラグにかかわらず 2 MiB に切り上げます。書けるマッピングはファイルをその終わり
  まで大きくし、書ける共有のマッピングがある間は `F_SEAL_WRITE` を付けられません（`EBUSY`）。

- 保護キーは、保護キーのない CPU での Linux と同じ答えを返します。仮想 CPU はそういう CPU
  です（`CPUID` は PKU を報告しません）。キーは、既定のキー 0 も含めて一つも割り当てられて
  いません。`pkey_alloc` は、引数が何であっても `EINVAL` です
  （`arch_set_user_pkey_access`）。`pkey_free` も `EINVAL` です。
  `pkey_mprotect` はキーが `-1` なら `mprotect` と同じで、それ以外のキーは、Linux が先に
  行う確認のあとで `EINVAL` です（空の範囲は成功し、あふれる範囲は `ENOMEM` です）。

- `mseal` は、Linux の `mm/mseal.c` と同じようにマッピングを封印します。フラグは受け付けず、
  先頭はページ境界でなければならず、一周する長さや上端を超える長さは `EINVAL` です。
  マップされていないページを含む範囲は `ENOMEM` で、何も封印しません。封印された
  マッピングへの操作は、どれも `EPERM` で拒否されます。
  - `munmap` は、封印されたマッピングを含む範囲を何も解除しません。`MAP_FIXED` の
    `mmap`、`mremap`（それ自身の、または `MREMAP_FIXED` でそこへの）、
    `remap_file_pages`、縮める `brk` も置き換えません（`brk` はブレークを変えません）。
  - `mprotect` と `pkey_mprotect` は、Linux の VMA ごとのループと同じく、範囲で最初の
    封印されたマッピングより前を変えてからそこで止まります。同じ保護でも止まります。
  - `MADV_DONTNEED` と `MADV_FREE` は、書き込めない封印されたプライベートの匿名
    マッピングを捨てません。書き込めるものやファイルのマッピングは捨てられます。
  - 封印された共有メモリの `shmdt` は、Linux が失敗した解除を無視するのと同じく、
    成功してマップされたまま残します。
  - `fork` の子は封印を受け継ぎ、`exec` のあとは何も封印されていません。

- io_uring は、差分テストを走らせるカーネルである Linux 7.0 と違うところでは Linux master の
  ものです（違いは[制限](./limitations)にあります）。操作、登録、setup と `io_uring_enter` の
  フラグは、7.0 が知っているものと、7.4 より後の master の `IORING_OP_COPY_FILE_RANGE` です。操作は `IORING_OP_NOP` と `_NOP128`、`IORING_OP_EPOLL_CTL`（libuv が
  `epoll_ctl` をまとめるのに使います）と `_EPOLL_WAIT`、ファイルの転送 `IORING_OP_READ`、`_READ_MULTISHOT`、`_WRITE`、
  `_READV`、`_WRITEV`、`_FSYNC`、`_READ_FIXED`、`_WRITE_FIXED`、`_READV_FIXED`、`_WRITEV_FIXED`、
  `IORING_OP_FILES_UPDATE`、
  `IORING_OP_PROVIDE_BUFFERS` と `_REMOVE_BUFFERS`、`IORING_OP_ASYNC_CANCEL`、タイムアウト
  `IORING_OP_TIMEOUT`、`_TIMEOUT_REMOVE`、`_LINK_TIMEOUT`、ポーリングの `IORING_OP_POLL_ADD` と `_POLL_REMOVE`、ファイルの要求
  `IORING_OP_OPENAT`、`_OPENAT2`、`_CLOSE`、`_STATX`、`_FALLOCATE`、`_FADVISE`、`_MADVISE`、
  `_RENAMEAT`、`_UNLINKAT`、`_MKDIRAT`、`_SYMLINKAT`、`_LINKAT`、`_FTRUNCATE`、`_PIPE`、`_SYNC_FILE_RANGE`、
  `_FSETXATTR`、`_SETXATTR`、`_FGETXATTR`、`_GETXATTR`、`_FIXED_FD_INSTALL`、`IORING_OP_MSG_RING`、`IORING_OP_SPLICE`、
  `_TEE`、`_COPY_FILE_RANGE`、それにソケットの要求
  `IORING_OP_SHUTDOWN`、`_SOCKET`、`_BIND`、`_LISTEN`、`_ACCEPT`、`_CONNECT`、`_SEND`、`_RECV`、`_SENDMSG`、`_RECVMSG`、`_SEND_ZC`、`_SENDMSG_ZC`、futex の要求 `IORING_OP_FUTEX_WAIT`、`_FUTEX_WAKE`、`_FUTEX_WAITV`、`IORING_OP_WAITID`、ソケットのコマンド `IORING_OP_URING_CMD` と `_URING_CMD128` です。Linux 7.0 のほかの操作は、それらなしでビルドした Linux と同じく
  `EOPNOTSUPP` で完了し、`IORING_REGISTER_PROBE` はこれらだけを報告します。リングの大きさ、オフセット、機能は Linux が返すものと同じで、記述子の `mmap` で
  見えます。プライベートのマッピングは、ページを書くまでそれを見せ、書いたページは自分だけのコピーになります。記述子は `anon_inode_create_getfile` が作るのと同じく自分だけの無名 inode で、
  `fstat` は新しい inode 番号、ファイルの型のないモード 0600、作ったスレッドの `fsuid` と
  `fsgid` を返します。要求は `io_uring_enter` が取り出すときに実行されるので、呼び出しが戻るときには
  完了がキューにあります。リンク、成功時に完了を省くもの、キューがいっぱいのあいだ保たれる
  完了（`IORING_FEAT_NODROP`）は Linux と同じです。一度の投入の完了は、Linux が投稿する
  ように、その要求をすべて実行してから入ります（`io_submit_flush_completions`）。
  ただし、ファイルかタスクワーク（下）を待つ完了は別です。

- タスクワークは Linux の `io_uring/tw.c` と同じく実行します。`IORING_NOP_TW`、リンクの
  次の要求、失敗したリンクの残りはタスクワークとして、投入のほかの完了の後に完了します。
  - `IORING_SETUP_DEFER_TASKRUN` のないリングは、呼び出しがプログラムに戻るときか、スレッドが
    どれかのリングで待つときに実行します。`IORING_SETUP_COOP_TASKRUN` でも同じです
    （`TWA_SIGNAL_NO_IPI`）。これはプログラムを実行中のスレッドに割り込みを送らないだけです。
  - `IORING_SETUP_DEFER_TASKRUN` のリングは、そのリングで `io_uring_enter` が待つときだけ、
    待ちがそれ以上を求めない限り一度に 20 個（`IO_LOCAL_TW_DEFAULT_MAX`）実行します。

  `io_uring_enter` の待ちは、求めた数の完了、待つあいだに終わった `IORING_OP_TIMEOUT`
  （`cq_timeouts`）、シグナル、タイムアウトで終わります。`min_wait_usec` があれば、その時間が
  過ぎたときにはもっと少ない完了でも終わり、過ぎた後は最初の完了で終わります。完了もタイムアウトも
  なければ、そのとき `ETIME` で終わります（`io_cqring_min_timer_wakeup`）。

  `IORING_SETUP_TASKRUN_FLAG` があれば、`IORING_SQ_TASKRUN` が待っているものがあることを
  示します。`IOSQE_CQE_SKIP_SUCCESS` 付きの要求が失敗したリンクは、残りを完了なしで取り消し
  ます（`REQ_F_SKIP_LINK_CQES`）。

- ファイルを待つことになる転送は、Linux の `io_arm_poll_handler` と同じく待ちます。読むものの
  ないパイプ、ソケット、eventfd の読み出しと、いっぱいのパイプへの書き込みで、`O_NONBLOCK`
  でも同じです。`RWF_NOWAIT` なら代わりに `EAGAIN` で終わります。`FMODE_NOWAIT` を持たない
  疑似端末は先にポーリングされ、端末の準備ができていなければ読み書きは待ちます
  （`io_file_supports_nowait`）。カノニカルモードの読み出しは 1 行そろうまで待ちます。
  ポーリングがエラーかハングアップだけを返すときは転送を進めるので、スレーブが閉じた後の
  マスターの読み出しは `EIO` で終わります。
  `O_NONBLOCK` でも待つのは変わらず（`io_file_get_flags`）、`RWF_NOWAIT` は `EOPNOTSUPP` です。
  待つ転送のリンクの残りはそれを待ちます。
  どの転送でも、求めたより少ないバイトしか動かさなければ、完了はその数でもリンクを失敗させます
  （`__io_complete_rw_common`）。`FMODE_NOWAIT` を持たず、読み出しも書き込みもない epoll の
  インスタンス、リング、pidfd も同じく先にポーリングされます。転送はファイルの準備ができるまで
  （イベント、完了、プロセスの終了。リングへの書き込みにはすぐに空きがあります）待ってから、
  `EINVAL` で失敗します。epoll のインスタンスへの書き込みのように準備ができないものは、取り消す
  まで待ちます。`O_NONBLOCK` ならすぐに失敗し、`FMODE_NOWAIT` を持つ signalfd と timerfd への
  書き込みも同じです。
  - ファイルの準備ができると、要求は投入したスレッドのタスクワークとしてもう一度実行されます
    （`io_poll_task_func`）。別のプロセスのスレッドが準備したときも同じです。そのスレッド自身が
    準備したときは、準備した呼び出しが戻るときに終わっています。
  - ファイルの準備ができていても、その要求は進めないことがあります。もっと小さい数なら入る
    eventfd、データグラムの宛先やリスナーのキューがいっぱいのソケット、`SO_PEEK_OFF` より先に
    データのないソケットです。要求は 128 回まで試され（`APOLL_MAX_RETRY`）、その後はブロックする
    呼び出しと同じく、何かが変わるのを待ちます。そうした呼び出しでも待たないものは、そこで
    `EAGAIN` で終わります。データしかないときの `MSG_ERRQUEUE` 付きの受信と、ノンブロッキングの
    ファイルの読み取り、書き込み、accept です。相手が送信をやめたことは、
    読む側だけのイベントで、空きを待つ書き込みと送信は起こしません（Linux master の
    `io_poll_unmask`）。
  - キューがいっぱいの AF_UNIX データグラムソケットへの送信は、空きができると空のデータグラムを
    送り、0 で完了します。Linux と同じく、最初の試行がデータを取り出しているためです。
    `IORING_OP_WRITE` は全体を送ります。
  - 別のスレッドが加えたタスクワークは、シグナルと同じく、そのスレッドの割り込み可能な待ちを
    終わらせます（`TIF_NOTIFY_SIGNAL`）。届けるシグナルがなければ、Linux の
    `arch_do_signal_or_restart` が再開するとおりに呼び出しはもう一度実行されます。ブロックする
    `read` はもう一度、`nanosleep` は `restart_syscall` で残りの時間だけ眠ります。シグナルで
    `EINTR` を返す呼び出し（`epoll_wait` など）は `EINTR` を返します。`io_uring_enter` の待ちは
    タスクワークを実行して待ち続けます。
  - `IORING_SETUP_DEFER_TASKRUN` では、タスクワークはそのリング自身の待ちを待ち、どの呼び出しにも
    割り込みません。
  - 提供バッファーを選んだ読み出しは、待つあいだそれを保ちます（`REQ_F_BUFFER_SELECTED`）。
    リングのバッファーはリングの先頭に残り、読み出しが続くときにもう一度選ばれます。
  - 待つ要求は、見つけたファイルと登録したバッファーを保ち（`req->file`、`req->buf_node`）、
    そのあいだに記述子が閉じられてもスロットが更新されても、それで続きます。そのような要求が
    持っているあいだに更新でスロットから外れた登録ファイルやバッファーは、その要求が完了したとき、
    その完了のあとにタグを投稿します（`io_put_rsrc_node`）。

- `IORING_OP_ASYNC_CANCEL` と `IORING_REGISTER_SYNC_CANCEL` は、Linux master の
  `io_uring/cancel.c` と `io_poll_cancel` と同じく、そのリングでファイルを待つ要求を取り消し、
  それが見つからなければリングの waitid の要求を、それもなければ futex の待ちを、それもなければタイムアウトを取り消します。ワーカーで走る要求はないので、
  ほかに見つけるものはありません。
  - 取り消しは `user_data` で、`IORING_ASYNC_CANCEL_FD` ならファイルで（`_FD_FIXED` か
    `IOSQE_FIXED_FILE` なら登録したファイルで）、`_OP` なら操作で一致を探し、`_ANY` なら
    どの要求にも一致します。`_USERDATA` があれば `user_data` も一致しなければなりません。
  - `_ALL` も `_ANY` もなければ、最初に一致したものを取り消して 0（waitid の要求と futex の待ちでは
    `io_cancel_remove` の数の 1）を返し、なければ `ENOENT` を返してリンクを失敗させます。
    どちらかがあれば一致したものをすべて取り消してその数を返し、なければ 0 です。順序はリングのハッシュ表のもの（`user_data` の
    `hash_long`、同じバケツでは新しいものが先）です。
  - 取り消された要求は、取り消しのあとで、投入したスレッドのタスクワークとして
    `ECANCELED` で完了し、リンクを失敗させます。保っていた提供バッファーは使われます
    （`IORING_CQE_F_BUFFER`）。
  - ファイルの準備ができても、タスクワークがまだ実行されていない要求も取り消されます。
    タスクワークが実行されるまでは見つかるからです。ファイルのバイトは残ります。
  - `IORING_OP_ASYNC_CANCEL` は、Linux master の `io_async_cancel_prep` と同じく、知らない
    フラグ、`_FD` か `_OP` と一緒の `_ANY`、`IORING_OP_LAST` 以降の `_OP`、`off` か `splice_fd_in` を断ります（`EINVAL`）。
    開いていない記述子は `EBADF` です。
  - `IORING_REGISTER_SYNC_CANCEL` は `struct io_uring_sync_cancel_reg` を一つ取ります。
    詰め物は 0 でなければならず、数か 0 か `ENOENT` をそのまま返します。見つけるものが
    実行中になることはないので待つことはなく、タイムアウトは使いません。

- 要求が完了する前に、投入したスレッドやリングがなくなることがあります。Linux の
  `io_uring_cancel_generic`、`tw.c`、`io_ring_ctx_wait_and_kill` と同じく扱います。
  - プロセス全体の終了（`exit_group`、致命的なシグナル、最後のスレッドの `exit`）で終わる
    スレッドは、Linux master の `io_uring_files_cancel` と同じく、投入した要求のうちファイル、子、
    futex を待つものと、drain で止められているものをすべて取り消します。どれもスレッドがいなくなる
    前に `ECANCELED` で完了します。タイムアウトは残り、時間が来れば切れます。
  - ひとりで終わるスレッドと、ほかのスレッドの `execve` が終わらせるスレッドは、追跡される要求
    （`REQ_F_INFLIGHT`）を含むリンクだけを取り消します。記述子で取ったリングを待つものと、
    プライベートなワードの futex の待ち（リンクのどこにあっても）です。リングの
    ポーリングは、1 回のものも multishot のものも、スレッドがいなくなる前に `ECANCELED` で
    `IORING_CQE_F_MORE` なしに完了します。ほかの要求は待ち続けます。ファイルの準備ができると、Linux の
    `io_fallback_tw` がいなくなったスレッドのタスクワークを実行するとおりに `ECANCELED` で
    失敗し、バイトはファイルに残ります。スレッドが終わるときにまだ持っているタスクワークも
    同じく実行されます。ファイルの準備ができた要求は `ECANCELED` で、リンクの次の要求は
    `EFAULT` で失敗し（`io_should_terminate_tw`）、`IORING_NOP_TW` は完了します。
    ほかのスレッドがリングを使っているあいだに、いなくなったスレッドに来たタスクワークは、その
    スレッドを待ち、ほかの呼び出しは待ちません（Linux でも `uring_lock` を待つのはワーカーだけ
    です）。先にリングが閉じると、要求が持つファイルごと捨てます。Linux は取り消しとして実行
    しますが、その違いは誰にも見えません。
  - `execve` は、古いイメージのメモリの上で、そのスレッドが投入してファイルを待っている要求を、
    ファイルの準備ができたものも、タイムアウトも含めてすべて取り消します
    （`io_uring_task_cancel`）。どれも新しいプログラムが動く前に `ECANCELED` で完了します。
  - 自分の要求にポーリングされるリングは、1 回のものも multishot のものも、最後の記述子が閉じても
    残ります。互いをポーリングする 2 つのリングも同じです。要求がリングを持っているからです。
    ポーリングを投入したスレッドが、ひとりでもプロセスごとでも終わると、上の取り消しで要求が終わり、
    リングは持っているファイルごとなくなります。
  - これらの取り消しは `io_uring_cancel_generic` と同じく繰り返します。先にそのスレッドが投入する
    `IORING_SETUP_DEFER_TASKRUN` のリングのタスクワークが実行されるので、そこでファイルの
    準備ができた要求は続きます。そのあと要求が取り消され、スレッドのタスクワークが実行され、
    取り消すものがなくなるまで続きます。そのあいだに始まったリンクの次の要求も取り消されます。
  - 最後の記述子とマッピングが閉じたリングは、待っている要求とそれが持つファイルを手放します。
    Linux master が `close` から戻る前にそうするのと同じで、そのような要求だけが読み手だった
    パイプは、それ以上書き込みを受け付けません（`EPIPE`）。リングに残ったタスクワークも
    一緒に消えます。

- `poll` と `epoll` は、Linux の `io_uring_poll` が答えるとおりにリングの記述子を見ます。
  投入キューに空きがあれば書き込み可能で、完了がキューかカーネルで待っているか、
  `IORING_SETUP_DEFER_TASKRUN` のリングにタスクワークがあれば読み出し可能です。待つものを
  起こすのは完了だけで、Linux のキー付きの起床（`pollwake`、`ep_poll_callback`、
  `aio_poll_wake`）と同じく入力を待つものだけです。そのため、出力へのエッジトリガーの関心は
  一度だけ、レベルトリガーの関心は `epoll_ctl` が加えるか変えるときだけ報告され、投入キューの
  空きだけを待つ `poll`、`select`、aio の poll は、ほかのファイルが起こすか、シグナルが
  届くか、トレーサーが割り込むか、時間が尽きるまで眠り続けます。ファイルのほかが終わらせるときは、
  `poll` と `select` は最後にもう一度見ます（`do_poll`、`do_select`）。

- `IORING_OP_NOP` は、`io_nop_prep` と `io_nop` と同じく Linux 7.0 のフラグを取ります。
  `IORING_NOP_INJECT_RESULT` は `len` を結果にして完了させます。`IORING_NOP_FILE` は
  `fd` のファイルを、`IORING_NOP_FIXED_FILE` があれば登録したものを探し、
  `IORING_NOP_FIXED_BUFFER` は登録したバッファー `buf_index` を探します。これは Linux
  master と同じで、`IOSQE_FIXED_FILE` でも登録したファイルを指します。ファイルが見つからない
  NOP は `EBADF` で、バッファーが見つからない NOP は `EFAULT` で完了します。
  `IORING_NOP_INJECT_RESULT` があっても同じで、これは master の e97ff8b62d46 の動きです。
  Linux 7.0.11 の stable リリースと、ランナーの 7.0 のカーネルにも入っています。
  `IORING_NOP_CQE32` は 32 バイトの完了を書き、残りの 16 バイトは `off` と `addr` です。
  32 バイトの完了を持たないリングでは `EINVAL` で、知らないフラグも `EINVAL` です。
  `IORING_OP_NOP128` は、128 バイトのエントリーに入れた同じ NOP です。

- 大きなエントリーは Linux master のもの（`io_uring_sanitise_params`、`rings_size`、
  `io_init_req`、`io_get_cqe_overflow`、`io_cqe_cache_refill`）と同じです。
  - `IORING_SETUP_SQE128` は送信キューのエントリーをすべて 128 バイトにし、
    `IORING_SETUP_CQE32` は完了をすべて 32 バイトにします。`IORING_SETUP_SQE_MIXED` と
    `_CQE_MIXED` は大きさを混ぜます。大きなエントリーのキューは大きさを混ぜられず（`EINVAL`）、
    エントリーが一つの混在キューは `EOVERFLOW` です。
  - `_CQE32` では、Linux は `struct io_rings` 全体を、先頭も含めて 2 倍の大きさにするので、
    送信キューの配列はその後ろに移ります。
  - 64 バイトのエントリーのキューでは、128 バイトの操作（`IORING_OP_NOP128`、
    `_URING_CMD128`）は `EINVAL` です。ただしキューに `_SQE_MIXED` があれば、自分のエントリーと
    次のエントリーを使います。そのため送信にその二つが残っていて、最初のものが最後のエントリーで
    あってはいけません。送信は二つと数えます。
  - `_CQE32` のキューでは、要求の完了は 32 バイトすべてを書き、自分のもののあとは 0 です。
    要求のものでない完了（`io_post_aux_cqe`、`io_req_post_cqe`）は残りの 16 バイトを 0 にします。
  - 混在キューでは、32 バイトの完了には `IORING_CQE_F_32` が付き、折り返さない二つのエントリーを
    使います。最後のエントリーしか残っていないときは、三つとも入る空きがあれば、まず
    `IORING_CQE_F_SKIP` の付いた空のエントリーがそこを埋めます。入らないものは、ほかの完了と同じく、まるごとカーネルで待ちます。
  - `IORING_OP_MSG_RING` が `IORING_CQE_F_32` を渡した完了も二つのエントリーを使い、二つ目は 0 です。
    32 バイトの完了を持たないリングでは `EINVAL` です。

- `IORING_SETUP_SQ_REWIND` のリングでは、`io_uring_enter` は毎回、送信キューの最初のエントリーから、
  求められた数だけ（キューの大きさまで）取り出します。末尾は見ず、先頭も動かしません
  （`io_submit_sqes`、`io_commit_sqring`）。`poll` は空きを調べるのに、これまでどおり二つを
  比べます。このフラグには `IORING_SETUP_NO_SQARRAY` が要ります（`EINVAL`）。

- 転送は Linux の `io_prep_rw` と `io_read` または `io_write` と同じ順に調べ、同じところで
  失敗します。準備では優先度、属性、バッファーかベクターを調べ、そこでのエラーは投入を
  終わらせます。実行で調べるものは、エラーで完了します。ファイル（記述子がなければ `EBADF`。
  `IOSQE_FIXED_FILE` では、登録したファイルのスロットが空なら `EBADF`）、バッファーを選ぶ
  読み出しのバッファー（`ENOBUFS`。ユーザー空間を越えるリングのものも同じ）、アクセスモード、`RWF_*`
  フラグ（`RWF_HIPRI` は `EINVAL`）、範囲、読み出しの `FAN_ACCESS_PERM`、読み書きできない
  ファイル（`EINVAL`。ディレクトリーは `EISDIR`）の順です。オフセット -1 はファイルの位置で、
  位置は動かした分だけ進みます。パイプのようなストリームは、どのオフセットでも受け付けます。
  失敗しなかった読み出しは `IN_ACCESS` を、ファイルまで届いた書き込みは `IN_MODIFY` を、
  `io_req_io_end` と同じく 0 バイトでも起こします。ファイルシステムが待たずにできない
  `RWF_NOWAIT` のバッファー付き書き込みは `EAGAIN` です（AIO では `EOPNOTSUPP`）。属性は、
  差分テストのカーネルにある Linux 6.14 のもので、保護情報だけです。保護情報を受け付ける
  ファイルはないので `EINVAL` になります。`IORING_OP_FSYNC` が受け付けるフラグは
  `IORING_FSYNC_DATASYNC` だけです。

- タイムアウトは Linux master のもの（`io_uring/timeout.c`）です。`IORING_OP_TIMEOUT` は
  モノトニック、ブート時間、実時間のいずれかの時計で、相対か `IORING_TIMEOUT_ABS` の時刻を待ち、
  `ETIME` で完了します。`IORING_TIMEOUT_ETIME_SUCCESS` がなければ、そのリンクは失敗します。
  `off` に数があれば、ほかの完了がその数だけ投稿されたときに 0 で完了します。期限が来たタイム
  アウトや取り除いたタイムアウトの完了は数えません。`IORING_TIMEOUT_MULTISHOT` では、期限が
  来るたびに `IORING_CQE_F_MORE` 付きの完了を、合わせて `off` 回まで投稿します。
  `IORING_OP_TIMEOUT_REMOVE` は `user_data` のタイムアウトを取り消すか（`ECANCELED`、なければ
  `ENOENT`）、`IORING_TIMEOUT_UPDATE` ではそれに、`IORING_LINK_TIMEOUT_UPDATE` も付けばリンクした
  ものに、新しい時刻を与えます。`IORING_OP_LINK_TIMEOUT` はリンクの中で要求のあとに置きます。
  その要求を実行するときに始まり、期限が来ると要求を `user_data` で取り消して `ETIME` で完了し、
  要求が先に終われば `ECANCELED` で完了して、リンクの残りはそれ抜きで続きます。エントリーは Linux と
  同じく調べ（`EINVAL`）、時刻はエントリーを取るときに読むか（`EFAULT`、負なら `EINVAL`）、
  `IORING_TIMEOUT_IMMEDIATE_ARG` ではエントリーの中にあります。取り消しは、ファイルを待つ要求の
  あとにタイムアウトを探しますが、ファイルでは見つけず、リンクしたものも見つけません。`execve` は
  そのスレッドのものを取り消します。スレッドの終了は、ひとりでもプロセス全体でも、Linux 7.0 と
  同じく期限が来るまで残します。

- ファイルの要求は、Linux と同じく、それぞれが表す呼び出しとして実行します。エントリーは Linux と
  同じく調べ（`EINVAL`。パスを使うものの `IOSQE_FIXED_FILE` は `EBADF`）、名前（xattr の要求の名前は
  パスより先に。`ERANGE`。set の値はその後に。`E2BIG`）と `struct open_how` はエントリーを取るときに読むので（`EFAULT`、`ENAMETOOLONG`、空なら `ENOENT`）、同じリンクの前の
  要求がそこに書いても変わりません。ファイルを作ったり切り詰めたりしない open は、Linux の最初の
  試み（`O_NONBLOCK`）と同じく待たないので、FIFO は読み取り用ならすぐに開きます。open は登録した
  スロットに入れることもでき（`file_index`、`IORING_FILE_INDEX_ALLOC`）、close はそれを空にします。
  リングは close できません（`EBADF`）。Linux master の `io_issue_sqe` でエラーになったどの要求とも
  同じく、失敗した呼び出しはリンクを失敗させます。

- `IORING_OP_SPLICE` と `_TEE` は `splice` と `tee` と同じくバイトを移すか写します。オフセットは
  エントリーにあり（-1 ならファイルの位置）、`SPLICE_F_FD_IN_FIXED` では入力が登録したファイルです。
  待つはずの要求はファイルを待ちます。ただし `SPLICE_F_NONBLOCK` やパイプの `O_NONBLOCK` では
  `EAGAIN` です。頼んだより少ないバイトを移した要求は、リンクを失敗させます。

- `IORING_OP_COPY_FILE_RANGE`（7.4 より後の master、00ec376dcd65）は `copy_file_range` と同じく
  コピーします。オフセットはいつもエントリー（配置は `IORING_OP_SPLICE` と同じ）にあるので、
  ファイルの位置は動きません。負のオフセット、`SPLICE_F_FD_IN_FIXED` 以外のフラグ、使わない
  フィールドの値は、ファイルを探す前に `EINVAL` です。頼んだより少ないバイトをコピーした要求は、
  リンクを失敗させます。

- ポーリングは Linux master のもの（`io_uring/poll.c`）です。`IORING_OP_POLL_ADD` は、求めた
  イベントと、どのポーリングも終わらせるイベント（`POLLERR`、`POLLHUP`、`POLLNVAL`、読み手には
  `POLLRDHUP`）のうちファイルにあるもので完了し、なければファイルを持ったまま待ちます。起こされて
  報告するイベントは、その起床のキーのものです。たとえば両方向を求めたソケットにバイトが届くと
  `POLLIN` だけを報告します。端末がほかのイベントのために起こしたときは、`poll` と同じく、
  one-shot でも multishot でもポーリングは待ち続けます。`POLLIN` なしで `POLLPRI` や `POLLRDNORM` を求めたものは、パケット
  モードのマスターで出力が止まったり再開したりしても待ち続け、`POLLOUT` なしで `POLLWRNORM` を
  求めたものは、書ける空きができても待ち続けます。見ればそのイベントがあるときでも同じです。端末のポーリングは、その起床のイベントのうち
  端末がまだ示しているもので完了します。イベントを告げない起床（フラッシュ、新しい `termios`、
  クローズ、ハングアップ）のあとと、入力と出力の両方の起床のあとは、求めたイベントのうち端末が
  示しているものすべてで完了します。出力の停止や再開の起床が 2 つ重なったあとと、その起床と
  バイトの起床が重なったあとは、求めた入力のイベントのうち端末が示しているものすべてで完了します。
  `IORING_POLL_ADD_MULTI` では、すでにあるイベントと、そのあとの通り過ぎない起床
  ごとに、`IORING_CQE_F_MORE` 付きの完了を、キューに空きがなくなるまで投稿します。タスクワークが
  走る前の起床は 1 つにまとめ、そのときファイルが見せている、求めたイベントのすべてを報告します。`poll` のないファイルではすぐに完了します（求めたイベントが
  なければ `EINVAL`）。`IORING_OP_POLL_REMOVE` は、ある `user_data` の最後のポーリングを
  `ECANCELED` で終わらせるか（なければ `ENOENT`、タスクワークを待つものは `EALREADY`）、新しい
  イベント（`IORING_POLL_UPDATE_EVENTS`）や `user_data`（`IORING_POLL_UPDATE_USER_DATA`）を与えて
  もう一度ポーリングさせます。

- ソケットの要求は Linux 7.0 のもの（`io_uring/net.c`）で、`IORING_OP_SHUTDOWN`、
  `_SOCKET`、`_BIND`、`_LISTEN`、`_ACCEPT`、`_CONNECT`、`_SEND`、`_RECV`、`_SENDMSG`、`_RECVMSG`、
  `_SEND_ZC`、`_SENDMSG_ZC` です。
  bind はアドレス（長さは `addr2`）を準備のときに読みます。bind と listen は、ソケットでない
  ファイルには `ENOTSOCK` を返し、そのあとは `bind` と `listen` が返すものを返します。最後の 2 つは
  `msghdr` とその iovec を準備のときに読むので（`io_msg_copy_hdr`。`EFAULT`、`EINVAL`、
  `EMSGSIZE`）、待つ要求にはもう要りません。`MSG_WAITALL` の受信は、メッセージや補助データが
  切り詰められるとリンクを失敗させます。`IORING_ACCEPT_MULTISHOT` と `IORING_RECV_MULTISHOT` では、
  accept と受信が、接続ごと、または埋めたバッファーごとに `IORING_CQE_F_MORE` 付きの
  完了を投稿して次を待ちます。エラー、終わり、`IORING_OP_RECV` の上限（`optlen`。`IORING_OP_RECVMSG` に渡せば
  `EINVAL`）、バッファー切れ（`ENOBUFS`）、
  キューの空き切れで終わります。ソケットにまだあるとき（`IORING_CQE_F_SOCK_NONEMPTY`）や、
  AF_UNIX の待ち受けのように分からないときはすぐ続け、そうでなければまずソケットを待ちます。
  そのため、最後のバッファーを使った受信が `ENOBUFS` で終わるのは、次のバイトが来たときです。
  `IORING_OP_RECVMSG` のバッファーは、`io_recvmsg_multishot` と同じく、`struct io_uring_recvmsg_out`
  （名前の長さ、制御データの長さ、メッセージ全体の長さ、フラグ）、`msghdr` が名前と制御データに
  与える場所、バイトの順に並びます。バイトのほかが入らないバッファーは `EFAULT` で失敗し、`msghdr`
  には書きません。結果は使ったバッファーのバイト数で、ストリームの終わりはバイトのない最後の完了を
  投稿します。
  どれも Linux と同じく準備し、
  エントリーを調べ（`EINVAL`）、次に接続や送信のアドレスを読み（`move_addr_to_kernel`。128 バイトを
  超えれば `EINVAL`、読めなければ `EFAULT`）、バッファーがユーザー空間にあるかを調べます
  （`EFAULT`）。実行は Linux がその場で実行するのと同じく待たずに行います。待つはずの要求
  （`EAGAIN`、または進行中の接続）は、見つけたファイルを持ったままソケットを待ち、ソケットの
  準備ができるともう一度実行します。ただし待たないように頼んだもの（`MSG_DONTWAIT`、
  `IORING_ACCEPT_DONTWAIT`）は `EAGAIN` で完了します。`IORING_RECVSEND_POLL_FIRST` と
  `IORING_ACCEPT_POLL_FIRST` は先に待ちます。送信は `MSG_NOSIGNAL` を加えます。
  `IORING_SEND_VECTORIZED` では、アドレスにある iovec を長さの数だけ送り、iovec は準備のときに
  読みます（`io_net_import_vec`）。`IOSQE_BUFFER_SELECT` では、最初に実行するときに選んだバッファーから送り、
  待つあいだも持ち続けます（`io_buffers_select`）。見つからないグループは `ENOENT`、残りのないグループは
  `ENOBUFS`、ユーザー空間の外にあるリングのバッファーは `EFAULT` です。バッファーは Linux master と同じく
  長さに切り詰め、リングのエントリーはそのままにします。完了は、読み込みと同じく
  最初のバッファーを示し、失敗した完了も同じです。`IORING_RECVSEND_BUNDLE` の送信はあるものを
  すべて送り（`MSG_WAITALL`）、バッファーを選ぶものは長さに要るだけのリングのバッファーを、最大 256 個
  取ります。切り詰めることになるバッファーは、リングが `IOU_PBUF_RING_INC` でなければ次に残し、
  最後のバッファーを取るとグループは空になります。何か送ったバンドルは `IORING_CQE_F_MORE` 付きで投稿して、長さなしの新しいバッファーで
  すぐにまた送り、何も送らなくなるか、グループの最後のバッファーを取るか、待ったところで終わります
  （`io_send_finish`）。バッファーを選ばないものは、2 度目には何も送りません。バッファーを選ぶ
  `IORING_RECVSEND_BUNDLE` の `IORING_OP_RECV` は、長さに要るだけのリングのバッファーに受信します。
  長さを頼まなければ、ソケットが最後に告げた量に要るだけで（最初は 1 個）、最大 256 個、マルチショットの
  受信なら残りの量までです（`io_recv_buf_select`）。見つからないグループは `ENOENT` で、提供された
  バッファーのグループは 1 個を返します。1 バイトでも埋めたバッファーを使い、完了は最初のものを示します。
  すべて埋めて、ソケットにまだあり、長さのために切り詰めたり残したりしたバッファーがなく、マルチショットなら
  長さにも上限にもまだ達していなければ、一度だけその量をもう一度受信して同じ完了に足します
  （`io_recv_finish`）。その `IORING_CQE_F_BUF_MORE` は、Linux master と同じく最後の受信のものです。
  グループの最後のバッファーを取ったものは、マルチショットでも `IORING_CQE_F_MORE` なしで完了します。
  ただし、`IOU_PBUF_RING_INC` のリングで最後のバッファーが残っていれば続きます。`IORING_OP_RECVMSG` はバンドルを取りません（`EINVAL`）。`MSG_WAITALL` では、
  ストリームまたは順序付きパケットのソケットの送受信は長さ全体まで続け、動かした分をすべて
  返します。途中で失敗したもの（待たないように頼んだものや、取り消されたもの）も、それまでに動かした分を
  返します（`io_sendrecv_fail`）。そうして何回かに分けて受け取る `IORING_OP_RECVMSG` は、
  Linux master と同じく、送り手のアドレスを最初の分でだけ書き、そのあとは `msg_name` と
  `msg_namelen` に触れません。待った受信は、受け取ったデータの制御メッセージをバッファーの先頭に置きます。
  受信は提供されたバッファーを選べ（`ENOBUFS`）、そのバッファーは、Linux master の
  `io_recv` が返すのと同じく、受信が待つあいだ（下のように `MSG_WAITALL` が持ち続ける場合を除きます）と、何も読まなかったときにグループへ戻ります。
  バッファーより長いデータグラムは、`MSG_TRUNC` が告げる長さにかかわらず、埋めたバイトの分だけを使います。
  `MSG_WAITALL` では、ストリームの受信がその一部を埋めると、そこでそれを使い（リングのものはヘッドを一度だけ
  動かします。`io_net_kbuf_recyle`）、残りを埋めるまで持ち続けます。1 つのバッファーのバンドルも同じです。
  完了はそのバッファーを示し、待つあいだに取り消されたものは、読んだ分とそのバッファーを返します。
  `IOU_PBUF_RING_INC` のリングのバッファーや、複数のリングのバッファーのバンドルは、8444de681a17 からの
  Linux master と同じく、待たずに短いまま終わってリンクを失敗させます（[制限](./limitations.md)）。
  バッファーより短いか切り詰めたデータグラムはリンクを失敗させます。
  受信は、TCP ソケット（または `tcp_inq_hint` と同じく相手が終えたあと）か AF_UNIX のストリームに
  バイトが残っているあいだ、受け付けは TCP の接続がまだ待っているあいだ
  `IORING_CQE_F_SOCK_NONEMPTY` を持ちます。新しいソケットや接続は、先に取る空いている最小の
  記述子（`EMFILE`）か、登録したスロット（`file_index` はスロットの番号に 1 を足したもの。
  `IORING_FILE_INDEX_ALLOC` なら空いているスロットで、なければ `ENFILE`。登録したファイルがなければ
  `ENXIO`、その範囲を越えれば `EINVAL`）に入り、スロットは `SOCK_CLOEXEC` と組み合わせられません。
  進行中の接続は、ソケットにエラーがあればそのエラーで、接続できれば 0 で完了します。Linux master と
  同じく、受信は `IORING_RECVSEND_POLL_FIRST` で待つ前にソケットかどうかを調べ（`ENOTSOCK`）、
  非ブロッキングのソケットの接続が `EAGAIN`（AF_UNIX のリスナーのバックログがいっぱい）なら、
  それで完了します。Linux 7.0 はソケットを待ってからやり直します。これも Linux master と同じく、
  `IORING_RECVSEND_FIXED_BUF` を付けた `IORING_OP_SEND` と `IORING_OP_RECV` は、`buf_index` が指す
  登録したバッファーのバイトを動かします。バッファーは実行するときに、ソケットを調べて
  `IORING_RECVSEND_POLL_FIRST` で待ったあとに探し、そこにないか、範囲がはみ出せば `EFAULT` です。
  メッセージ、選んだバッファー、バンドル、ベクターの送信、マルチショットの受信とは組み合わせられません
  （`EINVAL`）。

- `IORING_OP_SEND_ZC` と `_SENDMSG_ZC` は、`IORING_OP_SEND` と `_SENDMSG` と同じく送り、
  それぞれのチェックを加えます（`io_send_zc_prep`、`io_send_zc`、`io_sendmsg_zc`）。
  - まず、`__pad2`、`IOSQE_CQE_SKIP_SUCCESS` は `EINVAL`、`IOSQE_BUFFER_SELECT` は
    `EOPNOTSUPP` です。
  - それを越えると、準備で通知を作り、そのあとのどの失敗でも通知を入れます。
    `IORING_RECVSEND_POLL_FIRST`、`_FIXED_BUF`、`IORING_SEND_ZC_REPORT_USAGE`、
    `IORING_SEND_VECTORIZED` 以外のフラグは `EINVAL` で、送信の `__pad3` やメッセージの `addr2`、
    `file_index` も同じです。長さは調べません。
  - 動くのは TCP と UDP のソケットだけです（`SOCK_SUPPORT_ZC`）。ほかのソケットは、ソケットでない
    ファイルの `ENOTSOCK` を調べたあとで `EOPNOTSUPP` です。
  - `IORING_RECVSEND_FIXED_BUF` があれば、`buf_index` の登録したバッファーから送ります。送るのは固定した
    ページで、そのときそこに何がマップされていても変わりません。送信はその中の一つの範囲を、メッセージと
    `IORING_SEND_VECTORIZED` の送信は iovec ごとに一つの範囲を指します。スロットにバッファーがない、範囲がバッファーを出る、
    `MAX_RW_COUNT` を超える、iovec の長さが 0 なら `EFAULT` です。
    Linux master と同じく、ソケットを調べ、`IORING_RECVSEND_POLL_FIRST` で待ったあとにバッファーを
    探します。見つけたバッファーは通知が持つので、待っている要求は、
    スロットが差し替えられても登録が外されてもそこから送り、バッファーのタグは通知のあとに入ります。
  - ページの断片が 17 個（`MAX_SKB_FRAGS`）を超える UDP のデータグラムは `EMSGSIZE` で、その通知は
    コピーを報告しません。断片の数は、バッファーごとに、それがかかるページの数です。登録していない
    メモリーでは、前のバッファーが終わったページでそのまま続くものは、同じ断片に入ります。読めないデータ（`EFAULT`）の
    通知もコピーを報告しません。TCP でも、何も送っていなければ同じです。フラグメントに
    分かれるデータグラムや `MSG_MORE` の付いたものはコピーするので、この上限はありません。TCP にも
    ありません。
  - 完了は結果にかかわらず `IORING_CQE_F_MORE` を持ちます。ただし、失敗したリンクの残りにあるものは、
    それなしで取り消されます。
  - そのあと通知が、`IORING_CQE_F_NOTIF`、結果 0 で入ります。`user_data` は、Linux master と同じく
    エントリーの `addr3` で、それが 0 なら送信と同じです。
    `IORING_SEND_ZC_REPORT_USAGE` があれば結果は `IORING_NOTIF_USAGE_ZC_COPIED` です。ここでは
    どの送信もバイトをコピーし、Linux も loopback と veth ではそうするからです。
  - 通知はタスクワークとして入ります。送信が終わっていれば、リンクの残りが続く前に入り、送る前に
    失敗したものでは、そのあとに入ります（`io_send_zc_cleanup`）。

- futex の要求は Linux master のもの（`io_uring/futex.c`）です。
  - `IORING_OP_FUTEX_WAIT` と `_FUTEX_WAKE` は、ワードを `addr`、値（起こすものでは数）を
    `addr2`、マスクを `addr3`、futex2 のフラグを `fd` で受け取ります。`len`、`futex_flags`、
    `buf_index`、`file_index` は 0 で、フラグ、値、マスクは futex2 の呼び出しが受け取るものです
    （`EINVAL`）。
  - `_FUTEX_WAITV` は、`struct futex_waitv` のリストを `addr`、その長さ（1 から 128）を `len` で
    受け取り、フラグ、`addr2`、`addr3` は取りません（`EINVAL`）。リストは準備のときに、
    `futex_waitv` と同じく読みます。
  - ビットのない待ちは `EINVAL` です。そのあと待ちは futex2 の `futex_wait` や `futex_waitv` と
    同じくキューに入り、それらが失敗するもの（値が違えば `EAGAIN`）でリンクごと失敗します。
    そうでなければ、リングかどの呼び出しかの起床がそれを取るまで待ちます。そのあと、送った
    スレッドのタスクワークとして、0 で完了します。ベクタは最後に起床が取ったワードの番号で完了し、
    ほかのワードはそのときキューを離れます。すでに起こされたベクタのほかのワードを見つけた起床は、
    そのワードを数え、キューから取ります。
  - 起床は futex2 の `futex_wake` と同じく起こし、数が 0 なら何も起こしません。
  - `IORING_OP_ASYNC_CANCEL` は、ファイルを待つ要求のあと、タイムアウトの前に待ちを探します。
    起床がすでに取ったものは探しません。取り消した待ちは `ECANCELED` で完了し、リンクを
    失敗させます。スレッドの `execve` とプロセス全体の終了も、その待ちを同じく取り消します。
    スレッドだけの終了が取り消すのは、プライベートなワードの待ちと、それを含むベクタだけです。

- `IORING_OP_WAITID` は Linux master のもの（`io_uring/waitid.c`）です。
  - `waitid` の `idtype` を `len`、ID を `fd`、オプションを `file_index`、siginfo を `addr2` で
    受け取り、rusage は取りません。`addr`、`buf_index`、`addr3`、`waitid_flags` は 0 です
    （`EINVAL`）。
  - 実行するとき、オプション、ID の種類、ID、pidfd を `waitid` と同じく調べ、だめなら siginfo を
    書かずに失敗します。そのあと呼び出しと同じく一度見ます。イベントがあれば、子の PID ではなく 0 で
    完了します。`ECHILD` なら、リンクごと失敗します。イベントがなければ、`WNOHANG` では 0 で
    完了し、非ブロッキングの pidfd では `EAGAIN` で失敗します。
  - どの場合も、呼び出しと同じく siginfo を書きます。`SIGCHLD` と子のイベントか、なければ 0 です。
    siginfo がフォールトすれば `EFAULT` で、子は回収されたままです。
  - そうでなければ待ちます。プロセスの子が変わると、送ったスレッドのタスクワークとしてもう一度
    見ます。それで完了するか、また待ちます。
  - `IORING_OP_ASYNC_CANCEL` は、ファイルを待つ要求のあと、futex の待ちの前にこれを探します。
    もう一度見るタスクワークがすでにあるものは取り消しません。そのタスクワークは、また待つかわりに
    これを失敗させます。取り消した要求は子のない siginfo を書き、`ECANCELED` で完了して
    リンクを失敗させます。
  - スレッドの `execve` とプロセス全体の終了も、その要求を同じく取り消します。スレッドだけの終了は
    待たせたままにします。

- `IORING_OP_URING_CMD` と `_URING_CMD128` は、Linux 7.0 の `io_uring_cmd` と
  `io_uring_cmd_sock` と同じく、ソケットのコマンドを実行します（[制限](./limitations)を
  見てください）。
  - 準備するとき、`__pad1` があるもの、`IORING_URING_CMD_FIXED` と `_MULTISHOT` のほかの
    フラグ、その両方、選んだバッファー（`IOSQE_BUFFER_SELECT`）のない `_MULTISHOT`、
    `_MULTISHOT` のない選んだバッファーは `EINVAL` です。`ioprio` も、使わない操作はどれも
    取らないので `EINVAL` です（`io_init_req`）。
  - ソケットでないファイルにはコマンドがありません（`EOPNOTSUPP`）。7.0 の知らないコマンドも
    同じです。
  - `SOCKET_URING_OP_SIOCINQ` と `_SIOCOUTQ` は、TCP と UDP のソケットで `ioctl` の
    `SIOCINQ` と `SIOCOUTQ` が返すものを返します。`AF_UNIX`、netlink、MCTP のソケットの
    プロトコルはどちらにも答えません（`EOPNOTSUPP`）。
  - `_GETSOCKOPT` はソケットのレベルだけを取ります（`EOPNOTSUPP`）。`optlen` は値の場所の
    大きさで、長さのある場所ではありません。オプションが残した長さが結果です。
  - `_SETSOCKOPT` は、`setsockopt` と同じく、どのレベルのオプションも設定します。
  - `_GETSOCKNAME` は、`getsockname` と `getpeername` と同じく、ソケットの名前を、`optlen`
    が 1 なら相手の名前を、`addr` に、長さを `addr3` に書きます。それより大きい `optlen`、
    `len`、フラグは `EINVAL` です。
  - `_TX_TIMESTAMP` には 32 バイトの完了が要ります（`EINVAL`）。`io_uring_cmd_timestamp`
    と同じく、取り消されるまで続きます。ソケットのエラーを待ち、すでにあればすぐに動きます
    （`io_cmd_poll_multishot`）。そのあとエラーが報告されるたびに（`sk_error_report`。待ち方は
    エッジトリガーです）、エラーキューにある送信のタイムスタンプのうち、バイトを持たず、
    ソケットのフラグが報告するソフトウェアの時刻を持つものを取り出します
    （`skb_has_tx_timestamp`）。それぞれ `IORING_CQE_F_MORE` の付いた 32 バイトの完了を書きます。
    結果はキー、フラグの `IORING_TIMESTAMP_TYPE_SHIFT` の位置に種類（混在のキューでは
    `IORING_CQE_F_32` も）、残りの 16 バイトに `struct io_timespec` の時刻です。取り出さない
    タイムスタンプはキューの元の場所に残ります。キューがいっぱいで書けなかったものは、それより
    あとのものと一緒にキューの先頭に戻ります（[制限](./limitations)を見てください）。

- `IORING_REGISTER_BUFFERS` は、Linux の `io_sqe_buffers_register` と同じくリングの
  バッファーを登録します。調べる順は次のとおりです。
  - まだ登録していないこと（`EBUSY`）と、1 から 16384 個であること（`EINVAL`）。
  - それぞれの `iovec`（`EFAULT`。長さが負なら `EINVAL`）。長さのない null は空のスロットです。
  - 長さが 1 バイト以上（`EFAULT`）で、Linux master と同じく 1 TiB 以下であること（`EINVAL`。
    7.0 は 1 GiB まで）、終わりがアドレス空間を越えず、2²⁸ ページ未満であること（`EOVERFLOW`）。
  - ページを書き込み用に固定できること（`io_pin_pages`、`FOLL_LONGTERM`）。
    `check_vma_flags` のとおり、マップされていないか書き込めないページ、`perf` のリングか
    `memfd_secret` のファイルのページ、ディスクのファイル（ページを書き戻すもの）の共有
    マッピングのページは `EFAULT` です。共有メモリ、memfd、tmpfs は固定でき、ファイルの
    プライベートなマッピングはそのコピーを固定します。
  - RLIMIT_MEMLOCK の空き（`ENOMEM`）。ユーザーのほかのリングと `memfd_secret` のページと
    共有です。リングを作ったときに `CAP_IPC_LOCK` があれば数えません。

  失敗すると何も登録しません。固定バッファーの転送は、いまそのアドレスに何がマップされて
  いても、固定したページを動かします。`munmap` のあとは古いページを動かし、そこに新しく
  マップしたものには見えません。読み出し専用にしたページも読み出しを受けます。リングを共有
  するプロセスは登録したプロセスのページを動かします。`fork` は固定したプライベートな
  ページのコピーを子に渡すので、リングが動かすのは親がそのあと書いたものです
  （`page_needs_cow_for_dma`）。`IORING_UNREGISTER_BUFFERS` は引数を取らず（`EINVAL`）、
  登録がなければ `ENXIO` です。

  `IORING_REGISTER_BUFFERS2` は、Linux 7.0 の `io_register_rsrc` と同じく、タグを付けて
  バッファーを登録します。`struct io_uring_rsrc_register` は欠けがなく（`EINVAL`）、数があり、
  予約した欄が 0 で、フラグは `IORING_RSRC_REGISTER_SPARSE` だけでなければなりません。この
  フラグは `iovec` を取らず、すべてのスロットを空にします。スロットごとのタグは `iovec` の
  あとに読み（`EFAULT`）、空のスロットはタグを持てません（`EINVAL`）。
  `IORING_REGISTER_BUFFERS_UPDATE`（`io_register_rsrc_update`）は、続いたスロットに新しい
  バッファーか空を入れます。欠けのない `struct io_uring_rsrc_update2` に数があり、予約した
  欄が 0 で（`EINVAL`）、オフセットと数が一周せず（`EOVERFLOW`）、バッファーがあり
  （`ENXIO`）、スロットが範囲内（`EINVAL`）でなければなりません。更新したスロットの数を返し、
  1 つも更新できなければ最初のスロットの誤りを返します。ここでは、Linux master と同じく、
  タグを `iovec` より先に読みます。フラグは master の `IORING_RSRC_UPDATE_EXTENDED`
  （`IORING_FEAT_REGBUF_TYPES`）だけで、バッファーがあることを確かめたあとに調べます。この
  フラグでは、スロットごとに `iovec` の代わりに `struct io_uring_regbuf_desc` を取ります。中身は
  `iovec` と同じく調べるメモリーか空で、フラグ、予約した語、記述子は持てません（`EINVAL`）。更新か登録の解除（最後のスロットから）
  でスロットを離れたバッファーは、何も持たなくなったときに、0 でなければタグを結果 0 の完了の
  `user_data` として投稿し、RLIMIT_MEMLOCK のページを返します。固定バッファーの転送、
  `IORING_RECVSEND_FIXED_BUF` の送受信、
  `IORING_NOP_FIXED_BUFFER` の NOP は、完了を投稿するまでバッファーを持ちます。ゼロコピーの送信は、
  通知を投稿するまで持ちます。失敗した登録は
  タグを投稿しません。`IORING_OP_READ_FIXED` と `_WRITE_FIXED` は、ファイルを
  見つけたあと、`buf_index` が指すバッファーの中で転送します。そこにバッファーがないか、
  範囲がはみ出せば `EFAULT` です。`IORING_OP_READV_FIXED` と `_WRITEV_FIXED` は、エントリーを
  準備するときに `iovec` を読みます（`kmalloc` が一度に場所を作れる 4 MiB 分より多ければ `ENOMEM`、
  次に 1024 より多ければ `EINVAL`、`EFAULT`、負の長さは `EINVAL`）。ファイルと
  バッファー（`EFAULT`）のあと、それらが取りうるページの断片の場所を作ります。断片はそれぞれの
  4 KiB ページの数より 2 つ多く、`INT_MAX` を超えれば `EOVERFLOW`、`kmalloc` が一度に作れる
  場所（16 バイトの断片で 4 MiB 分）を超えれば `ENOMEM` です。そのあと、どのバッファーも登録した
  ものの中にあって 1 バイト以上なければならず（`EFAULT`）、合計は `MAX_RW_COUNT` までです
  （`EINVAL`）。バイトは `readv` と `writev` と同じく転送します。

- `IORING_OP_EPOLL_WAIT` は、`fd` が指す epoll のイベントを `len` 個まで `addr` に、
  タイムアウトなしの `epoll_wait` と同じく取ります。`off`、`rw_flags`、`buf_index`、
  `splice_fd_in` は 0 でなければならず（`EINVAL`）、次に、Linux の `ep_check_params` と同じく、
  ファイル（`EBADF`）、1 から `INT_MAX / 12` までの個数（`EINVAL`）、イベントの場所が
  ユーザー空間にあること（`EFAULT`）、epoll であること（`EINVAL`）を調べます。用意のできた
  イベントがなければ、epoll が読めるようになるまで待ってから取ります。書けない場所は、
  イベントの用意ができてから `EFAULT` です。取った個数を返します。

- `IORING_OP_PIPE` は、`pipe_flags`（`O_CLOEXEC`、`O_NONBLOCK`、`O_DIRECT`。ほかのフラグや、
  `fd`、`off`、`addr3` は `EINVAL`）で `pipe2` と同じくパイプを作り、両端の番号を `addr` に
  書きます。`file_index` がなければ、空いている最も小さい 2 つの記述子です（`EMFILE`）。
  あれば登録したスロットで、`O_CLOEXEC` は取れません（`EINVAL`）。
  `IORING_FILE_INDEX_ALLOC` は、最後に取ったところから探して空いた 2 つを取り（`ENFILE`）、
  スロットを指せばそれとその次を、それぞれ `IORING_OP_OPENAT` と同じく埋めます（`ENXIO`、
  `EINVAL`）。2 つ目のスロットが失敗するか、番号を書けなければ（`EFAULT`）、記述子を返すか
  スロットを空にします。

- `IORING_SETUP_R_DISABLED` で作ったリングは、`IORING_REGISTER_ENABLE_RINGS` で有効にするまで
  `io_uring_enter` を断ります（`EBADFD`）。`IORING_SETUP_SINGLE_ISSUER` なら、有効にした
  スレッドだけが投入できます。そのあいだに一度だけ（`EBUSY`、有効なリングは `EBADFD`）
  `IORING_REGISTER_RESTRICTIONS` で制限を付けられます。制限は Linux の
  `io_parse_restrictions` と同じく読みます。許す登録（有効になった後、ほかは `EACCES`）と、
  要求に許す操作、付けてよいフラグ、付けなければならないフラグで、合わない要求は `EACCES` で
  失敗します。1 つもない制限は何も許しません。

- タスクの制限は、Linux 7.0 の `io_register_restrictions_task` と同じく、記述子 -1 の
  `IORING_REGISTER_RESTRICTIONS` で付け、スレッドがその後に作るどのリングにも付きます。無効な
  リングも、テストを走らせるカーネルにある Linux master の 6da8f402e362 と同じく、すぐにそれに
  従います。自分の制限は取らず、許された登録だけを取る（`EACCES`）ので、有効にするには
  `IORING_REGISTER_ENABLE_RINGS` が許されていなければなりません。新しいスレッドや
  プロセスはそれを写し、exec は保ちます。すでに持つスレッドは断られ（`EPERM`）、
  `no_new_privs` か `CAP_SYS_ADMIN` が要ります（`EACCES`）。引数は 1 つで（`EINVAL`）、
  読む（`EFAULT`）`struct io_uring_task_restriction` にフラグも予約ビットもなく（`EINVAL`）、
  その後に続く制限はリングのものと同じく読みます。制限は、Linux master（4a93427e99a8）と同じく、
  スレッドがその後に記述子 -1 でする登録にも及びます。許していないものは `EACCES` で、別の制限の
  登録が `EPERM` になるのは `IORING_REGISTER_RESTRICTIONS` を許しているときだけです。記述子 -1 で、これと
  `IORING_REGISTER_BPF_FILTER`、`IORING_REGISTER_SEND_MSG_RING`、`IORING_REGISTER_QUERY` 以外の
  登録をすると `EINVAL` です。

- `IORING_REGISTER_BPF_FILTER` は、Linux 7.0 の `io_uring/bpf_filter.c` と同じく、リングに、
  記述子 -1 ならタスクに、1 つの操作の classic BPF のフィルターを付けます。その操作の要求は、
  準備ができたところで操作のフィルターを新しいものから順に動かし、1 つでも 0 を返せば `EACCES` で
  失敗します。フィルターが見るのは `struct io_uring_bpf_ctx` の 40 バイトです。要求の
  `user_data`、操作、フラグ（ドレインや操作が io-wq に渡すものには `IOSQE_ASYNC` が付きます）、
  操作自身のデータの大きさ、そしてそのデータです。`IORING_OP_SOCKET` ならドメイン、型
  （`SOCK_CLOEXEC` と `SOCK_NONBLOCK` を除いたもの）、プロトコル、`IORING_OP_CONNECT` なら行き先
  （アドレスにファミリーが入っていればファミリー、IPv4 と IPv6 では 16 バイトと 24 バイトから、
  ネットワークバイト順のポートとアドレス）、`IORING_OP_OPENAT` と `_OPENAT2` ならフラグ（`O_PATH` がなければ
  `O_LARGEFILE` 付き）、モード、resolve のフラグです。`IO_URING_BPF_FILTER_DENY_REST` は、まだ
  フィルターのない操作をすべて断り、後でその操作にフィルターが足されても断り続けます。
  `struct io_uring_bpf` は、フィルターのコマンドで、予約部分がなく、ある操作で、知られた
  フラグで、命令が 1 から 4096 個でなければなりません（`EINVAL`）。呼び出し側が渡す操作の
  データの大きさは、実際より大きくても、`IO_URING_BPF_FILTER_SZ_STRICT` で小さくても
  `EMSGSIZE` で、どちらでも実際の大きさが書き戻されます。プログラムは seccomp のフィルターと
  同じく、40 バイトに対して確かめます（`EINVAL`）。リングは、有効でも無効でも、引数を 1 つ
  取ります（`EINVAL`）。タスクには `no_new_privs` か `CAP_SYS_ADMIN`（`EACCES`）と 1 つの
  引数（`EINVAL`）が要り、そのフィルターは制限なので、その後ほかの制限を登録できません
  （`EPERM`）。スレッドがその後に作るリングと、作るスレッドやプロセスは、そのフィルターを
  持って始まり、exec は保ちます。その後どちらかが足すものは、Linux master の 50b617ba788e と
  同じく、もう一方に届きません。

- `IORING_REGISTER_PERSONALITY` はスレッドの資格情報を Landlock のドメインごと保ち、1 から
  始まる ID を返します（`xa_alloc_cyclic`）。それを指す要求（なければ `EINVAL`）は、待った後に
  続くときも含めてその資格情報で実行し（`override_creds`）、
  `IORING_UNREGISTER_PERSONALITY` の後も保ちます。

- パーソナリティのない要求は、待った後も含めて、実行するときのスレッドの資格情報で実行します。
  ただし Linux master が発行するときに io-wq のワーカーへ渡す要求（`io_queue_iowq`）は別です。
  `IOSQE_ASYNC` の要求、`IOSQE_IO_DRAIN` を持つリンクの要求、いつもワーカーへ渡す操作の要求
  （`IORING_OP_FSYNC`、`_FALLOCATE`、`_SYNC_FILE_RANGE`、`_FTRUNCATE`、`_STATX`、
  `_RENAMEAT`、`_UNLINKAT`、`_MKDIRAT`、`_SYMLINKAT`、`_LINKAT`、xattr の要求、`_MADVISE`、
  `_SPLICE`、`_TEE`、`_SHUTDOWN`、AF_UNIX のパスへの `_BIND`（Linux 7.0 にはありません）、
  `O_CREAT`・`O_TRUNC`・`O_TMPFILE` 付きの `_OPENAT` と
  `_OPENAT2`、`POSIX_FADV_NORMAL`・`_RANDOM`・`_SEQUENTIAL` 以外の助言の `_FADVISE`）です。
  その要求とリンクの残りは、そのときのスレッドの資格情報を保ち、待った後も含めて、
  パーソナリティと同じくそれで実行します（`io_prep_async_link`）。`IOSQE_IO_DRAIN` が
  要求を止めている間に発行したリンクも、発行したときの資格情報を同じく保ちます。

- `IOSQE_IO_DRAIN` は、前に発行したすべての要求が完了するまで要求を止め、後に発行した
  要求をその要求が完了するまで止めます（`io_drain_req`）。リンクの途中の要求にあると、
  リンク全体と、リンクの次の要求がドレインします。ドレインが効いている間は、発行した
  リンクをすべて順に止め、発行したスレッドのタスクワークとして続けます。先頭のリンクは
  リングのほかの要求がなくなったときに、その後のリンクは、そのリンクか前のリンクが
  ドレインしない限りすぐに続けます（`io_queue_deferred`）。マルチショットの要求は、
  続いている間ドレインを止めます。フラグのないリンクが、続けられるようになった後に
  止まっているリンクがないと分かると、ドレインは終わります。`execve` は、
  そのスレッドが最後に発行したリンクまでの止まっているリンクを `ECANCELED` で
  取り消します（`io_cancel_defer_files`）。スレッドの終了は、ひとりでもプロセス全体でも、
  Linux 7.0 と同じくそれらを止めたままにします。

- `IORING_REGISTER_RING_FDS` は、Linux の `io_ringfd_register` と同じく、呼んだスレッドの
  ためにリングの記述子を登録します。1 から 16 個の `struct io_uring_rsrc_update`（`EINVAL`）は、
  それぞれ予約した欄が 0 で（`EINVAL`）、リングの記述子（`EBADF`、`EOPNOTSUPP`）と 16 個の
  スロットの 1 つ、`-1` なら最初の空き（越えれば `EINVAL`、空きがなければ `EBUSY`）を指し、
  そのスロットを書き戻します。登録した数を返します。`IORING_ENTER_REGISTERED_RING` の
  `io_uring_enter` と `IORING_REGISTER_USE_REGISTERED_RING` の `io_uring_register` は、
  そのあとスロットでリングを指します。空のスロットは `EBADF`、表を越えるスロットと、io_uring の
  文脈がないスレッドからのものは `EINVAL` です。スレッドは、リングを作るか、投入するか、記述子を
  登録すると文脈を持ちます。新しいスレッドと fork した子は持ちません。
  `IORING_UNREGISTER_RING_FDS` はスロットを空にし（予約した欄、データ、表を越えるスロットは
  `EINVAL`）、`execve` とスレッドの終わりはすべてを空にし（`io_uring_unreg_ringfd`）、
  文脈もなくします。

- スレッドの io_uring の文脈には、Linux 7.0 の `io_init_wq_offload` と同じく io-wq が付き、
  プログラムが読めるところを保ちます。上限は、束縛されたワーカーが最初のリングの投入エントリー数
  （CPU 1 つあたり 4 のほうが少なければそれ）、束縛されないワーカーが `RLIMIT_NPROC` から始まり、
  スレッドのどのリングも同じものを使います。`IORING_REGISTER_IOWQ_MAX_WORKERS` は 2 つの上限を
  取り（ほかの数は `EINVAL`、`EFAULT`）、どちらも `INT_MAX` 以下です（`EINVAL`）。0 でない
  ものはリングとスレッドの上限になり（`RLIMIT_NPROC` まで）、スレッドの前の上限を書き戻します
  （`EFAULT` でも上限は変わります）。io-wq のないスレッドは 0 を書きます。そのあと、リングを
  使ったスレッドはどれもリングの上限を取り、あとで使うスレッドも io-wq を持つときに取ります。
  `IORING_REGISTER_IOWQ_AFF` は CPU マスクを、立ち上げられるすべての CPU のマスクの大きさまで
  読み（ないときは `EINVAL`、`EFAULT`）、使う io-wq のワーカーが動かないので保ちません。
  `IORING_UNREGISTER_IOWQ_AFF` はそれを戻します（引数があれば `EINVAL`）。
  io-wq のないスレッドでは、どちらも `EINVAL` です。`IORING_REGISTER_CLOCK` は、リングの待ちに
  `CLOCK_MONOTONIC` か `CLOCK_BOOTTIME` を取り、相対の時刻も `IORING_ENTER_ABS_TIMER` の時刻も
  その時計のものになります。そのため、`CLOCK_BOOTTIME` の待ちは、ホストの休止で終わりを過ぎると
  ホストが再開したときに終わります（ほかの時計、予約した欄、引数の数は `EINVAL`、`EFAULT`）。Linux master も、どれも 7.0 と同じです。

- リングのキューとその大きさは Linux 7.0 のもの（`io_prepare_config`）で、
  `IORING_REGISTER_RESIZE_RINGS` と `IORING_REGISTER_CLONE_BUFFERS` もそうです。
  - リングのリングと投入キューのエントリーのページは、テストのランナーのカーネルと Linux master
    （b59cabf9b4ac）と同じく、RLIMIT_MEMLOCK を負担させません。Linux 7.0.14 は負担させていました。
  - `IORING_SETUP_NO_MMAP` では、それらはプログラムのメモリーで、引数の `cq_off` と `sq_off` の
    `user_addr` にあります（`io_create_region`）。どちらのアドレスも要り（`EFAULT`）、ページの先頭で
    （`EINVAL`）、キューは 2⁶⁴ より下に収まり（`EOVERFLOW`）、ページは書けなければいけません
    （`EFAULT`）。こうして失敗したセットアップはそこに何も書きません。成功したときに 0 にするのは
    `struct io_rings` だけです。あとでそこに何を mapping しても、unmap しても、リングは元のページを
    使い続けます。記述子の `mmap` はどちらのキューも見せません（`EINVAL`）。
  - `IORING_SETUP_REGISTERED_FD_ONLY` には `_NO_MMAP` が要ります（`EINVAL`）。セットアップは記述子を
    作らず、スレッドの登録したリングの最初の空きスロットにリングを入れ、そのスロットを返します
    （空きがなければ `EBUSY`）。
  - `IORING_REGISTER_RESIZE_RINGS` は `struct io_uring_params` を 1 つ取り（`EINVAL`）、
    `IORING_SETUP_DEFER_TASKRUN` のリングだけが使えます（`EINVAL`）。引数は全部読み（`EFAULT`）、
    フラグは `IORING_SETUP_CQSIZE` と `_CLAMP` だけです（`EINVAL`）。そこにリングの
    `_NO_SQARRAY`、`_SQE128`、`_CQE32`、`_NO_MMAP`、`_SQE_MIXED`、`_CQE_MIXED` が加わり、大きさは
    セットアップと同じく調べます。引数は、セットアップと同じくフラグも含めて書き戻します
    （`EFAULT`）。`_NO_MMAP` のリングは、引数の `user_addr` のメモリーに移り、それもセットアップと
    同じく調べます。
  - そのあと、リングのメモリーから読んだ先頭と末尾と、そのあいだのエントリーが移ります。
    各エントリーは、その番号が新しいキューで取る場所に入ります。収まらなければ（`EOVERFLOW`）、
    リングは今のキューのままです。どのエントリーが移るかは古い投入キューの配列が決め、新しい配列は
    移った場所を指します。キューの終わりを越える番号は、越えたままです。混在キューの大きな
    エントリーの二つの半分は離れず、折り返すなら収まりません（`EOVERFLOW`）。捨てた数とあふれた数、両方のフラグの語も移り、
    `IORING_SQ_TASKRUN` と `_NEED_WAKEUP` が立ちます。前に作った mapping は古いページのままで、
    それはもう変わりません。そのあとの記述子の `mmap` は新しいページを見せます。
  - `IORING_REGISTER_CLONE_BUFFERS` は `struct io_uring_clone_buffers` を 1 つ取り（`EINVAL`、
    `EFAULT`）、フラグは `IORING_REGISTER_SRC_REGISTERED` と `_DST_REPLACE` だけで、詰め物は 0
    です（`EINVAL`）。`_DST_REPLACE` がなければ、リングにバッファーがあってはいけません
    （`EBUSY`）。元のリングは `io_uring_register` と同じく、記述子か登録した番号で探します。
    元のリングに投入者が 1 人だけと決まっていれば、それは呼んだスレッドです（`EEXIST`）。
    2 つのリングは同じユーザーに負担させるか、どちらも負担させず、同じアドレス空間から作られて
    いなければいけません（`EINVAL`）。オフセットには数が要り（`EINVAL`）、元にバッファーが要り
    （`ENXIO`）、範囲はその中にあって（`EINVAL`、末尾を越えれば `EOVERFLOW`）、
    `IORING_MAX_REG_BUFFERS` 個の場所の中で終わります（一周すれば `EOVERFLOW`、ほかは `EINVAL`）。
  - そのあと、リングの表は `dst_off` から元のバッファーを持ちます。どれもタグのない新しい場所で、
    もう一度負担させることはしません。範囲の前とあとのリングのバッファーは残り、表の末尾と
    範囲のあいだの場所は空になります。`_DST_REPLACE` では、範囲が置き換えたバッファーが最後の
    ものから順になくなり、そのタグを書きます。

- `IORING_REGISTER_MEM_REGION` は、Linux 7.0 の `io_register_mem_region` と同じく、リングに
  1 つだけのメモリーの領域を与えます。待つときは、その引数をそこから取れます
  （`IORING_ENTER_EXT_ARG_REG`）。
  - `struct io_uring_mem_region_reg` を 1 つ取り（`EINVAL`）、リングにまだ領域がないときだけ使えます
    （`EBUSY`）。それと、それが指す `struct io_uring_region_desc` を全部読みます（`EFAULT`）。
    予約した語は 0 で、フラグは `IORING_MEM_REGION_REG_WAIT_ARG` と
    `IORING_MEM_REGION_TYPE_USER` だけです（`EINVAL`）。待つための領域には、まだ無効なリング
    （`IORING_SETUP_R_DISABLED`）が要ります（`EINVAL`）。プログラムのメモリーにはアドレスが要り、
    アドレスはそれだけが持ちます（`EFAULT`）。大きさは 0 でなく、オフセットと ID はなく
    （`EINVAL`）、`INT_MAX` ページ以下で（`E2BIG`）、大きさとアドレスはページ単位で
    （`EINVAL`）、2⁶⁴ までに終わります（`EOVERFLOW`）。
  - そのページは、Linux 7.0 と master と同じく、リングを作ったものに `CAP_IPC_LOCK` がなければ
    RLIMIT_MEMLOCK を負担させ（`ENOMEM`）、リングがなくなると返します。プログラムのページは
    書くために固定します（`EFAULT`）。そうでなければカーネルのページは新しく 0 で、記述は
    `IORING_MAP_OFF_PARAM_REGION` をそのオフセットとして書き戻します（`EFAULT` なら領域を
    捨てます）。記述子で mapping できるのはカーネルのページだけで、全部を入れなければならず
    （`EFAULT`）、プログラムのページは `EINVAL` です。2²⁸ ページからは、カーネルのページは
    `ENOMEM`、プログラムのページは `EOVERFLOW` です。
  - カーネルのページは、1024 ページまでなら 2 の累乗のページをまとめて割り当てます。Linux master
    （f12f0234cc14）と同じく、領域より後ろのページも、上限に収まれば RLIMIT_MEMLOCK を負担させます。
    7.0 は領域のページだけです。
  - `IORING_ENTER_EXT_ARG | _EXT_ARG_REG` で待つときは、その領域の中の
    `struct io_uring_reg_wait` のオフセットを取ります。大きさはそれと同じで（`EINVAL`）、
    オフセットは 8 の倍数で、待つための領域の中です（`EFAULT`）。フラグは `IORING_REG_WAIT_TS`
    だけです（`EINVAL`）。タイムアウト、`min_wait_usec`、シグナルマスクは
    `struct io_uring_getevents_arg` のものと同じく働き、待ち始めるときに領域から読みます。
    領域の最後にある struct は、Linux 7.0 と master と同じく、オフセット 0 から読みます
    （その `array_index_nospec` は、領域の大きさから struct の大きさを引いた値より小さい
    オフセットだけを通します）。プログラムのページは、あとでそのアドレスに何を mapping しても
    領域のものです。

- `IORING_REGISTER_QUERY` は、リングがあってもなくても（記述子 -1）、Linux master の `io_query`
  と同じく、master が知っているものを答えます。
  - 数は取らず（`EINVAL`）、`struct io_uring_query_hdr` の連鎖を取ります。ヘッダーを 1 つずつ
    読み（`EFAULT`）、その `next_entry` が指す次のヘッダーへ進み、それが 0 になると終わります。
    1000 番目のヘッダーは、次があってもなくても、連鎖を `ERANGE` で終えます。
  - 大きさが 1 ページを越えるヘッダーは、連鎖を `E2BIG` で終えます。
  - ヘッダーは、オペコード（`IO_URING_QUERY_OPCODES`）、ゼロコピー受信（`_ZCRX`）とそのイベント
    （`_ZCRX_EVENT`）、リングのヘッダー（`_SCQ`）のどれかを尋ねます。ほかの対象の結果は `EOPNOTSUPP` です。
    知っている対象では、ヘッダーの予約した語か結果が 0 でないか、大きさがなければ、結果は
    `EINVAL` です。そうでなければデータが読めなければならず（`EFAULT`）、結果は 0 です。
  - データには、その大きさに入るだけの答えを書き、大きさの終わりまで 0 を書きます。
    エラーのときは全部 0 です（`EFAULT`）。ヘッダーには、結果と書いた答えのバイト数を書き
    戻します（`EFAULT`）。
  - 答えは Linux master のものです。リクエストのオペコード 65 個と
    登録のオペコード 38 個、features、セットアップのフラグ
    （`IORING_SETUP_IOPOLL` から `_SQ_REWIND`）、enter のフラグ、`IOSQE_*` のフラグ、
    対象 4 つ。`ZCRX_REG_IMPORT` と `_NODEV`、`IORING_ZCRX_AREA_DMABUF`、制御の操作 4 つ、
    `ZCRX_FEATURE_RX_PAGE_SIZE` と `_EVENT`、64 バイトの行に置く 128 バイトの補充リングのヘッダー。
    イベント 2 つと、8 バイトにそろえた 16 バイトの数。
    64 バイトの行に置く 64 バイトのリングのヘッダー。このエミュレーターが受け付けないものは
    [制限](./limitations)にあります。

- `IORING_REGISTER_NAPI` と `IORING_UNREGISTER_NAPI` は、Linux master の `io_register_napi` と
  `io_unregister_napi` と同じく、リングの busy poll の設定を保ちます（ここでは待ちがデバイスを
  poll することはありません。[制限](./limitations)を見てください）。
  - どちらも引数を 1 つ取り（`EINVAL`）、それは `struct io_uring_napi` で、登録には必要です。
    その詰め物と予約した語は 0 でなければなりません（`EINVAL`）。
  - 登録は、まず前の設定を引数に書き戻します（`EFAULT`）。busy poll の時間、優先するかどうか、
    追跡で、追跡がなければ 255 です。それから `IO_URING_NAPI_REGISTER_OP` は、動的か静的な追跡
    （ほかは `EINVAL`）、busy poll の時間（10 ms まで）、優先するかどうかを取り、ID を忘れます。
    `IO_URING_NAPI_STATIC_ADD_ID` と `_DEL_ID` には、静的な追跡と、カーネルの CPU の番号より
    後の ID が要ります（`EINVAL`）。すでにある ID を足すと `EEXIST`、ない ID を除くと `ENOENT`
    です。ほかの操作は `EINVAL` です。
  - 登録の解除は、引数が 0 でなければ時間と優先するかどうかを書き戻し（`EFAULT`）、それから
    それらを消し、ID を忘れ、追跡を止めます。

- `IORING_REGISTER_EVENTFD` と `_EVENTFD_ASYNC` は、Linux 7.0 の `io_eventfd_register` と
  同じく、リングが完了を知らせる eventfd を登録します。引数は 1 つで（`EINVAL`）、まだ登録が
  なく（`EBUSY`）、記述子（`EFAULT`）は開いていて（`EBADF`）eventfd です（`EINVAL`）。
  eventfd は、`io_commit_cqring_flush` と同じく、新しい完了を書いたまとまりごとに 1 を数えます。
  投入のまとまり、タスクワークの実行、場所を待っていた完了がそうです。プログラムがリングの
  `cq_flags` に `IORING_CQ_EVENTFD_DISABLED` を立てているあいだは数えません。
  `IORING_SETUP_DEFER_TASKRUN` では、タスクワークがリングのリストを始めるときにも 1 を数えます
  （いつ数えるかは[制限](./limitations)にあります）。
  `_EVENTFD_ASYNC` は、Linux で io-wq のワーカーが確かに書く完了ごとに 1 を数えます。どの要求かは
  [制限](./limitations)にあります。
  `IORING_UNREGISTER_EVENTFD` は引数を取らず（`EINVAL`）、登録がなければ `ENXIO` です。

- `IORING_OP_READ_MULTISHOT` は、Linux 7.0 の `io_read_mshot` と同じく読みます。用意したバッファー
  だけを使い、`addr` と `len` は取らず（`EINVAL`）、ポーリングできるファイルから読みます（通常の
  ファイルは `EBADFD`）。読むたびにグループのバッファーを 1 つ取り、その数を `IORING_CQE_F_MORE` と
  バッファー付きで入れ、またファイルを待ちます。データが来たときにバッファーが残っていなければ
  `ENOBUFS` で終わります。待つことになった読み、
  終わりに達した読み、失敗した読みはバッファーを返します。終わりは 0 を、エラーはそれを、どちらも
  `IORING_CQE_F_MORE` なしで入れて終わります。キューがいっぱいで入れられないときも終わります。
  取り消すと `ECANCELED` で終わります。

- `IORING_OP_MSG_RING` は、Linux 7.0 の `io_uring/msg_ring.c` と同じく、ほかのリングへ送ります。
  エントリーは `buf_index` もパーソナリティも取らず、フラグは `IORING_MSG_RING_CQE_SKIP` と
  `_FLAGS_PASS` だけです（`EINVAL`）。リングでない宛先と、まだ有効でない宛先は `EBADFD` です。
  `IORING_MSG_DATA` は、エントリーの `off` と `len`（`_FLAGS_PASS` では `file_index` をフラグに）で
  宛先に完了を入れ、キューがいっぱいならオーバーフローに入れます。自分のリングにも送れて、その
  完了が先に来ます。`IORING_SETUP_DEFER_TASKRUN` のリングには、そのリングのタスクワークが走るときに
  入ります。`IORING_MSG_SEND_FD` は、このリングの `addr3` の登録ファイル（なければ `EBADF`）を、
  open と同じく宛先の登録ファイルに入れ（`file_index`、`IORING_FILE_INDEX_ALLOC`）、自分のリングへは
  送れず、`len` も取りません（`EINVAL`）。`IORING_MSG_RING_CQE_SKIP` でなければ、宛先に結果を
  入れます。リングなし（記述子 -1）の `IORING_REGISTER_SEND_MSG_RING` は `IORING_MSG_DATA` だけを
  送り、Linux master と同じく、スレッドの制限と BPF フィルターがその `IORING_OP_MSG_RING` を
  許すときだけ送ります（`EACCES`）。

- `IORING_REGISTER_FILES` は、差分テストのカーネルである Linux 7.0 の
  `io_sqe_files_register` と同じくリングのファイルを登録します（更新と割り当て範囲も 7.0 の
  ものです）。引数が要り（`EFAULT`）、それからまだ登録していないこと（`EBUSY`）、1 個以上（`EINVAL`）で 1048576 個と
  RLIMIT_NOFILE 以下であること（`EMFILE`）を調べ、それから記述子を 1 つずつ読みます
  （`EFAULT`）。記述子 -1 はスロットを空のままにします。開いていない記述子、`O_PATH` の
  記述子、リングは `EBADF` です。失敗すると何も登録しません。`IOSQE_FIXED_FILE` の要求は、
  ファイルをスロットで指します。スロットは、記述子を閉じたあともファイルを開いたまま
  保つので、ファイルのクローズのイベントはスロットが放したときに起こり、書き込み側を
  スロットに入れたパイプには書き手がいます。
  - `IORING_UNREGISTER_FILES` は引数を取らず（`EINVAL`）、登録がなければ `ENXIO` です。
  - `IORING_REGISTER_FILES_UPDATE` と `IORING_OP_FILES_UPDATE` は、
    `__io_sqe_files_update` と同じく、あるオフセットからのスロットのファイルを置き換えます。
    スロットが一周しないこと（`EOVERFLOW`）、ファイルを登録してあること（`ENXIO`）、
    スロットがその中にあること（`EINVAL`）を調べ、それから記述子ごとに、そのファイルを
    スロットにあるものと入れ替えます。`IORING_REGISTER_FILES_SKIP` はスロットをそのままにし、-1 は
    空のままにします。開いていない記述子とリングは `EBADF` で、Linux master
    （e5a346e4309d）と同じくスロットのファイルはそのまま残ります（7.0 は先にスロットを空にします）。
    通ったスロットの数を返し、1 つも通らなければエラーを返します。
  - オフセット `IORING_FILE_INDEX_ALLOC` の `IORING_OP_FILES_UPDATE` は、それぞれのファイルを
    割り当て範囲の空いたスロットに入れます。最後に埋めた（または最後に空けた）スロットの
    先から探し、次に範囲の初めから探します（空きがなければ `ENFILE`）。スロットの番号は
    記述子の上に書きます。
  - `IORING_REGISTER_FILE_ALLOC_RANGE` はその範囲を決めます。引数が要り、数は取らず
    （`EINVAL`）、それから範囲を読みます（`EFAULT`。`EOVERFLOW`。登録したファイルを越える
    範囲は `EINVAL`）。ファイルを登録すると、範囲はそのすべてになります。
  - `IORING_REGISTER_FILES2` と `IORING_REGISTER_FILES_UPDATE2` は、Linux 7.0 の
    `io_register_rsrc` と `io_register_rsrc_update` と同じく、スロットごとにタグを付けて
    ファイルを登録し、更新します。引数はその大きさで（`EINVAL`）、読めて（`EFAULT`）、数が
    あり予約欄が 0 でなければなりません（`EINVAL`）。唯一のフラグ
    `IORING_RSRC_REGISTER_SPARSE` は空のスロットを登録し、記述子を取りません（`EINVAL`）。
    記述子なしの登録も同じです。タグはそれぞれ記述子より先に読み（`EFAULT`）、タグには
    ファイルが要ります（空にするスロットや飛ばすスロットには `EINVAL`）。タグ付きのファイルを
    何も持たなくなると、つまりスロットが空になったかファイルの登録が外れると（最後のスロット
    から）、タグを `user_data` に、0 を結果にした完了がすぐに入ります。スロットを空にした
    投入の完了より先ですが、その投入の要求がファイルを持っていればそれらの後です。失敗した
    登録はタグを投稿しません。

- リングはバッファーのグループを保ち、`IOSQE_BUFFER_SELECT` の読み出しやソケットの受信は `buf_group` が
  指すグループからその 1 つを選びます。Linux の `io_uring/kbuf.c` と同じです。読み出しは
  長さの分まで（長さがなければバッファー全体）で、完了のフラグには `IORING_CQE_F_BUFFER` と、
  上位 16 ビットにバッファーの ID が入ります。グループに残りがないか、グループがなければ
  `ENOBUFS` です。
  - `IORING_OP_PROVIDE_BUFFERS` はグループの終わりにバッファーを加え（グループがなければ
    作ります）、ID は `off` からです。`IORING_OP_REMOVE_BUFFERS` は初めから指定の数まで
    取り除き（グループがなければ `ENOENT`）、取り除いた数を返します。エントリーは
    `io_provide_buffers_prep` と `io_remove_buffers_prep` と同じく調べます（`E2BIG`、
    `EINVAL`、`EOVERFLOW`、ユーザー空間を越えるバッファーは `EFAULT`）。1 つのグループは
    Linux master と同じく 65536 個まで（7.0 は 65535 個まで）です（1 つも加えられなければ `EOVERFLOW`）。読み出しは、選んだ時点で
    バッファーを使い終えます。そのあと失敗しても同じです。
  - `IORING_REGISTER_PBUF_RING` は、`io_register_pbuf_ring` と同じくグループのバッファーの
    リングを登録します。予約バイト、未知のフラグ、65536 未満の 2 の累乗でないエントリー数は
    `EINVAL`、そこにリングかバッファーのあるグループがあれば `EEXIST` です。リングは
    プログラムのメモリにあり、ページ境界にあって（`EINVAL`）、一周せず（`EOVERFLOW`）、
    書き込み用に固定できること（`EFAULT`、`io_pin_pages`）が要ります。`IOU_PBUF_RING_MMAP`
    ではカーネルがページを用意し、リングの記述子を `IORING_OFF_PBUF_RING` とグループの ID の
    オフセットで `mmap` すると見えます（そのページのないグループは `EINVAL`）。固定したページは、
    Linux と同じく、プログラムがマッピングを外したりそこに別のものをマップしたりしても
    リングのものです。そのページは、Linux master（cde56daf4b93）と同じく RLIMIT_MEMLOCK に数えず
    （7.0 は数えます）、`VmPin` にも数えません。`IORING_UNREGISTER_PBUF_RING` はリングを外し（`ENOENT`。
    提供バッファーなら `EINVAL`）、`IORING_REGISTER_PBUF_STATUS` はその head を返します。
  - 読み出しは、tail がそこになければリングの head のバッファーを取ります。通常のファイルの
    ようにポーリングできないファイルは、読み出しが選んだ時点でバッファーを使い、読み出しが
    そのあとどうなっても同じです。パイプやソケットは、読み出しが失敗しなかったときに使い、
    失敗すればバッファーはリングに残ります。ユーザー側の半分の外にあるバッファーは、Linux master と
    同じく `ENOBUFS` で、リングに残ります（7.0 は `EFAULT`）。アドレス 0 のものも `ENOBUFS` で、
    メッセージの受信と、それを使い切った読み出しの完了は、そのバッファーを示します。`IOU_PBUF_RING_INC` では、読み出しは読んだ
    バイトの分だけ使い（ポーリングできないファイルでは求めたバイトの分）、バッファーの
    アドレスと長さをその先へ進めます。バッファーが残っているあいだ、完了には
    `IORING_CQE_F_BUF_MORE` が付きます。Linux master の `min_left`（7deba791ad49）にはこのフラグが
    要り（`EINVAL`）、残りがそれより少ないバッファーは使い終えたことになります。

- Linux のネイティブな非同期 I/O（libaio が包む呼び出し）は `fs/aio.c` のものです。
  `io_setup` はイベント数を CPU ごとに少なくとも 4 にして 2 倍にし（`0x8000000 / 32` を
  超えると `EINVAL`、単独でもマシンのほかのコンテキストと合わせても
  `/proc/sys/fs/aio-max-nr` を超えると `EAGAIN`）、`mmap` が置く場所にリングをマップします。
  リングはヘッダー（コンテキストの番号、保てるイベント数、head、tail、マジック
  `0xa10a10a1`、機能、ヘッダーの大きさ 32）とその後のイベントで、libaio と同じく
  プログラムが自分で読んで取り出せます。`/proc/self/maps` での名前は `/[aio] (deleted)` です。
  コンテキストの ID はリングのアドレスで、どの呼び出しもそのヘッダーの番号でコンテキストを
  探します（ないと `EINVAL`）。`io_submit` はリングが保てる数までの要求を取り、それぞれを
  Linux の `io_submit_one` と同じ順で確かめ（`aio_reserved2`、長さ、リングの空き、ファイル、
  `IOCB_FLAG_RESFD` の eventfd、`aio_key` の消去、そして操作です。操作は `IOCB_CMD_PREAD`、
  `PWRITE`、`PREADV`、`PWRITEV`、`FSYNC`、`FDSYNC`、`POLL` で、ほかは `IOCB_CMD_NOOP` も
  `EINVAL`）、最初に失敗したものの前までに取った数を返します。読み書きと同期は取られたときに
  `aio_offset` で実行され（パイプ、ソケット、端末はストリームとして）、`IOCB_FLAG_IOPRIO` の
  優先度と `aio_rw_flags` は `preadv2` と同じく確かめ、そのイベントは呼び出しが戻る前に
  リングにあります。空のパイプの読み込みはそこで待ち、シグナルで結果が `EINTR` になります。
  poll はファイルが準備できていれば、そのイベントのうち準備できたものですぐに完了し、
  そうでなければ準備できるまで待ちます。待ったあとは、Linux の `aio_poll_wake` と同じく
  起床のキーをそのまま返します（パイプなら `POLLIN` だけを求めても `POLLIN | POLLRDNORM`、
  キーのないハングアップなら準備できたもの）。ファイルを準備できた状態にした呼び出しは、
  このプロセスのものでもほかのプロセスのもの（fork した子のパイプへの書き込み）でも、
  戻る前にイベントをリングに入れるので、リングから自分でイベントを取るプログラムには、
  呼び出しなしでそれが見えます。プログラムが呼び出しなしで動いているあいだに期限が来た
  timerfd も同じで、Linux のタイマーが起床から完了させるように、動いているスレッドの次の
  チェックポイントが poll を完了させます。signalfd の poll が完了するのは、`io_submit` の
  時点でそのシグナルのどれかが保留中のときだけです。待っている poll は、あとから送られた
  シグナルでは完了しません。Linux はそれをカーネルのワーカーでもう一度 poll し、
  `signalfd_poll` が見るのはそのワーカー自身のシグナルだからで、完了させるのは `io_cancel`
  かコンテキストの終わりだけです。
  `io_cancel` が取り消せるのは待っている poll だけで（`EINPROGRESS` で、イベントのない
  イベントがリングに入ります）、ほかの要求には `EINVAL` です。`io_getevents` と
  `io_pgetevents` は head からイベントを取り、Linux の `read_events` と同じく `min_nr` 個まで
  待ちます（負のタイムアウトは、Linux と同じくタイムアウトなしと同じに待ちます）。
  待ちが終わるのは、タイムアウト、シグナル（`io_getevents` は再開しない `EINTR`、
  `io_pgetevents` は `ERESTARTNOHAND` で、待つあいだはそのシグナルマスクです）、ほかの
  スレッドの `io_destroy`（`EINVAL`）です。eventfd を指定した要求の完了は、それぞれ eventfd が
  数えます。コンテキストはアドレス空間のものです。スレッドと `CLONE_VM` の子は共有し、fork の
  子はコンテキストもリングも持たず（2026 年からの `VM_DONTCOPY` と同じ）、`execve` か最後の
  終了でコンテキストは終わり、待っている poll は取り消されます。

- `modify_ldt` は、Linux の `arch/x86/kernel/ldt.c` と同じく、アドレス空間のローカル
  ディスクリプタテーブルを持ちます。書き込み（1 は古いモード、0x11 は新しいモード）は
  16 バイトの `struct user_desc` を 1 つ受けます。エントリ番号が 8,192 以上なら `EINVAL` を
  返し、コンフォーミングのコードセグメントも、新しいモードで存在しないものでなければ `EINVAL`
  を返します。Linux と同じ
  ディスクリプタを書き、空のもの（古いモードでは、ベースもリミットもないもの）ならエントリを
  消します。テーブルは書いたうちで最も大きいエントリまで伸びます。読み込み（0）は、何かを
  書くまでは 0 を返し、そのあとはエントリを、数まで 0 で埋めて返します（最大 64 KiB）。2 は
  最大 128 バイトの 0 を読み、ほかの関数は `ENOSYS` です。fork はコピーを保ち、exec のあとは
  テーブルがありません。書き込みのあと、`%ds` と `%es` がテーブルのエントリを指していれば
  読み込み直し、もう読み込めなければ null にします（`refresh_ldt_segments`）。エントリは
  上のとおりセグメントレジスタに読み込めます。結果は Linux の `int` を `unsigned int` にしたものなので、エラーは
  `-EINVAL` ではなく、たとえば `0xffffffea` として返ります。

- `membarrier` は、`CONFIG_RSEQ` があって `nohz_full` の CPU がない x86-64 の Linux の
  コマンドを持ちます（`MEMBARRIER_CMD_QUERY` は `0x3ff`）。プライベートのコマンドは、
  アドレス空間がそれに登録するまで `EPERM` です。fork は登録を保ち、exec のあとは登録がなく、
  `MEMBARRIER_CMD_GET_REGISTRATIONS` は Linux と同じビットで登録を答えます（`SYNC_CORE`
  に登録すると、空間はプライベートとしても印が付きます）。バリアは、Linux の割り込みと
  同じく、アドレス空間のすべてのスレッドにかかります。ほとんどのアクセスはロックを取らない
  ので、空間のロックを取り、スレッドの TLB のエポックを進めます。これで途中の書き込みを
  待ち、各スレッドの次のアクセスをロックへ回します。
  `MEMBARRIER_CMD_PRIVATE_EXPEDITED_RSEQ` は、さらに空間のほかのスレッドの `rseq` の
  クリティカルセクションを中止させます（`MEMBARRIER_CMD_FLAG_CPU` ならその CPU のスレッドだけ、
  マシンにない CPU ならどれも）。ゲストのコードを実行していたスレッドがそれぞれ止まってから
  戻ります。

- `rseq` は、Linux と同じ検査とエラー（`EINVAL`、`EPERM`、`EBUSY`、`EFAULT`）でスレッドの
  領域を登録し、今の Linux と同じく登録のときに領域の `rseq_cs` を消します。補助ベクターは
  今の Linux と同じく `AT_RSEQ_FEATURE_SIZE` に 28、`AT_RSEQ_ALIGN` に 64 を与えるので、
  32 バイトより長い領域は 64 にそろえます。`rseq` を登録したスレッドは、
  マシンが報告する CPU の数だけある仮想 CPU の一つで、CPU マスクの範囲で動きます。そこでは同時に
  ほかのそうしたスレッドは動きません。領域には、その CPU、NUMA ノード 0、並行 ID（`mm_cid`）を
  示します。並行 ID は CPU の数より小さく、アドレス空間のほかの動いているスレッドが持たない
  ものです。スレッドはゲストのコードを実行する前に CPU を取り、システムコール、フォールト、
  バジェットの終わりのたびに手放します。別の CPU に戻ったとき、ほかのスレッドが使ったあとの
  自分の CPU に戻ったとき、`membarrier` のあと、シグナルを届けるときには、中にいる
  クリティカルセクションは中止ハンドラーから続きます。Linux のプリエンプト、移動、シグナルの
  あとと同じです。今の Linux と同じく、スレッドがセクションの外にいる間は、カーネルは
  セクションの場所だけを読んで領域の `rseq_cs` を消します。ディスクリプターのバージョンと
  フラグは読みません。セクションの中のスレッドが使えない中止ハンドラー（セクションの中にある
  もの、前にシグネチャーのないもの）、ユーザー空間の外にあるセクション、カーネルが書けない領域
  では、スレッドは `SIGSEGV` で終わります。CPU を待つスレッドがあると、自分の CPU を 4 ms 使った
  スレッドは先に譲ります。fork は登録を保ち、新しいスレッド、`CLONE_VM` の子、exec は登録なしで
  始まります。

- Linux master で新しく入った `fchdir(FD_FAILFS_ROOT)`（cdf930a00949）は、作業ディレクトリを
  共有するタスクの作業ディレクトリを failfs のルートに移します。呼び出し元は問いません。そこからの
  たどりは `.` と `..` も含めてすべて `EOPNOTSUPP` で、そこを対象にする呼び出し（`AT_FDCWD` と
  `AT_EMPTY_PATH`）も `EOPNOTSUPP` です。`getcwd` は `(unreachable)/` を返し、
  `/proc/<pid>/cwd` は `failfs:/` と読めますが、そこをたどると `EOPNOTSUPP` です。絶対パスと
  ディレクトリの記述子はこれまでどおりで、`fork` の子はこれを保ち、ディレクトリへの `chdir` や
  `fchdir` で抜けます。

- `fchroot(FD_FAILFS_ROOT)`（b1221afa31cc）は、ルートを共有するタスクのルートを failfs の
  ルートにします。`CAP_SYS_CHROOT` がなければ、`no_new_privs`（`EPERM`）、ほかのタスクと共有して
  いない作業ディレクトリ（`EINVAL`）、マウント名前空間のルートのままのルート（`EPERM`）が要ります。
  そこからは、`/` そのものとリンクの絶対パスの先も含めて、絶対パスはすべて `EOPNOTSUPP` です。
  作業ディレクトリからの名前とディレクトリの記述子はこれまでどおりで、`..` はマウント名前空間の
  ルートまで上がれます。`getcwd` は作業ディレクトリをたどれないものとして示し、作業ディレクトリも
  failfs のルートなら `/` を返します。`/proc/<pid>/root` は `failfs:/` と読めます。タスクは
  chroot されているものとして扱われ（ユーザー名前空間は作れません）、新しいマウント名前空間でも
  ルートはそのままで、ディレクトリへの `chroot` や `fchroot`、マウント名前空間への `setns` で
  抜けます。

- `chroot` は、Linux の `set_fs_root` と同じく、呼び出し元と作業ディレクトリを共有する
  タスク（`CLONE_FS`）に自分のルートを与えます。その前に Linux と同じ順に確かめます。
  パスのたどり（`ENOENT`、`ENOTDIR`、`ELOOP`、`EACCES`）、ディレクトリの検索の許可
  （`EACCES`）、呼び出し元のユーザー名前空間での `CAP_SYS_CHROOT`（`EPERM`）です。
  そのあと、絶対パスと絶対のシンボリックリンクはルートから始まり、`..` はそこで止まります。
  exec とそのインタープリターも同じです。書かれたままでルートより上へ登るパスでは、Linux の
  `link_path_walk` と同じく、シンボリックリンクのあとの `..` はリンク先から上がり、ファイル
  システムのない名前やディレクトリでない名前でたどりが終わります。ルートの下の生成される名前では
  終わらず、その先の生成されるファイルのたどりに進みます。作業ディレクトリは元の場所のままで、ルートの外の
  作業ディレクトリからは、Linux と同じくパスはどこへでも行けます。`getcwd` は、作業
  ディレクトリをルートからのパスで返し、ルートの下にないときは、マシンのルートからのパスの前に
  `(unreachable)` を付けて返します。別のマウントからの名前変更で、入ったときのマウントの
  ルートの外へ出た作業ディレクトリは、Linux でそこから上へたどるとファイルシステムのルートで
  終わるので、`(unreachable)/` です。ただし、いっしょにそのマウントの外へ出たルートの下に
  あるときは、そのルートからのパスです。そこから、またはその下からの `..` は、たどる途中の
  シンボリックリンクの先にあるものも含めて `ENOENT` です（`path_connected`）。ただし
  ルートでは止まります。そこから開いたものもそのマウントの外にあり、`/` と名付けられます。
  マウントの外の記述子へ `fchdir` で入った作業ディレクトリも同じです。`fork` の子はルートを保ち、名前の変更はディレクトリと
  一緒にルートも動かし、マウント名前空間への `setns` はマシンのルートに戻します。Linux で
  どのディレクトリもルートにできるのと同じく、`/proc`、`/dev`、`/sys` そのものも、その中の
  ディレクトリ（`/dev/pts`、`/proc/sys`、`/sys/kernel/time`）もルートにできます。その下には生成されるファイルが
  あり、`..` はそこで止まり、その下のディレクトリからは上へ登り、`/proc/<pid>/mountinfo` はその下のマウントだけを並べます。
  `/proc/self` と `/proc/thread-self` はたどられて呼び出し元自身のディレクトリになり、
  `fork` の子もそれを保ちます。タスクがなくなったあと、そのディレクトリにあるルート、作業
  ディレクトリ、ディレクトリの記述子からのたどりは Linux と同じです。プロセスのディレクトリと
  その `task` は、`.` と `..` も含めて検索できず、ルートになったプロセスのディレクトリ
  そのものも開けません（`ESRCH`、`proc_pid_permission`）。スレッドのディレクトリ、`fd`
  などでは名前が見つからず（`ENOENT`）、`..` で上へ行けます。そこから `.` と `..` だけを
  たどるパスは、今そのパスが指すものではなく、たどりが保つタスクのそのディレクトリで
  終わります。`stat` はそのディレクトリの `getattr` と同じ結果を返し（プロセスやスレッドの
  ディレクトリと `ns` は `pid_getattr` のとおり root の所有、`fd` は開いたものの `fstat`
  も含めて、`proc_readfd_count` がタスクを見つけないので `ENOENT`）、`open`、`chdir`、`fchdir` は
  そのディレクトリ自身の権限を確かめます（プロセスのディレクトリと `task` は、`O_PATH` の
  `open` を除いて `ESRCH`）。プロセスやスレッドの
  ディレクトリでの `getcwd` は、`proc_flush_pid` が dentry キャッシュから外すので `ENOENT`
  です。`fd` や `task` ではパスを返します。
  どのプロセスが、どのマウント名前空間でしたものでも、`rmdir` か、そこへの名前変更で消された
  作業ディレクトリでも、`getcwd` は `ENOENT` です。`/proc/<pid>/cwd` は後ろに空白と `(deleted)` が付き、
  そのパスに別のディレクトリができていても、中の名前は見つからず、作れません。
  生成される `/proc` と `/dev` がほかのルートの下にあるのは、それをバインドマウントした場所か、
  proc ファイルシステムをマウントした場所だけです。

- Linux master で新しく入った `fchroot`（20370a5f5d9b）は、`chroot` がパスのディレクトリを
  ルートにするのと同じく、記述子が持つディレクトリをルートにします。`O_PATH` の記述子でも
  かまいません。その前に Linux と同じ順に確かめます。フラグは 0（`EINVAL`）、次に記述子
  （`EBADF`）、ディレクトリであること（`ENOTDIR`）、その検索の許可（`EACCES`）、呼び出し元の
  ユーザー名前空間での `CAP_SYS_CHROOT`（`EPERM`）です。ルートはディレクトリそのもので、
  開いたあとに名前が変わっていてもそのディレクトリです。`open_tree` の `OPEN_TREE_CLONE` で
  切り離した木の記述子なら、その木のルートです。作業ディレクトリは元の場所のままです。

- `mount` は、呼び出し元のマウント名前空間のディレクトリに新しい tmpfs をマウントします。
  その前に Linux と同じ順に確かめます。型・ソース・オプションを写し（`EFAULT`。4096 バイト
  の中で終わらない文字列は `EINVAL`）、リンクをたどってターゲットを探し（`ENOENT`、
  `ENOTDIR`、`ELOOP`、`EACCES`）、`MS_NOUSER` は `EINVAL`、ファイルへのアクセスを扱う
  Landlock のドメインは `EPERM` で、マウント名前空間に対する `CAP_SYS_ADMIN` が要ります
  （`EPERM`）。新しいマウントには、型（`EINVAL`）が `tmpfs`、`bpf`（BPF ファイルシステム、
  後述）、`proc`（proc ファイルシステム、後述）、`sysfs`、`devtmpfs`（カーネル自身の
  もの。どちらも後述）のどれかであること（ほかは `ENODEV`）、
  tmpfs が受け取るオプション（ほかのもの、種類の違う値は `EINVAL`。`size`、`nr_blocks`、
  `nr_inodes`、`mode`、`uid`、`gid`、`huge`、`mpol`、`inode32`、`inode64`、`noswap`、
  クォータのもの、共通の `sync`、`dirsync`、`lazytime`、`mand` とその反対）、呼び出し元の
  ユーザー名前空間での `CAP_SYS_ADMIN`（`EPERM`）、マウントが呼び出し元の名前空間にある
  （`EINVAL`）ディレクトリ（`ENOTDIR`）が要ります。マウントはその下にあるものを隠し、
  Linux と同じく空いているいちばん小さいデバイスと ID を持ちます。ルートは、`mode`、`uid`、
  `gid` で変えなければ、呼び出し元のファイルシステム ID が持つモード 01777 のディレクトリ
  です。`statfs` は `TMPFS_MAGIC` と、マウントしたときの大きさと inode の数（既定は
  `sysinfo` が返すメモリーの半分、0 は上限なし）と、ファイルが使っている分を返します。
  ファイルは tmpfs と同じくその大きさと inode の数に収めます。書き込みは大きさを
  超える最初のページで止まり（短い書き込み。何も入らなければ `ENOSPC`）、`fallocate` は
  範囲をすべて割り当てるか何も割り当てません（`ENOSPC`）。そのファイルと `/dev/shm` の
  ファイルは shmem のもので、マッピングのフォールトはページを持ち込み（大きさを超えれば
  `SIGBUS`）、`userfaultfd` はそのマッピングを登録し、大きさを超えるページを埋めると
  `ENOMEM` で、`MADV_COLLAPSE` はまとめます。memfd と同じです。`huge=always`、
  `within_size`、`advise` では、書き込み、フォールト、`fallocate` が持ち込むページは、
  `shmem_get_folio_gfp` と同じく大きな folio のほかのページとともに来ます。ファイルが
  まだページを持たない、そろった 512 ページまでのいちばん大きな区間で、`within_size` では
  大きさか書き込みの終わりが覆うもの、`advise` では `MADV_HUGEPAGE` を受けたマッピングの
  もの、フォールトではマッピングがアドレスと同じくそろったオフセットで持つもの
  （`MADV_NOHUGEPAGE` を受けていないもの）です。まとめて数え、入らなければ、終わりを
  越えるファイルの終わりの大きな folio を分けて場所を空けてから
  （`shmem_unused_huge_shrink`）、だめならそのページだけを数えます。`MAP_FIXED` なしの
  `mmap` は、そういうファイルの 2 MiB 以上のマッピングを、空いているヒントのとき
  のほかは 2 MiB の境目に置くか、オフセットが境目を越える分だけ越えたところに置きます
  （`shmem_get_unmapped_area`）。そのフォールトは 512 ページの folio を取れます。`mremap` が
  動かすマッピングも、共有でもプライベートでも同じ場所に置きます（`vrm_set_new_addr` が
  ファイルに尋ねます）。長いシンボリックリンク
  （127 バイトを超えるもの）は 1 ページを使い、新しい inode とファイルの 2 つめ以降の
  名前（`link`）はそれぞれ inode を 1 つ使います（残っていなければ `ENOSPC`）。消した
  けれどまだ開いているファイルは、最後に閉じるまでその分を持ちます。マウントし直すと
  上限が変わります。数え方は `shmem` の `shmem_inode_acct_blocks` と
  `shmem_reserve_inode` と同じです。`/proc/self/mountinfo` と
  `/proc/self/mounts` は、ソース、`nosuid`・`nodev`・`noexec`・`noatime`・`nodiratime`・
  `relatime`・`nosymfollow`、Linux の `shmem_show_options` が出す tmpfs のオプションとともにそれを並べ
  ます。パスは通るディレクトリごとにいちばん上のマウントに入り、マウントのルートでの
  `..` はマウントした場所に出ます。マウントをまたぐ `rename` と `link` は `EXDEV` です。
  マウントポイントの `rmdir`、`unlink`、`rename` と、そこへの `rename` は `EBUSY` で、
  同じマウント名前空間にあるそのファイルシステムの別のマウントを通しても同じです。名前の
  種類が違うときのエラー（`ENOTDIR`、`EISDIR`、`EEXIST`）が先に出ます。ほかの名前空間や
  `open_tree` が写した木の中でそのファイルに乗っているマウントは、`MNT_DETACH` と同じく
  ファイルと一緒に外れますが、この切り離しはほかのマウントへ伝わりません。名前の変更は、動かすディレクトリとその下のマウントを、
  すべての名前空間で動かします。`MS_RDONLY` は新しいマウントとその
  スーパーブロックを読み出し専用にし、`ro` オプションはスーパーブロックだけをそうします。
  mountinfo の 2 つの `ro` の欄がそれを示します。共有マウントの上のマウントも、自分の
  ピアグループで共有になります。

- 型が `proc` の `mount` は、Linux の `fs/proc/root.c` と同じく、新しい proc ファイルシステムを
  作ります。型までの確認は同じで、そのあと次を確かめます。共通の `sync`、`dirsync`、`lazytime`、
  `mand`、`ro` とその反対と `source`、proc 自身の `gid`、`hidepid`、`subset` のほかのオプションは
  `EINVAL` です（ほかの PID 名前空間を見せる `pidns` はできず、`EOPNOTSUPP` です）。呼び出し元の PID 名前空間を持つ
  ユーザー名前空間での `CAP_SYS_ADMIN`（`EPERM`）が要ります。最初のユーザー名前空間が持たない
  マウント名前空間では、すでに丸ごと見えている proc ファイルシステムが要り、新しいものはその
  ロックされた読み出し専用とアクセス時刻のフラグを保ち、そのロックを受け継ぎます
  （`mount_too_revealing`、`EPERM`）。最後に、呼び出し元の名前空間のマウントにある（`EINVAL`）
  ディレクトリ（`ENOTDIR`）が要ります。読み出し専用でマウントするか、スーパーブロックを
  読み出し専用にすると（オプション `ro`）、ファイルに書き込むどの呼び出しも `EROFS` です。カーネル自身の `/proc` の上にも重ねられ、`umount2` で
  また外せます。Linux の `proc_get_tree` が毎回作るのと同じく、マウントごとに自分の
  スーパーブロックとデバイスを持ち、マウントしたプロセスの PID 名前空間を見せます
  （`proc_init_fs_context`）。その名前空間のプロセスをそこでの番号の順に並べ、`/proc/<n>` と
  `task/<n>` をその番号で引き、`self` と `thread-self` は読み手のそこでの番号です（外の
  読み手には `ENOENT`）。`status`（`Pid`、`Tgid`、`PPid`、`TracerPid` と、その名前空間の
  段からの `NS*` の行）、`stat`（外の親、グループ、セッション、端末のグループは 0）、
  `children`、スレッドのリンクもその番号です。ほかのファイルはカーネル自身の `/proc` の
  ものです。そこから開いたディスクリプターは、読み出し、一覧、`fstat`、そこからの名前の
  検索でその見え方を保ちます。そこのファイルのバインドマウントも同じで、mountinfo はその
  ルートをそこでの名前で示します。リンク、`getcwd`、`/proc/self/cwd` はマウントを通った
  場所の名前を示します。`statfs` は `PROC_SUPER_MAGIC` を返し、mountinfo と mounts はソース（なければ `none`）、
  フラグ、`rw`、そのあとに自身のオプションと一緒に並べます。

- proc 自身のオプションは、Linux の `proc_parse_param` と `proc_reconfigure` と同じく、新しい
  proc ファイルシステムでも、その remount やカーネル自身の `/proc` の remount（`MS_REMOUNT`、
  またはそれを設定し直すコンテキストへの `fsconfig`）でも使えます。`hidepid=` は `0`/`off`、
  `1`/`noaccess`、`2`/`invisible`、`4`/`ptraceable` で（ほかの値は `EINVAL`）、`gid=` は呼び出し元の
  ユーザー名前空間で対応づけたグループ、`subset=pid` です。`invisible` では、読み取りモードで
  トレースできない読み手には、ほかのプロセスのディレクトリは一覧に出ず、なく（`ENOENT`）、
  `noaccess` ではその中の名前と、ディレクトリそのものを開くこと、`access`、監視やマーク、そこへの `chdir` が
  その読み手には `EPERM` です（`stat` と `O_PATH` での open はできます）。`gid` のグループの人には隠しません
  （`ptraceable` を除く）。`subset=pid` では `self`、`thread-self`、プロセスだけが残ります。remount
  には、そのファイルシステムの PID 名前空間を持つユーザー名前空間での `CAP_SYS_ADMIN`
  （`EPERM`）が要ります。そのファイルシステムのどのマウントの見え方も変わり、`subset` は変えられず
  （`EINVAL`）、`pidns` も付けられません（`EBUSY`）。mountinfo は `gid=`（0 でないとき）、名前で
  `hidepid=`、`subset=pid` を示します。

- `MS_BIND` 付きの `mount` は、`CAP_SYS_ADMIN` までの同じ確認のあと、Linux の
  `do_loopback` と同じくバインドマウントを作ります。ソースが要り（ないものや空のものは
  `EINVAL`）、リンクをたどって探し（`ENOENT`、`ENOTDIR`、`ELOOP`、`EACCES`）、ターゲットの
  マウントが呼び出し元の名前空間にあること（`EINVAL`）、ディレクトリの上にはディレクトリ、
  ファイルの上にはファイルであること（`ENOTDIR`）が要ります。新しいマウントは、ソースの
  マウントのファイルシステムをソースから下で見せます。デバイス、型、ソース、フラグは
  そのマウントのものです（呼び出しの型、データ、ほかのフラグは何も変えないので、
  `MS_RDONLY` を付けても読み出し専用になりません）。ID は自分のものを持ち、mountinfo の
  4 つ目の欄にはソースをルートとして出します。ロックはされません。`MS_REC` がなければ、
  ソースの下にロックされたマウントがあると `EINVAL`（`has_locked_children`）で、
  ロックされていないマウントは付いてこないので、新しいマウントにはそれが覆っている
  ディレクトリが見えます（`--mount` のディレクトリでも同じです）。`MS_REC` があれば、
  下のマウントも写しとして付いてきます。元がロックされていた写しはロックされます。
  tmpfs は、最初のマウントを外したあとも、そのバインドマウントがある間は残ります。
  バインドマウントは、ソースの名前を変えたあともそれを見せ続けます。`statx` と
  `/proc/self/fdinfo` はファイルのマウント ID をパスから求めるので、バインドマウントの
  ファイルはバインドマウントの ID を持ちます。ソースのマウントがバインドできない
  （unbindable）ものなら `EINVAL` で、`MS_REC` はその下のバインドできないマウントと
  その上のものを除きます（ロックされたものは `EPERM`）。新しいマウントはソースの
  マウントのピアで、そのマスターのスレーブです。共有マウントの上では共有になり、ソースの
  マウントがどのピアグループにもなければ新しいグループに入ります。`/proc` や `/dev/fd` の
  ディスクリプタのリンクを通すと、memfd、パイプ、ソケットは内部のマウントに、ほかの
  マウント名前空間で開いた消したファイルはその名前空間のマウントにあり、どちらも
  バインドできません（`EINVAL`）。

- バインドマウントのソースには、カーネルが `/dev` や `/proc` に生成するファイルも使えます
  （`mount --bind /dev/null file` や、プロセスのディレクトリのファイル。`/proc/self` は
  呼び出し元のものとして扱います）。新しいマウントはそのファイルをデバイスごと見せ、
  devtmpfs、procfs、devpts、mqueue のマウントとして、Linux がそれぞれに付けるフラグを
  持ちます（権限の低い所有者の名前空間ではロックされます）。mountinfo のルートは、その
  ファイルシステムの中でのファイルのパスです。マウントの場所へのパスや、そこへたどるリンクは
  そのファイルに届き、`stat`、`open`、読み書きはそのファイルを見ます。`/proc/self/fd` の
  リンクは、Linux の `d_path` と同じくマウントの場所を指します。名前そのものはマウントの
  もので、`unlink` と `rename` は使用中（`EBUSY`）、そこへの `mkdir` は `EEXIST`、その
  `link` は `EXDEV` です。そのマウントのバインドマウントは同じファイルのもう 1 つの
  マウントで、`umount2` で外せます。そこのディレクトリ（`/proc`、`/dev` やその下のもの）は
  ディレクトリの上にバインドできます。マウントの場所より下のパスはそのディレクトリより下の
  カーネルのパスなので、カーネルがそこに生成するものを見せます。マウントのルートでの `..`
  はマウントを出て、マウントの場所の上のディレクトリに行きます（記述子からでも、`openat2` の
  フラグ付きでも同じで、`RESOLVE_NO_XDEV` なら `EXDEV`）。そこを作業ディレクトリにすると、
  作業ディレクトリはマウントの場所で、`getcwd` はそれを返します（ない名前は `chdir` でも
  `ENOENT`）。名前空間のファイル（`/proc/<pid>/ns`、または `/proc/self/fd` を通したその記述子）のマウントは nsfs のもので、
  `ip netns` や `unshare` が名前空間を残すために作るものです。元のタスクが何をしても、その
  名前空間を保って見せます。mountinfo のルートはファイルの名前（`net:[...]`）です。このファイルは、
  `ns` のリンクを通しても、root を含めてだれも書き込みや変更ができません（`EPERM`）。自分の
  マウント名前空間とそれより古いもののファイルはマウントできず（`EINVAL`。`move_mount` で
  付けるときは `ELOOP`）、新しいマウント名前空間はマウント名前空間のファイルのマウントを
  写しません。互いを保ち続けることになるからです。`mount` で作った proc ファイル
  システムでは、ほかの場所に置いたものでも、名前空間や `pivot_root` 後のルートの `/proc` でも、
  中のファイルとディレクトリにコンテナーの実行環境と同じマウントができます。`/dev/null` を
  ファイルに重ねると、`self` や `thread-self` を通しても隠れます。自分自身にバインドして
  読み取り専用で再マウントすると、書き込みはすべて `EROFS` です（`open`、`access`、`truncate`、
  属性の変更。`statfs` にも表れます）。ファイルの上のディレクトリと、ディレクトリの上のファイルは
  `ENOTDIR`、ない名前は `ENOENT` です。プロセスやスレッドの `fd`、`fdinfo`、
  `map_files`、`net` の中の名前には、どの `/proc` のマウントから見ても、何もマウントできません
  （載せるものを確かめたあとで `ENOENT`）。Linux の名前引きがそこの項目を残さないからです
  （`proc_splice_unmountable`）。`MS_REC` のない `/dev` のバインドマウントは、
  `pts`、`shm`、`mqueue` に devtmpfs 自身の空のディレクトリを見せます。型 `devtmpfs` の
  新しいマウントと、tmpfs をアンマウントしたあとの `/dev/shm` も同じです。そこには名前を作れます。
  呼び出し元の名前空間で何かがマウントされているディレクトリは、`/dev` のどのマウントから
  見ても使用中です（消すのも名前を変えるのも `EBUSY`）。`MS_REC` があれば `/dev` の上の
  マウントも付いてきて、なければロックされたものがあると `EINVAL`（`has_locked_children`）です。
  `open_tree` の写しも、`AT_RECURSIVE` で同じになります。

- `MS_REMOUNT` と `MS_BIND` 付きの `mount` は、Linux の `do_reconfigure_mnt` と同じく
  マウントのフラグだけを変えます。ターゲットは呼び出し元の名前空間のマウントのルートで
  （`EINVAL`）、より権限の少ない名前空間への写しでロックされたフラグはそのままで
  （`EPERM`。`MNT_LOCK_READONLY`、`MNT_LOCK_NODEV`、`MNT_LOCK_NOSUID`、
  `MNT_LOCK_NOEXEC`、`MNT_LOCK_ATIME`）、読み出し専用にするにはその上で書き込みのために
  開いたファイルがないことが要ります（`EBUSY`）。フラグは呼び出しのもので、atime の
  フラグはどれかを指定しなければそのままです。`MS_REMOUNT` だけのもの（`do_remount`）は
  同じ確認のあと、マウントのファイルシステムのオプションを解釈し（`EINVAL`）、
  スーパーブロックのユーザー名前空間に対する `CAP_SYS_ADMIN` が要り（`EPERM`）、
  `reconfigure_super` と同じくスーパーブロックを設定し直します。マウントし直しで変えない
  フラグのオプション（`dirsync`）は `EINVAL` で（フラグの `MS_DIRSYNC` は無視します）、
  読み出し専用にするにはそのどのマウントにも書き込みのために開いたファイルがないことと、
  `mount` で作った tmpfs と BPF ファイルシステム、`/dev/shm` では、名前がなくなったのに使用中のファイルもないことが
  要り（`EBUSY`）、tmpfs のオプションは `shmem_reconfigure` と同じく確かめて変えます
  （上限なしでマウントしたものへの上限、ファイルが使っている量より小さい上限、スワップ
  するものへの `noswap`、クォータのないものへのクォータ、クォータの上限の変更は
  `EINVAL`。`size`、`nr_blocks`、`nr_inodes`、`huge`、`inode32`、`inode64`、`mpol` は
  変わり、`mode`、`uid`、`gid` は変わりません）。そのあとマウントは呼び出しのフラグを
  持ちます。devtmpfs の `/dev` も、tmpfs として同じく設定し直します。大きさと inode の数は
  tmpfs の既定の値で、そこのノードと root が作るファイルがそれを使います（超えると
  `ENOSPC`）。mountinfo は、bind も含むどのマウントにもそのオプションを示します。起動のときは
  `mode=755,inode64` で、マウントし直すとその値に変わります。型 `devtmpfs` の新しいマウントは、Linux の `devtmpfs_get_tree` と同じく
  そのスーパーブロックをもう一度マウントします。`/dev` のデバイスとファイルを持ち、mountinfo
  には渡したソースが出ます。オプションは `/dev` のマウントし直しと同じくスーパーブロックを
  設定し直しますが、共通のフラグ（`ro`、`sync`、`mand`）はそのままです。どのマウントでも、
  マウントし直せばそのフラグがすべてのマウントで変わります。別のマウントのルートの上には
  `EBUSY` でマウントできず、最初のユーザー名前空間での `CAP_SYS_ADMIN` が要ります（オプションを読んだあとで
  `EPERM`）。`fsopen("devtmpfs")` も同じくそのコンテキストを作り、`FSCONFIG_CMD_CREATE` で
  スーパーブロックを設定し直し、`fsmount` でもう一度マウントします。`FSMOUNT_NAMESPACE` を付ければ
  新しいマウント名前空間のルートとしてマウントします。

- `/dev/pts` のマウントし直し（`MS_REMOUNT`、または `fspick` が返すコンテキストの `fsconfig`）は、
  Linux 7.4 と同じく devpts のオプションを受けます。`uid` と `gid`（そのあと作るスレーブの所有者と
  グループ。なければマスターを開いたもののもの）、`mode`（その許可ビット）、`ptmxmode`
  （`/dev/pts/ptmx` の許可ビット。`chmod` で変えていても、マウントし直すたびにこの値になります）、
  `max`（番号の数。1048576 まで。それを超えるマスターは `ENOSPC` で開けません）、
  `newinstance`（何も変えません）です。ほかのオプションや正しくない値は `EINVAL` です。
  指定しないオプションは、前の値ではなく既定値（`mode=600,ptmxmode=000`、所有者とグループの指定
  なし）に戻り、すでにある端末はそのままです。mountinfo は今のオプションを見せます。読み出し専用の
  マウントやスーパーブロックでは、そこのファイルのモード、所有者、時刻をパスで変えられませんが
  （`EROFS`）、端末は作れ、開けて、書けます。`nodev` のマウントでは、スレーブと `/dev/pts/ptmx` は
  `EACCES` で開けません。読み出し専用にマウントし直した `/proc` や `/dev` も、自分のファイルへの
  そうした変更を断ります。

- 型が `devpts` の `mount` は、Linux 7.4 と同じく、`newinstance` があってもなくても、毎回新しい
  devpts を作ります。自分だけの端末と 0 からの番号を持つファイルシステムで、マシンの `/dev/pts` や
  同じ型のほかのマウントには見えません。受け取るオプションと既定値（`mode=600,ptmxmode=000`）は
  マウントし直しと同じです。呼び出し元のユーザー名前空間での `CAP_SYS_ADMIN` が要り、その
  ユーザー名前空間が持ち主になります。ユーザー名前空間の root は、自分のマウント名前空間の中で
  devpts をマウントでき（`uid` と `gid` はその名前空間の ID として読み、対応のない ID は
  `EINVAL`）、マウントし直しもできます。マウントし直しには、その devpts を持つユーザー名前空間に
  対する `CAP_SYS_ADMIN` が要るので（`EPERM`）、その root は親がマウントしたものを変えられません。
  `fsopen("devpts")` も同じ作り方で 1 つ作ります。`fsconfig` のパラメーターは
  そのオプションで（その中の `source` は、マウントが示す名前になります）、`fsmount` が
  そのマウントを返し、場所に付ける前でもその `ptmx` を開けます（そのマスターは、あとで
  `move_mount` がマウントを付けた場所で、`TIOCGPTPEER` により端末を開きます）。作るときに `CAP_SYS_ADMIN` を
  尋ねる先は `fsopen` の呼び出し元のユーザー名前空間で、それが持ち主になります。
  その `ptmx` は
  `mount` か `FSCONFIG_CMD_CREATE` の呼び出し元のファイルシステムのユーザーとグループのもので、そこの端末を開きます。
  それを隣の `pts` に持つ devtmpfs の `ptmx` も同じです。そのバインドマウントと、`open_tree` や
  新しいマウント名前空間が作る写しは、同じ端末を見せ、どれをマウントし直しても、その devpts
  だけが変わります。端末の数は、すべての devpts を合わせて、マシンの上限まで数えます。ディレクトリの
  記述子のリンク越し（`/proc/self/fd/N/name`）に開いたファイルは、そのディレクトリからの `openat` が
  見つけるものと同じです。その devpts のデバイスの上にあり、devpts がマウントされた場所の名前を持ち、
  そのマウントを使用中にします。その上の
  ファイルを開いている間の `umount2` は `EBUSY` です。`MNT_DETACH` で切り離すと、その端末か
  その上のファイルが開いている間は残ります。Landlock のドメインには、名前で開くときも
  `TIOCGPTPEER` で開くときも、マウントされた場所で尋ねます。`/dev` やマシンの `/dev/pts` に
  置いたルールは、その中の何も許しません。

- 型が `sysfs` の `mount` と `fsopen("sysfs")` は、呼び出し元のネットワーク名前空間の sysfs を
  マウントします。ファイルは `/sys` と同じです。そのネットワーク名前空間を持つユーザー名前空間での
  `CAP_SYS_ADMIN` が要り（オプションを読む前に `EPERM`）、受け取るのは共通のフラグ（`ro`、`sync`
  など）と `source` だけで、ほかのオプションは `EINVAL` です。
  - **スーパーブロックは 1 つ**：ネットワーク名前空間ごとに 1 つで、デバイスも 1 つです。最初の
    名前空間のものは、起動時から `/sys` にあります。読み出し専用にするかと、`sync`、`dirsync`、
    `lazytime`（mountinfo に出ます）を決めるのは、それを作るマウントだけです。あとの
    `MS_RDONLY` は、そのマウントだけを読み出し専用にします。`MS_REMOUNT` は `dirsync` のほかを
    そのすべてのマウントで変え、`MS_REMOUNT | MS_BIND` は 1 つのマウントだけを変えます。
    スーパーブロックは、マウント、開いているファイル、ファイルシステムのコンテキストのどれかが
    持つあいだ残り、なくなるとその監視は終わります（`IN_UNMOUNT`）。`FSCONFIG_CMD_CREATE_EXCL` は、
    すでにあるものを断ります（`EBUSY`。`w sysfs: reusing existing filesystem not allowed` を
    記録します）。どれも持ち主は最初のユーザー名前空間なので、ほかのユーザー名前空間で `MS_BIND`
    なしの `MS_REMOUNT` は、自分のネットワーク名前空間のものでも `EPERM` です。
  - **場所**：ディレクトリーの上です（`ENOTDIR`）。同じスーパーブロックのマウントの根には、
    `/sys` も含めて重ねられません（`EBUSY`）。
  - **最初のユーザー名前空間が持たないマウント名前空間**では、すでに丸ごと見えている sysfs が
    要り、新しいものはそのロックされた読み出し専用とアクセス時刻のフラグを保ちます（`EPERM`）。
    そのとき `fsmount` は、proc ファイルシステムでも `e VFS: Mount too revealing` を記録します。
  - `chmod`、`chown`、`utimensat` はファイルとディレクトリーを変え、マシンが終わるまで
    どのマウントからもそう見えます。

- `nosymfollow` のマウントにあるシンボリックリンクは、Linux の `pick_link` と同じく
  たどりません。途中でそれを通るパスや、最後のそれをたどるパスは `ELOOP` です。どの
  呼び出しでも同じで、どの `RESOLVE_*` フラグの `openat2`、ソケットへの `connect`、
  `execve`、スクリプトのインタープリターも含みます。決めるのはリンク自身のマウントで、
  リンク先のマウントではありません。`readlink`、`lstat`、`O_NOFOLLOW` 付きの `O_PATH`、
  名前を作る、変える、消す呼び出しは、リンクそのものを見つけます。`/proc` のリンク
  （`/proc/self/fd`）は、そこのファイルへ今までどおり届きます。`mount` とマウントし直し
  （`MS_NOSYMFOLLOW`）、`fsmount` と `mount_setattr`（`MOUNT_ATTR_NOSYMFOLLOW`）で
  付けられます。バインドマウントとマウント名前空間の写しはそれを受け継ぎます。権限の
  弱い名前空間が外せないフラグには入りません。カーネルが作るファイルにも付けられます。
  proc ファイルシステム、マウントし直した `/proc` や `/dev`、それらのバインドマウント、
  新しい devtmpfs では、そこのリンク（`/proc/self`、`/proc/mounts`、`/dev/fd`、
  `/dev/stdin`、プロセスの `cwd`・`exe`・`root`・`fd` のリンク）もたどりません。

- `noexec` のマウントは、Linux の `path_noexec` と同じく何も実行しません。そこにある
  プログラム、スクリプトのインタープリター、ELF のインタープリターの `execve` は、許可の
  前に `EACCES` で、通常のファイルへの `X_OK` 付きの `access` も同じです。`/proc/<pid>/fd` や
  `map_files` のリンクなら、リンク先のファイルのマウントで決まります（`W_OK` の `EROFS` も同じです。memfd と共有メモリは
  どのマウントにも乗っていないので、どのマウントにも尋ねません。huge page のものは別です）。そこのファイルを
  `PROT_EXEC` で `mmap` すると `EPERM`、`READ_IMPLIES_EXEC` はそれに `PROT_EXEC` を足さず、
  `mprotect` もそのマッピングを実行できるようにはしません（`EACCES`。VMA に `VM_MAYEXEC`
  がありません）。カーネルが作るファイルは、Linux の `/proc` と `/dev`（`/dev` は
  systemd のもとで）と同じく `noexec` のマウントにあります。`/dev/zero` を `PROT_EXEC`
  で `mmap` すると `EPERM` ですが、そこのリンク（`/dev/fd`、`/proc/self/fd`）から
  たどったファイルはそれ自身のマウントにあります。`nodev` のマウントは、そこのデバイスを開きません（`EACCES`。
  `may_open_dev`。root でも同じです）。`nosuid` のマウントや、呼び出し元がいない
  ユーザー名前空間のスーパーブロックにあるプログラムは、set-user-ID と set-group-ID の
  ビットもファイルケーパビリティもなしに実行します（`mnt_may_suid`）。スクリプトでは、
  実際に動くファイルであるそのインタープリターについてです。
  記述子は、開いたときのマウントが今持つフラグに従います。`/proc/self/fd` のリンクでも、
  カーネルが作るファイルでも、その後にマウントし直しても、移しても、覆っても、切り離しても同じです。

- 読み出し専用のマウントや、読み出し専用のスーパーブロックのマウントは、Linux の
  `mnt_want_write` と同じところで、その前に来るエラーのあとに、書き込むものを `EROFS` で
  断ります。名前を作るもの（`O_CREAT` と `O_TMPFILE` 付きの `open`、`mkdir`、`mknod`、
  `symlink`、`link`、`AF_UNIX` ソケットの `bind`）は名前がないとわかったあと（`EEXIST` が
  先）、ディレクトリに書く許可の前（と `link` の `EXDEV`、デバイスの `mknod` の `EPERM`
  の前）です。`unlink`、`rmdir`、`rename` はディレクトリが見つかったあと、名前を探す前
  です（なので、ない名前も `EROFS` です）。通常のファイルの `O_TRUNC` 付きの `open` と、
  書き込みのために開くこと（許可と `ETXTBSY` のあと。FIFO、ソケット、デバイスは
  開けます）、`EISDIR` と `EINVAL` のあとの `truncate`、許可の確認の前の `chmod`、
  `chown`、`utimensat`、`utimes` とそのディスクリプタの形、`setxattr`、`removexattr` と
  そのディスクリプタの形、`file_setattr`、`FS_IOC_SETFLAGS`、許可の確認のあとの `W_OK`
  付きの `access` もそうです。読み出し専用のスーパーブロックは、通常のファイル、
  ディレクトリ、シンボリックリンクに書くことも許可を確かめる前に断ります
  （`sb_permission`）。`statfs` の `f_flags` は、`flags_by_mnt` と同じくマウントの
  フラグ（`ST_RDONLY`、`ST_NOSUID`、`ST_NODEV`、`ST_NOEXEC`、`ST_NOATIME`、
  `ST_NODIRATIME`、`ST_RELATIME`）を返し、`flags_by_sb` と同じくスーパーブロックの
  `sync` と `mand`（`ST_SYNCHRONOUS`、`ST_MANDLOCK`）も、どのマウントで付けたかに
  よらず返します。名前空間のファイルには、それ自身のバインドマウントのもの以外はありません。
  `/proc` と `/dev` は、Linux がそれをマウントするときのフラグで
  始まります。`/proc` と `/dev/mqueue` は `nosuid`・`nodev`・
  `noexec`・`relatime`、`/dev/pts` は `nosuid`・`noexec`・`relatime`、ほかの `/dev`
  （devtmpfs）は systemd がマウントするのと同じく `nosuid`・`noexec`・`relatime` です。
  `/dev/shm` は、systemd がマウントするのと同じく、起動したときから `/dev` の上にある
  tmpfs です（`mode=01777`、`nosuid`、`nodev`）。C ライブラリの POSIX 共有メモリと
  セマフォはここにファイルを作ります。アンマウントも、上へのマウントもできます。`/proc/self/fd` のリンクはそのファイルの
  ものを返し、カーネルの内部のマウント（パイプ、ソケット、匿名 inode、pidfs、memfd、
  secretmem、`mq_open` で開いたキュー）は `ST_VALID` だけです。

- `MS_SHARED`、`MS_PRIVATE`、`MS_SLAVE`、`MS_UNBINDABLE` 付きの `mount`（`MS_REC` が
  あればターゲットの上のマウントも）は、`do_change_type` の確認のあと、マウントの伝播の
  種類を変えます。マウントのルートであること（`EINVAL`）、種類が 1 つでほかのフラグが
  ないこと（`EINVAL`）、マウントの名前空間に対する `CAP_SYS_ADMIN`（`EPERM`）が要ります。
  共有マウントはピアグループに入り（どれにもなければ空いているいちばん小さい番号の新しい
  もの）、バインドできないものではなくなります。ほかの種類にするとグループから出ます。
  そのスレーブはピアに、ピアが残っていなければそのマウントのマスターにつきます。
  `MS_SLAVE` は、ピアがあれば元のグループの、なければマスターのスレーブにし、
  `MS_PRIVATE` と `MS_UNBINDABLE` はマスターをなくします。`/proc/self/mountinfo` は
  Linux の `show_mountinfo` と同じく、それを `shared:N`、`master:N`、`propagate_from:N`、
  `unbindable` で示します。新しいマウント名前空間への写しは写したマウントのピアで、
  ユーザー名前空間がほかのものならそのスレーブです。外したマウントや、名前空間が
  終わったマウントも、同じようにピアグループから出ます。

- 共有マウントの上へのマウント、バインドマウント、移動は、Linux の `propagate_mnt` と
  同じく伝播します。そのピアグループが届くほかのマウント（ピア、スレーブ、そのスレーブ。
  どのマウント名前空間のものも）のうち、ルートがその場所を含むものそれぞれに、新しい
  マウントの写しがそこにできます。ピアの写しは新しいマウントのピアで、スレーブの写しは
  そのスレーブです。スレーブが共有なら、写しは新しいピアグループで共有になります。ほかの
  ユーザー名前空間の名前空間への写しはロックされ、その場所にすでにあるマウントは写しの
  ルートの上に移ります。共有マウントの下でのマウントの解除は、`propagate_umount` と同じく、
  それらの同じ場所にあるマウントも外します。ただし、ほかのマウントが上にあるものは残します
  （ルートの上のマウントは、その場所に移ります）。外した場所のものはロックが外れ
  （`propagate_mount_unlock`）、その下のロックされたものは親と一緒にだけ外れます
  （`handle_locked`）。`MNT_DETACH` がなければ、そのどれかで
  開いているファイルがあると、解除は `EBUSY` です（`propagate_mount_busy`）。スレーブ自身の
  マウントは、そのスレーブには届き、マスターには届きません。

- `MS_MOVE` 付きの `mount` は、Linux master の `do_move_mount` と同じ確認のあと、
  マウントを動かします。ソースがあること（ないか空なら `EINVAL`）、最後のリンクを
  たどって探したソースがマウントのルートであること（`EINVAL`）、ディレクトリーは
  ディレクトリーの上に、ファイルはファイルの上に置くこと（`EINVAL`）を確かめ、
  そのあと名前空間のルート、ロックされたマウント、共有マウントの上のマウントは
  `EINVAL`、バインドできないマウントを含む木を共有マウントの上に置くのも `EINVAL`、
  そのマウント自身かその上のマウントの上に置くのは `ELOOP` です。マウントは、上の
  マウントとともにターゲットにあるものの上に行き、元の場所には下のディレクトリーが
  また見えます。共有マウントの上では、それぞれが共有になります（どのピアグループにも
  なければ新しいものに入ります）。その中のルートと作業ディレクトリーも一緒に動きます。

- `pivot_root`（Linux master の `path_pivot_root`）は、2 つのパスを、リンクをたどって
  ディレクトリーとして新しいルートから探します。そのあと、マウント名前空間に対する
  `CAP_SYS_ADMIN` と、ファイルへのアクセスを扱う Landlock のドメインがないこと
  （`EPERM`）が要ります。`put_old`・新しいルートの下・呼び出し元のルートの下に共有
  マウントがあるか、新しいルートがロックされていれば `EINVAL`、新しいルートや `put_old`
  がルートのマウントにあれば `EBUSY` です。ルートと新しいルートはマウントのルートで、
  `put_old` は新しいルートかその下に、新しいルートはルートの下にあることが要ります
  （`EINVAL`）。新しいルートのマウントは上のマウントとともにルートの場所に入り、古い
  ルートはその木の残りとともに `put_old` に行きます。古いルートのロックは新しいルートが
  引き継ぐので、新しいユーザー名前空間のマウント名前空間でも古いルートを外せます。
  名前空間の中で、ルートか作業ディレクトリーが古いルートだったプロセスはどれも新しい
  ルートに移り（`chroot_fs_refs`）、ほかのプロセスのものはそのマウントとともに動きます。
  `pivot_root(".", ".")` は古いルートを新しいルートの上に重ね、それを
  `umount2(".", MNT_DETACH)` で外せます。

- `open_tree`（Linux master の `vfs_open_tree`）は、まずフラグを確かめ（知らない
  もの、写しなしの `AT_RECURSIVE`、再帰的な写しなしの `OPEN_TREE_DROP_MNTNS_MOUNTS`
  は `EINVAL`）、`OPEN_TREE_CLONE` にはマウント名前空間に対する `CAP_SYS_ADMIN` を
  求め（`EPERM`）、そのあとパスを探します。最後のリンクは `AT_SYMLINK_NOFOLLOW`
  がなければたどり、`AT_EMPTY_PATH` があれば空のパスは `dfd` 自身です。ファイルの
  `O_PATH` のディスクリプタを返します。その状態フラグは `O_PATH` だけで（`dentry_open`）、
  memfd、パイプ、ソケット、消したファイルも、`/proc` や `/dev/fd` のディスクリプタの
  リンクを通して開けます。`OPEN_TREE_CLONE` ではそのマウントの写し
  （`AT_RECURSIVE` があれば、バインドマウントと同じく下のマウントも）を、自分だけの
  木として返します。この木にはどのパスからも mountinfo からも届かず、`move_mount`
  でつながなければディスクリプタを最後に閉じたときになくなります。ディスクリプタからの
  パスは写しの中に入り、`..` はその根にとどまります。`/proc` と `/dev` に生成されるものは、
  ディレクトリもファイルも、バインドマウントが見せるとおりに写します。memfd、パイプ、
  ソケットは、だれにも写さない内部のマウントにあります（`EINVAL`）。ほかのマウント名前空間の
  ファイルも写しません（`EINVAL`）。消したファイルや
  ディレクトリは、どの木にも入らない写しの根になります。ディスクリプタのリンクと、それを
  通して開いたファイルのリンクは `/ (deleted)` と読め、`fstat` はリンクのないファイルを見せ、
  そこからの `linkat` は `EXDEV`、`move_mount` はどこにも付けません（`ENOENT`。ファイルを
  ディレクトリに、またはその逆は `EINVAL`）。消したディレクトリは、その写しも `.` で開いた
  ディスクリプタも、`.` と `..` を含めて何も並べず、名前を作りません（`ENOENT`）。
  `OPEN_TREE_NAMESPACE` には
  呼び出し元のユーザー名前空間での `CAP_SYS_ADMIN` が要り（パスを探す前に
  `EPERM`）、そのユーザー名前空間が持つ新しいマウント名前空間のディスクリプタを
  返します（Linux master の `create_new_namespace`）。`/proc/<pid>/ns/mnt` を開いた
  ものと同じく `mnt:[...]` で、`setns` で入れます。そのルートは、名指したディレクトリを
  根とするマウントの写しで（ファイルなら `ENOTDIR`）、`AT_RECURSIVE` があれば下の
  マウントも写します。写しは、どの mountinfo にも出ない下のマウント（Linux の nullfs
  の写し）の上に載ります。呼び出し元の名前空間のルートがロックされていれば、ルートも
  ロックされます。別のユーザー名前空間が持つマウント名前空間からでは、写しはピアでなく
  スレーブになり、下のバインドできないマウントも写し、どの写しもフラグごとロックされ
  （`lock_mnt_tree`）、ディレクトリの下にマウントがあるマウントの `AT_RECURSIVE` なしの
  写しは `EINVAL` です。

- `move_mount`（Linux master のもの）は、マウント名前空間に対する
  `CAP_SYS_ADMIN`（`EPERM`）と、知っているフラグ（`EINVAL`。`MOVE_MOUNT_BENEATH` と
  `MOVE_MOUNT_SET_GROUP` の両方も）を求め、ターゲット、ソースの順に探します。それぞれ
  `MOVE_MOUNT_*_SYMLINKS` があるときだけ最後のリンクをたどり、`MOVE_MOUNT_*_EMPTY_PATH`
  があれば空のパスはディスクリプタ自身です。Landlock のドメインでは `EPERM` です。
  パイプ、memfd、名前空間のディスクリプタなど、カーネルの内部のマウントにあるソースは、
  どのマウントのルートでもないので `EINVAL` です。外されて、開かれているだけの
  マウントも動かせません（`EINVAL`）。
  マウントを `MS_MOVE` と同じく動かすか、`open_tree` の木をつなぎます。つなげるのは
  その根だけで（`EINVAL`）、自分の木の上にはつなげず（`EINVAL`）、名前空間のマウントは
  切り離された木の上には行きません（`EINVAL`）。`MOVE_MOUNT_BENEATH` では、ソースは
  ターゲットのいちばん上のマウントの下、そのマウントの親の上に入り、いちばん上のマウントは
  ソースのルートの上に載ったまま残ります（`MNT_TREE_BENEATH` 付きの `do_move_mount`）。
  ターゲットはほかのマウントの上にあるマウントのルートであること（`EINVAL`）が要ります。
  Linux master の ccfac16e0be5 からは、空の名前空間の nullfs の上のマウントのように、
  名前空間のルートでもかまいません。そのあと移動の確認をその親について行います。
  ソースがいちばん上のマウントの木の中にあるときは `EINVAL` で、共有の親がソースの
  写しを、いちばん上のマウントかソースのルートの上に伝えてしまうとき
  （`propagation_would_overmount`）も `EINVAL` です。いちばん上のマウントが
  ロックされていれば、そのロックはソースに移るので、いちばん上のマウントはそのあと
  外せます。
  `MOVE_MOUNT_SET_GROUP` は、ターゲットを
  ソースのピアグループに入れます（`do_set_group`）。どちらもマウントのルートで、同じ
  スーパーブロックのもの、ターゲットのルートはソースのルートかその下、ターゲットは
  プライベート、ソースは共有かスレーブであることが要ります（`EINVAL`）。

- `fsopen`、`fsconfig`、`fsmount`、`fspick`（Linux master の `fs/fsopen.c`）は、
  ファイルシステムのコンテキストを通して tmpfs、BPF ファイルシステム、
  proc ファイルシステム、devpts を作り、sysfs とカーネル自身の devtmpfs をもう一度マウントします。コンテキストはディスクリプタ
  （`anon_inode:[fscontext]`）で、`fsconfig` が中身を入れて操作します。
  `fsopen` はマウント名前空間に対する `CAP_SYS_ADMIN`（`EPERM`）と知っているフラグ
  （`EINVAL`）を求め、それら以外の型は `ENODEV` です。`fsconfig` はコマンドごとの
  引数（`EINVAL`。知らないコマンドは `EOPNOTSUPP`）、次にディスクリプタ（`EBADF`。
  ほかのファイルなら `EINVAL`）を確かめます。`mount` が受け取るパラメーターを 1 つずつ
  同じ確認で受け取り、断ったものごとに Linux が記録するメッセージを、ディスクリプタの
  `read` が古い順に返し（`e tmpfs: Bad value for 'size'`、`e tmpfs: Unknown parameter
  'x'` など）、なくなると `ENODATA` です。メッセージは型の名前で始まり、`/dev` では
  `devtmpfs` です。`fsopen("devtmpfs")` のコンテキストが返すのは、知らないパラメーターの
  メッセージだけです（Linux 7.4 と同じ）。`FSCONFIG_CMD_CREATE` はスーパーブロックを
  作り（ユーザー名前空間に対する `CAP_SYS_ADMIN`、`EPERM`）、そのあとコンテキストは
  パラメーターを受け取りません（`EBUSY`）。proc ファイルシステムのユーザー名前空間は
  呼び出し元の PID 名前空間を持つものです。そのオプションは `mount` が proc に受け取るもの
  です。`fsmount` はフラグとマウントの属性を確かめ（`EINVAL`）、proc ファイルシステムと sysfs では
  次に `mount_too_revealing`（`EPERM`）と、`mount` が proc でできないもの（`EOPNOTSUPP`）を確かめ、
  `open_tree` と同じ切り離された木にそれをマウントします（スーパーブロックを作る前は
  `EINVAL`、マウントしたあとは `EBUSY`）。`move_mount` でそれをつなげ（proc ファイル
  システムはカーネル自身の `/proc` の上にも。そのパスでも、`MOVE_MOUNT_T_EMPTY_PATH` を付けて
  そのディスクリプタやそこにある作業ディレクトリでも指せます）、コンテキストは
  そのあとそれをマウントし直すものになります。`FSMOUNT_NAMESPACE`（Linux master で
  新しいもの、0209e31659d6）を付けると、
  代わりに呼び出し元のユーザー名前空間での `CAP_SYS_ADMIN` を求め（`EPERM`）、`open_tree` の
  `OPEN_TREE_NAMESPACE` と同じく新しいマウント名前空間のディスクリプタを返します。そのルートは
  新しいマウントで、呼び出し元のマウント名前空間を別のユーザー名前空間が持つときは、フラグごと
  ロックされます。名前空間を求めるのはマウントを作ったあとなので、断られてもコンテキストは
  使われた状態になります（それからは `EBUSY`）。まず呼び出し元のユーザー名前空間のマウント
  名前空間の上限を見て（`ENOSPC`）、次に `CLONE_NEWNS` を残さない Landlock のドメインを
  見ます（`EPERM`）。こうして作った proc ファイルシステムは作ったプロセスの PID 名前空間を
  見せ、そのディスクリプタは最後に閉じるまで切り離されたマウントを保ちます
  （`dissolve_on_fput`）。`fspick` は、カーネル自身の `/proc` と `/dev` も含めて、
  マウントのスーパーブロックのコンテキストを返し（マウントのルートでなければ `EINVAL`）、
  そのマウントが外れたあともスーパーブロックを持ち続けます。そのあとの設定し直しは、ほかの
  マウントから見えるそのスーパーブロックを変え、同じ場所にあとからマウントされたファイル
  システムは変えません。その `FSCONFIG_CMD_RECONFIGURE` は、名前を挙げた
  フラグと、tmpfs や `/dev` のオプションを `MS_REMOUNT` と同じく変えます（スーパーブロックの
  ユーザー名前空間に対する `CAP_SYS_ADMIN` がなければ `EPERM` で、コンテキストは失敗した状態になり、
  それからは `EBUSY` です）。`fsmount` や前の設定し直しより前に渡したフラグは、名前を挙げた
  ことだけが残り、値は残りません。そのため次の設定し直しは、渡し直さなかったもの（`sync`）を
  消し、`dirsync` を渡していれば `EINVAL` です。

- `mount_setattr`（Linux master のもの）は、フラグ（`EINVAL`）、次に
  `struct mount_attr`（1 ページを超えるか、その後ろに 0 でないバイトがあれば `E2BIG`、
  32 バイト未満なら `EINVAL`）、マウント名前空間に対する `CAP_SYS_ADMIN`（`EPERM`）、
  伝播の種類が 1 つまでで知っている属性であること（`EINVAL`）、アクセス時刻の設定は
  `MOUNT_ATTR__ATIME` をすべて消すときだけであること（`EINVAL`）を確かめます。何も
  変えないものは、探す前に 0 です。マウントのルート（`EINVAL`）で、名前空間のものか
  切り離された木の根であれば、そのマウントのフラグを付けたり消したりし、
  `AT_RECURSIVE` があれば下のマウントのものも、すべてかどれも変えないかです。ロック
  されたフラグが変わるなら `EPERM`、書き込みのために開いたファイルがあって読み出し専用に
  するなら `EBUSY` です。そのあとマウントは伝播の種類を受け取ります。`open_tree_attr` は、
  同じ変更をディスクリプタのマウントに加える `open_tree` で、変更に失敗すれば
  ディスクリプタはまたなくなります。

- マウントはそれぞれ、マシンが終わるまで一意な ID（`mnt_id_unique`。`1 << 31` の次
  から、作った順で、名前空間の写しは `copy_tree` がたどる順）を持ち、マウント
  名前空間もそれぞれ ID（最初のものは 8）を持ちます。`listmount`（Linux master の
  もの）はフラグ・数・配列（`EINVAL`、`EOVERFLOW`、`EFAULT`）と `struct mnt_id_req`
  （`E2BIG`、`EINVAL`）を確かめ、呼び出し元のルート（`LSMT_ROOT`）かマウント（ない
  なら `ENOENT`）から届くマウントの ID を、最後に渡された ID のあとから順に
  （`LISTMOUNT_REVERSE` なら逆順に）返します。名前空間は呼び出し元のものか、名前空間の
  ファイルか ID で示すものです（`ENOENT`、`EBADF`、`EINVAL`。ほかのものは、それに
  対する `CAP_SYS_ADMIN` があるときだけです）。`statmount` はその 1 つ、または
  `STATMOUNT_BY_FD` ならディスクリプタのファイルのマウントについて、スーパーブロックの
  デバイス・型・フラグ、マウントの ID・属性・伝播、そのルートと呼び出し元のルートから
  見たマウントポイント、型の名前、オプションそのものとその配列、ソース、名前空間の ID を、
  求められたとおりに返します（`mask`、`supported_mask`）。文字列に足りないバッファは
  `EOVERFLOW`、呼び出し元のルートから届かないマウントは `CAP_SYS_ADMIN` がなければ
  `EPERM` です。

- 名前空間のファイルは、nsfs の `ioctl` 要求を受け取ります。`NS_GET_NSTYPE` はその
  `CLONE_NEW*` フラグを返します。`NS_GET_USERNS` はそれを所有するユーザー名前空間
  （ユーザー名前空間ならその親）を、`NS_GET_PARENT` はユーザー名前空間か PID 名前空間が
  作られた名前空間（ほかの種類なら `EINVAL`）を、close-on-exec で開きます。どちらも、
  呼び出し元自身のものかその下でなければ `EPERM` です。`NS_GET_OWNER_UID` は、ユーザー
  名前空間を作ったユーザーの ID を、呼び出し元の名前空間での値で返します。
  `NS_GET_PID_FROM_PIDNS` は、その PID 名前空間が引数の番号を付けたタスクの、呼び出し元の
  PID 名前空間での番号を返します。`NS_GET_PID_IN_PIDNS` は逆に、呼び出し元での番号を
  その PID 名前空間での番号に読み替えます。`NS_GET_TGID_FROM_PIDNS` と
  `NS_GET_TGID_IN_PIDNS` は、代わりにそのプロセスの番号を返します。回収されたタスクと、
  相手の名前空間が番号を付けていないタスクは `ESRCH` です。これは Linux 7.1 以降と同じ
  です（725ecd80688b。x86-64 の CI ランナーのカーネルにも入っています。どのタスクにもない
  番号に Linux 7.0 が返す `ENOTTY` は誤りです）。マウント
  名前空間では、`NS_GET_MNTNS_ID` がその ID を、`NS_MNT_GET_INFO` が ID とマウントの数を
  返します。`NS_MNT_GET_NEXT` と `NS_MNT_GET_PREV` は、呼び出し元が `CAP_SYS_ADMIN` を
  持つもののうち、ID が次に大きいものと次に小さいもの（なければ `ENOENT`）を開き、同じ
  情報を返します。これを使えるのは、最初の PID 名前空間にいて、それに対する
  `CAP_SYS_ADMIN` を持つ呼び出し元だけです（`EPERM`）。ほかの種類の名前空間には、
  どれも `EINVAL` です。`NS_GET_ID` は、どの種類の名前空間でもその ID を返します。ID は、
  最初の名前空間の 1〜8 のあと、全種類で 1 つの番号を順に使います。

- `listns` は、いまある名前空間の ID を順に返します。`struct ns_id_req` の ID より後の
  もので、求めた種類（0 ならすべて）のものです。ユーザー名前空間の ID か
  `LISTNS_CURRENT_USER` を渡すと、それが所有するものだけです（その ID のものがなければ
  `EINVAL`）。渡した ID より後に何もなければ `ENOENT` です。最初の PID 名前空間にいて、
  それに対する `CAP_SYS_ADMIN` を持つ呼び出し元のほかには、自分がいる名前空間だけを
  見せます。Linux master と同じです（8d76afe84fa2）。フラグと予備の欄は `EINVAL`、知らない
  種類は `EOPNOTSUPP`、100 万個を超える数は `EOVERFLOW` です。
  ユーザー名前空間は、タスクがその中にいる間、`/proc/<pid>/ns` のリンクを開いたファイル
  （`O_PATH` でも）かそのマウントがある間、それが所有する名前空間が一覧に出ている間、
  一覧に出ます。その中で開いたファイルやソケットが残しているだけのものは出ません。
  ほかの種類は[制限](limitations.md)にあります。

- `umount2` は、ターゲットを探す前にフラグを確かめます（`EINVAL`）。最後のリンクは
  `UMOUNT_NOFOLLOW` がなければたどり、パスの始まりの上のマウントにも入ります
  （`LOOKUP_MOUNTPOINT`）。`/proc/<pid>/cwd`、`root`、`fd/<n>` など `/proc` のリンクは、
  `mount` のパスでも、そのファイルのマウントにつながり、別のマウント名前空間へのリンクは
  `EINVAL`（マウントを変える権限がなければ `EPERM`）です。そのあと Linux の `can_umount` と `do_umount`
  と同じく、マウント名前空間に対する `CAP_SYS_ADMIN`（`EPERM`）、その名前空間のマウントの
  ルートで、ロックされていないこと（`EINVAL`）、`MNT_FORCE` にはスーパーブロックのユーザー
  名前空間での `CAP_SYS_ADMIN`（`EPERM`）、ファイルへのアクセスを扱う Landlock のドメインが
  ないこと（`EPERM`）が要ります。開いたファイル（`O_PATH` のものとマッピングも）・作業
  ディレクトリ・ルートが使っているマウントや、上にほかのマウントがあるマウントは `EBUSY`
  です。マウントを上へ動かして重ねる前に入った作業ディレクトリやルートは、Linux と同じく
  下のマウントに残り、動かしたマウント（ほかのマウントの下へ動かしたものも）の中のものは
  そのマウントに残ります。ただし `MNT_DETACH` は、それと上のマウントをすぐに外し、
  開いたファイルは読み書きできるままで、`/proc/<pid>/fd` と `maps` ではマウントのルートから
  名付けます。外れた各マウントは、載っていたマウントから
  離れます（`umount_mnt`）。
  その上の作業ディレクトリやルートはそこに残り、そこからの名前はそのまま届きます。ルートが
  そのマウントにないとき、`getcwd` は `(unreachable)` を付けて示します。どれも、Linux の
  `struct path` と同じく入ったときのマウントの上にあり、上にマウントを重ねる前に入ったものは
  下のマウントに残ります。`MNT_EXPIRE`（`MNT_FORCE` や `MNT_DETACH` 付き、呼び出し元のルートでは
  `EINVAL`）は、だれも使っていないマウントに印を付け（`EAGAIN`）、次の呼び出しで外します。
  Linux の `mntput` と同じく、マウントで終わる探索やその上のファイルを閉じることで印は
  消えます。`MNT_DETACH` なしの呼び出し元のルートには、そのスーパーブロックのユーザー
  名前空間に対する `CAP_SYS_ADMIN` が要り（`EPERM`）、マウントされたまま、
  スーパーブロックを読み出し専用にマウントし直します（`do_umount_root`。マウントし直しが
  `EBUSY` になるときは `EBUSY`）。`FSMOUNT_NAMESPACE` や `OPEN_TREE_NAMESPACE`
  で作った名前空間のルートは、Linux master と同じく下の空の nullfs から外れます。その上の
  マウントもそれぞれ、載っていたマウントから離れて外れます。そこにルートや作業ディレクトリが
  あるものはそのまま残りますが、ルートからほかのマウントにはもうたどり着かず、その
  `mountinfo` にはどれも出なくなります。あとから名前空間に入ったプロセスは nullfs を
  見ます（使われているあいだや上にマウントがあるあいだは、`MNT_DETACH` がなければ
  `EBUSY`）。

- `unshare` は、Linux と同じく `CLONE_FILES` ならスレッドに自分のディスクリプター表を、
  `CLONE_FS` なら自分の作業ディレクトリーと umask を与えます。`CLONE_THREAD`、
  `CLONE_SIGHAND`、`CLONE_VM` は、分けるものがなければ成功し、Linux と同じ場合に
  `EINVAL` です。プロセスにほかのスレッドがあるとき、ほかのプロセスとシグナルの扱いを
  共有しているとき（`CLONE_SIGHAND`）、ほかのプロセスとメモリーを共有しているとき
  （`CLONE_THREAD` なしの `CLONE_VM`）です。`CLONE_SYSVSEM`（と `CLONE_NEWIPC`）は、
  終了と同じくセマフォーの undo リストを離れます。名前空間のフラグは、次のとおりスレッドに
  新しい名前空間を与えます。

- スレッドは、Linux の `nsproxy` と同じく自分の名前空間を持ちます。UTS・IPC・マウント・
  cgroup・time・PID・ネットワーク・ユーザーの名前空間は自分のものです（ユーザーの名前空間は
  資格情報が持ちます）。`CLONE_NEWUTS`、`CLONE_NEWIPC`、`CLONE_NEWNS`、`CLONE_NEWCGROUP`、
  `CLONE_NEWTIME`、`CLONE_NEWPID`、`CLONE_NEWNET`、`CLONE_NEWUSER` を付けた `unshare` は
  スレッドに新しい名前空間を与え、`clone` も子に（`CLONE_NEWPID` と `CLONE_NEWUSER` を
  除いてスレッドにも）与えます（`CLONE_NEWTIME` は `clone3` で付けます）。新しいユーザーの
  名前空間には特権が要りません。ほかの名前空間には、そのときスレッドが持つユーザーの名前空間での
  `CAP_SYS_ADMIN` が要り（なければ `EPERM`）、いっしょに作る新しいユーザーの名前空間が
  それを与えます。新しい UTS 名前空間はホスト名と
  ドメイン名の写しで始まり、その後の `sethostname` と `setdomainname` はその名前空間だけを
  変えます。新しいマウント名前空間は、マウントごとに新しい ID の写しを同じファイルシステムに
  持って始まり、新しい名前空間のユーザー名前空間がほかのものならそれをロックします
  （`lock_mnt_tree`）。その中の `mount` と `umount2` は、その名前空間のマウントだけを変え
  ます。スレッドのルートと作業ディレクトリは同じパスのまま写しの上に移ります。
  `unshare` の `UNSHARE_EMPTY_MNTNS` か `clone3` の `CLONE_EMPTY_MNTNS`（Linux master で
  新しいもの、9d4e752a24f7。どちらも `CLONE_NEWNS` を兼ねます）では、代わりに空で始まり
  ます。マウントはルートの nullfs ひとつだけで、それは名前のない空のディレクトリー
  （モード `0555`）です。root でも、そこに何も作れず（`ENOENT`）、何も変えられません
  （`EPERM`）。`statfs` の種類は `NULL_FS_MAGIC` です。スレッドのルートと作業ディレクトリーはそのルートになります。chroot した
  スレッドはそれでルートの外に出るので、自分のユーザー名前空間での `CAP_SYS_CHROOT` が
  要ります（`EPERM`）。ルートの上にマウントしても、スレッドはその下の nullfs にいたままです。
  新しい time 名前空間は、スレッドの子が入るものです。メモリーを共有しない子は
  それに入り、スレッドもプログラムを実行するとそれに入ります。新しい time 名前空間は、作った元の
  名前空間のオフセットを持って始まります。`/proc/<pid>/timens_offsets` は、プロセスの子が入る
  名前空間のオフセットを示し、タスクが入るまではそれを設定します（入った後は `EACCES`）。書くのは
  時計（`monotonic` か `1`、`boottime` か `7`）と秒とナノ秒の行を 2 行までで、名前空間を持つ
  ユーザーの名前空間での `CAP_SYS_TIME` が要ります（`EPERM`）。行になっていなければ `EINVAL`、
  時計が 0 より前か `KTIME_MAX` の半分より後になるなら `ERANGE` です。タスクが読む単調時計
  （coarse と raw も）と起動時刻の時計は、その名前空間のオフセットだけ動き、そのタスクが読む
  `/proc/uptime`、`sysinfo` の稼働時間、`/proc/<pid>/stat` の開始時刻も同じで、`/proc/stat` の
  起動時刻（`btime`）はその分だけ早くなります。実時間の時計は
  動きません。それらの時計での絶対時刻も待つ側の時計のもので、`clock_nanosleep`、
  `timer_settime`、`timerfd_settime`、`FUTEX_WAIT_BITSET`、`futex_waitv`、futex2 の
  `futex_wait` の待ちは、待つ側の時計がその時刻になると終わります。io_uring も Linux の master と
  同じくそうで、`IORING_TIMEOUT_ABS` のタイムアウトの時刻は出した側が読むその時計のもの、更新の時刻は
  更新するタイムアウトの時計のもの、`IORING_ENTER_ABS_TIMER` の待ちの時刻はリングの時計のものです。
  `clone` は、Linux と同じく
  `CLONE_FS` 付きの `CLONE_NEWNS` と `CLONE_SYSVSEM` 付きの `CLONE_NEWIPC` を `EINVAL`
  で断ります。`/proc/<pid>/ns`（と `/proc/thread-self/ns`、`/proc/<pid>/task/<tid>/ns`）
  には Linux と同じ 10 個のリンクがあり、`uts:[4026531838]` のように読めます。最初の
  名前空間は Linux の固定の番号を持ち、新しい名前空間は作った順に番号が付きます。リンクを
  開くと名前空間のファイルになります。これはハンドルで、読み書きは `EINVAL`、シークは
  `ESPIPE` で、inode はその番号です。`setns` は、そのファイルの名前空間（`nstype` は
  その種類か 0）か、pidfd のプロセスの名前空間のうち `nstype` で指定したものに入ります。
  確かめる中身と順番は Linux と同じです。ユーザーの名前空間は、スレッド自身のものでも、
  メモリーか作業ディレクトリーをほかと共有するスレッドでもいけず（`EINVAL`）、自分のものでの
  `CAP_SYS_CHROOT` なしに chroot したスレッドでもいけず（`EPERM`）、その中での
  `CAP_SYS_ADMIN` が要ります。その後の確認も、スレッドがいま持つケーパビリティを尋ねます
  （すべての確認が通るまで、何もスレッドのものにならないためです）。time 名前空間は
  スレッドがメモリーの中でひとりであること（`EUSERS`）、マウント名前空間は、それだけで
  入るときもほかの種類と入るときも、ほかのスレッドと共有しない作業ディレクトリー（`EINVAL`）と、`CAP_SYS_CHROOT`
  （スレッドがこれから入るユーザーの名前空間、つまり一緒に入るものか、なければ自分のもので）、
  どの名前空間も、それを持つユーザーの名前空間と、スレッドがこれから入るユーザーの名前空間での
  `CAP_SYS_ADMIN`（`EPERM`）が要り、PID 名前空間はスレッド自身のものか、その中のものでなければなりません
  （`EINVAL`）。ユーザーの名前空間に入ったスレッドは、その中のすべてのケーパビリティを
  持ちます。マウント
  名前空間に入ると、作業ディレクトリーはその root に移り、PID 名前空間に入ると、それが
  スレッドの子に番号を付ける名前空間になり、ネットワーク名前空間に入ると、それが
  スレッドが新しく作るソケットの名前空間になります。新しく作れない名前空間は
  [制限](./limitations.md)を見てください。

- 新しいユーザーの名前空間は、Linux の `create_user_ns` と同じく、スレッドのものの中に
  入れ子になり、その実効ユーザーが持ち主です（そのユーザーかグループに中での ID がないか、
  スレッドが chroot していれば `EPERM`、32 段を超えると `ENOSPC`）。スレッドはその中と、
  いっしょに作った名前空間ですべてのケーパビリティを持ちます。securebits のうち、作っても
  入っても残るのは `SECBIT_EXEC_RESTRICT_FILE` と `SECBIT_EXEC_DENY_INTERACTIVE` と
  そのロックだけです。カーネルは ID を最初のユーザーの名前空間のものとして
  持ち、システムコールは呼び出し元の名前空間の対応表で ID を受け渡しします。対応のない ID は
  65534（`overflowuid`）に見え、渡すと `EINVAL` です。これは `get*id` と `set*id`、
  `setgroups`、`getgroups`、`stat` と `statx`、`chown` の仲間、シグナルと `waitid` の
  `si_uid`、`SCM_CREDENTIALS` と `SO_PEERCRED`、`shmctl` と `semctl`、
  `/proc/<pid>/status`、コアで同じです。`set*id`・`access`・exec のケーパビリティの規則でのルートは、名前空間が 0 に
  対応させる ID で、持ち主かグループに対応のない set-user-ID のプログラムは呼び出し元の
  ままで動きます。ケーパビリティは、Linux の `cap_capable` と同じく、スレッド自身の
  ユーザーの名前空間と、その実効ユーザーが作った入れ子の名前空間で効きます。ファイルには
  名前空間がその持ち主とグループに対応を持つときだけ、名前空間（ホスト名の設定、`setns`、
  `SIOCSIFFLAGS`、System V の共有メモリとセマフォー）にはそれを持つユーザーの名前空間でのもの、ほかの
  プロセス（`kill`、`ptrace` のアクセス、優先度、リソース制限）にはそのユーザーの名前空間での
  もの、マシン全体（`RENAME_WHITEOUT`、リアルタイムのスケジューリング、`vhangup`、`trusted.*` の属性
  など）には最初のユーザーの名前空間でのものだけが効きます。`/proc/<pid>/uid_map` と
  `gid_map`（と後述の `projid_map`）は、タスクのユーザーの名前空間の範囲を、下の ID を読み手の名前空間のもの
  （自分の名前空間なら親のもの）で読みます。書き込みは、3 つの数の行を 340 行までの 1 回だけで、
  確かめる中身と順番は Linux の `proc_uid_map_write`・`map_write`・`new_idmap_permitted` と
  同じで（数は 32 ビットで、前の `+` は 1 つまで。ほかは `EINVAL`）、ファイルを開いたときの資格情報（`file->f_cred`）で確かめます。その名前空間かその親で、
  中での `CAP_SYS_ADMIN` を持って開いたものに書け、持ち主は
  自分の実効 ID だけを対応させられます（グループは `setgroups` を `deny` にしてから）。
  ほかの対応には親での `CAP_SETUID` か `CAP_SETGID` が、開いた側にも書き込むスレッドにも要り、
  親のルートの対応には開いた側の `CAP_SETFCAP` が要ります。`/proc/<pid>/setgroups` は `allow` か `deny` を読み、gid の
  対応表より前に書けます。`setgroups` には、それが `allow` で gid の対応表があることが要ります。
  これらのファイルは、開いたときにタスクがいたユーザーの名前空間を（`proc_id_map_open`）、
  先頭から読むたびにそのときの中身で、範囲ごとに 1 行ずつ読みます。書き込みは先頭からでなければ
  ならず、ファイル位置を書いた分の後ろに進めるので、そのあとの読み込みはそこから続きます。

- 新しい PID 名前空間は、Linux と同じく、スレッドの子に番号を付ける名前空間です。
  スレッド自身は元の名前空間に残り、`pid_for_children` のリンクは、最初の
  プロセスができる前でもそれを開きます。最初のプロセスは、子がその名前空間に入るどれかの
  スレッドの最初の子で、名前空間の init になり、番号は 1 です。子が新しい名前空間に
  入る状態での 2 度目の `CLONE_NEWPID` は `EINVAL` で、そのときのスレッドの作成も、
  プロセスと別に番号が付くことになるので `EINVAL` です。スレッド自身の PID 名前空間を持つのが、
  スレッドのユーザー名前空間でもその上のものでもないときも `EINVAL` です。Linux の 32 段（最初の名前空間を
  0 段目とします）より深い名前空間は `ENOSPC` です。プロセスやスレッドは、自分の
  名前空間と、それを含む名前空間のそれぞれで番号を持ち、ほかのプロセスを自分の名前空間の
  番号で見ます。名前空間の外のプロセスは 0 で、名前空間が配っていない番号は何も指しません。
  これは `getpid`、`gettid`、`getppid`、`getpgid`、`getpgrp`、`getsid`、`setsid`、
  `setpgid`、`kill`、`tkill`、`tgkill`、`rt_sigqueueinfo`、`rt_tgsigqueueinfo`、`wait4`、
  `waitid`、`pidfd_open`、`getpriority`、`setpriority`、`ioprio_get`、`ioprio_set`、
  `sched_*` の呼び出し、`prlimit64`、`capget`、`capset`、`get_robust_list` でも、`clone`
  が返して書き込む ID、`set_tid_address` が返す ID、シグナルの `si_pid`（外からなら 0）でも、
  `F_SETOWN`、`F_GETOWN`、`F_GETLK` の `l_pid`、`TIOCGPGRP`、`TIOCSPGRP`、`TIOCGSID`
  でも、`SCM_CREDENTIALS` と `SO_PEERCRED` でも、`shmctl` のプロセス ID と `semctl` の
  `GETPID`、コアの中でも同じです。`kill(-1)` は、呼び出したプロセスの名前空間の、init を除くプロセスに送ります。
  カーネル自身の `/proc` は、Linux で最初の名前空間でマウントした `/proc` と同じく、最初の名前空間の ID を
  見せます。`mount` で作った proc ファイルシステムは、マウントした名前空間の ID を見せます（後述）。`/proc/<pid>/status` の `NStgid`、`NSpid`、`NSpgid`、`NSsid` の行は、
  タスクの ID を、そこと、その下から自分の名前空間までのそれぞれの名前空間で示します
  （名前空間の外のグループやセッションは 0）。`clone3` の `set_tid` は、子が取る番号を
  自分の名前空間から外へ 1 つずつ与え、Linux の master の `alloc_pid` と同じ順で確かめます。
  名前空間より多い番号は `EINVAL` です。次に番号ごとに、1 より小さいかその名前空間の `pid_max`
  以上なら `EINVAL`、その名前空間を持つユーザー名前空間で `CAP_SYS_ADMIN` も
  `CAP_CHECKPOINT_RESTORE` もなければ `EPERM` です。そのあと番号ごとに、使われていれば
  `EEXIST`、init がまだない名前空間で 1 以外なら `EINVAL` です。最初の名前空間の番号は paludarium がタスクを呼ぶ ID なので、そこでの
  `set_tid` は、どのタスク・グループ・セッションも持っていない ID を取ります。
  `/proc/sys/kernel/pid_max` は、Linux 6.14 以降と同じく、読み手の PID 名前空間のものです。
  どの名前空間でも 4194304（`PID_MAX_LIMIT`。最初のものは systemd が起動する 64 ビットの
  Linux と同じ）から始まり、モードは 0644、持ち主はその名前空間を持つユーザー名前空間の
  root です。その root と、その上で `CAP_SYS_ADMIN` を持つ者だけが書き込みで開けます
  （`pid_table_root_permissions`、`EACCES`）。書き込みは 301 から 4194304 までの `int` を
  取ります（`EINVAL`）。名前空間は、Linux の `alloc_pid` の `idr_alloc_cyclic` と同じく、番号を
  それより小さい範囲で、最後に順に配ったものの次から配り、終わりからは 1 に、番号が 300
  （`RESERVED_PIDS`）を過ぎた後は 300 に戻って、空いたものをまた配ります。空きがなければ
  `fork` と `clone` は `EAGAIN` です。
  `/proc/sys/kernel/ns_last_pid`（Linux では `CONFIG_CHECKPOINT_RESTORE` のとき）は、
  読み手の PID 名前空間が最後に順に配った番号で（誰がファイルを開いたかによりません）、モードは
  0666、持ち主は root です。誰でも書き込みで開けます。書き込みは書き手の PID 名前空間へのもので、その名前空間を持つユーザー名前空間の上での
  `CAP_CHECKPOINT_RESTORE` か `CAP_SYS_ADMIN` が要り（`pid_ns_ctl_handler`、`EPERM`）、
  0 からその名前空間自身の `pid_max` までの `int` を取ります（`EINVAL`）。名前空間は、
  その後、書かれた番号の次から空いている最初の番号を順に配ります。番号は、どのタスクもそれを自分の、グループの、セッションの
  番号として持たなくなると空きます（`free_pid`）。終わったスレッドの番号は、トレーサーが
  それを待った後に空きます。タスクを取っておくもの（pidfd、ファイルの持ち主、`/proc` の
  ディレクトリとその中の作業ディレクトリ、メッセージキューの通知、端末のセッションと
  フォアグラウンドのグループ、io_uring のただ一人の投入者）は、番号が空くと、また配られても、
  何も指しません。番号そのものは、Linux が持つ `struct pid` のものと同じく見え続けます。
  端末のフォアグラウンドのグループは `TIOCGPGRP` と `/proc/<pid>/stat` の `tpgid` に、
  メッセージキューの登録は `NOTIFY_PID` に出ます。
  init は、ハンドラーのあるシグナルと、名前空間の外かカーネルからの SIGKILL と
  SIGSTOP だけを受け取ります（Linux の `SIGNAL_UNKILLABLE`）。フォールトでは終わります。
  ほかのシグナルは、ブロックしていなければ、誰が送っても（CPU タイマーの `SIGPROF` と
  `SIGXCPU`、カーネルの `SIGPIPE`、`SIGXFSZ`、`SIGIO`、`SIGURG` と親の終了シグナルも）
  送られた時点で消え、待ちを終わらせません。ブロックしているものは保留のまま残ります。
  トレースされている init は、名前空間の中からの SIGKILL を除いてそれらをトレーサーのために
  取っておき、トレーサーはそれぞれで停止を見ます。そのシグナルで再開すると、init は
  受け取るときにそれを捨てます。
  届いたときにブロックしていて、あとで（そのまま、または待ちのマスクで）通したものは、
  待ちを終わらせてから消えます。ハンドラーが動かないときにもう一度走る呼び出しはそうなり
  （`ppoll` と `pselect6` は待ち続けます）、`epoll_pwait` は `EINTR` を返します。
  名前空間の孤児は init か、名前空間の中の子のサブリーパーに引き取られます。init が
  終わると、名前空間のほかのプロセスはすべて SIGKILL を受け、名前空間にはもう入れません
  （`ENOMEM`）。その下にあって、まだ init のない名前空間にも入れません。init の親は、Linux の `zap_pid_ns_processes` と同じく、残りがいなくなって
  から（init の子は init が刈り取ります）init の終了を知ります。

- 新しいネットワーク名前空間には、Linux の `loopback_net_init` と同じく、ループバックの
  `lo`（インデックス 1）だけがあり、それは落ちています。そこでの TCP や UDP のソケットは、
  IPv4 に経路ができるまではどの IPv4 のアドレスにも bind できますが、`::1` には
  できず（`EADDRNOTAVAIL`）、接続もデータグラムもどこにも届きません（`ENETUNREACH`）。
  `IFF_UP` を付けた `SIOCSIFFLAGS`（CAP_NET_ADMIN が要り、なければ `EPERM`）で上げると、
  上がっている間だけ `::1` が付き、ほかのどの名前空間とも別のポート・待ち受け・データグラムを持つ
  自分の[ループバック](#loopback-servers)になります。ループバックの外は、DNS スタブが
  ないので 53 番ポートも含めて、`ENETUNREACH` のままです。ネットワークのないセッションでも
  そこにはループバックがあります。ソケットは作られた名前空間に残ります。抽象名前空間の
  unix ソケットの名前（0 で始まるもの）は、Linux の `unix_find_abstract` と同じく
  ソケットの名前空間の名前の中で bind され、探されます。パスのソケットファイルには
  どの名前空間からも届きます。どのファミリーのソケットへの `SIOCGIFFLAGS` と
  `SIOCGIFINDEX` も（glibc と musl の `if_nametoindex` が使う AF_UNIX のものも）、
  Linux の `dev_ioctl` が `sock_net` を取るのと同じく、ソケットが作られた名前空間の
  デバイスを読みます。ループバック（上がっている間は最初の名前空間でも
  `IFF_UP | IFF_LOOPBACK | IFF_RUNNING`）と veth の端（下の veth の組）です。accept した AF_UNIX のソケットは、
  クライアントの名前空間のものです。`SIOCSIFFLAGS` には、呼び出し元がどこにいても、
  その名前空間を持つユーザーの名前空間での CAP_NET_ADMIN が要ります。ネットワークの
  ない最初の名前空間の AF_UNIX のソケットには、ネットワークがありません（`ENOTTY`）。
  ほかのインターフェースの名前は `ENODEV` です。`SIOCGIFNAME`
  （`if_indextoname`）は、そのインデックスのデバイスの名前を答えます（なければ
  `ENODEV`）。`SIOCGIFMTU`、`SIOCGIFHWADDR`、`SIOCGIFTXQLEN` は、デバイスの MTU、
  リンクの種類とアドレス、キューの長さを netlink が見せるとおりに答え、`SIOCGIFMETRIC` と
  `SIOCGIFMAP` は 0 を答えます。これらはどのファミリーのソケットでも使えます。AF_INET の
  ソケットでは、`SIOCGIFADDR`、`SIOCGIFNETMASK`、`SIOCGIFBRDADDR`、`SIOCGIFDSTADDR` が
  IPv4 アドレスのことを `eth0` や `eth0:1` のようなラベルで答えます。要求に入れたアドレスが
  そのラベルにあればそのアドレスについて、なければラベルの最初のものについて答え、ラベルの
  アドレスがなければ `EADDRNOTAVAIL` です。ほかの要求では、`:` から後ろはデバイスの名前に
  含めません。`SIOCGIFCONF` は、すべての IPv4 アドレスのラベルとアドレスを、丸ごと入る数だけ
  並べるか、全部でどれだけの大きさになるかを答えます。
  `SIOCSIFMTU` は、netlink の `IFLA_MTU` と同じように veth の端の MTU を変えます。値は 68 から
  65535 までで（外れると `EINVAL`）、`CAP_NET_ADMIN` が要ります（なければ、名前を見る前に
  `EPERM`）。変更は netlink の購読者に伝わります。そのあとのデータグラムと新しい接続は、変えた
  MTU に従います。IPv6 のルートが自分の MTU を持ち、それが新しい MTU 以上か、変える前のデバイスの
  MTU と同じなら、そのルートの MTU も変わります。1280 を下回ると、その端の IPv6 はルート、アドレス、
  グループ、設定ごとなくなります。1280 以上に戻すと、`default` の設定とリンクローカルアドレスで
  また使えます。
  AF_INET のソケットで、
  CAP_NET_ADMIN があれば、`SIOCSIFADDR` がラベルのアドレスを、そのクラスのサブネットのものに
  取り替えます。0.0.0.0 ならアドレスはなくなります。`SIOCSIFNETMASK`、`SIOCSIFBRDADDR`、
  `SIOCSIFDSTADDR` はそのアドレスの情報を変えます。アドレスは一度消え、経路とともに
  戻ります。`:` の付いたラベルへの、`IFF_UP` のない `SIOCSIFFLAGS` はそのアドレスを消します。
  AF_INET6 のソケットでは、`SIOCSIFADDR` と `SIOCDIFADDR` が、インデックスのデバイスに IPv6
  アドレスを与え、取り上げます。netlink はどれも、netlink の要求によるものと同じに伝えます。

- netlink のソケット（`AF_NETLINK`、`SOCK_RAW` か `SOCK_DGRAM`、プロトコル
  `NETLINK_ROUTE`）は、作られたネットワーク名前空間のデバイス（ループバックと、下の veth の組の
  端）を見せ、変えます。
  そのため glibc と musl の `getifaddrs`、`ip link`、`ip addr`（`ip addr add` と `del` も）、
  `ip route`（`ip route add`、`del`、`replace`、`append` も）、`ip route get`、
  `ip link set lo up`、`ip monitor` が動きます。
  - **ソケット:** Linux の `af_netlink` と同じく、`bind` はポート ID（ほかのソケットが
    持つものは `EADDRINUSE`）を、0 ならプロセスの ID を、それが使われていれば負の ID を
    取ります。bind していないソケットは、`connect` か最初の送信で同じように bind されます。
    `getsockname` と `getpeername` はポートとグループを返し、ほかのソケットのポートへの
    データグラムはそのソケットに届きます（なければ `ECONNREFUSED`）。グループ（アドレスか
    接続先のものの最小の番号）へのデータグラムは、まず、送り手と、宛先のポートのソケットを
    除くグループのメンバーに、送り手からのものとして届きます。そのあと宛先のポートに届き、
    カーネルのポートならリクエストとして受け取られます。送信の結果は後のほうの結果です。
    グループへの 4193984 バイトを超えるものは `ENOBUFS` です。`recvmsg` は送り手の
    `sockaddr_nl` を返し、`MSG_PEEK` と `MSG_TRUNC` が使えます。`SO_RCVBUF`、
    `SO_SNDBUF`、`SO_RCVTIMEO`、`NETLINK_PKTINFO`、`NETLINK_BROADCAST_ERROR`、
    `NETLINK_NO_ENOBUFS`、`NETLINK_LISTEN_ALL_NSID`（ソケットの名前空間への
    `CAP_NET_BROADCAST` が要ります）、`NETLINK_CAP_ACK`、`NETLINK_EXT_ACK`、
    `NETLINK_GET_STRICT_CHK` を設定できます。Linux の `netlink_setsockopt` と同じく、
    `int` より短い値は 0 です。`NETLINK_PKTINFO` を付けると、`recvmsg` はデータグラムの
    グループ（ソケット自身のポートに来たものは 0）を `SOL_NETLINK` の `NETLINK_PKTINFO`
    制御メッセージで返し、入らなければ `MSG_CTRUNC` を立てます。Linux の `sk_may_scm_recv` が
    netlink に認めるので、`SO_PASSCRED` と `SO_PASSSEC`（`int`。短ければ `EINVAL`）も
    設定できます。前者を付けると、`recvmsg` は送り手の資格情報を `SCM_CREDENTIALS` 制御
    メッセージで返します。カーネルからのメッセージではすべて 0 です。ほかのソケットからのものでは、
    送り手の PID 名前空間での送ったときのプロセス ID と、実ユーザー ID と実グループ ID を、
    受け手のユーザー名前空間での値で返します。データグラムにはセキュリティ ID がないので、後者で
    `SCM_SECURITY` が付くことはありません。どちらかを付けて制御バッファーなしで `recvmsg` すると、
    `MSG_CTRUNC` を立てます。ソケットに相手はいないので、`SO_PEERCRED` はプロセス 0 と ID -1 で、
    `SO_PEERGROUPS` と `SO_PEERPIDFD` は `ENODATA` です。`NETLINK_BROADCAST_ERROR`
    は覚えるだけです。ここでは届かなかった通知を誰かに伝えることがないからです。
    受信バッファーがいっぱいのときにカーネルから来た
    メッセージは捨て、次の受信で `ENOBUFS` を返します。そのあとソケットは、Linux の
    `NETLINK_S_CONGESTED` と同じく混んでいるとされ、受信でキューが空になるまで、カーネルから
    来るほかのメッセージも捨てます（`ENOBUFS` は繰り返しません）。`NETLINK_NO_ENOBUFS`
    を付けたソケットは、どちらもなしに捨てます。これを付けると混んだ状態も終わります。
    ダンプの続きはこれを見ません。バッファーがいっぱいなら後の受信のあとに届き、次の受信で
    `ENOBUFS` を返します（`NETLINK_NO_ENOBUFS` を付けたソケットでは返しません）。次の部分は、受信のあとに
    バッファーの使用（`mq_notify` の予約も数えます）が半分以下になったときに送ります。それまでは、
    Linux 7.4 と同じく、読み手はエラーなしで待ちます。ほかのソケットから来るデータグラムは、空きがないかソケットが混んでいれば、
    空きができるまで待ちます（`MSG_DONTWAIT` か `O_NONBLOCK` なら `EAGAIN`）。こちらは
    あふれたことにはなりません。
  - **リクエスト:** カーネル（ポート 0）は、`rtnetlink` と同じくデータグラムのメッセージを
    1 つずつ受け取ります。ダンプ（`NLM_F_DUMP`）は、Linux の `netlink_dump` と同じ大きさに
    分けて答えます（1 ページ分、あるいはそれまでで一番長い受信の分で 32 KiB まで。次の部分は
    受信が空きを作ったときに送ります）。最後は別の部分の `NLMSG_DONE` です。`AF_INET6` の
    アドレスとリンクのダンプでは、`inet6_dump_ifaddr` と `inet6_dump_ifinfo` と同じく、
    空きがあれば最後のメッセージと同じ部分に入れます。
    エラーと、`NLM_F_ACK` を付けた成功には `NLMSG_ERROR` を返し、エラーのものは
    `NETLINK_CAP_ACK` がなければリクエスト全体を載せます。4193964 バイトを超える
    リクエスト（`NETLINK_EXT_ACK` が足す分があれば、より小さいものも）へのそれは
    1 つのヘッドに入らないので失われ、次の受信は `ENOBUFS` です。
    `NETLINK_EXT_ACK` を付けると、
    エラーと、ダンプをすぐに終える `NLMSG_DONE` に、Linux の `netlink_ext_ack` が持つものを
    載せます（`NLM_F_ACK_TLVS`）。Linux のメッセージ（`NLMSGERR_ATTR_MSG`）、問題の属性の
    オフセット（`NLMSGERR_ATTR_OFFS`）、その属性を拒んだポリシー（`NLMSGERR_ATTR_POLICY`）
    です。確認応答には、属性のあとに残ったバイトのような警告を載せます。`rtnetlink` の知る最後
    （`RTM_MAX`、123）より後の型のメッセージも送れて、`rtnetlink_rcv_msg` と同じく
    `EOPNOTSUPP` を返します。`GET` のほかには、ネットワーク
    名前空間を持つユーザーの名前空間での `CAP_NET_ADMIN` が、送るスレッドとソケットを
    開いたものの両方に要ります（なければ `EPERM`）。アドレスを指して送るとき
    （`sendto`、名前を付けた `sendmsg`）は、`netlink_sendmsg` がそれに `NETLINK_SKB_DST` の
    印を付け、`__netlink_ns_capable` が開いた側を見ないので、送るスレッドのものだけが要ります。
    `write`（と `writev`、`sendfile`、`splice`、AIO の書き込み）は、`netlink_sendmsg` が
    書くスレッドで動くので、アドレスのない `send` と同じく、書くスレッドとして送ります。
    自動のバインドはそのプロセス ID をポートにし、経路の検索はそのユーザー ID を `RTA_UID`
    にし、変更にはその `CAP_NET_ADMIN` と開いた側のものが要ります。`bind` と
    `NETLINK_ADD_MEMBERSHIP` のマルチキャストの経路のグループ、ほかのポートやグループへの
    `connect` は、呼び出したスレッドのものだけを見ます（`rtnetlink_bind`、`netlink_allowed`）。
  - **厳密な検査:** iproute2 と同じく `NETLINK_GET_STRICT_CHK` を設定すると、Linux と
    同じくリクエストを調べます。ダンプには、絞り込みに使うもの以外は空のヘッダーが
    そろっていて、属性は絞り込みに使うものだけで、型が知られたもので、余るバイトが
    ないことが要ります。そうでなければ `NLMSG_DONE` の `EINVAL` で終わります。
    アドレスのダンプのインデックスは `lo` のアドレスだけを見せ（ほかは `ENODEV`）、
    経路のダンプの表・プロトコル・種類・`RTA_OIF` は指した経路だけを見せます。どちらも
    `NLM_F_DUMP_FILTERED` が付きます。作られていない表は、そのファミリーだけのダンプでは
    `ENOENT` です。`lo` への `RTM_GETLINK` はフラグを取らず、名前、`IFLA_EXT_MASK`、
    `IFLA_TARGET_NETNSID` だけを取ります。経路の検索は、`rtnl_valid_getlink_req`、
    `inet_rtm_valid_getroute_req`、`inet6_rtm_valid_getroute_req` と同じく、アドレス
    全体の接頭辞長と経路を選ぶ属性だけを取ります。検査の有無にかかわらず、`lo` には
    マスターがないのでリンクのダンプの `IFLA_MASTER` はどのデバイスも見せません。`lo` には
    プレフィックス経路がないので、`RTM_F_PREFIX` はどの経路もダンプしません。
  - **ID で指したほかの名前空間:** `IFLA_TARGET_NETNSID` を付けたリンクのダンプと取得
    （検査の有無にかかわらず）と、`IFA_TARGET_NETNSID` を付けた厳密な検査のアドレスの
    ダンプは、その ID が指す名前空間（後述の名前空間の ID を参照）のリンクやアドレスを
    見せます。答えにはその ID を載せます。リンクでは、Linux master の `rtnl_fill_ifinfo` と
    同じく名前の後の `IFLA_TARGET_NETNSID`（`IFLA_IF_NETNSID`）です（7.0 は名前の前に
    置きます）。アドレスでは、`inet_fill_ifaddr`、
    `inet6_fill_ifaddr` と同じくそれぞれの先頭の `IFA_TARGET_NETNSID` です。
    `AF_UNSPEC` のダンプの MCTP のアドレスは、ソケット自身の名前空間のままです。だれも
    持たない ID は `EINVAL`、ソケットを開いた側か送り手がその名前空間の持ち主で
    `CAP_NET_ADMIN` を持たなければ `EACCES` で（`rtnl_get_net_ns_capable`）、ダンプでは
    Linux の拡張 ACK のメッセージを付けます。IPv6 のアドレス 1 つ（`IFA_TARGET_NETNSID`
    を付けた `RTM_GETADDR`）は、その名前空間で探します。その答えは、`inet6_rtm_getaddr` が
    `rtnl_unicast` で送るのと同じく、その名前空間でリクエストした側のポートを持つ
    ソケットに届きます。そのようなソケットがなければ、リクエストは `ECONNREFUSED` です。
  - **属性のポリシー:** 各リクエストの属性は、まず Linux がそのリクエストに持つ
    ポリシー（`ifla_policy`、`ifa_ipv4_policy`、`ifa_ipv6_policy`、`rtm_ipv4_policy`、
    `rtm_ipv6_policy`、新しいリンクの `IFLA_LINKINFO` の中では `ifla_info_policy`）で、
    並びの順に調べます。その前に調べるのは、Linux がその前に調べるヘッダーだけです。
    型より短い整数、ポリシーより長い文字列やバイナリ、空の文字列、範囲外の整数は
    `ERANGE` です。断る属性（`IFLA_PERM_ADDRESS` など）は `EINVAL` です。ポリシーの
    `strict_start_type` 以降の型（`RTA_NH_ID`、`IFLA_DPLL_PIN`）の属性で、長さが違うもの、
    入れ子の印が合わないもの、ポリシーにないものも `EINVAL` です。拡張 ACK が見せる
    ビッグエンディアンの属性（`RTA_FLOWLABEL`）のポリシーには、Linux master と同じく
    バイト順を載せます。厳密な検査では、
    型 0 や最後より後の型、余ったバイトは `EINVAL` です。検査しなければ読み飛ばし、
    属性がポリシーに反するリンクのダンプは、属性をどれも使いません。リンクの変更は
    `IFLA_NET_NS_PID`、`IFLA_NET_NS_FD`、`IFLA_TARGET_NETNSID` のうち一つまでを
    取ります（`EINVAL`）。リンクの取得は、はじめの二つのどちらも取りません（`EOPNOTSUPP`）。
  - **リンクの変更とほかの名前空間:** `RTM_SETLINK` と `RTM_NEWLINK` は、
    `rtnl_link_get_net_capable` と同じく、`lo` を探す前に、それらが指す名前空間を探します。
    どれも指さないプロセス、記述子、ID は `ESRCH`、`EBADF`、`EINVAL` で、その名前空間への
    `CAP_NET_ADMIN` が、開いた側と送り手のどちらかになければ `EPERM` です（アドレスを指して
    送るときは、前述のとおり送り手のものだけを見ます）。`lo` が見つかると
    （`NLM_F_CREATE` と `NLM_F_EXCL` の `RTM_NEWLINK` はその名前空間で探し、そこにも
    あるので `EEXIST`）、ほかの名前空間への移動は、ほかのどの属性よりも先に、`lo` の名前空間は
    変えられないので `EINVAL` です（`__dev_change_net_namespace`）。プロセス、記述子、ID で
    自分の名前空間を指すのは移動ではありません。`RTM_DELLINK` は、`rtnl_dellink` と同じく
    ID だけを取り（はじめの二つは `EOPNOTSUPP`）、`rtnl_get_net_ns_capable` と同じく
    その名前空間を探して（`EINVAL`、`EACCES`）、そこでインデックスか名前で `lo` を探します。
    `lo` は消せません（`rtnl_link_ops` がないので `EOPNOTSUPP`）。veth の端は消せます（下）。
    ほかのリンクは `ENODEV` で、
    どちらもなければ、`IFLA_GROUP` がグループ 0 なら `EPERM`、ほかなら `ENODEV`、
    何もなければ `EINVAL` です。
  - **veth の組:** 種類が `veth` の `RTM_NEWLINK`（`IFLA_LINKINFO`）は、`rtnl_newlink` と
    `veth_newlink` と同じく組を作ります。まず `VETH_INFO_PEER` の名前、アドレス、MTU、
    名前空間（`IFLA_NET_NS_PID` か `IFLA_NET_NS_FD`。なければ要求した名前空間）で相手を、
    次に要求のもので最初の端を作ります。名前がなければ `veth%d`、アドレスがなければ乱数の
    アドレスで、要求が指すインデックスを取ります（相手のインデックスは、最初の端のものを
    指したときだけです）。`VETH_INFO_PEER` がなければ、相手は要求の MTU と名前空間を取り、
    名前とアドレスは自分のものになります。
    調べる順は Linux と同じです。6 バイトでないアドレスか 68 から 65535 の外の MTU
    （`EINVAL`）、マルチキャストのアドレス（`EADDRNOTAVAIL`）、使われている名前か
    インデックス（`EEXIST`、`EBUSY`）、要求が指すリンクがすでにあるとき（`NLM_F_EXCL`
    なら `EEXIST`）です。どちらの端も Ethernet のデバイスで、それぞれの名前空間に
    `RTM_NEWLINK` で伝えます。両端が上がっている間はキャリアを持ち（`IFF_LOWER_UP`、
    それから `IFF_RUNNING` と動作状態の up）、それぞれがそれを伝えます（上がっていて
    キャリアのない端は、`default_operstate` と同じく、自分の名前空間で相手のインデックスの
    デバイスが up でなければ lower layer down です）。リンクの
    メッセージには種類、相手（`IFLA_LINK`）と、相手が別の名前空間にあればその名前空間の
    ID（`IFLA_LINK_NETNSID`。伝える名前空間がまず `RTM_NEWNSID` でその ID を与えます）が
    入ります。`RTM_SETLINK` か `RTM_NEWLINK` は、`SIOCSIFFLAGS` と同じく端を上げ下げし
    （`SIOCGIFFLAGS`、`SIOCGIFINDEX`、`SIOCGIFNAME` もあります）、
    `__dev_change_net_namespace` と同じく別の名前空間へ移します。上がっていればまず閉じ
    （`IFF_UP` と `IFF_RUNNING` が変わったと伝えます）、移る前の名前空間に `RTM_DELLINK`
    で伝えます。その名前空間は移る先に ID を与え、その ID と移った先のインデックス
    （`IFLA_NEW_NETNSID`、`IFLA_NEW_IFINDEX`）を付けます。それから移った先に
    `RTM_NEWLINK` で伝えます。インデックスは、移る先で使われていなければそのままです。
    どちらかの端の `RTM_DELLINK` は両端を消し、どちらかの名前空間がなくなるときも
    （その `RTM_DELNSID` の後で）両端が消えます。`unregister_netdevice_many_notify` と
    同じく、上がっている端をすべて閉じてから、それぞれが消えたことを伝えます。
    端は `lo` と同じく IPv4 のアドレスを持てます（`inet_rtm_newaddr`）。アドレスは端ごとに
    扱うので、別のデバイスのアドレスがあるサブネットのアドレスもセカンダリにはなりません。
    ラベルは端の名前です。アドレスはすぐにローカル経路を持ち、端が上がっている間は
    ブロードキャストの経路と、main テーブルのリンクスコープのユニキャストのプレフィックス
    経路も持ちます（`fib_add_ifaddr`）。どれも端を通ります（`RTA_OIF`）。端が上がると、
    リンクのメッセージの後でアドレスごとにそれらの経路ができます。下がると、ローカル経路の
    ほかは何も伝えずに消えます。上がっていてキャリアがない間は `RTNH_F_LINKDOWN` です
    （`fib_check_nh_nongw`、`NETDEV_CHANGE`）。アドレスを消すと、そのプライマリのアドレスを
    送信元とする経路も消えます。ただし、同じプライマリを持つ別のアドレスにもある `broadcast` と
    `local` の経路は残ります（`fib_del_ifaddr`）。すでに `broadcast` の経路があるアドレスには、
    ローカルの経路だけができます（`fib_valid_prefsrc`）。ゲスト自身が足す、ゲートウェイのない端を
    通る経路も取ります（端が下がっていれば `ENETDOWN`、ないデバイスは `ENODEV`）。
    ゲートウェイ（`RTA_GATEWAY`）のある経路は、`fib_check_nh_v4_gw` と同じく確かめて、
    名前の端を、なければゲートウェイへの経路が通る端を通します。リンクスコープ以下の
    ユニキャストかローカルの経路がゲートウェイに届き（端の名前があればそれを通って）、
    その端が上がっていなければなりません（`ENETDOWN`）。`RTNH_F_ONLINK` はゲートウェイを
    名前の端のリンク上にあるものとし（端は上がっていなければなりません）、名前空間の
    アドレス、ブロードキャスト、グループのものは断ります（`EINVAL`）。パケットは、
    リンクスコープの経路がゲートウェイに届くときはゲートウェイの近隣へ
    （`rt_uses_gateway`）、ほかは宛先の近隣へ出ていきます。ゲートウェイは IPv6 のものでも
    かまいません（`RTA_VIA`、`fib_gw_from_via`。そこの IPv4 のものは `RTA_GATEWAY` と同じですが、
    0.0.0.0 もゲートウェイのままです。両方あれば `EINVAL` です）。IPv6 の経路のものと同じく（`fib_check_nh_v6_gw`）、経路の番号の
    IPv6 のテーブル、それからローカルとメインのテーブルで確かめ、端では IPv6 が有効でなければ
    ならず（`EACCES`）、キャリアなしで作ったネクストホップは `RTNH_F_LINKDOWN` になりません。
    パケットはその近隣へ出ていき、近隣探索は端のリンクローカルのアドレスからそれを見つけます。
    ダンプ、通知、引き当ては `RTA_VIA` で答えます。経路の `RTA_MULTIPATH` は、
    そのネクストホップを一つの経路にします（`fib_get_nhs`）。それぞれ自分のデバイス、
    ゲートウェイ、フラグで経路のネクストホップと同じく確かめ（`fib_check_nh`）、重み
    （`rtnh_hops` + 1）を持ちます。ネクストホップの後のデータ、`RTNH_F_DEAD` か
    `RTNH_F_LINKDOWN` のホップ、アドレスより短いゲートウェイ、リクエストの `RTA_OIF` や
    `RTA_GATEWAY` と違う最初のホップ、拒む種類、ホストスコープで二つ以上は `EINVAL` です。
    ダンプと通知は、ホップを `RTA_MULTIPATH` に、それぞれのフラグ、重みから 1 引いたもの、
    デバイス、ゲートウェイとともに入れ、`rtm_flags` は経路自身のもの（ホップがすべて
    `RTNH_F_LINKDOWN` ならそれも）です。ホップが一つなら一つの経路と同じです。ホップや
    重みの違うものは別の経路で、同じものをもう一度足すと `EEXIST` です。端が下がると、
    そのホップは何も伝えずに `RTNH_F_DEAD` と `RTNH_F_LINKDOWN` になり、端が上がるまで
    引き当てに飛ばされます（`fib_sync_down_dev`、`fib_sync_up`）。キャリアがなければ
    `RTNH_F_LINKDOWN` です。ホップがすべて dead になった経路は、端がなくなったときと同じく
    消えます。デバイスかゲートウェイを名前で挙げる削除は経路の最初のホップと、
    `RTA_MULTIPATH` のある削除はそのホップを順に一つずつ比べます（`fib_nh_match`）。
    引き当ては、フローのハッシュが落ちるホップを取ります。生きているホップは
    それぞれ重みに応じてハッシュを分け合います（`fib_select_multipath`、`fib_rebalance`）。
    `net.ipv4.fib_multipath_use_neigh` が 1 のときは、リンクスコープの経路で届く
    ゲートウェイの、ホップのデバイスの近隣が有効でないホップを飛ばします（`fib_good_nh`）。
    飛ばしたホップの分け前はそのままで、すべてを飛ばせば生きている最初のホップを取ります。
    ハッシュするのは `net.ipv4.fib_multipath_hash_policy` が決めるもので
    （`fib_multipath_hash`）、送り元と宛先（0 と 2）、それにプロトコルとポートを
    加えたもの（1）、`fib_multipath_hash_fields` が挙げるフィールド（3）です。
    `RTM_GETROUTE` は `inet_rtm_getroute_build_skb` が作るパケットをハッシュします。
    プロトコルを挙げなければ UDP で、ポートは TCP と UDP にだけあり、ポリシー 3 の
    ハッシュは内側のないハッシュと混ぜます（`fib_multipath_custom_hash_skb`）。
    鍵は、どの名前空間でも同じマシンの乱数の種か `net.ipv4.fib_multipath_hash_seed` で、
    後者ではどのフローのホップも Linux と同じです。デバイス自身の送り元が引き当ての
    送り元であるホップは、ハッシュより先に選ばれます。デバイスを名前で挙げれば、
    それを通る最初のホップです。bind していない
    ソケットは、送り元なしのハッシュで決まるホップの送り元を使い、接続と UDP の connect は、
    続けてその送り元から経路を引き当てます（`ip_route_connect`）。ソケットのフローは自分の
    ポートをハッシュします。UDP のソケットは経路より先にポートを持ち（`inet_send_prepare`、
    `inet_dgram_connect`）、まだポートのない接続は乱数のポートをハッシュします
    （`FLOWI_FLAG_ANY_SPORT`）。答えは自分のポートをハッシュします。IPv4 の port
    unreachable は、それが知らせるデータグラムで経路を引き当て（`icmp_route_lookup`）、
    `RTM_GETROUTE` のパケットと同じくハッシュします。ただしポリシー 1 では、connect
    されたソケットからのデータグラムは、そのソケットが与えた乱数のフローのハッシュで
    ハッシュします（`sk_txhash`、`skb_set_hash_from_sk`）。パケットは、その送り元への
    経路のどのホップのデバイスからも入れます（`fib_info_nh_uses_dev`）。その答えは自分の
    引き当てで選ばれる端か、リスナーがバインドされている端を通って返ります。端を
    通る出力の経路の検索は、端の最初のプライマリアドレスから、なければほかのデバイスの
    作られた順で最初のものから出て（`inet_select_addr`）、その端を `RTA_OIF` に、
    `RTCF_LOCAL` なしで答えます。`lo` から端へ転送する検索もその端を答え、送り元を
    `__fib_validate_source` と同じく調べます（厳しい逆経路フィルタは、経路が別のデバイスを
    通る送り元を捨てます）。端が消えるか別の名前空間へ移るときは、`inetdev_destroy` と
    同じく、`RTM_DELLINK` の前に、アドレスとそのローカル経路が消えたことを一つずつ
    伝えます。アドレスと経路のダンプは端のインデックス（`ifaddrmsg` のもの、`RTA_OIF`）を
    取ります。
  - **組を通る TCP と UDP:** 経路が端を通る接続とデータグラムは、その経路が出るアドレスから
    出て、端がキャリアを持ち、宛先が相手の名前空間のアドレスで（そのローカル経路が
    持つもの。`arp_process` はどれにも答えます）、相手の端が送り元を受け入れるとき
    （`fib_validate_source`。逆経路フィルタも使います）に、相手の名前空間に着きます。
    そこではループバックと同じく、そのアドレスとポートで待ち受けるソケットへの接続、または
    そのソケットへのデータグラムです。待ち受けのないポートはリセットで答え
    （`ECONNREFUSED`）、ソケットのない UDP のポートは、相手の制限が通す分だけ ICMP の port
    unreachable で答え（`/proc/sys/net`、後述）、接続したソケットはそれを知ります。答えが戻るのは、相手の名前空間が送り元への経路を、
    相手側がこの名前空間にある端から出し、こちらの端がそれを受け入れるときだけです。ARP に誰も答えない宛先への
    接続は、ARP があきらめるとき、つまり最初に待ったパケットの 3 秒後（1 秒おきの 3 回の問い合わせ、
    `mcast_probes`）に、それまでに待っているものがまとめて、
    ループバックを通る ICMP の host unreachable が伝える `EHOSTUNREACH` で失敗し
    （ループバックが下がっていると、また答えがどこにも戻らないと、またソケットの `IP_MINTTL` か
    `IPV6_MINHOPCOUNT` が、このエラーの TTL かホップ限度である既定値より大きいと、
    ハンドシェイクの再送が尽きた後の `ETIMEDOUT`）、データグラムは待ったあとそのとき捨てられます。`arp_process` が
    問い合わせを受けないループバックのアドレスへのものも同じです。待ったデータグラムごとに
    ICMP の host unreachable がループバックを通って戻り、`IP_RECVERR` を求めたソケットだけが
    それを知ります（後述）。その前に近隣が解決すると（相手がそのアドレスから問い合わせて
    知ったときや、近隣を加えたとき）、待っていたデータグラムはそのときエラーなしに送られ、
    その後に近隣がどうなっても変わりません（`__neigh_update`）。待つ間にソケットを閉じたデータグラムも
    送られます。近隣を待つパケットは、x86-64 の Linux 7.0 がバッファの `truesize` として数える
    大きさ（1 バイトのデータグラムなら 960 バイト）で数えて `unres_qlen_bytes`（212,992 バイト）に
    収まる最新のものが残り、古いものは捨てられます（`__neigh_event_send`）。端の MTU より長い
    データグラムは断片ごとに待ち、断片ごとに数えて捨てられます。先の断片が捨てられたデータグラムは、
    近隣が解決すると残りの断片だけが送られて届かず、近隣があきらめたときのエラーも来ません。ループバックのアドレスから端を
    通る接続とデータグラムは `EINVAL` で、経路の検索も同じです（`__mkroute_output`）。範囲の合うアドレスが
    ないとき（`inet_select_addr`）は 0.0.0.0 から出ます。ARP もそこから問い合わせて相手は
    答えますが、相手は届いたものを martian として捨てるので、接続は時間切れ
    （`ETIMEDOUT`）になり、データグラムは失われます。TCP はブロードキャストとマルチ
    キャストの経路を取らず（`ENETUNREACH`）、UDP は、`SO_BROADCAST` がなければ、
    ブロードキャストの経路が持つアドレスや限定ブロードキャストのアドレスへの経路を
    取りません（`EACCES`）。`SO_BROADCAST` があれば、ブロードキャストのデータグラムは、
    そのポートの受け取るどの UDP ソケットにも 1 つずつ届きます
    （`__udp4_lib_mcast_deliver`）。受け取るのは、未指定のアドレスかデータグラムの
    宛先にバインドし、接続していないか送り手に接続した、`IPV6_V6ONLY` でないソケット
    です。届くのは、`ip_mc_output` がキャリアがなくてもブロードキャストを折り返すので
    送った名前空間と、端にキャリアがある間は、相手がそのアドレスをブロードキャストと
    見て（限定ブロードキャストか、経路がそうするもの）、送り元を逆経路フィルタが
    通すとき（`ip_route_input_slow`）の相手の名前空間です。`lo` から出るもの、つまり
    `lo` かそのアドレスに結び付いたソケットからの限定ブロードキャストのアドレスへのものと、
    `lo` を通るブロードキャストの経路（ローカルの表の `127.255.255.255` へのものなど）に
    当たるものは、`lo` に 1 度だけ戻り、`lo` に結び付いたかデバイスのないそうした
    ソケットに届きます。`lo` は折り返しの写しを作らずに送るからです（`__mkroute_output` は
    ループバックのデバイスに `ip_mc_output` を与えません）。未指定のアドレスから
    接続したソケットは経路の送り元を取っているので、受け取りません。ブロードキャストか
    マルチキャストのアドレスにバインドした IPv4 のソケットは、それを名前として持ち、UDP の
    接続でも変わりませんが、経路の送り元から送ります（`inet_bind`）。TCP の接続では、その
    送り元が名前にもなります（`tcp_v4_connect`）。そうしたアドレスを IPv4-mapped にしたものにバインドした
    IPv6 のソケットは、それを IPv4 の送り元として持つので（`__inet6_bind`）、IPv4 への
    経路が失敗します。UDP の `sendto` と `connect`、TCP の `connect` は、グループか限定
    ブロードキャストのアドレスからでは `EINVAL`、サブネットのものからでは `ENETUNREACH`
    です。バインドしたあとで名前空間から取り除かれた IPv4 のアドレスからも、戻るまでは同じで、接続した
    UDP のソケットの `send` も失敗します。`IP_TRANSPARENT` のソケットは別です。
    端のアドレス、または上がっている間の `lo` のアドレスにバインドしたソケット
    からのグループや限定ブロードキャストのアドレスへのものは、経路がなくてもそのデバイスから
    出ます（`ip_route_output_key_hash_rcu`）。
  - **IPv4 のマルチキャストのグループ:** UDP のソケットは `IP_ADD_MEMBERSHIP` と
    `IP_DROP_MEMBERSHIP`（`ip_mreqn` か `ip_mreq`）で、インデックス、アドレス、グループへの
    経路のどれかが指すデバイスで、グループに入り、出ます（デバイスがなければ `ENODEV`）。
    グループでなければ `EINVAL`、そこでもう入っていれば `EADDRINUSE`、20 を超えれば `ENOBUFS`、
    入っていないのに出れば `EADDRNOTAVAIL`、TCP なら `EPROTO` です（`__ip_mc_join_group`、
    `ip_mc_leave_group`）。閉じるとすべてから出ます。デバイスは、名前空間のソケットが
    そこで入っている間そのグループに、上がっている間 224.0.0.1 に入っています。グループへの
    データグラムは、ソケットのデバイス、なければ `IP_MULTICAST_IF` のもの、なければ送り元の
    アドレスのもの、なければ経路のものから、ソケットのアドレス、なければ `IP_MULTICAST_IF` の
    アドレスを送り元にして出ます。デバイスがグループに入っていれば自分にも戻ります
    （`IP_MULTICAST_LOOP` が切ってあれば戻りませんが、IPv6 のソケットの送信はこれを見ません）。
    `IP_MULTICAST_TTL` が 0 ならその先へは行きません（`ip_mc_output`）。組の向こうでは、端が
    グループに入っていれば相手の名前空間が受け取ります（`ip_route_input_mc`）。`lo` からは、
    `lo` が入っていれば戻ります。そこでは、ブロードキャストが届くはずのそのポートの UDP の
    ソケットのうち、そのデバイスで入っているものと、`IP_MULTICAST_ALL` が入ったものに届きます
    （はじめは IPv4 のソケットでは入っていて、IPv6 のソケットでは切れています。
    `ip_mc_sf_allow`、`inet6_create`）。受け付けた接続の `IP_MULTICAST_TTL` は 64 です
    （`tcp_v4_syn_recv_sock`）。
  - **IPv6 のマルチキャストのグループ:** IPv6 の UDP のソケットは `IPV6_ADD_MEMBERSHIP` と
    `IPV6_DROP_MEMBERSHIP` で、インデックスが指すデバイスか、0 ならグループへの経路の
    デバイスで、グループに入り、出ます。グループでないかデバイスに IPv6 がなければ `EINVAL`、
    デバイスがなければ `ENODEV`、そこで（0 ならどこかで）もう入っていれば `EADDRINUSE`、
    入っていないのに出れば `EADDRNOTAVAIL`、TCP なら `EPROTO` です（`__ipv6_sock_mc_join`、
    `ipv6_sock_mc_drop`）。デバイスは自分でもグループに入り、ソケットのものと一つの
    リストに、新しいものから並べます。IPv6 を持つときに ff01::1 と ff02::1 に
    （`ipv6_add_dev`）、アドレスができるたびにその要請ノードのグループに（アドレスごとに
    1 回）入り、アドレスがなくなると抜けます（`addrconf_join_solict`。ループバックは
    入りません）。veth の端は転送を始めると ff02::2、ff01::2、ff05::2 に入り、やめると
    抜けます（`dev_forward_change`）。下がってもグループは残り、また準備ができるか、上がっている間にアドレスを
    もらう（`ipv6_mc_up`、`ipv6_find_idev`）までフィルターから外れます（`ipv6_mc_down`）。なくなるときは
    ff02::1 と、転送していれば ff02::2 から抜け、ほかは忘れます（`ipv6_mc_destroy_dev`）。グループへの
    データグラムは、デバイスがグループに入っていれば自分にも戻り（`IPV6_MULTICAST_LOOP` が
    切ってあれば戻りません）、そのとき `IPV6_MULTICAST_HOPS` が 0 ならその先へは行きません。
    インターフェースのスコープのグループ（ff01::/16）へのものは、どれもその先へ行きません
    （`ip6_finish_output2`）。組の向こうでは、端がグループに入っていれば届きます
    （`ip6_mc_input`）。そこでは、`::` かそのグループにバインドし、ほかのデバイスに結び付かず、
    接続していないか送り手に接続したそのポートの IPv6 の UDP のソケットのうち、どのデバイスで
    でもグループに入っているものと、`IPV6_MULTICAST_ALL` が入ったものに届きます
    （`inet6_mc_check`）。受け付けた接続の `IPV6_MULTICAST_HOPS` は 64 です
    （`tcp_v6_syn_recv_sock`）。
  - **IPv6 のエニーキャストのアドレス:** IPv6 のソケットは（TCP のものも）`IPV6_JOIN_ANYCAST` と
    `IPV6_LEAVE_ANYCAST` で、`ipv6_mreq`（短ければ `EINVAL`）のインデックスが指すデバイスか、
    0 ならそのアドレスへの経路のデバイスで、エニーキャストのアドレスに入り、出ます
    （`ipv6_sock_ac_join`、`ipv6_sock_ac_drop`）。`CAP_NET_ADMIN` がなければ `EPERM`、
    マルチキャストのアドレスか、名前空間の仮でないアドレスなら `EINVAL`、デバイスがなければ
    `ENODEV` です。経路がなければ `EADDRNOTAVAIL` ですが、`all` が転送するときは、上がっている
    ループバックでない最初のデバイスです。転送しないデバイスでは、デバイスのアドレスのどの
    接頭辞にもないアドレスも `EADDRNOTAVAIL` です。入っていないのに出れば `ENOENT` で、出るのは
    指したデバイスのもの、0 ならどこかで最も新しく入ったものです。転送するデバイスは、
    自分の各アドレスのサブネットルーターのエニーキャストアドレス（その接頭辞。127 ビット以上の
    ものは除きます）に入ります。アドレスの準備ができたとき（重複アドレス検出の後、しなければ
    すぐ）と、転送を始めたときに仮でないアドレスのものです。アドレスがなくなるか、転送を
    やめると出ます（`addrconf_join_anycast`、`dev_forward_change`）。どれも入った回数を数え、
    新しいものから並べます（`__ipv6_dev_ac_inc`）。新しく入ると、ローカルの表にデバイスを通る
    `RTN_ANYCAST` の経路を足します。経路の検索はこれを見つけ（`RTM_GETROUTE` は `lo` を通るものとして
    返します）、ローカルの経路と同じく `lo` を通してパケットを受け取ります（`ip6_rt_get_dev_rcu`）。
    そのアドレスへのデータグラムは `::` に bind したソケットに届きますが、TCP はそこへの接続を
    受け取らず、リセットも返しません（`tcp_v6_conn_request` はローカルの経路を求めます）。そのため
    connect はハンドシェイクが時間切れになるまで待ちます（`ETIMEDOUT`）。新しく入ったときは、要請ノードのグループにも入り（ループバックは入りません）、
    `RTNLGRP_IPV6_ACADDR`（39）に `RTM_NEWANYCAST` を伝えます。すっかり出ると、グループから
    抜け、経路がまだあれば除き、`RTM_DELANYCAST` を伝えます（`inet6_ifacaddr_notify`）。
    デバイスが下がると、その経路は、ソケットが入ったものの経路も消えますが、ソケットは経路の
    ないまま入ったままです。デバイスがなくなると、残りは何も伝えずに消えます
    （`ipv6_ac_destroy_dev`）。ソケットを閉じると、入ったものから出ます。`/proc/net/anycast6`
    （`ac6_seq_show`）は、デバイスごとのものを名前空間の順に、利用者の数と並べます。
    `RTM_GETANYCAST` のダンプ（`inet6_dump_ifacaddr`）は、IPv6 のアドレスのダンプと同じく
    要求を調べ、インデックスの順に、128 ビットの永続のアドレス（`IFA_ANYCAST`）で、スコープは
    ユニバース（サイトローカルのものはサイトの 200）、有効期間は無期限で返します
    （`inet6_fill_ifacaddr`）。`ipv6_route` はその経路を `RTF_ANYCAST` で示します。
  - **送信元フィルター:** グループに入ったソケットは、そのフィルターが通すものを受け取ります。
    フィルターの送信元からのもの（`MCAST_INCLUDE`）か、ほかのすべてからのもの
    （`MCAST_EXCLUDE`。入ったときは送信元なしです）です。IPv4 の
    `IP_ADD_SOURCE_MEMBERSHIP`、`IP_DROP_SOURCE_MEMBERSHIP`、`IP_BLOCK_SOURCE`、
    `IP_UNBLOCK_SOURCE`、`IP_MSFILTER`（`getsockopt` でも読めます）と、両方のファミリーの
    `MCAST_JOIN_SOURCE_GROUP`、`MCAST_LEAVE_SOURCE_GROUP`、`MCAST_BLOCK_SOURCE`、
    `MCAST_UNBLOCK_SOURCE`、`MCAST_MSFILTER` が、これを変えます。`MCAST_JOIN_GROUP` と
    `MCAST_LEAVE_GROUP` もあります。どれも TCP のソケットでも使えます。送信元のあるフィルターの
    種類は変わらず（`EINVAL`）、同じ送信元を足すことも、ないものを除くこともできません
    （`EADDRNOTAVAIL`）。送信元は IPv4 で 10、IPv6 で 64 までです（`ENOBUFS`）。何も通さなくなった
    `MCAST_INCLUDE` のものは、グループから出ます（`ip_mc_source`、`ip_mc_msfilter`、
    `ip6_mc_source`、`ip6_mc_msfilter`）。Linux の master と同じく、最後の送信元の除外を
    やめた IPv6 のフィルターは種類を変えられます（Linux 7.0 は断り、IPv4 は今も断ります）。デバイスは、
    そこで入っているどれかが通す送信元からのものと、除外するもののどれかが挙げていない
    送信元からのものを受け取ります（`ip_check_mc_rcu`、`ipv6_chk_mcast_addr`）。
    受け取らないものは、`IP_MULTICAST_ALL` や `IPV6_MULTICAST_ALL` が入ったソケットにも届かず、
    送り手自身にも戻りません。
  - **組を通る IPv6:** IPv6 の経路（ユニキャストのもの、またはマルチキャストの
    `ff00::/8`）が端から出る接続とデータグラムは、経路の優先する送り元か、
    `ipv6_dev_get_saddr` が選ぶアドレスから出ます。選ぶのは、グループとリンクローカルの
    宛先では端自身の、ほかでは全デバイスの、仮でないアドレスから、その規則（同じアドレス、
    範囲、非推奨でないこと、出ていくデバイス、ラベル、最長の共通の接頭辞）によってです。
    グループの範囲はそのスコープの 4 ビットで、並んだときはデバイスの新しいほうを選びます。
    ないときは `EADDRNOTAVAIL` です。端にキャリアがあり、近隣探索が相手を見つけ（下）、
    相手が IPv6 を受け（MTU が 1280 以上で `disable_ipv6` がオフ）、どちらのアドレスも
    ループバックのものでなく（`ip6_rcv_core`）、宛先がその名前空間の仮でないアドレスなら、
    相手の名前空間に届きます。そこでの扱いと戻りは IPv4 と同じで、ICMPv6 の port
    unreachable と address unreachable（3 秒後の `EHOSTUNREACH`）もありますが、
    逆経路のフィルタはありません。`::1` からのものは出ていき、相手で捨てられます。
    データグラムは 65527 バイトまでで（`EMSGSIZE`）、TCP はグループを取りません
    （`ENETUNREACH`）。
  - **veth の端の IPv6:** キャリアのある上がった端は、`addrconf_dev_config` と同じく、
    落ちるまでに一度だけ準備されます。マルチキャストの経路 `ff00::/8`（ローカルの表、
    メトリック 256）、続けて接頭辞の経路 `fe80::/64` と、Ethernet のアドレスから作る
    リンクローカルのアドレス（EUI-64、`IFAPROT_KERNEL_LL`）です。上がるときには、まず
    持っている永続のアドレスそれぞれの接頭辞の経路を作ります。`RTM_NEWADDR` と
    `RTM_DELADDR` は `lo` のもの（下）と同じく端のアドレスを足し、消し、端が上がって
    いる間は接頭辞の経路も作ります。新しいアドレスは、重複アドレス検出が調べる間は仮
    （tentative）です（`IFA_F_NODAD` のものと、端と `all` の `accept_dad` がどちらも 1
    より小さいときは除きます）。検出は端がキャリアとともに上がってから始まり、1.5 秒後に
    終わります。そのとき改めてそのままのアドレスと、ローカルの経路を伝えます。調べている
    間の変更は伝えません（`inet6_addr_modify`）。リンク
    ローカルのものは、そのときだけ伝えます。IPv6 を切った（`disable_ipv6`）端と MTU が
    1280 より小さい端には、どれもありません。端の IPv6 の経路は、ローカルのもの以外、
    端がキャリアなしで上がっている間は IPv4 のものと同じく `RTNH_F_LINKDOWN` です。
    `RTM_NEWROUTE` は、端を通る IPv6 の経路を足し（`fib6_nh_init`：
    IPv6 のない端（MTU が 1280 より小さいもの）は `ENODEV`、IPv6 を切った端は
    `EACCES`、続けて端が落ちている間は `ENETDOWN`）、その経路は端が落ちるとなくなります。
    ゲートウェイ（`RTA_GATEWAY`）のある経路は、`ip6_validate_gw` と同じく確かめて、
    ゲートウェイへの経路が通る端を通します。ローカル、未指定、マルチキャストの
    ゲートウェイ、デバイスのないリンクローカルのもの、`lo` を通るものは `EINVAL`、
    ゲートウェイのない経路が取らないもの、ほかのデバイスを通るものは `EHOSTUNREACH`
    です。`RTNH_F_ONLINK` は、ゲートウェイを名前の端のリンク上にあるものとします
    （端がなければ `ENODEV`、落ちている間は `ENETDOWN`）。ゲートウェイのある経路は
    ゲートウェイの近隣のエントリへ出ていき、ダンプ、通知、引き当ては `RTA_GATEWAY`
    に入れます。同じメトリックでゲートウェイのある別の経路は、マルチパスの兄弟に
    なります（`rt6_qualify_for_ecmp`、`fib6_add_rt2node`）。そのメトリックの経路の後ろに
    入り、自分から始めてその経路のすべてのホップを `RTA_MULTIPATH` に入れて伝えます。
    `NLM_F_EXCL` は付けず、リクエストの `NLM_F_APPEND` は付けます。ダンプはマルチパスの
    経路を一度だけ、ホップを来た順に伝え、その間に来たゲートウェイのない同じメトリックの
    経路は飛ばします（`fib6_dump_node`）。`RTM_F_FIB_MATCH` は、引き当てが取ったホップから
    始めてホップを伝えます。デバイスとゲートウェイが同じものは `EEXIST` で、
    `NLM_F_REPLACE` はマルチパスの経路のホップを、新しいもの以外すべて取り除きます。
    ゲートウェイを付けた `RTM_DELROUTE` は、それを通る経路だけを消します。付けなければ、
    マルチパスの経路はすべてのホップと一緒に消え、一つのメッセージで伝えます
    （`__ip6_del_rt_siblings`）。リクエストの `RTA_MULTIPATH` は、`ip6_route_multipath_add` と
    `ip6_route_multipath_del` と同じく、それぞれのネクストホップを、それが名前を挙げる
    デバイスとゲートウェイ（なければリクエストのもの）と重み（`rtnh_hops`、ダンプでも
    返します）で足すか消します。ホップがない、アドレスより短いゲートウェイ、ゲートウェイの
    ないホップを足すものは `EINVAL`、同じものが二つあれば `EEXIST` です。どれも入れる前に
    確かめ、入れたものを一つのメッセージで伝えます。そのあとで一つが失敗すると、入れたものを
    伝えてから、一つずつ伝えて消します。削除はホップを一つずつ消し、最後のエラーを返します。
    引き当ては、フローのハッシュが落ちるホップを取ります。生きているホップはそれぞれ重みに
    応じてハッシュを分け合い（`fib6_select_path`、`rt6_multipath_rebalance`）、IPv4 と同じ種で、
    `net.ipv6.fib_multipath_hash_policy` が決めるものをハッシュします（`rt6_multipath_hash`）。
    送り元、宛先、フローラベル、プロトコル（0 と 2）、アドレスとプロトコルとポート（1）、
    `fib_multipath_hash_fields` が挙げるフィールド（3）で、`RTM_GETROUTE` が求めるフローも
    同じです。ソケットのパケットは、結び付いたアドレス（なければ `::`）
    で、フローラベルなしでハッシュします。ただしポリシー 0 では、Linux master と同じく、TCP の
    接続はソケットの乱数のハッシュで、リスナーの答えはその要求の乱数のハッシュで選びます
    （`ip6_ecmp_set_mp_hash`）。時間切れのあとに送り直す SYN は、ハッシュを引き直して経路を
    引き直します（`__sk_rethink_txhash_reset_dst`）。だれも待ち受けていないポートからのリセットにはそれがなく、フローの
    とおりにハッシュします。何にもバインドしていないソケットの送り元は、
    そうして選んだホップのものです（`ip6_dst_lookup_tail`）。ICMPv6 の port unreachable
    は、それが知らせるデータグラムで経路を引き当て（`icmp6_send`）、IPv4 のものと同じく
    ハッシュします。ポリシー 1 では connect されたソケットのフローのハッシュで、ポリシー 3
    では内側のハッシュなしで混ぜます。そのフローラベルはデータグラムのもので、
    `net.ipv6.auto_flowlabels` と送ったソケットの `IPV6_AUTOFLOWLABEL` が自動のものを付けるときはそれ、ほかはなしです。
    ヘッダのとおりに取りますが、ポリシー 3 ではマシンのバイト順です
    （`ip6_multipath_l3_keys`、`skb_flow_dissect_flow_keys`）。答えは自分の引き当てで選ばれる
    端を通って返ります。
    リスナーがバインドされている端があればそこを、リンクローカルのアドレスへはパケットが
    入った端を通ります（`inet6_csk_route_req`、`icmp6_send`）。
    端の `disable_ipv6` を 1 にすると、落ちるときと同じく IPv6 の経路とアドレスを失い、
    上がっている間に 0 に戻すと、上がるときと同じくそれらを作ります
    （`dev_disable_change`）。
    落ちると、IPv6 の経路をダンプの順に伝えて失い、続けてアドレスを失います
    （`addrconf_ifdown`）。ただしマルチパスの経路のホップは、何も伝えずに
    `RTNH_F_DEAD` と `RTNH_F_LINKDOWN` になり、端がまた使えるようになるまで引き当てに
    飛ばされます（`fib6_ifdown`、`rt6_sync_up`）。そのときにその経路のすべてのホップの
    デバイスが落ちていれば、経路はすべて消えます。なくなると、残りも失います。
  - **veth の端の netconf:** それぞれの端の設定は、その名前空間に伝えます（`RTNLGRP_IPV4_NETCONF`、
    `RTNLGRP_IPV6_NETCONF`。`inetdev_init`、`ipv6_add_dev` とその後始末が伝えるのと
    同じです）。増えるときは IPv4 の、それから IPv6 の設定のすべての `RTM_NEWNETCONF` を
    その `RTM_NEWLINK` の前に、消えるときはそれぞれの `RTM_DELNETCONF` をその
    `RTM_DELLINK` の前に伝えます。MTU が 1280 より小さい端には IPv6 がないので、
    IPv4 のものだけです。移すときは、離れる名前空間の `RTM_NEWNSID` と `RTM_DELLINK` の
    前に設定が消えたことを伝え、端は移った先の名前空間の `default` の設定を取り、それを
    そこでの `RTM_NEWLINK` の前に伝えます。
  - **名前空間の ID:** Linux の `net_namespace.c` と同じく、`RTM_NEWNSID` は、
    プロセス（`NETNSA_PID`、なければ `ESRCH`）か `/proc/<pid>/ns/net` の記述子
    （`NETNSA_FD`、`EBADF`、ほかのファイルなら `EINVAL`）のネットワーク名前空間に
    ID `NETNSA_NSID` を、負の値なら空いている一番小さい ID を与えます。どちらもなければ
    `EINVAL`、すでに ID がある名前空間や使われている ID は `EEXIST` で、それぞれ Linux の
    拡張 ACK のメッセージを付けます。相手が別の名前空間にある veth の端を伝えるときも、
    `peernet2id_alloc` と同じく、その名前空間に空いている一番小さい ID を与えます。そこへ
    veth の端を移すときも同じです（上の veth の組）。`RTNLGRP_NSID` のメンバーは新しい ID を知らされます
    （`NLM_F_ECHO` なら、そのうちリクエストした側だけが受け取ります）。名前空間が
    なくなって ID が消えるときも、`unhash_nsid` と同じく `RTM_DELNSID` で知らされます。
    なくなるのは、それを持つプロセス、記述子、ソケットがなくなったときで、その ID は
    また空きます。リクエストが指すプロセスや記述子は、`send` でも `write` でも送り手から
    見たもので、`CAP_NET_ADMIN` は開いた側だけでなく書いた側にも要ります。`RTM_GETNSID` は、
    プロセス、記述子、ID で指した名前空間の ID（なければ -1、だれも持たない ID は
    `ENOENT`）を返し、`NETNSA_TARGET_NSID` を付けるとその名前空間が与えた ID を、
    こちらの ID を `NETNSA_CURRENT_NSID` に添えて返します（その名前空間がなければ
    `EINVAL`、それへの `CAP_NET_ADMIN` がなければ `EACCES`）。そのダンプは ID を順に
    並べ、厳密な検査では `rtnl_net_dumpid` と同じく `NETNSA_TARGET_NSID` でほかの
    名前空間を指せ、それ以外は取りません。`NETLINK_LISTEN_ALL_NSID` を付けたソケットは、
    自分の名前空間が ID を与えた名前空間の通知も、開いた側がその名前空間への
    `CAP_NET_BROADCAST` を持てば受け取ります。`recvmsg` はその ID を、
    `do_one_broadcast` と `netlink_cmsg_listen_all_nsid` と同じく `NETLINK_PKTINFO`
    の後の `SOL_NETLINK` の `NETLINK_LISTEN_ALL_NSID` 制御メッセージで返します。
  - **リンク:** `RTM_GETLINK` には、ダンプでも、インデックスか `IFLA_IFNAME` で指しても、
    `lo`（インデックス 1）を返します（ほかは `ENODEV`）。属性は Linux master と同じものを
    同じ順に載せます。フラグ、名前（`IFLA_EXT_MASK` に `RTEXT_FILTER_NAME_ONLY` があればこれだけ）、
    キュー、状態、MTU、キューの数、セグメントの大きさ、ペーシングのオフロード（`IFLA_PACING_OFFLOAD`。
    いつもオフ）、キャリア、
    キューイング規律、統計（`IFLA_EXT_MASK` に `RTEXT_FILTER_SKIP_STATS` があれば
    載せません）、XDP、マップ、MCTP と IPv4 と IPv6 の設定（MCTP を組み込んだカーネルと同じ `IFLA_AF_SPEC`）です。そのため
    `ip -d link` は Linux と同じ詳細を出します。`AF_INET6` のダンプには、`inet6_dump_ifinfo`
    と同じく、`AF_INET6` の `ifinfomsg` に名前、ハードウェアアドレス、MTU、状態と、
    `IFLA_PROTINFO` に入れた IPv6 の設定（統計付き）を載せた `lo` を返します。
    `RTNL_FAMILY_IPMR` のダンプには、`ipmr_rtm_dumplink` と同じく、IPv4 のマルチキャストの
    経路表（名前空間にある唯一の表 `RT_TABLE_DEFAULT`）を `IFLA_AF_SPEC` に入れて返します。
    レジスター VIF、assert、PIM、パケット全体の設定はなく、解決を待つものも VIF もありません。
    検査するときは、`ipmr_valid_dumplink` と同じく、空の `ifinfomsg` だけを取ります。
    `RTNL_FAMILY_IP6MR` のダンプには専用の処理がないので、ふつうのリンクのダンプになります。
    `RTM_NEWLINK` と `RTM_SETLINK` は `IFF_UP` で上げ下げし、ペーシングのオフロードをオフにはしますが
    オンにはしません（それを持たないデバイスと同じく `EOPNOTSUPP`）。正でないインデックスはリンクを
    指さないので、`rtnl_getlink` と `rtnl_setlink` と同じく名前で探します（名前もなければ
    `EINVAL`）。`RTM_NEWLINK` は負のインデックスを取りません（`EINVAL`）。
  - **アドレス:** `RTM_GETADDR` は `lo` のアドレスを Linux の順でダンプします。IPv4 の
    プライマリは、同じかより広いスコープのプライマリの後に並び、セカンダリ（プライマリの
    サブネットの中のアドレス。`IFA_F_SECONDARY` が付きます）は最後です。IPv6 はグローバルな
    ものが先で、新しいものが先です。`lo` が上がるたびに `127.0.0.1/8`（消されていれば）と
    `::1/128` が付き、落とすと IPv6 のアドレスはすべて消えます（`keep_addr_on_down` は 0）。
    `RTM_NEWADDR` は、`inet_rtm_newaddr` と `inet6_rtm_newaddr` と同じくアドレスを足します。
    `lo` がすでに持つものは、`NLM_F_EXCL` なしの `NLM_F_REPLACE` でなければ `EEXIST` です。
    `IFA_LOCAL` のない IPv4 のもの、32 を超える接頭辞、`IFA_LOCAL` も `IFA_ADDRESS` も
    ない IPv6 のもの、有効な寿命がないか、それより長い推奨の寿命、`ifaddrmsg` より短い
    メッセージは `EINVAL`、ほかのインターフェースは `ENODEV` です。そのあと、新しい IPv6 の
    ものでは、128 を超える接頭辞と、64 でない接頭辞の `IFA_F_MANAGETEMPADDR` が
    `EINVAL`、`::` と、`IFA_F_MCAUTOJOIN` のないマルチキャストアドレスが `EADDRNOTAVAIL`
    です。スコープの違うアドレスのサブネットに入る IPv4 のものは `EINVAL` です。
    `0.0.0.0` の `IFA_LOCAL` は受け取るだけで何もしません。`IFA_LABEL`、
    `IFA_BROADCAST`、`IFA_FLAGS`（`IFA_F_NOPREFIXROUTE` と、IPv6 ではアドレスを 1 度だけ
    伝える `IFA_F_NODAD` も。IPv6 は要求が付けられるフラグだけを保ちます）、`IFA_PROTO`、
    アドレスの接頭辞の経路のメトリックになる `IFA_RT_PRIORITY`、`IFA_CACHEINFO` の寿命を
    保ちます。有効な寿命のあるアドレスは `IFA_F_PERMANENT` でなく、推奨の寿命が 0 のものは
    `IFA_F_DEPRECATED` で、`IFA_CACHEINFO` はそれぞれの残りと、アドレスが作られた時刻と
    寿命を決めた時刻を伝えます。Linux の確認（`check_lifetime`、`addrconf_verify_rtnl`）と
    同じく、推奨の寿命が尽きたアドレスは非推奨になり、有効な寿命が尽きると経路とともに
    消えます。要求がなくても時間どおりです。bind や送信をするソケットは消えたことに気づき、
    アドレスと経路のグループのメンバーが `poll`、`epoll`、読み込みで待っていれば、そのとき
    に伝わります。IPv6 の接頭辞の経路は、Linux と同じく
    ひとりでには尽きません。Linux ではループバックを通る経路は作るときに `RTF_EXPIRES` を
    失います（`fib6_is_reject`）。変更が永続のアドレスに寿命を与えたとき
    （`modify_prefix_route`）か、接頭辞のアドレスの 1 つが消えて残りに寿命があるときに、
    経路も寿命（`rta_expires`）を持ち、それが尽きると消えます。`NLM_F_REPLACE` は `lo` が
    持つアドレスを変えて、
    それを伝えます。IPv4 のものは要求の優先度（なければ 0）、プロトコル、寿命を取り、IPv6 の
    ものは `inet6_addr_modify` と同じく、フラグ、プロトコル、寿命と、要求が指していれば
    優先度を取ります。接頭辞の経路もそれに従います。`RTM_DELADDR` は、指した
    `IFA_LOCAL`、`IFA_LABEL`、`IFA_ADDRESS` と接頭辞を持つ最初のものを消し（なければ
    `EADDRNOTAVAIL`）、プライマリならそのセカンダリも消します。`127.0.0.1` と `::1` も
    消せます。ダンプでない `RTM_GETADDR` は、`inet6_rtm_getaddr` と同じく IPv6 のアドレスを
    1 つ返します。`IFA_LOCAL` が指すもの、なければ `IFA_ADDRESS` が指すもので、インデックスは
    問いません。どちらもなければ `EINVAL`、`lo` が持たないものなら `EADDRNOTAVAIL` です。
    厳密に確かめるソケットでは、ほかに何も指せません（`EINVAL`）。IPv4 と MCTP には 1 つだけ
    返す処理がないので、Linux と同じく `EOPNOTSUPP` です。
  - **MCTP のアドレス:** `CONFIG_MCTP` を組み込んだカーネルのループバックと同じく、`lo` は
    MCTP のエンドポイント ID を持てます。`AF_MCTP` の `RTM_NEWADDR` と `RTM_DELADDR` は、
    `mctp_rtm_newaddr` と `mctp_rtm_deladdr` と同じく ID を足し、消します。リクエストは
    ソケットにかかわらず厳しく解釈します。`ifaddrmsg` 全体と、1 バイトの `IFA_LOCAL`
    （なければ `IFA_ADDRESS`）が要り、ほかの属性は取りません（`EINVAL`）。インデックスは
    `lo` のものです（ほかは `ENODEV`）。足せる ID は 8 から 254 で（ほかは `EINVAL`）、
    同じものは一度だけです（`EEXIST`）。`lo` にないものを消そうとすると `ENOENT` です。
    変更は、`mctp_addr_notify` と同じく、リクエストのシーケンス番号とポートを付けて
    `RTNLGRP_MCTP_IFADDR`（34）に伝えます。`AF_MCTP` のアドレスのダンプは、
    `mctp_dump_addrinfo` と同じく MCTP 自身が扱い、ID を足した順に、それぞれ `IFA_LOCAL` と
    `IFA_ADDRESS` で返します。検査するときに要るのは `ifaddrmsg` 全体だけで（足りなければ
    `EINVAL`）、インデックスは `NLM_F_DUMP_FILTERED` を付けずに絞り込みます。ID ごとに
    ローカルの経路が付き（`mctp_route_add_local`）、ID を消すと消えます。ただし、
    ネットワーク 1 にその ID だけの経路がすでにあれば付きません。すべてのファミリーの
    アドレスと経路のダンプ（`rtnl_dump_all`）は、最後に MCTP のものを返します。
  - **MCTP の経路:** `AF_MCTP` の `RTM_NEWROUTE` は、`mctp_newroute` と同じく
    ゲートウェイを通る経路を足します。範囲は `RTA_DST` とその後の `rtm_dst_len` 個の ID で、
    `RTA_GATEWAY` の `mctp_fq_addr` を通ります（ネットワーク 0 は既定の 1 です）。
    `RTA_METRICS` に MTU があれば持ちます。リクエストは `rta_mctp_policy` で厳しく
    解釈します（`EINVAL`、8 バイトでないゲートウェイと 1 から 3 バイトのメトリクスは
    `ERANGE`）。`RTA_DST`、ユニキャストの
    ゲートウェイ ID、`RTN_UNICAST` の型が要ります（`EINVAL`）。`lo` を通る経路
    （`EINVAL`、"no routes to loopback"）、ほかのインターフェースを通る経路（`ENODEV`）、
    8 より小さい ID か 254 を超える範囲（`EINVAL`）、そのネットワークにすでにある範囲
    （`EEXIST`）は取りません。`RTM_DELROUTE` は、`mctp_delroute` と同じく、ネットワークと
    範囲の合う `RTN_UNICAST` の経路を消します（なければ `ENOENT`）。ネットワークは
    ゲートウェイのもの、または `lo` のインデックスのものです。どちらも、Linux と同じく
    通知を送りません。`AF_MCTP` の経路のダンプは、`mctp_dump_rtinfo` と同じく絞り込みを
    取らずに、ローカルの経路とゲートウェイの経路を新しいものから返します。
  - **経路:** ファミリーごとに、Linux の `fib_trie` と `ip6_fib` と同じく経路の表を
    持ちます。IPv4 のローカルの表とメインの表は、ポリシーのルールがない間の Linux と同じく
    1 つのトライを分け合います。アドレスの経路は、`fib_add_ifaddr` と `addrconf` が付ける
    カーネルのものです。IPv4 のアドレスには、初めからローカルの表に `local` の経路があり、
    `lo` が上がると、接頭辞の経路（ループバックでは `local` で、落ちても残り、優先度は
    アドレスのものです）、サブネットの `broadcast` の経路、`IFA_BROADCAST` のものが付きます。
    IPv6 のアドレスには、ローカルの表に `local` の経路が、そのアドレスを持って `lo` が初めて
    上がってからは（落ちている間に足したものは永続のときだけ）、メインの表に、アドレスの
    優先度か、なければメトリック 256 のユニキャストの接頭辞の経路があります（`::1` には
    ありません）。`RTM_NEWROUTE` は、`inet_rtm_newroute` と `inet6_rtm_newroute` と同じく、
    `lo` か veth の端を通る経路か、デバイスのない種類（`blackhole`、`unreachable`、`prohibit`、
    `throw`）の経路を、どの表にも足します。メトリック、プロトコル、スコープ、TOS、
    優先する送り元、ゲートウェイ（オンリンクも）を持てます。`NLM_F_EXCL`、
    `NLM_F_REPLACE`、`NLM_F_APPEND`、`NLM_F_CREATE` に従って Linux と同じ場所に置くか、
    Linux と同じエラーで断ります（`EEXIST`、`ENOENT`。接頭辞、スコープ、種類、
    ゲートウェイ、優先する送り元がおかしいときと、`RTA_FLOWLABEL`、`RTA_VIA`、
    `RTM_F_CLONED` を持つ IPv6 の経路は `EINVAL`、ほかのデバイス（IPv4 ではないデバイス）は
    `ENODEV`、そのデバイスが落ちている間はホストのスコープの IPv4 の経路のほかは `ENETDOWN`）。
    `lo` を通る `::1` 以外への IPv6 のユニキャストの経路は、Linux と同じく拒む経路です
    （`fib6_is_reject`）。`/proc/net/ipv6_route` はその旗を `RTF_REJECT` と `RTF_NONEXTHOP`
    だけとします。それが取るデータグラムや SYN は送られて落とされ（`ip6_pkt_discard_out`）、
    `Ip6OutNoRoutes` に数えられ、出た元のアドレスからループバックを通って ICMPv6 の no route が
    答えます。エラーを求める UDP のソケットはそれを積み、保留中のエラーとします（`udpv6_err`）。
    つなごうとしている TCP のソケットはそれをソフトエラーとし、`SO_ERROR` が一度だけ取ります。
    1 秒後に送り直す SYN が同じ目に遭うと、`ENETUNREACH` で失敗します（`tcp_v6_err`）。
    そのとき `IPV6_MINHOPCOUNT` で受け取らなければ、あとの SYN で同じになります。切断しても
    ソフトエラーは残り、接続が開くと消えます。
    `RTM_DELROUTE` は、指したものに合う最初の経路を消します（なければ `ESRCH`）。
    カーネルの経路も消せ、アドレスの変化や `lo` が上がったときに戻ります。`lo` を落とすと、
    ホストのスコープのほかの、`lo` を通る IPv4 の経路と、IPv6 の経路がすべて消えます。
    IPv4 のアドレスを消すと、そこを送り元とするメインの表の経路が消え、デバイスの最後の
    アドレスを消すとそのデバイスを通る経路がすべて消えます。IPv6 のアドレスを消すと、`cleanup_prefix_route`
    と同じく、その接頭辞へのメインの表の最初の経路が、誰のものでも消えます。
    `NLM_F_DUMP` を付けた `RTM_GETROUTE` には、Linux の表のハッシュの順に表ごとに、IPv4 の
    ものはトライの順で、IPv6 のものは木をたどる順で経路を返します。`AF_INET` か `AF_INET6`
    だけを指せばそのファミリーのものを、マルチキャストの経路のファミリーには何も返しません。
    ダンプでなければ、`inet_rtm_getroute` と `inet6_rtm_getroute` と同じく、`RTA_DST` の
    指す宛先への経路を引きます。IPv4 はローカルとメインの表の最も長い接頭辞で引き、
    そこに経路がないか `throw` の経路に当たれば既定の表で引きます。IPv6 は、`lo` が
    上がっている間、ローカルの表、メインの表の順に引きます。拒む経路に当たれば、その
    エラー（`EINVAL`、`EHOSTUNREACH`、`EACCES`）を返します。その経路に当たるソケットの
    接続とデータグラムも、そのエラーで失敗します。`lo` を通る IPv4 のユニキャストの経路に
    当たるものは、`lo` に結び付いたソケットのものと同じく `lo` から出ます。`lo` が下がっていても、
    残るホストスコープの経路（`fib_sync_down_dev`）に当たれば同じです。IPv4 の答えは、メインの表
    （`RTM_F_LOOKUP_TABLE` を付ければ、経路のあった表）、`fib_select_path` の選ぶ送り元、
    オンリンクで届くゲートウェイ、リクエストが指した `RTA_MARK`（0 なら付けません）、呼び出し元の `RTA_UID`（リクエストが指せばそのまま。
    -1 なら付けず、4 バイトより短ければ `ERANGE`）を持ちます。`0.0.0.0` は 127.0.0.1 から
    ループバックへ向かいます。IPv6 の答えは、見つけたホップの送り元を持ちます。経路の優先する送り元、
    なければ `ipv6_dev_get_saddr` がホップのデバイスで選ぶものです（`ip6_route_get_saddr`）。経路がなければ `ENETUNREACH`、`AF_UNSPEC` は `EOPNOTSUPP` です。
    ファミリーのアドレスより短い宛先は、IPv4 なら `ERANGE`、IPv6 なら `EINVAL` です。
    `RTM_F_FIB_MATCH` を付ければ、合った表の項目を返します（`0.0.0.0` に合う項目はないので
    `EHOSTUNREACH` です）。
    `RTM_F_NOTIFY` を付ければ、IPv4 の答えに印が付き（`RTM_F_NOTIFY`、`RTCF_NOTIFY`）、引き当てが
    取っておく経路にも付きます（`inet_rtm_getroute`）。取っておくのは、次のホップごとに、出力では
    呼び手が動く CPU ごとのもの（`nhc_pcpu_rth_output`）、入力
    では 1 つ（`nhc_rth_input`）です。そのため、同じ次のホップを通るあとの引き当てにも、宛先が
    どこでも印が付きます。経路が変わるか、デバイスが上がるか下がるまでです（`rt_cache_flush`）。
    限定ブロードキャストのアドレス、ブロードキャストの経路、デバイスが入っているグループ、
    マルチキャストの経路がないグループ、デバイスを指したローカルの経路、リダイレクトを送る入力の
    経路、表から来なかった経路は取っておきません。
  - **経路の引き当ての条件:** `ip route get ... from ... oif ... tos ... ipproto ...` が送るように
    リクエストが宛先のほかに指すものも、`ip_route_output_key_hash_rcu` と `ip6_route_output`
    と同じく使います。IPv4 の送り元（`RTA_SRC`）はループバックのものでなければならず
    （`ENETUNREACH`。マルチキャストとブロードキャストのものは `EINVAL`）、答えは選ぶはずの
    `RTA_PREFSRC` の代わりに、それを `RTA_SRC` として返します。出力デバイス（`RTA_OIF`）は
    `lo` のほかは `ENODEV`、`lo` が落ちている間は `ENETUNREACH` です。表が経路を与えないか
    エラーを返せば、IPv4 の宛先はそのデバイスのリンク上にあるとみなします（どの表のもので
    もないので、`RTM_F_FIB_MATCH` では `EHOSTUNREACH` です）。`0.0.0.0` は、選んだホストの
    スコープのアドレスから向かいます。IPv4 の表は、経路の TOS をリクエストの従来の TOS の
    ビットと比べ、答えは合った経路の TOS を返します。マルチキャストアドレスと制限
    ブロードキャストアドレスの IPv4 の答えは、`__mkroute_output` が作るのと同じく、
    マルチキャストかブロードキャストの種類です（`RTCF_MULTICAST` か `RTCF_BROADCAST` で、
    ブロードキャストアドレスと、デバイスが入っていてその送り元を受け取るグループには
    `RTCF_LOCAL` も付きます）。`RTM_F_FIB_MATCH` で返す表の項目も、その種類になります。
    出力デバイスなしでループバックの送り元を指したとき、および `lo` を通してローカルの
    グループ（224.0.0.0/24）かブロードキャストアドレスへ向かうときは、表を引かずに作ります
    （TOS は 0、表はなく、`RTM_F_FIB_MATCH` では `EHOSTUNREACH` です）。送り元を指さなければ、
    リンクのスコープのアドレスから向かいます。IPv6 の答えはリクエストの送り元を `RTA_SRC`
    として返します。`lo` のほかの出力デバイスを指すと、送り元がないか、宛先が
    ループバック、リンクローカル、マルチキャストのアドレスなら、経路は見つかりません
    （`ENETUNREACH`）。`RTA_IP_PROTO` は
    TCP、UDP、そのファミリーの ICMP のほかは `EOPNOTSUPP`、`RTA_IIF` はないデバイスなら
    `ENODEV` です。`RTA_IIF` が `lo` か veth の端なら、そのデバイスに
    入ってきたパケットと同じく経路を引き（`ip_route_input_slow`、
    `ip6_route_input_lookup`）、答えには `RTA_IIF` にそのデバイスを入れます。IPv4 は martian を捨てます（`EINVAL`）。マルチキャスト、限定ブロード
    キャスト、ループバック、0.0.0.0 の送り元、ループバックか 0.0.0.0 の宛先、デバイスが
    入っていないか、そのフィルターが送り元を除くグループ、名前空間自身のアドレスの送り元です。要求がローカルの経路を
    足したあとは、引き当てでユニキャストでない経路が見つかる送り元も捨てます
    （`fib_validate_source`）。ローカル、ブロードキャスト、マルチキャストの宛先には、
    その型のローカルの経路（`RTCF_LOCAL`、`RTCF_BROADCAST`、`RTCF_MULTICAST`）を、
    一致した経路の TOS で、優先する送り元なしで返し、`lo` から出ます（`RTA_OIF`）。ほかは
    転送されるはずのものです。デバイスの `forwarding`（`/proc/sys/net`）が切れていれば `EHOSTUNREACH` です。入っていれば、
    経路のない宛先は引き当てのエラー、ユニキャストでない種類の経路は `EINVAL` で、
    ユニキャストのものは、`__mkroute_input` と同じく、転送する経路を返します。ユニキャストで、
    経路のデバイスから出て（`RTA_OIF`）、経路のゲートウェイとメトリクスを持ちます。入って
    きたデバイスから出るとき、送り元自身の経路がそのデバイスを通るゲートウェイなしの
    ユニキャストなら、入ってきたところから出るパケットとしてリダイレクトを求める
    `RTCF_DOREDIRECT` が付きます。逆経路のフィルター（`rp_filter`、`all` とデバイスの
    大きいほう）は、どの送り元も、それを引き当てて確かめます
    （`__fib_validate_source`）。入っていれば、経路のない送り元も捨てます。厳密（1）な
    フィルターは、入ってきたデバイスにアドレスがあれば、経路がほかのデバイスを通る送り元も
    捨てます。緩い（2）フィルターでは、そのデバイスを通る引き当てで決めます。IPv6 は、送り元と
    `forwarding` によらず、表が返す経路を、経路のゲートウェイとデバイスとともに返し
    ます。入ってきたデバイスを通るものに限るのは、ループバック、リンクローカル、
    マルチキャストの宛先（`rt6_need_strict`）だけで、ローカルのものは `lo` から出ます。
    マルチキャストのものは、Linux のマルチキャストルーティングが埋める答えのデバイスを
    知らない（`ip6mr_get_route`）ので `EMSGSIZE` です。送り元、フローラベル（`RTA_FLOWLABEL`）、
    プロトコルは、`fib6_select_path` がハッシュするのと同じく IPv6 のマルチパスの経路の
    ホップを選びます。IPv4 のものは、`fib_select_path` と同じく送り元で選び、入力の経路では
    ハッシュだけで選びます。マーク、ユーザー ID、ポートはポリシーのルールを選ぶためのもので、ルールはないので何も
    変えません。
  - **経路のメトリクス:** IPv4 と IPv6 の経路は、`RTA_METRICS` が持つメトリクス
    （`ip route add ... mtu 1400` が送るもの）を、`ip_metrics_convert` と同じく読んで
    保ちます。種類を順に読み、0 の種類は飛ばします。`RTAX_MTU` は 65520 に、`RTAX_ADVMSS`
    は 65495 に、`RTAX_HOPLIMIT` は 255 に抑えます。`RTAX_MAX` を超える種類、4 バイトでない
    値、`cubic` と `reno` のほかの輻輳制御（`RTAX_CC_ALGO`）、`RTAX_FEATURE_MASK` を超える
    機能、ロックした 0 の輻輳ウィンドウは `EINVAL` です。`fib_find_info` と同じく、
    メトリクスだけが違う IPv4 の経路は別の経路になります。ダンプ、通知、引き当ての答えは、
    `rtnetlink_put_metrics` と同じく、0 のもののほかの経路のメトリクスを持ちます
    （制限ブロードキャストアドレスと、4 より短い接頭辞の経路を通るマルチキャストアドレスの
    引き当ては、経路のゲートウェイとともにメトリクスを落とすので持ちません）。
    メトリクスを指した IPv4 の削除は、`fib_metrics_match` と同じく、それを持つ経路だけを
    消します。抑える前の値で比べるので、MTU の 70000 は保った 65520 と合いません。IPv6 の
    削除はメトリクスを見ません。
  - **ソケット:** ローカルな経路が持つアドレスはゲスト自身のものです。TCP や UDP の
    ソケットはそこへ bind でき、その経路の優先する送り元からループバックの上で届きます。
    ループバックでは、IPv4 のアドレスはそのサブネット全体を、IPv4 のローカルな経路
    （`ip route add local` が足すもの）はその接頭辞のアドレスすべてをローカルにします。
    IPv6 は自分のアドレスにだけ bind できます。IPv4 にまだローカルの表がなければ、Linux の
    `inet_addr_type` がそのときどのアドレスもブロードキャストと見るのと同じく、ソケットは
    どの IPv4 のアドレスにも bind できます。
  - **近隣:** `RTM_GETNEIGH` のダンプは、`neigh_dump_info` と同じくループバックと veth の
    端の近隣（下の通知の項と veth の端の近隣の項のとおり通信が作るものと、リクエストが
    足したもの）を返します。それぞれは、消えるときに伝える
    `RTM_DELNEIGH` と同じ形の `RTM_NEWNEIGH` です。`AF_UNSPEC` では ARP（IPv4）の
    ものに続けて近隣探索（IPv6）のものを、`AF_INET` と `AF_INET6` ではそのファミリーの
    ものを返し、ほかのファミリーでは何も返しません。フラグが `NTF_PROXY` の `ndmsg` は
    代わりに代理のエントリを求め、ハッシュ（`pneigh_hash`）のバケットの順に、それぞれの
    中では新しいものから返します。`NDA_IFINDEX` と `NDA_MASTER` は
    ダンプを絞り、どのメッセージにも `NLM_F_DUMP_FILTERED` を付けます。デバイスの番号は
    そのデバイスの近隣だけを、マスターの -1（マスターなし）はすべてを残し（代理のエントリは、
    番号で絞ると `lo` の番号で `lo` のものだけを残します）、ほかのマスターでは何も返しません。
    厳しく調べるときは、`neigh_valid_dump_req` と同じく、短い `ndmsg`、詰め物・番号・
    状態・型・`NTF_PROXY` 以外のフラグを持つ `ndmsg`、ほかの属性は `EINVAL` です。
    調べないときは、属性が `nda_policy` に合わないダンプは絞りません。`AF_MCTP` の
    ダンプは近隣を返しません（`mctp_rtm_getneigh` と同じく、短い `ndmsg` は `EINVAL`）。
    ダンプでないリクエストは、`neigh_get` と同じく、ファミリーとキー（`NDA_DST`）と
    デバイスの番号で 1 つの近隣を指し、答えは引き当てが持つ参照も数えます。キーがない
    （`NLMSGERR_ATTR_MISS_TYPE` で伝えます）、ほかの属性がある、キーの長さが違う、
    デバイスがない、詰め物・状態・型・`NTF_PROXY` 以外のフラグがあるものは `EINVAL`、
    IPv4 と IPv6 以外のファミリーは `EAFNOSUPPORT`、名前空間にないデバイスは `ENODEV`、
    veth の端の代理のエントリは `EOPNOTSUPP`、デバイスにない近隣と、
    指したデバイスのものもデバイスのないものもない代理のエントリは `ENOENT` です。
  - **近隣の変更:** `RTM_NEWNEIGH` は `lo` か veth の端（下）の近隣を足すか変え、
    `RTM_DELNEIGH` は消します。`neigh_add` と `neigh_delete` と同じで、`CAP_NET_ADMIN` が要ります。調べる
    のは Linux の順です。追加では厳しくない `nda_policy`、それと短い `ndmsg`、
    `NDA_DST` がないもの（`EINVAL`）、名前空間にないデバイス（`ENODEV`）、追加では
    デバイスの 6 バイトより短いリンク層のアドレス（`EINVAL`）、IPv4 と IPv6 以外の
    ファミリー（`EAFNOSUPPORT`）、ファミリーのものより短いキー（`EINVAL`）、veth の端
    では代理のエントリ（`EOPNOTSUPP`）です。IPv6 の近隣は IPv6 を持つデバイスにだけ
    作ります（`ndisc_constructor`。MTU が 1280 より小さい veth の端では `EINVAL`）。ループバックの
    IPv4 の近隣は、`arp_constructor` と同じく、何を求めても `0.0.0.0` をキーにします。
    ほかのキーのリクエストは、`NLM_F_CREATE` があればそれを作るか変え（なければ
    `ENOENT`）、そのキーで消すと `ENOENT` です。あるものに `NLM_F_EXCL` を付けると
    `EEXIST` で、`NLM_F_REPLACE` がなければリンク層のアドレスと `NTF_ROUTER` は変わり
    ません。近隣は `lo` のアドレスを持つ `NUD_NOARP` として作り、`__neigh_update` と同じく
    変えます。`NTF_EXT_LEARNED`、`NTF_EXT_MANAGED`、`NTF_EXT_VALIDATED` はリクエストの
    とおりになり、有効でない状態はそのまま受け取ってアドレスを落とし、有効な状態は
    渡したアドレスを取るか、持っているものが要ります（`EINVAL`）。変わるたびに、
    求めたソケットのポートを付けて `RTNLGRP_NEIGH` に伝えます。`NTF_USE` と
    `NTF_MANAGED` は `NUD_PERMANENT` だけを外し、それから近隣を使います
    （`neigh_event_send`）。到達可能な近隣のタイマーは `neigh_timer_handler` と同じく
    動きます。確認から到達可能時間（30 秒）が過ぎると、その前の 5 秒のうちに使われて
    いれば遅延中になり、そうでなければ古くなって、ポートを付けずに `RTNLGRP_NEIGH` に
    伝えます。`NTF_EXT_MANAGED` の永続の近隣と、有効でない状態の
    `NTF_EXT_VALIDATED` は `EINVAL` です。削除は近隣をまず失敗させ（`NUD_FAILED`。
    有効だったなら伝えます）、それから `RTM_DELNEIGH` で消えたと伝えます。`NTF_PROXY`
    のリクエストは、代わりに `lo` かデバイスのない代理のエントリを足し、変え、消します
    （IPv6 のものには `lo` が要り、なければ `ENOBUFS`）。渡したフラグとプロトコルを持ち、
    何も伝えません。それに `NTF_EXT_MANAGED` か `NTF_EXT_VALIDATED` を付けると
    `EINVAL` です。変えるときは `lo` のものかデバイスのないものを探し、消すときは自分の
    デバイスのものだけを探します（`ENOENT`）。`NTF_PROXY` のないリクエストは、デバイスが
    なければ `EINVAL` です。`lo` を落とすと、`neigh_ifdown` と同じくその近隣と代理の
    エントリが消えますが、デバイスのないものは残ります。
  - **veth の端の近隣:** veth の端は IPv4 の近隣を持ち、`arp_constructor`、
    `neigh_event_send`、`arp_process`、`neigh_timer_handler` と同じく ARP で解決します。
    IPv6 の近隣も持ち、`ndisc_constructor`、`ndisc_solicit`、`ndisc_recv_ns`、
    `ndisc_recv_na` と同じく近隣探索で解決します（下）。
    それぞれは求めたアドレスをキーにし、作るときに `inet_addr_type` がそのアドレスに
    与える型を持ちます（名前空間にローカルの表がないうちは `RTN_BROADCAST`）。グループの
    ものはグループの Ethernet のアドレス（`ip_eth_mc_map`）を、ブロードキャストの
    アドレスのものはブロードキャストのアドレスを持つ `NUD_NOARP`、ほかは `NUD_NONE` で、
    失敗したリクエストもそのまま残します。端を通るパケット（TCP のハンドシェイク、UDP、
    返る ICMP の port unreachable）は、次のホップの近隣を使います。有効なものはその
    アドレスへ送り、相手は自分のアドレスへのものだけを受け取ります。古いものは遅延中に
    なります。ほかのものは ARP で問い合わせ、ユニキャストの問い合わせの数（3）と最初の
    問い合わせを数えます。相手が答えればすぐに相手のアドレスで到達可能になり、相手は
    送り手を、そのアドレスの古いものとして覚えます（`neigh_event_ns`）。答えがなければ
    未完了になり、6 回の問い合わせを送った 3 秒後に失敗します。遅延中のものは 5 秒後に
    問い合わせ（`NUD_PROBE`）、相手が答えれば到達可能になり、3 回の問い合わせの後に
    失敗します。未完了と遅延中になるとき以外の変化はそれぞれ `RTNLGRP_NEIGH` に伝え、
    タイマーによるものは名前空間の netlink ソケットが次に読み、poll し、書くときに
    伝えます。`NTF_USE` や `NTF_MANAGED` のリクエストは、パケットと同じく、端で
    `inet_select_addr` が選ぶアドレスから ARP で問い合わせます（`arp_solicit`）。
    IPv6 のものも、近隣探索のタイマー（同じ問い合わせの数と時間）で同じく動きますが、
    次の点が違います。ユニキャストのものの型は `RTN_UNICAST` で、グループの近隣は
    `33:33` の Ethernet のアドレスを持ちます（`ndisc_mc_map`）。要請は、端がパケットの
    送り元を仮でなく持てばそこから、なければ端のリンクローカルのアドレスから出て
    （`ipv6_get_lladdr`）、それもなければ出ません。要請は目標の要請ノードのグループへ
    出て、その近隣を作ります。相手は自分の端の仮でないアドレスにだけ答えます
    （`ndisc_recv_ns`）。その広告は、相手が覚えた近隣を通って戻るので、その近隣は
    すぐに遅延中になります。`NTF_USE` や `NTF_MANAGED` のリクエストは端の
    リンクローカルのアドレスから要請します。
    IPv6 が自ら送るものは、送り先のグループの近隣を、`NUD_NOARP` で何も伝えずに、
    veth の端と同じく `lo` にも作ります。上がっているデバイスが報告するグループ
    （ff02::1 でも、リンクより狭いスコープのものでもないもの。`MAF_NOREPORT`）に新しく
    入るか、すっかり抜けるとき、また IPv6 が上がるとき、準備ができたままキャリアが戻る
    とき、アドレスをもらうときにグループについて（`ipv6_mc_up`）、ff02::16 へ MLDv2 の報告を
    送ります。重複アドレス検出は、始まって 0.5 秒後にアドレスの要請ノードのグループへ
    問い合わせを送ります（`addrconf_dad_work`）。veth の端のただ一つのリンクローカルの
    アドレスの検出が終わると、もう一度報告を送り（`ipv6_mc_dad_complete`）、端が
    転送していなければ ff02::2 へルーター要請を送ります（`addrconf_dad_completed`）。要請は
    そのアドレスから、端自身の Ethernet のアドレスを付けて送ります（`ndisc_send_rs`）。転送する
    相手は、`ndisc_recv_rs` と同じく送り手を学びます。そのアドレスの近隣を作るか変え、その
    Ethernet のアドレスで stale にし、ルーターではないものとします（`NTF_ROUTER` を外します）。
    それを `RTM_NEWNEIGH` で伝えます。転送しない相手は何もしません。
    IGMPv3 の 224.0.0.22（`IGMPV3_ALL_MCR`）への報告も同じく近隣を作ります。`lo` では、IPv4 の
    近隣がどれもそうであるように 0.0.0.0 のものです。上がっているデバイスがグループに新しく入るか、
    すっかり抜けるか、フィルタのソースを変えるとき、また上がるときにグループについて報告します。
    全ホストのグループは除きます（`igmp_group_added`、`igmp_group_dropped`、`ip_mc_up`）。キャリアの
    有無は問いません。下がっているデバイスには報告の経路がありません（`ENETUNREACH`）。
    端を下げると、その `RTM_NEWLINK` の後に、端の近隣が IPv4 のもの、IPv6 のものの順に
    それぞれ `RTM_DELNEIGH` を伝えて消えます。相手がキャリアを失うと永続のもの以外が
    （`neigh_carrier_down`）、端がなくなるか別の名前空間に移るとすべてが消えます。
  - **近隣の表:** `RTM_GETNEIGHTBL` のダンプは、`neightbl_dump_info` と同じく、
    ファミリーが指す表（`AF_UNSPEC` では ARP と近隣探索の表、ほかのファミリーでは
    なし）を、名前、ガベージコレクションの間隔としきい値、構成、統計、`default` の
    パラメーターとともに返し、続けてデバイスごとのパラメーターを新しいものから返します。
    パラメーターは `/proc/sys/net/ipv4/neigh` と `ipv6/neigh` が設定したものです。
    ARP では veth の端と `lo` のもの（`inetdev_init`）、近隣探索では `lo` と IPv6 を
    持つ端のもの（`ipv6_add_dev`）です。
    それぞれ、その近隣が持つ参照を数えます。厳しく調べるときは、短い `ndtmsg`、詰め物のある
    もの、後ろに属性のあるものは `EINVAL` です（`neightbl_valid_dump_info`）。
  - **マルチキャストのグループ:** `AF_INET` の `RTM_GETMULTICAST` のダンプは、
    `inet_dump_ifmcaddr` と同じく、デバイスごとの IPv4 のグループを、インデックスの順に、
    それぞれ新しいものから、その種類のメッセージで返します。32 ビットの永続のアドレスで
    スコープはユニバース、グループ（`IFA_MULTICAST`）、ユーザーの数（`IFA_MC_USERS`。
    Linux の master のもので、7.0 にはありません）、デバイスが入ったときからの無期限の
    有効期間を持ちます（`inet_fill_ifmcaddr`）。要求はアドレスのダンプと同じく調べます。
    指したデバイスがなければ `ENODEV` で、あればメッセージに `NLM_F_DUMP_FILTERED` が
    付きます。指した名前空間（`IFA_TARGET_NETNSID`）のグループは ID なしで返します。
    `NLMSG_DONE` は最後のメッセージと同じ読み出しで来ます。デバイスがグループに新しく
    入るか、すっかり抜けると、`RTNLGRP_IPV4_MCADDR`（37）に `RTM_NEWMULTICAST` か
    `RTM_DELMULTICAST` を伝えます（`inet_ifmcaddr_notify`）。ソケットのメンバーシップが
    最初か最後のとき（送り元のフィルターの最初と最後の送り元でも）、デバイスが上がるとき
    の全ホストのグループ（`lo` のアドレスのあと、経路の前。`ip_mc_up`）、下がるとき
    （経路と近隣が消える前）、閉じるとき、なくなるときです（`ip_mc_down`、
    `ip_mc_destroy_dev`。ほかのグループは伝えずに忘れます）。`AF_INET6` のダンプは、
    `inet6_dump_ifmcaddr` と同じく、IPv6 を持つデバイスごとの IPv6 のグループを同じように
    返します。128 ビットで、サイトのスコープのグループ（ff?5::）はスコープが 200 で、指した
    名前空間のものは先頭にその ID が付きます（`inet6_fill_ifmcaddr`）。IPv6 のグループに
    新しく入るか、すっかり抜けると（デバイス自身のものも）、`RTNLGRP_IPV6_MCADDR`（38）に
    スコープをユニバースにして伝えます（`inet6_ifmcaddr_notify`）。新しいデバイスの全ノードの
    グループはその `RTM_NEWLINK` の前に、なくなるときは IPv4 の設定のあと、IPv6 の設定の前に
    伝えます。アドレスの要請ノードのグループは、アドレスを足すか除く要求が終わるときに
    伝えます。Linux では、その少しあとにワークが入ります。`AF_PACKET` のダンプは、
    Linux の master にあり（v7.0 にはありません）、`dev_mc_dump` と同じく、
    `/proc/net/dev_mcast` にあるリンク層のアドレスを、デバイスのインデックスの順に、
    それぞれ来た順で返します。スコープはリンクで、アドレス（`IFA_MULTICAST`）、
    ユーザーの数（`IFA_MC_USERS`）、何も立たないフラグ（`IFA_FLAGS`）を持ち、指した
    名前空間のものは先頭にその ID が付きます。要求は、厳密に調べるソケットかどうかに
    よらず、すべて調べます。短いヘッダー、接頭辞の長さ、フラグ、スコープ、
    `IFA_TARGET_NETNSID` のほかの属性は `EINVAL`、ないデバイスは `ENODEV` です。
  - **通知:** ソケットは、`bind` が指すグループ（最初の 32 を置き換えます）と
    `NETLINK_ADD_MEMBERSHIP` が足すグループのメンバーになります。グループは `RTNLGRP_*` の
    1 から 39 で（0 とそれを超えるものは `EINVAL`、マルチキャストの経路の 30 と 31 には
    呼び出し元の `CAP_NET_ADMIN` が要り、なければ `EPERM`）、`NETLINK_DROP_MEMBERSHIP` で抜け、
    `NETLINK_LIST_MEMBERSHIPS` は 2 ワードで全部を返します。`lo` の変化は、名前空間の中の
    そのグループのメンバーに、1 つずつ別のデータグラムで、Linux の順に伝えます。上げ下げには
    `ifi_change` に `IFF_UP` を持つ `RTM_NEWLINK`（`RTNLGRP_LINK`）を、それから
    `inetdev_event`、`fib_add_ifaddr`、`fib_del_ifaddr`、`addrconf`、`rt6_disable_ip`、
    `rtmsg_fib`、`inet6_rt_notify` と同じく、増えたり消えたりしたアドレス
    （`RTNLGRP_IPV4_IFADDR`、`RTNLGRP_IPV6_IFADDR`）と経路（`RTNLGRP_IPV4_ROUTE`、
    `RTNLGRP_IPV6_ROUTE`。新しいものは Linux と同じ `NLM_F_CREATE`、`NLM_F_EXCL`、
    `NLM_F_APPEND`、`NLM_F_REPLACE` を持ちます）を伝えます。上げたときは最後に、
    `inet6_ifinfo_notify` と同じく、`AF_INET6` のリンクのダンプと同じ IPv6 自身の
    `RTM_NEWLINK`（`RTNLGRP_IPV6_IFINFO`）を伝えます。IPv4 のアドレスのものと経路の
    リクエストのものはリクエストのシーケンス番号とポートを持ち、IPv6 のアドレスは足したときに
    仮のものと仮でないものの 2 度伝えます。bind していないソケットには何も届きません。
    IPv4 のアドレスか経路の変化を求めたソケットには確認応答の前に届き、`NLM_F_ECHO` を
    付ければ自分の写しとして届きます。`RTNLGRP_NEIGH` には、ループバックの近隣を
    リクエストが変えたとき（上のとおり）と、消えるときに伝えます。`lo` を通る UDP のデータグラム（待つものがないポートからは ICMP の port
    unreachable が戻ります）と、TCP のハンドシェイクの最初のセグメント（とその答え）は、
    `___neigh_create` と同じく、次のホップの近隣を黙って作ります。IPv4 は `0.0.0.0` を
    キーにする 1 つ（`RTN_BROADCAST`）、IPv6 は 1 つずつ（`RTN_LOCAL`）で、どれも
    `NUD_NOARP` です。`lo` を落とすと、新しいものから順に `RTM_DELNEIGH` で伝えます
    （`fib_disable_ip` と `rt6_disable_ip` が消すのと同じく、IPv4 のものは `RTM_NEWLINK`
    のあと、IPv6 のものはその経路のあとでアドレスの前）。IPv4 のものは、最後の IPv4 の
    アドレスがなくなったときにも伝えます。`lo` の変化では netconf の通知
    （`RTNLGRP_IPV4_NETCONF`、`RTNLGRP_IPV6_NETCONF`）は来ません。Linux も、デバイスが
    増えるか消えるとき（上の veth ペア）か、`/proc/sys/net` の設定が変わったとき（下）に
    しか送りません。どれも、ファミリーと `NETCONFA_IFINDEX`（`all` は -1、`default` は
    -2）と伝える設定を持つ `netconfmsg` で、ポートとシーケンス番号は 0 です。増える
    デバイスでは、`inet_netconf_fill_devconf` と（`CONFIG_IPV6_MROUTE` のある
    カーネルの）`inet6_netconf_fill_devconf` と同じく、IPv4 の転送、逆経路のフィルター、
    マルチキャストとブロードキャストの転送、プロキシ ARP、リンクの落ちた経路を無視する
    設定と、IPv6 の転送、マルチキャストの転送、プロキシ NDP、最後のものを伝えます。

- 汎用 netlink のソケット（プロトコル `NETLINK_GENERIC`）は自分のポートを持つので、
  `NETLINK_ROUTE` のソケットもプロセスの ID に bind していても、同じくプロセスの ID に
  bind します。ファミリーは、ほかを入れずに作ったカーネルと同じく、コントローラの `nlctrl`
  （ファミリー ID 16）だけです。そのため、ファミリーを引くプログラム（libnl の
  `genl_ctrl_resolve` や `genl ctrl list` など）は、そのファミリーがないことを知ります。
  - **リクエスト:** `genl_rcv_msg` と同じく、ファミリーでない型は `ENOENT`、
    `genlmsghdr` が欠けたメッセージは `EINVAL`、`nlctrl` にないコマンドは
    `EOPNOTSUPP` です。コマンド 11 からは、予約のフィールドや、`NLM_F_REQUEST`、
    `NLM_F_ACK`、`NLM_F_ECHO`、`NLM_F_DUMP` のほかのフラグも `EINVAL` です。属性は
    Linux のポリシーのとおりに確かめます。ダンプでない `CTRL_CMD_GETFAMILY` では緩く
    （知らない属性は飛ばし、短い整数は `ERANGE`）、ダンプでは厳しく（知らない属性、
    長さの違う整数、余ったバイトは `EINVAL`）確かめます。
  - **ファミリー:** `CTRL_CMD_GETFAMILY` は、`CTRL_ATTR_FAMILY_NAME` の `nlctrl` か
    `CTRL_ATTR_FAMILY_ID` の 16 に（両方あれば名前が勝ちます。ほかは `ENOENT`、どちらも
    なければ `EINVAL`）、`ctrl_fill_info` と同じく、名前、ID、バージョン 2、ヘッダーの
    大きさ、コマンドとそのフラグ、グループを持つ `nlctrl` の `CTRL_CMD_NEWFAMILY` で
    答えます。ダンプはそれを挙げ、`NLMSG_DONE` を同じデータグラムに入れます。
    `CTRL_CMD_GETPOLICY` のダンプは、`ctrl_dumppolicy` と同じく、`nlctrl` のコマンドの、
    あるいは `CTRL_ATTR_OP` が指す 1 つ（ほかは `ENOENT`）のポリシーを返します。各コマンドの
    リクエストとダンプがどのポリシーを使うか、それから各属性の型と範囲を、1 つずつ別の
    メッセージで返します。ダンプの途中でのもう 1 つのダンプは `EBUSY` です。
  - **グループ:** ソケットのグループは 64 で（0 とそれを超えるものは `EINVAL`）、誰でも
    入れます。`nlctrl` の `notify` はグループ 16 で、ファミリーが増えも減りもしないので
    何も届きません。

- プロトコル `NETLINK_USERSOCK` の netlink ソケットは、プログラムどうしが伝え合うための
  もので、自分のポートと 32 のグループを持ちます。そのポートやグループへの送信と `connect`
  は誰でもできますが、グループに入るには `CAP_NET_ADMIN` が要ります（`EPERM`）。カーネルの
  ソケットはないので、ポート 0 への送信は、グループに届いたものも `ECONNREFUSED` です。

- ソケット診断の netlink ソケット（プロトコル `NETLINK_SOCK_DIAG`）は、Linux の
  `sock_diag`、`unix_diag`、`inet_diag`、`tcp_diag`、`udp_diag` と同じく、作られた
  ネットワーク名前空間の AF_UNIX、TCP、UDP のソケットを伝えます。そのため `ss -x`、
  `ss -t`、`ss -u` はそれらを挙げます。
  - **リクエスト:** AF_UNIX への `SOCK_DIAG_BY_FAMILY` は、状態（`TCP_ESTABLISHED`、
    `TCP_CLOSE`、`TCP_LISTEN`）が `udiag_states` にあるソケットを、Linux の `netlink_dump` と
    同じ大きさに分けてダンプします（1 ページ分、あるいはそれまでで一番長い受信の分で
    32 KiB まで。次の部分は受信が空きを作ったときに送ります）。`NLMSG_DONE` はそのあとです。ダンプでなければ、inode が `udiag_ino` で（0 は `EINVAL`、ない
    ものは `ENOENT`）、cookie が合う（違えば `ESTALE`、すべて 1 ならどれにも合います）
    ソケットに答えます。リスナーがまだ accept していない接続は inode をまだ持たないので
    挙げません。AF_UNIX、AF_INET、AF_INET6 のほかのファミリーにはハンドラーがなく
    （`ENOENT`）、`AF_MAX` を超えるファミリーや短すぎるリクエストは `EINVAL`、
    `SOCK_DESTROY` は `EOPNOTSUPP`、`SOCK_DIAG_BY_FAMILY`、`SOCK_DESTROY`、
    `TCPDIAG_GETSOCK` のほかの型は `EINVAL` です。
    ダンプの途中のもう 1 つのダンプは `EBUSY` です。
  - **伝えること:** ソケットごとに、型、状態、inode、cookie を、それから `udiag_show` が
    求めるものを `sk_diag_fill` の順に伝えます。名前、ソケットファイルの inode とデバイス、
    peer の inode（peer が閉じたあとと、accept を待つあいだは 0）、リスナーを待つ
    クライアント、キュー（読まれるのを待つものと送って待っているもの、リスナーなら待つ
    接続とバックログ）、メモリ（`SO_RCVBUF`、`SO_SNDBUF`、送って待っているもの）です。
    そのあとに shutdown を必ず伝えます（ストリームとパケットのソケットでは peer が逆向きに
    閉じたものも含み、peer が閉じたあとは両方）。最後に、所有者を、netlink ソケットを
    作った側のユーザー名前空間での値で伝えます。ほかのソケットが connect した
    データグラムのソケットは、Linux と同じく `TCP_ESTABLISHED` です。
  - **TCP と UDP のリクエスト:** AF_INET か AF_INET6 への `SOCK_DIAG_BY_FAMILY` は
    プロトコルを指します（`sdiag_protocol`、または `INET_DIAG_REQ_PROTOCOL` の属性）。
    TCP か UDP で、ほかのものにはハンドラーがありません（`ENOENT` で、ダンプなら
    `NLMSG_DONE` がそれを運びます）。ダンプは、状態が `idiag_states` にあるその
    ファミリーのソケットを、Linux の表が持つとおりに挙げます。TCP では、まずリスナー
    （宛先のポートを求められていなければ）、次にポートを持つ閉じたソケット
    （`TCP_BOUND_INACTIVE`）、最後に接続で、ソケットがなくなったあとも残る `TIME_WAIT`
    （または `FIN_WAIT2`）の保持もここに入ります。求められた送り元と宛先のポートのもの、
    フィルター（`INET_DIAG_REQ_BYTECODE`。`ss` が `sport = :80` などから作るもの）が通す
    ものだけを挙げます。フィルターは Linux の `inet_diag_bc_audit` と同じように確かめます
    （`EINVAL`。`CAP_NET_ADMIN` のないマークの条件は `EPERM`）。ダンプでなければ、
    アドレスとポートが指す 1 つのソケットに、Linux と同じ引き方で答えます。TCP では接続、
    なければリスナーで、ないものと cookie が合わないものは `ENOENT` です。UDP では送り元
    から宛先へのデータグラムが届くソケットで、cookie が合わなければ `ESTALE` です。どちらも、
    求められたデバイス（`idiag_if`）から入ってくるものとして引くので、別のデバイスに
    結び付いたソケットは見つかりません。古い
    `TCPDIAG_GETSOCK` は、両方のファミリーの TCP に同じことをします。`SOCK_DESTROY` は、
    `CONFIG_INET_DIAG_DESTROY` なしで作ったカーネルと同じく `EOPNOTSUPP` です。短すぎる
    リクエストは `EINVAL` です。
  - **TCP と UDP について伝えること:** ソケットごとに、状態（ハンドシェイクがリスナーの
    空きを待つあいだは `TCP_SYN_SENT`、そのあとは接続の端の状態、または `TCP_LISTEN`）、
    アドレスとポート（IPv6 のソケットでは IPv4 のものを対応させた形）、結び付いたデバイス、
    cookie、タイマー
    （ハンドシェイクやデータの再送、待っているデータのプローブ、キープアライブ、`TIME_WAIT` のもの、
    それに Linux master と同じく遅延確認応答の 5。5 は `/proc/net/tcp` には出ません）、キュー（リスナーなら
    待つ接続とバックログ）、netlink ソケットを作った側のユーザー名前空間での所有者、
    inode（まだ accept されていない接続は 0）を伝えます。そのあと `inet_sk_diag_fill` の
    順に、shutdown を伝え、`idiag_ext` が求めれば `IP_TOS`、IPv6 のソケットのトラフィック
    クラス、待ち受け中か閉じていれば `IPV6_V6ONLY` を伝えます。続けて、`CAP_NET_ADMIN`
    にはマーク、クラスとして優先度、cgroup、オプション（`inet_diag_sockopt`）、メモリ
    （UDP のソケットのデータグラムは `udp_rmem_schedule` と同じくページ単位で数えたもの、
    バッファー、UDP のソケットのフィルターかいっぱいのバッファーが落としたデータグラムの数、
    リスナーのキューがいっぱいで落としたハンドシェイクの数）、TCP のソケットの
    `tcp_info`（`ss -i` が見せる `INET_DIAG_INFO`）と輻輳制御（`cubic`）を伝えます。`TIME_WAIT` の保持
    については、アドレス、デバイス、状態、タイマーだけを伝えます。
  - **グループ:** Linux は `sock_diag` の 4 つのグループを 32 にするので、ソケットの
    グループは 32 です。誰でも入れますが、何も届きません。

- MCTP のソケット（`AF_MCTP`、`SOCK_DGRAM`、プロトコル 0。ほかのプロトコルは
  `EPROTONOSUPPORT`、その次にほかの型は `ESOCKTNOSUPPORT`）は、`CONFIG_MCTP` を組み込んだ
  カーネルの Linux 7.0 の `af_mctp` と同じく、ネットワーク名前空間のループバックの MCTP
  エンドポイント ID の間でメッセージを送受信します。
  - **バインド:** `bind` は `sockaddr_mctp` を取ります（短いものや詰め物のあるものは
    `EINVAL`、ほかのファミリーは `EAFNOSUPPORT`、`CAP_NET_BIND_SERVICE` がなければ
    `EACCES`）。中身は、整合性検査のビットを除いたメッセージの型、ローカルのエンドポイント
    ID か `MCTP_ADDR_ANY`、ネットワークです。ID があって `MCTP_NET_ANY` なら、既定の
    ネットワーク（1）になります。同じようにバインドするソケットは 2 つ持てず、1 つの
    ソケットは 1 度しかバインドできません（`EADDRINUSE`）。その前の `connect` は、
    バインドが受け取る相手と型を決めます（長さが 12 でないもの、タグや整合性検査の
    ビットのあるもの、それと違う型やネットワークのバインドは `EINVAL`。バインドや
    `connect` の後は `EADDRINUSE`）。
  - **送信:** `sendto` と `sendmsg` には、欠けも詰め物もなく、タグのビットがタグ・
    `MCTP_TAG_OWNER`・`MCTP_TAG_PREALLOC` だけで、最後のものには持ち主のビットもある
    アドレス（違えば `EINVAL`。なければ `EDESTADDRREQ` で、`write` も同じです）と
    `CAP_NET_RAW`（`EACCES`）が要ります。メッセージは型を先頭に、`mctp_route_lookup` と
    同じくゲートウェイをたどってローカルの経路に至る経路で（なければ `EHOSTUNREACH`）、
    ループバックの最初の MCTP アドレスから、途中のいちばん小さい MTU のパケットに
    分けて送ります。パケットはすぐに受け取られ（`mctp_dst_input`）、そこでのエラーが
    送信のエラーになります。受け取る鍵もバインドもなければ `ENOENT`、受信バッファが
    いっぱいなら `ENOMEM`（Linux と同じく各パケットの `truesize` で数えます）、
    どの鍵も組み立て直さない 64 KiB を超えるメッセージは `EINVAL` です。バッファに
    収まらない長さ（`kmalloc` の 4 MiB）は `ENOBUFS` です。
  - **受信:** メッセージは、タグとアドレスが一致する鍵のソケットに届きます。送り手が
    タグを持つメッセージの始まりなら、その型のバインドに Linux の順番で届きます。
    宛先と送り手の両方、送り手、宛先、そのネットワークの任意のアドレス、任意の
    ネットワークの順です。`recvfrom` と `recvmsg` は、その中身と、ネットワーク・送り手・
    型・タグの `sockaddr_mctp` を返します。フラグは `MSG_PEEK`、`MSG_TRUNC`、
    `MSG_DONTWAIT` だけを取ります（ほかは `EOPNOTSUPP`）。
  - **タグ:** `MCTP_TAG_OWNER` の送信は、相手への鍵がまだ持っていないいちばん小さい
    タグを取ります（8 つとも取られていれば `EBUSY`）。その鍵は 6 秒の間か、そのタグの
    答えが来るまで残ります。`SIOCMCTPALLOCTAG` と `SIOCMCTPALLOCTAG2` は手でタグを作り
    （タグ・フラグ・ローカルの ID のある要求は `EINVAL`）、`MCTP_TAG_PREALLOC` の送信が
    それを使います（作っていないものは `ENOENT`）。そのタグは `SIOCMCTPDROPTAG` か
    `SIOCMCTPDROPTAG2` が捨てるまで残ります（なければ `EINVAL`）。ソケット自身の
    ほかの `ioctl` は、`FIONREAD` も含めてすべて `EINVAL` です。
  - **ハードウェアアドレス:** `MCTP_OPT_ADDR_EXT`（`SOL_MCTP`。ちょうど `int` の大きさで、
    違えば `EINVAL`）を付けると、`sockaddr_mctp_ext` はインターフェースの番号と
    ハードウェアアドレスでループバックの外に送ります（ほかの番号は `ENOENT`、6 バイトで
    ないアドレスや詰め物は `EINVAL`）。Linux と同じく、送信は成功してもメッセージは
    失われます。ループバックが下りている間は `noop` のキューイング規則が捨てます。
    上がっている間は戻ってきますが、`eth_type_trans` が `ETH_P_MCTP`（0xfa）を
    `ETH_P_802_3_MIN` より小さい 802.3 の長さとみなすので、フレームは 802.2 に渡り、
    MCTP には届きません。このオプションを付けたソケットが受け取るメッセージは、
    入ってきたインターフェースを示しますが、それは 0（なし）です。
  - **そのほか:** `getsockname`、`getpeername`、`listen`、`accept`、`shutdown`、`socketpair` は
    `EOPNOTSUPP` です。`SOL_SOCKET` と `SOL_MCTP` 以外のレベルの `setsockopt` と
    `getsockopt` は `EINVAL` です。Linux が AF_UNIX でしか受けない `SO_PASSCRED`、`SO_PASSSEC`、
    `SO_PASSPIDFD`、`SO_PASSRIGHTS` は、設定も取得も `EOPNOTSUPP` です。ソケットに相手の
    プロセスがないので、`SO_PEERPIDFD` と `SO_PEERGROUPS` は `ENODATA` で、`SO_PEERCRED` はプロセス 0 と
    ID -1 です。

- マシンの NUMA ノードは、ノード 0 の 1 つだけです。`set_mempolicy` と `mbind` は、
  Linux 6.9 のすべてのモードとそのフラグを受け付け、ノードのマスクを Linux と同じように
  確かめます。ノード 0 より後ろのノードは落とし、それが 1 つもないマスクは `EINVAL`、
  Linux の 1024 ノードを超えるビットも `EINVAL` です。`get_mempolicy` は、スレッドの
  ポリシー、範囲のポリシー（`MPOL_F_ADDR`）、使えるノード（`MPOL_F_MEMS_ALLOWED`）、
  ページや次にインターリーブするノードとしてのノード 0（`MPOL_F_NODE`）を返します。
  新しいスレッドやプロセスは作ったスレッドのポリシーを継ぎ、`execve` の後も残ります。
  プロセスの範囲のポリシーは `fork` と `mremap` の後も残り、ページの割り当てを外すか
  新しく割り当てるまで続きます。メモリはすべてノード 0 にあるので、どのポリシーでも
  ページは動きません。
  `set_mempolicy_home_node` は、範囲、フラグ、ノード（ノード 0 だけ）を確かめ、
  範囲に自分のポリシーを持つ VMA が要ります。なければ `ENOENT`、`MPOL_BIND` と
  `MPOL_PREFERRED_MANY` 以外のポリシーなら `EOPNOTSUPP` です。`migrate_pages` と
  `move_pages` は、Linux と同じようにタスクを探し（`ESRCH`、読む権利がなければ
  `EPERM`、ゾンビなら `EINVAL`）、タスクが使えないノードや `MPOL_MF_MOVE_ALL` には
  `CAP_SYS_NICE` が要ります。`migrate_pages` は何も動かさず、何も残しません。
  `move_pages` も何も動かさず、状態にはページのものを返します。自分のページは 0
  （ノード 0）、まだ何も触れていないページは `-ENOENT`、プライベートの匿名メモリを
  読んだだけで割り当てられるゼロページと、何もマップされていない所は `-EFAULT` です。
  0 以外のノードは `ENODEV` です。`fork` の子は、Linux の `vma_needs_copy` がコピーする
  VMA のページテーブルだけを受け継ぎます。`anon_vma` を持つ VMA（何かが書き込んだ
  プライベートのメモリ）と、ガード領域を置いたことのある VMA です。ほかの VMA の
  ページは子が改めて割り当てるので、子が触れるまでは `-ENOENT` です。何も書き込んでいない
  ELF セグメントやプライベートのファイルマッピングのページは、そのとき親のページがある
  ページキャッシュから割り当て、ファイルは読み直しません。

- `uname` は x86_64 の Linux で、スレッドの UTS 名前空間のホスト名 `paludarium` と
  ドメイン名 `(none)` を答えます。これは `sethostname` と `setdomainname` で変えられます
  （`CAP_SYS_ADMIN` がなければ `EPERM`、64 バイトを超えると `EINVAL`）。`CPUID` と同じく、
  ホストのことは見せません。ゲストは root（ユーザーとグループが 0 で、すべての
  ケーパビリティを持つ）として、Linux の最初のプロセスと同じく補助グループなしで
  始まります。ネイティブのプログラムは、起動したものの補助グループを持ちます。
  Linux と同じく、資格情報はスレッドごとにあります。実・実効・保存・ファイル
  システム用のユーザー ID とグループ ID、補助グループ、許可、実効、継承、
  バウンディング、アンビエントのケーパビリティ、securebits です。`capget` は、
  どのスレッドのケーパビリティでも、ヘッダーの 3 つの版のどれでも読み、`capset` は、
  呼んだスレッドのケーパビリティを、持っている範囲で Linux の規則どおりに変えます
  （継承のものはバウンディングセットの範囲でもあります）。アンビエントセットには、
  新しい許可と継承のセットの両方にあるものだけを残します。`set*id` 系と
  `setgroups` は、Linux の規則どおりにそれらを変えます。ID は、そのスレッド自身の
  ID のどれかにするか、`CAP_SETUID` や `CAP_SETGID` があれば何にでもできます。
  `SECBIT_NO_SETUID_FIXUP` がなければ、ユーザー ID がすべて root でなくなると
  ケーパビリティ（`PR_SET_KEEPCAPS` があれば、許可されたものは残ります）と
  アンビエントのものを失います。実効 ID が root でなくなると実効
  ケーパビリティを失い、root に戻ると取り戻します。ファイルシステム用の ID も、
  ファイルシステムのケーパビリティについて同じです。実効 ID かファイルシステム用の
  ID が変わると、プロセスは `/proc/sys/fs/suid_dumpable` のとおりにダンプできる
  ようになり（最初はダンプできません）、親の終了で受けるシグナルも消えます。ケーパビリティが
  増える変更でも同じです。許可されたものが増えるときと、`setns` で入るユーザー名前空間が、
  スレッド自身の名前空間の下に、その実効ユーザーがそこで作った名前空間を通してつながって
  いないときです（`unshare` で自分が作った名前空間では、どちらも残ります）。`execve` は、set-user-ID のプログラムならその
  持ち主を実効ユーザー ID にし、set-group-ID のプログラムなら、グループが実行できる
  ときにそのグループを実効グループ ID にします。`PR_SET_NO_NEW_PRIVS` があれば
  これらのビットを無視します。それでも実効 ID が変わる（ファイルシステム用の
  グループでも補助グループでもないグループが実効グループになる）か、ケーパビリティが
  増える exec では、実 ID を実効 ID にして、ケーパビリティも元より増やしません。
  Linux の `check_unsafe_exec` が安全でないとする exec も、これと同じになります。
  ほかのプロセスと作業ディレクトリを共有している（`CLONE_FS`）ときと、トレースが
  `CAP_SYS_PTRACE` をスレッドのユーザー名前空間に持たない資格情報で始まったときです。
  その資格情報は、アタッチならトレーサーのもの、`PTRACE_TRACEME` ならスレッド自身の
  もの、生まれたときからトレースされているタスクなら作った側のトレースのものです。
  ただし `CAP_SETUID` のあるスレッドは、そのときも新しい ID になります。
  そのうえで `execve` は、保存 ID とファイルシステム用の ID を実効 ID にそろえ、
  Linux の `cap_bprm_creds_from_file` と同じくケーパビリティを与えます。
  - **ファイルケーパビリティ**：プログラムの `security.capability` は、その許可の
    ものをバウンディングセットの範囲で、継承のものをスレッドの継承セットの範囲で
    与え、実効フラグがあれば実効にもします。リビジョン 3 の値は、その root が
    スレッドのユーザー名前空間かその上で root のときだけ効きます。どのリビジョン
    でもない値と、実効フラグがあって許可のものをバウンディングセットがすべては
    認めない値では、プログラムとそのインタープリタを読んだあとで exec を断ります
    （`EINVAL`、`EPERM`）。
  - **root**：`SECBIT_NOROOT` がなければ、（実 ID か実効 ID が）root ならバウンディング
    セットと継承セットを与え、実効 ID が root なら実効にもします。ただし、
    ファイルケーパビリティのある set-user-ID の root のプログラムを別のユーザーが
    実行するときは別です。
  - **アンビエント**：ファイルケーパビリティか実効 ID の変化があればアンビエント
    セットを消し、残ったものは許可にも実効にもなります。
  - `PR_SET_KEEPCAPS` を消し、ほかの securebits、バウンディングセット、継承セットは
    残します。

  exec で実効 ID が変わるとき、exec の前の実 ID と違うとき、root でないユーザーが
  実効フラグかアンビエントを超える許可のケーパビリティを得るときは `AT_SECURE` を
  立てます。この安全な exec は、
  親の終了で受けるシグナルを消し、`RLIMIT_STACK` のソフトの上限を 8 MiB まで
  下げます。`execve` の後、プロセスはまたダンプできるようになります。ただし、
  exec の前に実効 ID が実 ID と違っていたとき、プログラムを読めないとき、exec で
  実効 ID かファイルシステム用の ID が変わったとき、exec で持っていなかった許可された
  ケーパビリティを得たとき（ファイルケーパビリティの付いたプログラムや、root が
  ケーパビリティを 1 つ手放した後の root のプログラム）は別です。最後の 2 つの場合は、親の
  終了で受けるシグナルも消えます。補助ベクトルと `/proc/self/status` は、
  これらの ID とケーパビリティを示します。
  初めに渡したファイルは root のもので、スレッドが作ったファイル、ディレクトリ、
  シンボリックリンク、memfd は、そのスレッドのファイルシステム用のユーザー ID と
  グループ ID のものです。`chown` で別の持ち主やグループにでき、メモリ上の
  ファイルシステムはその持ち主を覚えています。マウントしたホストのディレクトリでは、
  初めはどのファイルも root のもので、持ち主とグループはその回の間だけ覚えます。

- プログラムは `execve` のとき、Linux の x86-64 での `map_vdso` と同じく vDSO を得ます。
  `[vvar]`（4 ページ）、`[vvar_vclock]`（2 ページ）、`[vdso]`（3 ページ）が、アドレスを
  指定しない次のマッピングが置かれる場所（プログラムとインタープリターのマッピングの下）に
  並んで置かれ、プライベートでファイルはなく、補助ベクトルの最初の `AT_SYSINFO_EHDR` が
  `[vdso]` の先頭を指します。`[vdso]` は `linux-vdso.so.1` という `ET_DYN` のオブジェクトで、
  C ライブラリーは、その動的シンボルからバージョン `LINUX_2.6` の関数
  `__vdso_clock_gettime`、`__vdso_gettimeofday`、`__vdso_time`、`__vdso_getcpu`、
  `__vdso_clock_getres` と、接頭辞のない弱い別名を見つけます。どの関数もそのシステム
  コールを呼びます。同じように、Linux master の `__vdso_futex_robust_list64_try_unlock` と
  `__vdso_futex_robust_list32_try_unlock`（別名なし）も見つかります。これらは futex のワード、
  呼び出し元の TID、robust list の保留中の操作を受け取り、ワードを TID から 0 に入れ替え、
  それが成功したときだけ保留中の操作（8 バイトか 4 バイト）を消し、ワードの元の値を返します。
  アドレス空間は、Linux の `mm->context.vdso` と同じく `[vdso]` の場所を覚えています。`fork`
  では引き継がれ、`[vdso]` の `mremap` では移り、`munmap` ではそのまま残ります。
  `[vvar]` も `[vvar_vclock]` も書き込めるようにはできません
  （`EACCES`）。`[vvar]` はページを持ち（`VM_MIXEDMAP`）、0 として読め、`mlock` がページを用意します。
  外からの `process_vm_readv`、`PTRACE_PEEKDATA`、`/proc/<pid>/mem` が届くのは、プロセスが
  触ったページだけです（ほかは `EFAULT`、後の二つは `EIO`）。`[vvar_vclock]` は
  `VM_IO | VM_PFNMAP` で、`get_user_pages` では届かず、`MADV_DONTNEED` は `EINVAL`、ページは
  バスエラー（`BUS_ADRERR`）です。
  `[vdso]` は書き込めるようにでき（そのときは写しになり、`/proc/<pid>/mem` で書いたときも
  同じです）、`mremap` で動かせますが、大きくはできません（`EFAULT`）。三つとも分割は
  できず、一部への `munmap`、`mprotect`、`mremap`、`mseal` などで分割になるものは
  `EINVAL` です。`statm` はこの三つを数え、`fork` しても
  同じ場所に残り（親が入れていた `[vvar]` のページも一緒です）、Linux の
  `always_dump_vma` が特別なマッピングをそうするように、コアには全体が入ります。
  最初のものではない時刻名前空間のプロセスは、Linux master と同じく、名前空間自身の
  ページを `[vvar]` のページ 0 として持ちます。そのページは名前空間のプロセスのうち
  マップしているものが共有するので、`smaps` は、一つだけならそのプロセスのもの
  （private）、いくつかならそれぞれに `Pss` の持ち分があるものとして数えます。そのページの
  フォールトでは、マシンの時刻のデータであるページ 1 も入ります。`fork`、`setns`、
  `execve` で名前空間に入ったプロセスは、Linux の `vdso_join_timens` が空にするのと同じく、
  `[vvar]` のページが一つも入っていない状態から始まります。

- `vsyscall` のページは Linux の既定（`CONFIG_LEGACY_VSYSCALL_XONLY`）どおりです。
  `ffffffffff600000` にあるゲート領域で、プロセスのマッピングではなく、`maps` と `smaps`
  の最後の行（`--xp`、`VmFlags: ex`）とコアの最後のセグメント（中身は 0）になり、`statm`、
  `smaps_rollup` には入りません。実行はできますが読めません（`SIGSEGV`、
  `SEGV_MAPERR`）。入口の `+0x000`（`gettimeofday`）、`+0x400`（`time`）、`+0x800`
  （`getcpu`）は `emulate_vsyscall` と同じ動きをします。seccomp には入口のアドレスで
  その呼び出しが見え、トレーサーには `PTRACE_EVENT_SECCOMP` が届きますが、システム
  コールでの停止はありません。そのあと結果が `rax` に入り、スレッドは呼び出し元へ戻り、
  ほかのレジスターは変わりません。トレーサーがそこで呼び出しの番号をフィルターが許すものに
  変えるか、スレッドを動かすと、スレッドは `SIGSYS` で終わり、その動作は既定のまま
  `SA_IMMUTABLE` になります（`force_exit_sig`）。フィルターが拒む番号には、その動作が
  働きます。ページのほかのアドレス、読めないスタック、呼び出しが
  書けないポインターはカーネルからの `SIGSEGV`（`SI_KERNEL`）で、ユーザー空間の外の
  ポインターはそのアドレスの `SEGV_MAPERR` です。外から読むと `EFAULT`
  （`process_vm_readv`）か `EIO`（`/proc/<pid>/mem`、`PTRACE_PEEKDATA`）です。

- ファイルは Linux と同じように確かめます（`generic_permission`）。持ち主には
  持ち主のビット、ファイルのグループに属する者（ファイルシステム用のグループ ID か
  補助グループで）にはグループのビット、それ以外にはその他のビットが当てはまります。
  `CAP_DAC_READ_SEARCH` があればどのファイルも読め、どのディレクトリも検索できます。
  `CAP_DAC_OVERRIDE` があれば、誰も実行できないファイルの実行のほかは何でもできます。
  パスは、名前を探す各ディレクトリの検索の許可が要ります。たどり始める場所（ルート、
  作業ディレクトリ、`dirfd`。その上のディレクトリは確かめません）から、たどる
  シンボリックリンクの先までです。`open` は、アクセスモードと `O_TRUNC` に応じて
  読み書きの許可が要り、新しいファイルにはそのディレクトリの書き込みと検索の許可が
  要ります。`mkdir`、`symlink`、`link` と `rename` の新しい名前も同じです。名前を
  消す（`unlink`、`rmdir`、`rename`）にも同じ許可が要り、スティッキーな
  ディレクトリでは、ファイルかディレクトリの持ち主であるか `CAP_FOWNER` が要ります
  （`EPERM`）。別のディレクトリへ移すディレクトリは、それ自身の書き込みの許可が
  要ります。`chmod` と時刻の設定は、持ち主か `CAP_FOWNER` が要ります（`EPERM`）。
  ファイルのグループに属さず `CAP_FSETID` もないスレッドの `chmod` は、set-group-ID の
  ビットを外します。両方の時刻を今にするだけなら、ファイルを書けるスレッドにも
  許します（`EACCES`）。`chown` で別の持ち主にするには `CAP_CHOWN` が要り、持ち主は
  自分の属するグループにできます。`truncate` は書き込み、`chdir` は検索の許可が
  要ります。`access` は実 ID で確かめ（ケーパビリティは、root なら許可されたもの、ほかの
  ユーザーならなし、`SECBIT_NO_SETUID_FIXUP` のもとではどちらも実効のもの）、`AT_EACCESS` ならファイルシステム用の ID で確かめます。`/proc/sys` のファイルでは、
  ほかの ID によらず実効ユーザー ID で、開くときと同じ答えを返します。書き込みの権利が
  ケーパビリティで決まるもの（`kernel/*_next_id`、`kernel/pid_max`、`net`、`user`）だけは、
  確かめるときのケーパビリティによります。`execve` には、スレッドが
  実行できる通常のファイルが要ります（ディレクトリや、実行のビットがないときの root
  でも `EACCES`）。読めないプログラムはダンプできないまま動きます。
  `PT_INTERP` のあるプログラムは、Linux の `load_elf_binary` と同じくそのインタプリタ
  から始まり、`AT_BASE` と `AT_ENTRY` でプログラムを見つけます。インタプリタにも同じ権限が
  要り、読めなければダンプできません。set-ID ビットは効かず、x86-64 のプログラムでない
  ファイルは `ELIBBAD` です。途中で切れたプログラムのファイルは、Linux の binfmt_elf と
  同じく読み込みます。ヘッダーが短いか、プログラムヘッダーがファイルの終わりを越えれば
  `ENOEXEC`、インタプリタのパスが越えれば `EIO` です。終わりを越えるセグメントはマップし、
  まるごと終わりの先にあるページは、触れたときに `SIGBUS` を起こします。書き込める
  セグメントの bss がそのようなページで始まると消せない（`padzero`）ので、exec は引き返せない
  ところを過ぎてから失敗し、プロセスは `SIGSEGV` で終わります。
  `#!` で始まるファイルは、Linux の `load_script` と同じくインタプリタを動かします。
  最初の行（255 バイトまで）がインタプリタの名前と、任意の引数 1 つを示します。引数は、
  その名前、その引数、そして `argv[0]` の代わりにスクリプトのパスです。set-ID ビットは
  スクリプトではなくインタプリタのものが効きます。インタプリタもスクリプトでよく、
  最初のスクリプトの 5 段下までです（それより深いと `ELOOP`）。最初のプログラムも
  スクリプトでよく、同じように動きます。Linux と同じく、
  `chown` はディレクトリ以外のファイルから set-user-ID のビットを外します。
  set-group-ID のビットも、グループが実行できるとき、または呼んだ側がそのグループに
  属さず `CAP_FSETID` もないときに外します。持ち主とグループが変わらなくても外します。
  `CAP_FSETID` のないスレッドが通常ファイルに書くか切り詰めたときも同じものを外しますが、
  グループの実行権限のない set-group-ID ビットは、そのグループの一員なら残ります。
  `AF_UNIX` のソケットファイルは新しいファイルと同じ権限が要り、呼び出し側の
  ファイルシステム ID のものになります。`connect` と `sendto` には、パスが示すファイルへの
  書き込み権限が要り、ファイルの種類より先に確かめます。
  set-group-ID のディレクトリの中に作ったものはディレクトリのグループを継ぎ、
  新しいディレクトリはそのビットも継ぎます。`mkdir` に渡したモードの set-user-ID ビットと set-group-ID
  ビットは使いません。そこに作るほかのファイルでは、呼び出しが渡したモード（umask を
  除く前）にグループの実行ビットと set-group-ID ビットがそろっていると、set-group-ID ビットが残るのは、
  そのグループのメンバーか `CAP_FSETID` を持つスレッドが作ったときだけです。`fchmod` と `fchown` は、`pipe` や
  `pipe2` で作ったパイプとソケットについても、`fstat` が返すモードと持ち主を
  変えます。パイプでは両端がそれらを共有し、ソケットペアでは端ごとに持ちます。最初の
  持ち主は、それを作ったスレッド、または接続を受け付けたスレッドのファイルシステム ID です。
  ホストが用意する標準入力、標準出力、標準エラー出力では `EPERM` を返します。持ち主も
  グループも指定しない `fchown` だけは成功します。

- `execve` は、プログラムの名前、環境、引数をこの順に、呼び出し側の `RLIMIT_STACK` で
  Linux の `bprm_stack_limits` が許す分の中にコピーします。その 4 分の 1 で、多くて 6 MiB、
  少なくとも 128 KiB（`ARG_MAX`）から、文字列ごとのポインターを引いた分です。超えると
  `E2BIG` で、128 KiB（`MAX_ARG_STRLEN`）より長い文字列も `E2BIG` です。ポインターを先に
  数えるので、不正なポインターは文字列を読む前に `EFAULT` になります。続いて環境、引数の
  それぞれを最後の文字列から先頭へ向かって取り、一つ取るたびに上限と厳格なオーバーコミットで
  調べます。そのため、いくつも誤りがあるときのエラーは、環境の中で最も後ろのもの、環境に
  誤りがなければ引数の中で最も後ろのもののエラーです。引数のない exec
  には空の引数を一つ与えます（`argc` は 1）。スクリプトのインタープリターは、最初の
  引数が空けた分を、自分の名前、自分の引数、スクリプトのパスに使います。

- `execveat(dir, path, argv, envp, flags)` は `execve` と同じくプログラムを動かし、
  相対パスは `dir` から探します。`AT_EMPTY_PATH` は、パスが空のときディスクリプタ
  （`O_PATH` のものも）が持つファイルを動かし、`AT_SYMLINK_NOFOLLOW` はシンボリック
  リンクを断ります（`ELOOP`）。ほかのフラグは `EINVAL`、`AT_EMPTY_PATH` のない空の
  パスは `ENOENT` です。プログラムは、Linux の `alloc_bprm` と同じく `/dev/fd/<dir>`
  か `/dev/fd/<dir>/<path>` を `AT_EXECFN` として、スクリプトならそのパスとして
  受け取ります。exec で閉じるディスクリプタのスクリプトは `ENOENT` です
  （`BINPRM_FLAGS_PATH_INACCESSIBLE`）。どのパスも指さない memfd や削除したファイルは、
  `execveat` でも `/proc/self/fd` のリンクでも、ディスクリプタから動きます
  （`fexecve`）。そのとき `/proc/self/exe` は memfd のリンクか、` (deleted)` の付いた
  パスを読みます。そのファイルへの `/proc/self/fd` のリンク（`#!/proc/self/fd/3`）は、
  Linux の `open_exec` がリンクをたどるのと同じく、スクリプトや ELF のプログラムの
  インタープリターとしてもそのファイルを動かします。そのファイルは丸ごと読むので、
  メモリの上限より大きいものは、セグメントが小さくても `ENOMEM` です。ELF のプログラムでもスクリプトでもないものは、
  先頭のバイトで `ENOEXEC` になります。Landlock は、削除したファイルの `EXECUTE` を、
  Linux がその dentry から確かめるのと同じく、もとの場所から確かめます。memfd はどの
  階層にも属しません。

- `execveat` の `AT_EXECVE_CHECK`（Linux 6.14）は、ファイルを実行せずに、実行してよいかを
  答えます。`SECBIT_EXEC_RESTRICT_FILE` と `SECBIT_EXEC_DENY_INTERACTIVE` に従うプログラムの
  ためのものです。実行するときと同じようにファイルを探して開き、引数を写します。エラーも、
  リースを破ることも、`FAN_OPEN_EXEC_PERM` と `FAN_OPEN_PERM` を尋ねることも同じです。その後で
  ファイルを閉じます。中身は読まないので、テキストや空のファイル、インタープリターのない
  スクリプトやプログラムも通ります。プロセスが持つものは何も変わりません。

- プログラムのファイルとそのファイルへの書き込みは、Linux の `i_writecount` と
  同じく互いを断ります（`ETXTBSY`）。exec は、書き込みのために開いた記述があるファイルを
  断ります。プログラム、スクリプトとそのインタープリタ、ELF のプログラムの
  インタープリタのどれでもです。プロセスがプログラムを動かしている間は、その fork が
  動かしている間も含めて、そのファイルは書き込みのために開けず、`O_TRUNC` や
  `truncate` でも空にできません。最後のプロセスが終わるか別のプログラムを exec すると、
  また書き込めます。スクリプトと ELF のインタープリタは、読み込む間だけ押さえます。
  `memfd_create` が返す memfd 自身のディスクリプタは書き込む側に数えないので、Linux と
  同じく、動かすこともそれで書き込むこともできます。`/proc/self/fd` から書き込みのために
  開き直したものは数えます。数えるのはエミュレータのプロセスだけで、マウントした
  ディレクトリのファイルにホストのプログラムが書き込んでいても分かりません。

- `chmod` と `utimensat` は、メモリ上のファイルシステムでも、マウントしたホストの
  ディレクトリでも使えます。Windows のホストでは、`chmod` が変えるのは読み取り専用の
  属性だけです。`fchmodat2`（Linux 6.6）は `AT_SYMLINK_NOFOLLOW` と `AT_EMPTY_PATH` を
  受け取ります。シンボリックリンクのモードは変えられないので、`AT_SYMLINK_NOFOLLOW` で
  シンボリックリンクを指すと `EOPNOTSUPP` です。glibc の `lchmod` は最初にこれを呼びます。`stat` が返すのは更新時刻だけで、アクセスと変更の時刻は
  0 です。マウントしたディレクトリのファイルでは、渡した両方の時刻がホストに残ります。
  パイプとソケットは、Linux の `simple_setattr` と同じく、`futimens` や記述子のリンクを通した
  `utimensat` が与えた更新時刻を保ちます。ソケットの更新時刻は、`sock_alloc` が設定しないので、
  それまで 0 です。パイプの更新時刻は作られた時刻で、読み書きしても変わりません
  （`anon_pipe_write`）。FIFO にバイトを書くと、その時刻を更新時刻にし、名前がまだ指して
  いる間はファイルにも設定します（`fifo_pipe_write`）。ただし、書く側を開いたマウントが
  読み取り専用なら、時刻は変わりません。FIFO の記述子はそのファイルの時刻を設定し、FIFO のファイルに設定した時刻は
  開いている記述子にも見えます。モードと持ち主も同じで、Linux では一つの inode なので、
  記述子への `fchmod` と `fchown` は、名前がまだそのファイルを指している間はファイルにも
  設定します。
  umask は、Linux で `CLONE_FS` が共有するのと同じく、スレッドの間で共有します。
  `fsync` と `fdatasync` はファイルとディレクトリでは成功し、パイプ・ソケット・端末では
  `EINVAL` を返します。`fadvise64` はヒントとして受け付けます（負の位置と長さは
  `EINVAL`）。
  `utime`・`utimes`・`futimesat` は、Linux の `do_futimesat` と同じく、`utimensat` の古い形です。
  秒単位、または 2 つの `struct timeval` を受け取ります。マイクロ秒は 100 万未満でなければならず
  （`EINVAL`。パスより先に確かめます）、時刻を渡さなければ今の時刻にし、`futimesat` にパスを
  渡さなければその記述子の時刻を設定します。`syncfs` は、`sync` と同じく、どの記述子でも
  成功します。`readahead` は、読むために開いた（`EBADF`）通常のファイルかブロックデバイスの
  記述子（`EINVAL`）と、`loff_t` として負でない位置と数（`EINVAL`）を受け取ります。満たすキャッシュは
  ありません。
  `sync_file_range` は、Linux と同じくフラグと範囲（`EINVAL`）、次にファイル（通常の
  ファイル、ディレクトリー、ブロックデバイス以外は `ESPIPE`）を確かめ、共有のマッピングへの
  書き込みをファイルに書き戻します。

- `mknod` と `mknodat` は、FIFO、ソケットのノード、空の通常のファイル（種類が 0 のときも）を、
  モードの許可のビットから umask を除いて作ります。Linux の `do_mknodat` と同じく、ディレクトリの
  種類は `EPERM`、知らない種類は `EINVAL` です。キャラクターデバイスとブロックデバイスは、
  表すデバイスがないので、`CAP_MKNOD` のないプロセスと同じく `EPERM` です。その前に名前を調べ、
  空いていなければ `EEXIST`、`ENOENT`、`EACCES` が先です。FIFO は、Linux の
  `fifo_open` と同じように開きます。どのプロセスがそのノードを開いても、記述が一つでも開いて
  いる間は同じパイプにつながり、一つも開いていなければ新しいパイプになります。ブロックする
  読み手は書き手を、ブロックする書き手は読み手を待ちます（シグナルが来ると `EINTR` で終わるか、
  `SA_RESTART` のハンドラや停止の後にやり直します）。ブロックしない読み手はすぐに開き、書き手が
  いない間はファイルの終わりを読みます。読み手のいないブロックしない書き手は `ENXIO` です。
  `O_RDWR` は両方の端を開き、どちらも待ちません。開いた FIFO の `fstat` はノードの inode、
  モード、持ち主、名前の数を返し、`/proc/self/fd` はそのパスを示します。マウントしたホストのディレクトリ
  では、FIFO を作れるのは Linux のホストだけです（ほかでは `EPERM`）。そのパイプはエミュレーター
  のもので、同じノードを開いたホストのプログラムにはつながりません。

- `statfs` は、メモリ上のファイルシステムを 4 GiB の tmpfs として返します。使用量と
  inode の数は、実際に持っているものです。マウントしたホストのディレクトリでは、
  ホストのファイルシステムの値を返します。`/proc/self/mountinfo` と `/proc/self/mounts` は
  呼び出し元のマウント名前空間のマウントの一覧で、Linux と同じく `self/mounts` への
  シンボリックリンク（0777、大きさ 11）である `/proc/mounts` も同じです（ルートは `tmpfs`、
  `--mount` ごとに `hostfs`。ホストのパスは見せません。起動したときからの `/proc` は
  `proc`、`/dev` は `devtmpfs`、`/dev/pts` は `devpts`（devpts の
  `gid=5,mode=620,ptmxmode=000` 付き。マウントし直せば変わります）、`/dev/shm` は tmpfs、`/dev/mqueue` は `mqueue`、`/sys` は `sysfs` です。
  `mount` が作った tmpfs とバインドの
  マウントは、ソースと、`mountinfo` ではルートとして見せるディレクトリ、マウントと
  スーパーブロックが読み出し専用かどうか、伝播の種類とともに出します）。`chroot` のあとは、Linux の `seq_path_root` と同じく、
  マウントポイントをプロセスのルートから見せ、ルートの下にないものは出しません。
  `/proc/<pid>/mountinfo` と `mounts`（`/proc/thread-self` と `/proc/<pid>/task/<tid>` のものも）は、
  Linux の `mounts_open_common` と同じくそのタスクのもので、そのマウント名前空間のマウントを
  そのルートから見せます。読むのは誰でもかまいません。開いたときの名前空間とルートを、
  読むたびにそのときの中身で見せます。終わったプロセスは、回収されるまで
  これらのファイルを持ちますが、開くと `EINVAL` です。ほかのスレッドより先に終わった
  リーダーのプロセスのもの（`/proc/<pid>/mountinfo`）も、開くと `EINVAL` です。残った
  スレッドの `task/<tid>` のものは開けます。`/proc/<pid>/mountstats`（0400、プロセスだけが
  持ちます）は、Linux の `show_vfsstat` と同じく同じマウントを 1 行ずつ、`device`、ソース、
  `mounted on`、マウントポイント、`with fstype`、種類の順に、`mounts` と同じ書き方で
  示します。統計は NFS だけが出すので付けません。
  `mountinfo` と `mounts` は、`poll`、`select`、`epoll` でいつも読めます（`POLLIN` と
  `POLLRDNORM`）。開いたときの名前空間のマウントが変わると、開いたファイルごとに最初の
  ポーリングだけが、`POLLERR` と `POLLPRI` も返します。変化とは、マウントが加わる、なくなる、
  動く、またはフラグや伝播の種類を（前と同じものでも）与えられることです。ほかの名前空間から
  伝播したものも含みます。マウントポイントの名前の変更、スーパーブロックのオプションだけの
  変更（`fspick`）、切り離された木の変更は知らせません。`dup` と子は、知らせを受けたか
  どうかを共有します。`mountstats` にはポーリングがなく、`epoll` は受け付けません（`EPERM`）。
  ファイルシステムごとに `mountinfo` のマウントの行と同じ `st_dev` を持つので、
  `df` はどのファイルシステムも表示します。起動時からあるカーネルのマウントは、実機が
  作る順に、ルートと `--mount` のあとで空いている一番小さい番号から番号を持ちます。
  `/dev` の devtmpfs が最初で、次に `/sys` の sysfs、`/proc` の procfs、
  `/dev/pts` の devpts、`/dev/shm` の tmpfs、`/dev/mqueue` の mqueue と続きます。`mount` が作った
  tmpfs と proc のファイルシステムの番号は、最後のマウントがなくなり、その上で開いているものも、
  そのファイルシステムのコンテキストもなくなると空き、次のものが取ります。マウントした proc の開いているファイルは、そのマウントを
  使用中にし（`umount2` は `EBUSY`）、読み取り専用の proc のファイルのバインドマウントは
  読み取り専用のままです。バインドマウントは、Linux と同じく、ソースと同じ
  `st_dev` を持つので、`df` はそのデバイスを一度表示したあとは出しません。パスから開いたのではないパイプ・ソケット・pidfd・
  memfd・`memfd_secret` のファイル・名前空間のファイル・匿名 inode（eventfd や epoll
  など）は、Linux と同じく、それぞれのファイルシステム（pipefs・sockfs・pidfs・内部の
  tmpfs・secretmem・nsfs・anon_inodefs）が持つデバイスにあり、どれもマウントのもの
  ではありません。名前から開いた FIFO はそれを持つファイルシステムのファイルで、
  `fstatfs` は名前を消したあともそのファイルシステムを返します。`ustat` は、マウントの `st_dev` なら空きブロックと空き inode の数を
  `statfs` と同じく返し（procfs・devpts・mqueue では何も空いていません）、それらのデバイスなら何も空いていない（0）と返します。Linux の `simple_statfs`
  と、制限のない内部の tmpfs も 0 を返すからです。ほかのデバイスなら `EINVAL` です。

- ファイルのブロックの大きさ（`st_blksize`、`stx_blksize`、`FIGETBSZ`）は、Linux と
  同じくそのファイルシステムのものです。`/proc`（procfs）と、疑似端末のスレーブ、
  標準入力・出力・エラーの端末（devpts）は 1024 で、ほかは、パイプ、ソケット、`memfd`、`/dev` も含めて 4096
  です。そこでの `statfs` は、Linux の `simple_statfs` と同じく、procfs や devpts、
  （ほかの `/dev` は devtmpfs なので）tmpfs の種類と 4096 の `f_bsize` を返します。
  `/proc/<pid>/ns` の名前空間のリンクは nsfs のファイルにつながり、`statfs` と `fstatfs` は
  それを nsfs のもの（`NSFS_MAGIC`）として返します。
  プロセスの `fd` にあるリンクは procfs のものですが、Linux のマジックリンクと同じく、
  それをたどる呼び出しはディスクリプタのファイルそのものに届きます。アクセスモードは
  問いません（`O_PATH` のディスクリプタも）。`stat`、`statfs`、`open`、`access`、
  `chmod` と `fchmodat`、`chown` と `fchownat`、`utimensat`、`truncate`、`linkat`、
  `name_to_handle_at`、`chdir`、拡張属性の呼び出し、`execve` がそうです。リンクをどの名前で
  示しても同じです。`/proc/self/fd/3`、`/proc/thread-self/fd/3`、`/dev/fd/3`、ほかのプロセスの
  もの（そのプロセスを見られない呼び出し元には `EACCES`）、それらにつながるシンボリックリンクの
  どれでも届き、`openat2` の `RESOLVE_NO_MAGICLINKS` はどれも断ります（`ELOOP`）。
  このリンクや、プロセスの `exe`・`cwd`・`root` を通した `open` は、だれがどのように開いた
  ディスクリプタでも、ファイルそのものへの呼び出し元の権限を確かめます（`EACCES`）。
  マウントしたホストのディレクトリでも、ゲストの ID で確かめます。`O_PATH` は確かめません。
  `O_PATH` のディスクリプタへの `fchmod`、`fchown`、`futimens`、`ftruncate` は `EBADF` です。
  削除したファイル、memfd、パイプには
  ディスクリプタ自身を通して届きます（memfd と削除したファイルの `execve` はそれを
  動かし、パイプのものは `EACCES` です）。
  `O_PATH | O_NOFOLLOW` のディスクリプタが持つシンボリックリンクはもうたどりません。
  そのモードは変えられず（`EOPNOTSUPP`）、`chdir` はディレクトリでないもの（`ENOTDIR`）、
  `truncate` は通常のファイルでないもの（`EINVAL`）とし、`execve` は `ELOOP` になります。
  そのディスクリプタの `fstat` は、Linux がリンクの inode を読むのと同じく、今のリンクを返します。
  開いたあとに設定した時刻や持ち主も見えます。リンクの名前を変えたり消したりしたあとも同じです
  （消したあとならリンクの数は 0 です）。

- パスの途中にある `/proc/self/fd`（や `/dev/fd`）のリンク、`/proc/self/cwd`、
  `/proc/self/exe` は、Linux の `nd_jump_link` と同じく飛び越えます。
  `/proc/self/fd/3/name` は、ディスクリプタ 3 が持つディレクトリの中の `name` で、
  そのディレクトリは名前を変えた後も今の名前で見つかり、`..` はそこから続きます。
  検索の権限を調べるのはそのディレクトリから先だけで、その上のディレクトリは、`..` で
  戻るまで調べません。
  削除したディレクトリと開いていないディスクリプタは `ENOENT`、ディレクトリでない
  ファイルは `ENOTDIR` です。ほかのプロセスの `fd` のリンク（`/proc/<pid>/fd/3/name`）も、
  Linux の `proc_fd_link` と同じく、そのディスクリプタを見てよい読み手なら同じように
  たどり（見てはいけなければ `EACCES`）、プロセスが終わった後は `ENOENT` です。
  ファイルの呼び出しは、絶対パスをこう扱います（`RESOLVE_*` フラグ付きの `openat2` は
  自身の解決の中で扱います）。`execve` も同じで、`/proc/self/fd/3/program` は
  ディスクリプタ 3 が持つディレクトリの中の `program` を動かします。`#!` の行や ELF の
  プログラムが示すインタプリタの名前も同じです。相対パスは、パスをたどる呼び出し
  （`stat`、`access`、`open`、`chdir`、`mount` など）と、最後の名前を作る、消す、名前を
  変える呼び出しが、パスが `/proc` や `/dev` に入るときに扱います。`..` で入るパス
  （`../proc/self/cwd/f`）と、`/` や `/proc` のディスクリプタ、そこにある作業ディレクトリ
  からのパスです。シンボリックリンクで `/proc` に入るパスも、これらの呼び出しと Unix
  ソケットのアドレスのパスで扱います。`/tmp/l` が `/proc` を指すときの
  `/tmp/l/self/cwd/f` や、`/proc/self/cwd/f` や `/proc/self/cwd` へのリンク（`/tmp/c/f`）
  で、たどる道は飛び越えた先から、さらにリンクがあればそれも通って続きます。
  1 回の探索でたどるリンクは、`/proc/self`、マジックリンク、シンボリックリンクを
  合わせて 40 までで、Linux と同じく 41 本目は `ELOOP` です。
  最後の名前がマジックリンクの `chdir` と `chroot`
  （`/proc/self/cwd`）は、リンクの先のディレクトリに移り、
  `getcwd` はその名前を返します。先が `mount` で作った proc のディレクトリなら、その
  ファイルシステムのものに移ります。そのリンクで開いたディスクリプタも、リンクがどの
  `/proc` にあっても先のマウントの上にあり、そのマウントを使用中にします。最後の名前であるリンクは、その名前を作る、消す、名前を
  変える呼び出し（`mkdir`、`mknod`、`symlink`、`link`、`unlink`、`rmdir`、`rename`、
  `O_CREAT` 付きの `open`。`O_PATH` があれば `O_CREAT` は無視します）では、末尾にスラッシュがあっても飛び越えません。Linux の親までの
  探索と同じく、呼び出しはリンクそのものを見つけます。`mkdir("/proc/self/fd/0/")` は
  `EEXIST`、その `unlink` は `ENOTDIR` です。途中の `/dev` のリンクもたどるので、`/dev/fd` の
  名前は `/proc/self/fd` の名前で、そこでの `rename` や `link` は `EXDEV` ではなく procfs の
  上のものです。

- `/proc` にあるのは、ほかには `/proc/cpuinfo`（後述）、`/proc/key-users` と `/proc/keys`（前述）、`/proc/loadavg`、`/proc/locks`（前述）、`/proc/meminfo`、`/proc/stat`、`/proc/uptime`、`/proc/version` などほかのシステムのファイル（後述）、`/proc/net`、`/proc/sysvipc`（後述）、
  `fs`、`kernel`、`net`、`user`、`vm` だけを持つ `/proc/sys`（後述）、
  プロセスごとのディレクトリと、自分のプロセスのものです。`/proc/<pid>` は、その中のものを相対的に開けて、それらを並べる
  ディレクトリです。`/proc/self` はそこへの
  シンボリックリンク（0777、サイズ 0）で、`readlink` で PID になります。`lstat` と、
  `AT_SYMLINK_NOFOLLOW` の `fstatat` や `statx` はリンクを返し、`stat` と末尾の `/` は
  リンクをたどり、`O_NOFOLLOW` はたどらず `ELOOP` です。`O_PATH | O_NOFOLLOW` は
  リンクそのものを開き、読んだプロセスの PID を読み、自分を `/proc/self` と
  名乗ります。ほかに `/proc/self/status`、`stat`、`statm`、`cmdline`、`environ`、`auxv`、
  `limits`、`personality`、`comm`、`syscall`、`exe`、`cwd`、`root`、`maps`、`numa_maps`、`mem`、`mounts`、`mountinfo`、`mountstats`、`clear_refs`、`smaps`、`smaps_rollup`、
  `pagemap`、`wchan`、`sched`、`schedstat`、`cgroup`、`oom_score`、`oom_adj`、`oom_score_adj`、`loginuid`、`sessionid`、
  `coredump_filter`、`io`、`uid_map`、`gid_map`、`projid_map`、`setgroups`、`timers`、`timerslack_ns`、`patch_state`、`arch_status`、`ksm_merging_pages`、`ksm_stat`、`autogroup`、`timens_offsets`、`fd`、`map_files`、`fdinfo`、`ns`、`task`
  があります。これらの持ち主は、Linux の `task_dump_owner` と同じく
  プロセスの実効ユーザーとグループで、ダンプできなくなると（ID を変えるか
  ケーパビリティが増えてから `PR_SET_DUMPABLE` まで）root です。この root は、そのプログラムが動くユーザー名前空間の
  root で、その名前空間が root を対応づけていなければ最初の名前空間の root です。終わったタスクでも同じです。ディレクトリ、`task`、`fdinfo`（0555）はどちらでも
  プロセスのもので、`/proc/self` そのものは root のものです。`stat` は
  その持ち主とモード（`environ`、`auxv`、`pagemap`、`io`、`personality`、`syscall` は 0400、`comm` は 0644、`mem` は 0600、
  `clear_refs` は 0200、ほかのファイルは 0444）を示します。
  開いたファイルの `fstat` は、そのパスを最後に探したとき（どのプロセスの open や `stat` でも）の
  持ち主を示します。Linux の inode と同じで、開いたファイルが押さえるパスを探すたびに新しく
  なります（`pid_revalidate`）。開いたディレクトリとその `ns` の `fstat` は、Linux の
  `pid_getattr` と同じくその時点の持ち主を示します。開くときは Linux の `generic_permission` と同じくその
  持ち主に対してモードを確かめるので、`CAP_DAC_OVERRIDE` なしに書き込み用に開くと
  `EACCES` で、ダンプできないプロセスが `environ`、`auxv`、`pagemap`、`mem` を読むために開いても
  `EACCES` です。書き込み用に開いたもの（root のもの）への書き込みは `EINVAL` です。ただし `comm` への書き込みは、
  Linux の `comm_write` と同じくスレッドの名前を変えます。書き手がそのスレッドのプロセスのものなら、
  最初の 15 バイト（NUL まで）を名前にして、書いた数をすべて返します（スレッドは次のシステムコールで
  その名前になり、`/proc` にはすぐ出ます）。ほかのプロセスからは `EINVAL`、スレッドがもういなければ
  `ESRCH` です。musl の `pthread_setname_np` は、ほかのスレッドの名前をここに書きます。`root` はルートへのリンクで、`chroot` が動かさなければ `/` です。`exe`、`cwd`、`root`、`fd` の
  リンクは、Linux の `d_path` と同じく、ファイルが読み手のルートの下にあればそのルートからの
  パスとして、そうでなければ印を付けずにマシンのルートからのパスとして読めます。`maps` と
  `smaps` も、マップしたファイルを読むたびにそのときの読み手のルートから同じように名付けます。
  `chroot` の前に開いた記述子も、ほかのプロセスに渡した記述子も、読み手のルートから名付けます。
  別のマウントからの名前変更で、入ったときのマウントのルートの外へ出た作業ディレクトリと
  ルートは、名前変更でそのルートの下へ戻るまで `/` と読め、ほかのマウントが見せる場所で
  探索されます。そこからの `..` も、その下のディレクトリからの `..` も、Linux の
  `path_connected` と同じく `ENOENT` です。ただしプロセスのルートではそこにとどまります。`smaps` は、共有メモリー（ファイルのないもの、
  tmpfs のファイル、memfd、System V 共有メモリー）のページを、ストアか `write` が書き込むか
  `fallocate` が割り当てたあとは、どのマッピングが見せていても、`msync` のあとでも、ダーティーに
  数えます。shmem のページを書き戻すものはないためです。読み込みだけで入ったページはクリーンです。`smaps_rollup` は、Linux の
  `show_smaps_rollup` と同じく、`smaps` がすべての VMA について数える値を合計して 1 行にまとめた
  ものです。範囲は最初の VMA の先頭から最後の VMA の末尾までで、フラグ、ファイル、名前はなく
  `[rollup]` だけを付けます。`Pss` は kB に丸める前に合計し、ページの種類ごとに分けます
  （`Pss_Anon`、`Pss_File`、そしてファイルのない共有メモリー、tmpfs のファイル、memfd、
  System V 共有メモリーの `Pss_Shmem`）。メモリーの残っていないタスクの `smaps_rollup` は、
  開くと `ESRCH` です。`numa_maps` は、Linux の `show_numa_map` と同じく、VMA ごとに、
  または自分のメモリーポリシーを持つ VMA の部分ごとに（Linux の `mbind` はそこで VMA を分けます）
  1 行を書きます。始まり、ポリシー（その部分のもの、なければスレッドのものを、`mpol_to_str` の
  言葉で。`default`、`bind:0`、`prefer:0`、`local` など。`=static`、`=relative`、`balancing` も付けます）、
  ファイル（`file=`。名前は `seq_path` と同じく改行、タブ、`=`、空白をエスケープします）、なければ
  `heap` か `stack`、そしてページのある部分では、匿名のもの（`anon`）と dirty なもの（`dirty`）の数、
  そのどちらでもなければ全部の数（`mapped`）、どこかのプロセスでそのページの 1 つを
  マップしているエントリーの最大数が 1 より多ければその数（`mapmax`）、`active`（制限を参照）、
  ノード 0 の数（`N0`）、ページの大きさ（`kernelpagesize_kB=4`）です。ゲートエリアの行はありません。`status` は、Linux と同じ項目を
  同じ順番で持ちます
  （umask、ID、スレッドの数、シグナルのマスク、ケーパビリティなど）。メモリの項目は
  Linux の `task_mem` のもので、ゾンビは示しません。マップの大きさの最大値と大きさ
  （`VmPeak`、`VmSize`）、ロックしたメモリ（`VmLck`）、ピン留めしたメモリ（`VmPin`。Linux の `pinned_vm` で、io_uring に登録した
  バッファーと、perf のリングバッファーのうち `kernel.perf_event_mlock_kb` を超えたページです。登録したり
  マップしたりしたアドレス空間に数えます）、常駐するメモリの最大値と常駐する
  メモリ（`VmHWM`、`VmRSS`）、それを匿名のもの、ファイルのもの、shmem のものに分けたもの
  （`RssAnon`、`RssFile`、`RssShmem`）、書き込めるプライベートなマップとスタック（`VmData`、
  `VmStk`）、コードの範囲とそのほかの実行できるマップ（`VmExe`、`VmLib`）です。スワップ
  アウトするものはなく、ヒュージページのプールは空なので、`VmSwap` と `HugetlbPages` は
  0 です。タスクにメモリーがある間は、そのあとに `CoreDumping`（プロセスのコアを書く
  致命的なシグナルから、最後のスレッドが書き終えるまで 1）、`THP_enabled`（
  `PR_SET_THP_DISABLE` が空間全体の透過的ヒュージページを止めると 0）、`untag_mask`
  （線形アドレスのマスクを有効にするものがないので、すべてのビットが 1）が続きます。
  ファイルの最後には、ゾンビのものでも `x86_Thread_features` と `x86_Thread_features_locked`
  があり、ここにはシャドースタックがないので、ユーザーのシャドースタックを組み込んだ Linux が
  何も有効にもロックもしていないスレッドに示すとおり、どちらも空です。
  `VmPTE` は、何も数えていないのでありません。`Speculation_Store_Bypass` と
  `SpeculationIndirectBranch` もありません（制限を参照）。`Cpus_allowed` と `Cpus_allowed_list` は、
  ゾンビのものでも、タスクの CPU のマスクと、それを番号と範囲で書いたものです。使いうるすべての
  CPU か、`sched_setaffinity` がそのスレッドに与えたもので、新しいスレッド、子、`execve` が
  引き継ぎます。マスクはマシンの CPU 4 個ごとに 16 進の 1 桁で、8 桁ごとに区切ります。
  `Mems_allowed` と `Mems_allowed_list` は、マシンに 1 つのメモリーノードです（`1` と `0`）。大きさの
  最大値は Linux の `hiwater_vm` です。`vms_complete_munmap_vmas` が `update_hiwater_vm`
  を呼ぶのと同じく、アンマップがマップされたページを取り除くときに記録します。それを置き換える
  固定のマップは、そのあとで自分のページを数えます。`mremap` がページを
  動かすときは記録しません（`move_vma` は前の最大値を保ちます）。常駐するメモリの最大値は
  Linux の `hiwater_rss` です。`update_hiwater_rss` と同じく
  `munmap`、`MADV_DONTNEED` などページを捨てる呼び出しの前に記録するので、`VmHWM` が
  `VmRSS` を下回ることはありません。`fork` の子の最大値は、`dup_mm` と同じくマップして
  いるものと持っているページから始まり、`clear_refs` に 5 を書くと常駐するメモリのものが
  戻ります。`statm` は、Linux の `task_statm` が数えるものをページ単位で示します。
  マップの大きさ、常駐しているページ、そのうちファイルか共有メモリのもの、`stat` が示す
  コードの範囲のページ、0、書き込めるプライベートなマップとスタック、0 です。`stat` は
  `rss` に `VmRSS` と同じ常駐ページを、`starttime` にタスクが作られた時刻を起動からの
  クロックティックで示し、`execve` はそれを保ちます。そのため `ps` は `RSS`、`STIME`、
  `START` を示します。`limits` は、
  `prlimit` が返すソフトとハードのリソース制限を Linux と同じ列で並べます。`auxv`（0400）は、
  プログラムの `execve` がスタックに書いた補助ベクトルです。Linux の `saved_auxv` と同じく、
  プログラムがそのあとスタックに何をしても、`fork` しても残ります。自分のディレクトリと `/proc` の下の
  それ以外の名前は、Linux で procfs にない名前と同じく `ENOENT` です。ファイルシステムがそこに
  何を持っていても（`--mount /:/` ではホストの `/proc`）同じです。`/proc` は `/dev` と同じく、
  起動したときからそれだけのマウントです。

- `/proc` や `/dev` のディレクトリで名前を作る、消す、名前を変える呼び出し（`mkdir`、
  `mknod`、`symlink`、`link`、`unlink`、`rmdir`、`rename`、`renameat2`、`O_CREAT` 付きの
  `open` と、それぞれの `*at` 版）は、Linux と同じ順に Linux と同じエラーを返します。
  ディレクトリ、最後の名前が `.` か `..` であること（`EEXIST`、`EISDIR`、`EINVAL`、
  `ENOTEMPTY`、`EBUSY`）、名前を探すこと（procfs は持たない名前を見つけず `ENOENT`、ある
  名前を作るのは `EEXIST`）、末尾のスラッシュ（`ENOTDIR`、`EISDIR`）、ディレクトリに書く
  許可の順で、最後は `EPERM` です（devpts と `/sys` の新しい普通のファイルとディレクトリ、`/dev/mqueue` の新しいディレクトリは
  `EOPNOTSUPP`）。procfs と devpts にはそうした操作がなく、ここでは `/dev` の
  カーネル自身の名前もそうだからです（root が `/dev` に足す名前は、ほかのファイルシステムと同じく
  進みます）。`/proc`、
  `/dev`、ほかのファイルシステムのあいだの `link` と `rename` は、まず `EXDEV` です。許可は
  procfs 自身のもので、プロセスとスレッドのディレクトリは変更できません（root も `EPERM`）。
  プロセスの `fd` には自分のスレッドが書けます。`/proc/sys` のディレクトリには誰も書けません
  （root も `EACCES`）。ほかは `/dev`（0755、root のもの）と同じくモードに従うので、ほかの
  ユーザーは `EACCES` です。`/proc` と `/dev` 自身はルートのディレクトリにあるマウント
  ポイントで、その `rmdir` と `rename` は `EBUSY`、`unlink` は `EISDIR`、それを作る呼び出しは
  `EEXIST` です。
  `/dev` の直下と `/dev/mqueue` にない名前の末尾にスラッシュがあると、`mkdir` と `O_CREAT` の `open`（次の項目のとおり `EISDIR`）以外の作る呼び出しは
  `ENOENT` です。そのあとに `.` か `..` を付けたものも `ENOENT` です。255 バイトを超える名前は、
  ディレクトリへの書き込みの許可や、別のマウントのファイルからの `link` の `EXDEV` より先に `ENAMETOOLONG` です。
  `link` がこう答えるのは、元のファイルがキューでも `/proc` や `/dev` のカーネルの名前でもないときです。
  `/dev` の直下では、`..` を含まないパスで、`/dev` が読み取り専用でないときだけです。それ以外は、これまでと同じ答えです。
  名前までの途中に検索できないディレクトリがあると、これらより先に `EACCES` です。カーネルが生成するディレクトリや `/dev/mqueue` の中のどの名前でも、また元の名前が見つかった後の `link` の新しい名前ならどこでも同じです。
  こうした名前を消す・動かす呼び出し（`unlink`、`rmdir`、`rename`）も、先に途中のディレクトリを確かめます。
  名前を調べるどの呼び出しも同じで、bind マウントが別の場所に見せている名前でも変わりません。

- パスの末尾のスラッシュ、またはパスの最後にあるシンボリックリンクの中身の末尾のスラッシュは、
  いくつあってもディレクトリを求めます。そこにあるのがファイルなら、リンクをたどるどの呼び出しでも
  `ENOTDIR` です。`O_CREAT` 付きの `open` では、その名前を含むディレクトリが見つかれば、名前が
  あってもなくても `EISDIR` です。

- `/proc` や `/dev` のディレクトリでないファイルの先へ、末尾のスラッシュやその後の名前で進む
  パス（`/proc/self/status/`、`/proc/mounts/x`、`/dev/null/`、`/dev/stdin/x`）は、Linux の
  パスの探索と同じく、それを探すどの呼び出しでも `ENOTDIR` です。途中のリンクはたどるので、
  ディレクトリへのリンクの先へは進めます。最後の名前を作る、消す呼び出しはその前の名前だけを
  調べ、上のその呼び出し自身のエラーはそのあとです。`/proc`、`/dev`、またはその中の名前のあとの
  `.` と `..` は、Linux と同じくたどります。ディレクトリから、リンクは先にたどってから進みます
  （`/proc/thread-self` のあとの `..` はプロセスの `task` へ、`/dev/fd` や `/proc/net` のあとの
  `..` はプロセスのディレクトリへ上がります）。ディレクトリでないファイルのあとでは `ENOTDIR`、
  ない名前のあとでは `ENOENT` です。それらを通って移った作業ディレクトリはそのディレクトリ
  そのもので、`getcwd` もそう返します。ファイルシステムの作業ディレクトリも同じで、`chdir` と、
  パスで開いたディレクトリへの `fchdir` は探索の行き着いたディレクトリを保ち、`.`、`..`、シンボリックリンクはたどったあとです
  （`/tmp/..` は `/`、`/` からの `/proc/self/cwd/..` も `/`）。`fchdir` は、開いたあとに名前変更で
  ディレクトリが移っていれば、`/proc/self/fd` のリンクが示すとおり移った先へ移ります。

- `/proc` は、上のファイル、そしてゲストのプロセスごとの
  ディレクトリ（ゾンビも含む）を、Linux と同じくこの順に並べます。ファイルシステムがそこに持つもの
  （`--mount /:/` ではホストの項目）は並べません。`ps`、`pgrep`、`pidof` が読むのはこれです。ほかのプロセスの `/proc/<pid>`（0555 で、持ち主はその実効 ID）には、
  `status`、`stat`、`statm`、`cmdline`、`environ`（0400）、`auxv`（0400）、`limits`、`personality`（0400）、`comm`、
  `syscall`（0400）、`maps`、`numa_maps`、`mem`（0600）、`clear_refs`（0200）、`smaps`、`smaps_rollup`、`pagemap`（0400）、`wchan`、
  `sched`、`schedstat`、`cgroup`、`oom_score`、`oom_adj`、`oom_score_adj`、`loginuid`、`sessionid`、`coredump_filter`、`io`（0400）、
  `uid_map`、`gid_map`、`projid_map`、`setgroups`、`timers`、`timerslack_ns`（0666）、`patch_state`（0400）、`arch_status`、`ksm_merging_pages`（0400）、`ksm_stat`（0400）、`autogroup`、`timens_offsets`、`exe`、`cwd`、`root`、`mounts`、`mountinfo`、`mountstats`（0400）、`fd`、`map_files`（0500）、`fdinfo`、
  `ns`（0511）、`task` があり、
  Linux の `fs/proc/base.c` と `array.c` が root に見せるとおりに作ります。そこのほかの名前は
  `ENOENT` です。いなかったプロセスや回収されたプロセスのディレクトリも、マウントした
  ホストの `/proc` に何があっても `ENOENT` です。`task` はプロセスのスレッドを並べ、
  `/proc/<pid>/task/<tid>`（読むプロセス自身のスレッドも）には `task`、`map_files`、`coredump_filter`、`mountstats`、`autogroup`、`timers`、`timerslack_ns`、`timens_offsets`
  以外の同じファイルと `children` があり、そのスレッドのもの（名前、シグナルのマスク、`Pid` にスレッドの ID、`Tgid` に
  プロセスの ID、スレッド自身の資格情報（プロセスの `status` は `/proc/self/status` も
  含め、Linux の `proc_pid_status` と同じくリーダーのものを示します）、スレッド自身の
  `voluntary_ctxt_switches`。眠った回数で、プロセスの `status` は Linux の
  `task_context_switch_counts` と同じくリーダーのものを示します）を
  示します。ほかのスレッドより先に終わったリーダーは、Linux が遅れたグループリーダーを残す
  のと同じく、プロセスが終わるまでゾンビとして `task` の先頭に残り、`stat` と `status` では
  `Z` で、`Threads` と `num_threads` にも数えます。そのリーダーには、Linux の `exit_mm`、
  `exit_files`、`exit_fs`、`exit_task_namespaces` の後と同じく、メモリー、ディスクリプター、
  ディレクトリー、PID とユーザー以外の名前空間がありません。これは `task/<pid>` でも
  `/proc/<pid>` と `/proc/self` でも同じです。`fd` と `fdinfo` は何も並べないので、
  `/proc/self/fd/<n>` や `/dev/fd/<n>` を通した `execveat` は `ENOENT` です。`maps`、`smaps`、
  `cmdline` は何も読めず、ファイルはゾンビのものと同じく自分のもののまま
  （制限事項を参照）なので、`environ`、`auxv`、`pagemap`、`mem` は、そのユーザーと root には
  `ESRCH`、ほかの読み手には `EACCES` です。`smaps_rollup` は、Linux の `smaps_rollup_open` と同じく、どの読み手にも
  `ESRCH` です。`exe`、`cwd`、`root` と
  ほかの `ns` のリンクは `ENOENT`、`mounts`、`mountinfo`、`mountstats` は `EINVAL` です。`statm` はすべて 0、
  `status` には `Vm` の行も `Umask` もなく `FDSize` は 0 で、`stat` には大きさもアドレスも
  ありません。ゾンビのプロセスも、Linux の `pidns_get` と `userns_get` が PID と資格情報から
  取るのと同じく、回収されるまで `pid` と `user` のリンクを残し、ほかの `ns` のリンクと
  `pid_for_children` は `ENOENT` です。`/proc/thread-self` は読んでいるスレッドのディレクトリへのリンク（0777）で、
  `<pid>/task/<tid>` と読めます。スレッド自身の ID も、Linux と同じく、
  そのスレッドから見たプロセスのディレクトリを指し、`/proc` には並びません。Linux の
  `ptrace_may_access` と同じく、同じプロセスでなく `CAP_SYS_PTRACE` もない読み手には、
  `environ`、`auxv`、`maps`、`smaps`、`smaps_rollup`、`pagemap`、`mem`、`exe`、`cwd`、`root`、`fdinfo`、
  `ns` と `fd` のリンクは、読み手のファイルシステムの ID がダンプできるプロセスの
  ユーザーとグループのすべての ID と同じで、そのプロセスが同じユーザー名前空間にいて、
  その許可されたケーパビリティを読み手の実効ケーパビリティが含むのでなければ `EACCES` です。
  上に書いた、ほかのプロセスを読む場合と同じです。最初のユーザー名前空間での `CAP_PERFMON` か
  `CAP_SYS_ADMIN` があれば、`mm_access` と同じく、メモリのファイル（`environ`、`auxv`、`maps`、
  `smaps`、`smaps_rollup`、`pagemap`、`map_files`）は読めますが、ほかは読めません。
  読み手が Landlock のドメインの中にいて、プロセスがその外にいるときも同じです。プロセスのユーザー名前空間での `CAP_SYS_PTRACE` があれば読めますが、ダンプできない
  プロセスは、Linux の `task_still_dumpable` と同じく、そのプログラムが動くユーザー名前空間での
  その権限がなければ読めません。それはプログラムを実行したときの名前空間で、読めない
  プログラムなら、ファイルの持ち主とグループを対応づけている最も近い上の名前空間です
  （`would_dump`）。そのため、ユーザー名前空間を `unshare` したあと `PR_SET_DUMPABLE` を外した
  プロセスは、そこでの子プロセスからも読めません。ファイルの持ち主はこのプロセス自身のもの（前述）と
  同じで（ダンプできないプロセスのディレクトリ（0555）もそのプロセスのものです）、開くときは Linux の `generic_permission` と同じく、ほかの何よりも先に通常の
  ファイルのモードをその持ち主に対して確かめます（`EACCES`）。書き込むには、`comm`、
  `oom_adj`、`oom_score_adj`、`loginuid`、`coredump_filter`、`uid_map`、`gid_map`、`projid_map`、
  `setgroups`、`sched`、`autogroup`、`timens_offsets`（0644）と `timerslack_ns`（0666）を除いて `CAP_DAC_OVERRIDE` が要り、`environ`、
  `auxv`、`pagemap`、`mem` を読むには持ち主か `CAP_DAC_OVERRIDE` が要ります。開いたものの `fstat` は、
  このプロセス自身のもの（前述）と同じく持ち主を示します。`statm` と `limits` は、Linux と同じく誰でも読めます。
  `fd` そのものを読むことと中を探すことは、Linux の
  `proc_fd_permission` と同じくそのモード（0500）が許す読み手だけができます。`fd` と
  `fdinfo` は、このプロセス自身のもの（後述）と同じものを、ほかのプロセスのディスクリプタに
  ついて示します。`fd` のリンクを開くと、そのディスクリプタのファイルを開き直します。
  Linux の `d_path` と同じく、リンクは読み手のルートからのパスとして読めますが、ファイルは
  そのプロセスが開いた場所、つまりそのプロセスのルートとマウント名前空間で探します。
  そこでの `/proc/self` は、そのプロセスのディレクトリです。`fdinfo` は、そのプロセスの
  ファイルのマウントと、そのプロセスが持つレコードロックを示します。ほかのプロセスについて見えるのは、そのプロセスのスレッドが
  最後のシステムコールかシグナルの確認で公開したもの（名前（`PR_SET_NAME`、`execve`）、
  ブロックしているシグナル、そのスレッドだけに保留中のシグナル（`SigPnd`）、資格情報）と、その時点のプロセスの
  シグナルの扱い、メモリ（`cmdline`、`environ`、`auxv`、`maps`、`smaps`、`smaps_rollup`、`pagemap`、`mem`、`statm`、`stat` の大きさ）、リソース制限、カレントディレクトリ、
  umask、ディスクリプタ、プロセス全体に保留中のシグナル（`ShdPnd`）です。状態は、読んでいるプロセスなら `R`、ジョブ制御で止まって
  いる間は `T (stopped)`、終わってから回収されるまでは `Z (zombie)`、Linux が動いていない
  タスクをそう見せるのと同じく、スレッドが待ちで眠っている間（パイプ、futex、タイマーなど
  何を待っていても）は `S (sleeping)` です。ただし、Linux のタスクが `TASK_KILLABLE` で眠る
  待ち（子を待つ `vfork` の親、fanotify のリスナーの答えを待つ open、userfaultfd の
  イベントが読まれるのを待つタスク、`SECCOMP_FILTER_FLAG_WAIT_KILLABLE_RECV` で kill だけで
  終わるようになった seccomp の通知の待ち）と `TASK_UNINTERRUPTIBLE` で眠る待ち（ほかの
  スレッドがパイプのバイトを動かしている間の、パイプのロックの待ち。パイプの `mutex` の
  `mutex_lock` と同じです）では `D (disk sleep)` です。それ以外は `R` です。待たないシステムコールの中に
  いる間も `R` です。
  ゾンビは名前と ID を残し、スレッドは 1 つと数え、メモリも umask もディスクリプタも
  持ちません。Linux と同じく、`cmdline`、`maps`、`smaps` は空、`statm` はすべて 0、`fd` と `fdinfo` には何もなく、`exe`、`cwd`、`root` は `ENOENT` で、`limits` は残ります。
  Linux の `proc_mem_open` はメモリのあるプロセスについてだけ読み手を確かめるので、
  ゾンビの `maps` と `smaps` は、モードが許すどの読み手も開けます。Linux の `__mem_open` と
  `pagemap_open` は、読み手を確かめる前にメモリのないプロセスを断るので、ゾンビの
  `environ`、`auxv`、`pagemap`、`mem` は、モードが許すどの読み手にも開けません（`ESRCH`）。
  ゾンビの `smaps_rollup` も、Linux の `smaps_rollup_open` と同じく、どの読み手にも開けません
  （`ESRCH`）。ほかのスレッドより先に終わったリーダーも同じです。
  ゾンビのファイルは、Linux の master と同じく自分のもののままです（制限事項を参照。
  dumpable でない間は root のものです）。モードが開くのを許さない読み手には `EACCES` です。

- プロセスやスレッドの `personality` は 0400 で大きさは 0 で、Linux の
  `proc_pid_personality` と同じく、読んだときにスレッドの実行ドメインとフラグを 16 進数 8 桁と
  改行で書きます。そのとき、Linux の `lock_trace` がアタッチのモードの `ptrace_may_access` と
  読み手のファイルシステムの ID で決めるとおり、そして Yama の `ptrace_scope`（1 では祖先、
  `PR_SET_PTRACER` で名指しされたもの、または `CAP_SYS_PTRACE`）のとおりに、ほかのプロセスの
  読み手が読めるかを確かめます（`EPERM`）。回収されたタスクは `ESRCH` です。`wchan`
  （0444）は、Linux の `proc_pid_wchan` が動いているタスクと、タスクを読めない読み手に
  返すのと同じく、改行のない `0` を読みます。`stat` の `wchan` の項目は別のもので、
  下のとおり、待っているタスクは 1 です。`schedstat`（0444。スレッドにもあります）は
  誰でも読め、Linux の `proc_pid_schedstat` と同じく、読むときに作る 1 行です。
  タスク自身（プロセスのものはリーダー）が CPU にいた時間をナノ秒で（CPU クロックが示す
  ものと同じです）、CPU を待った時間、CPU に乗った回数を並べます（制限を参照）。

- `sched`（0644。スレッドにもあります）は誰でも読め、読むときに作ります。Linux の
  `proc_sched_show_task` が、schedstats を切り（`kernel.sched_schedstats` が既定の 0）、
  使用率の制限（uclamp）、`sched_ext`、NUMA バランシングを組み込んだ、NUMA ノードが 1 つの
  マシンで書くとおりです。タスクの名前、ID、スレッド数の見出しのあとに、CPU にいた時間、
  移動の回数、スイッチの回数（プロセスのものはリーダーのもの）、nice 値からの負荷の重み
  （`SCHED_IDLE` では 3。1/1024 を単位とします）、使用率の制限、ポリシー、優先度、
  公平なポリシーではスライス、`SCHED_DEADLINE` では実行時間を並べます。公平クラス自身の
  数値は 0 です（制限を参照）。書き込みは、Linux の `sched_write` と同じく schedstats
  （ここにはありません）を消し、書いたものをすべて受け取ったと返します。回収された
  タスクは `ESRCH` です。

- `autogroup`（0644）はプロセスの autogroup のもので、Linux の `sched_autogroup_show` と同じく
  `/autogroup-<n> nice <nice>` と書きます。プロセスは、サービスマネージャーが `setsid` で
  始めたプログラムと同じく、自分の autogroup で始まります。`setsid` が成功するたびに、
  それまでのどれよりも後の番号で nice が 0 の新しい autogroup ができます。`fork` は
  それを共有し、`execve` はそのまま保ちます。書き込みは、Linux の
  `proc_sched_autogroup_set_nice` と同じく、その autogroup のすべてのプロセスの nice 値を
  変えます。`kstrtoint` が読むのは最大 12 バイトで、書き込みはその数を返します。-20 から
  19 の外は `EINVAL`、0 より小さい値には書き手の `RLIMIT_NICE` の余裕か `CAP_SYS_NICE` が
  要り（`EPERM`）、`CAP_SYS_ADMIN` がなければ、そこまで進んだ最後の書き込み（どのプロセスの
  ものでも）から 0.1 秒以内の書き込みは `EAGAIN` です。nice 値はスケジュールを何も変えません
  （制限を参照）。`patch_state`（0400）は、Linux の `proc_pid_patch_state` がライブパッチの
  移行中でないときと同じく `-1` を読みます。ここで移行中になることはありません。

- `oom_score_adj` と `oom_adj`（0644）、`oom_score`（0444）は、プロセスの `oom_score_adj`
  のものです。これはスレッドが共有し、`fork` の子と `execve` が引き継ぎ、Linux の
  `__set_oom_adj` が設定するのと同じく、`CLONE_VM` の子はメモリを共有するプロセスと
  （`vfork` の子を除いて）共有します。読んだときに作り、`oom_score_adj` はその値、
  `oom_adj` は -17 から 15 に縮めた値（`adj * 17 / 1000`、1000 は 15）、`oom_score` は
  `oom_badness` が求めるとおり `(1000 + badness * 1000 / pages) * 2 / 3` です。`badness`
  は常駐するページと、`sysinfo` が示すメモリの千分の `oom_score_adj` の和です。-1000 のとき、
  exec か終了の前の `vfork` の子、メモリの残っていないプロセスは 0 です。書き込みは 12
  バイトまでを取ってその数を返し、`kstrtoint` が両端の空白を除いて接頭辞の示す基数で
  読みます（`EINVAL`、`int` を超えると `ERANGE`）。-1000 から 1000 の外は `EINVAL` で、
  `oom_adj` は -17 を除き -16 から 15 の外が `EINVAL`、1000 / 17 倍します（15 は 1000）。
  プロセスが設定できる最小の値（`oom_score_adj_min`。`CAP_SYS_RESOURCE` を持つ書き込みが
  設定します）より下、`oom_adj` では今の値より下は、`CAP_SYS_RESOURCE` のない書き手には
  `EACCES` です。書き込みはファイルの位置を変えません。ほかのプロセスのものは持ち主が
  許す者が書け、回収されたタスクのものは `ESRCH` です。

- プロセスの `coredump_filter`（0644）は、アドレス空間のフィルターのビットを 8 桁の 16 進で
  示し、はじめは Linux の ELF ヘッダー込みの `MMF_DUMP_FILTER_DEFAULT` と同じ `00000033`
  です。`fork` の子と `execve` が引き継ぎ、メモリを共有するプロセスは共有します。書き込みは
  `kstrtouint` が接頭辞の示す基数で読んだ値（後ろに改行は許し、空白は許しません。`EINVAL`、
  32 ビットを超えると `ERANGE`）の下位 9 ビットを設定し、渡された全部の数を返します。
  そのメモリで動くスレッドがなくなると空を読み、書き込みは `ESRCH` です。スレッドの
  ディレクトリにはありません。

- `map_files`（0500。`fd` と同じく読めて、中を引けます）には、ファイルの各マッピング
  （共有の無名メモリも）のリンクが、Linux の `proc_map_files_readdir` と同じく開始と終了の
  16 進（`7f00a000-7f00c000`）の名前でアドレス順に並びます。スレッドのディレクトリには
  ありません。ディレクトリを開けてもプロセスを読めない読み手は `.` と `..` だけを読み、次の呼び出しは、
  誰が開いたかによらず `EACCES` です。名前を引けるのはプロセスを読めるものだけで（`EACCES`）、プロセスにメモリが
  残っている間だけです（ゾンビでは、Linux の `mm_access` がメモリを見つけないので、範囲の名前は
  `ESRCH`）。あるのはファイルの
  マッピングの範囲全体だけです（`ENOENT`）。名前は `dname_to_vma_addr` と同じく 2 つの 16 進数で、
  どちらも数字がなくてもよく、開始の 0 を除いて先頭の 0 は許しません。リンクは 0400 で、
  書き込み用に開いたファイル（共有の無名メモリも）なら 0600、大きさは 64 で、`maps` と同じ
  ファイル名を読みます（共有の無名メモリは `/dev/zero (deleted)`、ファイルが消されると
  名前の後に `(deleted)` が付きます）。たどれるのは、Linux の `proc_map_files_get_link` と同じく最初のユーザー
  名前空間で `CAP_SYS_ADMIN` か `CAP_CHECKPOINT_RESTORE` を持つものだけで（`EPERM`）、
  たどった先のファイルを `open` は `fd` のリンクと同じく開き直します。
  共有の無名メモリと System V のセグメントもファイルで、読み書きやマッピングはそのメモリの
  バイトそのものを扱います。ヒュージページのマッピングは hugetlbfs のファイルにつながり、
  穴として 0 を読みます。`io_uring` や AIO のリング、BPF マップ、perf のバッファは
  種類のない inode で、`stat` で見え、`O_PATH` でだけ開けます（ほかは `ENXIO`）。

- `timers` は、プロセスの POSIX タイマーを新しいものから順に、Linux の `show_timer`
  と同じ形で並べます。`ID:`（`timer_create` が配ったもの）、`signal:` に与えられたシグナル番号と値
  （`sigev_value` を 16 桁の 16 進で。`sigevent` がなければ `SIGALRM` とタイマーの ID）、
  `notify:` に `signal`、`none`、`thread` のいずれかと、`/pid.` にプロセス、`SIGEV_THREAD_ID`
  なら `/tid.` にスレッド（proc マウントの PID 名前空間での番号。そのスレッドが終わると、
  Linux の master と同じく `none/pid.0`）、`ClockID:` に与えられた
  クロックの ID（CPU クロックの負の ID も。`CLOCK_PROCESS_CPUTIME_ID` と
  `CLOCK_THREAD_CPUTIME_ID` は、Linux の `timer_create` が記録するとおり、呼んだプロセスと
  スレッド自身の CPU クロック -6 と -2 になります）です。シグナルが無視されるとして脇に置かれた
  周期タイマー（Linux の `ignored_posix_timers`）も、Linux と同じく並びます。

- プロセスとスレッドの `arch_status` は、Linux の `proc_pid_arch_status` が x86 で書くもので、
  AVX512F のある CPU でだけ `AVX512_elapsed_ms:` の行があります。仮想 CPU は AVX-512 を
  報告しないので（上記）、空です。

- プロセスとスレッドの `ksm_merging_pages` と `ksm_stat`（0400）は、Linux の
  `proc_pid_ksm_merging_pages` と `proc_pid_ksm_stat` が書くものです。`0` と、
  `ksm_rmap_items`、`ksm_zero_pages`、`ksm_merging_pages`、`ksm_process_profit` の数
  （ここでは KSM が何も統合しないのですべて 0、制限事項を参照）、続いて
  `ksm_merge_any:` と `ksm_mergeable:` があります。前者は `PR_SET_MEMORY_MERGE` が
  アドレス空間全体で KSM を有効にしているあいだ `yes` です。後者は、プロセスのマッピングに
  `VM_MERGEABLE`（それと `MADV_MERGEABLE` が付けます）があるあいだ、
  `MADV_UNMERGEABLE` か無効にする指定で外すまで `yes` です。ゾンビのものは空です。

- プロセスの `timerslack_ns`（0666）は、リーダーのスレッドのタイマーのゆとり（ナノ秒）で、
  `PR_SET_TIMERSLACK` と `PR_GET_TIMERSLACK` は呼んだスレッドのものを設定し、読みます。
  最初のタスクは 50000 で、新しいスレッドやプロセスは作り手のものを受け継ぎ、そのときの
  作り手のゆとりが既定にもなります。そのスレッド以外が読み書きするには、そのユーザーの
  名前空間での `CAP_SYS_NICE` が要ります（Linux の `timerslack_ns_show` と
  `timerslack_ns_write` と同じく、読み書きのときに `EPERM`）。書き込みは `kstrtoull` が 10 進で
  読む 66 バイトまでを取り（`EINVAL`、64 ビットを超えると `ERANGE`）、渡された全部の数を返し、
  位置は変えません。0 を設定すると既定に戻ります。リアルタイムかデッドラインのスレッドには
  ゆとりがありません。`sched_setscheduler` などが 0 にし、書き込みでも 0 のままで、
  `PR_SET_TIMERSLACK` は変えず、そのポリシーを離れると既定に戻ります。これで長く待つものは
  なく、ホストのタイマーは自分のゆとりのままです。スレッドのディレクトリにはありません。

- `loginuid`（0644）と `sessionid`（0444）は、スレッドの監査のログインユーザーとセッションで、
  Linux の `proc_loginuid_read` と `proc_sessionid_read` と同じく改行なしで書きます。はじめは
  どちらも 4294967295（なし）で、スレッドとプロセスは作り手のものを受け継ぎ、`execve` でも
  残ります。ログインユーザーは開いた者のユーザーの名前空間での ID で読みます（対応がなければ
  4294967295）。`loginuid` を書けるのはそのファイルのスレッドだけで（ほかは `EPERM`）、
  先頭でだけ（読んだ後は `EINVAL`）、開いた者の名前空間で `kstrtou32` が読む 10 進のユーザー
  ID（対応がなければ `EINVAL`）か、なしの 4294967295 を書きます。一度設定すると、変えるには
  最初のユーザーの名前空間での `CAP_AUDIT_CONTROL` が要ります（`EPERM`）。ユーザーを設定すると、
  ほかにない番号（エミュレーターごとに 1 から）のセッションが始まり、なしにすると終わります。
  監査はしません。

- `cgroup`（0444）は `0::/` を読みます。どのタスクも、cgroup v2 のホストがルートの
  タスクを示すのと同じく統合された階層のルートのグループにいて、どのコントロールグループの
  名前空間から読んでも同じです。`cpuset` は、それを持つ cgroup v1 の cpuset
  （`CONFIG_CPUSETS_V1`）を外した Ubuntu のカーネルと同じくありません。

- スレッドの `children`（0444）は、Linux の `children_seq_show` と同じく、そのスレッドが
  作ってまだ回収されていないプロセス（ゾンビも）を、それぞれの後ろに空白を付けて並べます。
  作り手の終わった子は、`forget_original_parent` が渡すのと同じく、プロセスの最初の
  スレッドのものです。並びは Linux のリストと同じくスレッドに来た順で、終わったスレッドから
  移った子や、プロセスに渡された孤児は、すでにいる子の後に並びます。プロセス自身の
  ディレクトリにはありません。

- `projid_map`（0644）は、タスクのユーザーの名前空間のプロジェクト ID を `uid_map`
  （前述）と同じく読み、書き込みを受けます。ただし、Linux の `proc_projid_map_write` と同じく
  書き込みにケーパビリティは要らず、親が対応させているどの ID も対応させられます。最初の
  名前空間はすべてを対応させます（`0 0 4294967295`）。プロジェクト ID を使うものはほかに
  ありません。

- プロセスやスレッドの `syscall` は 0400 で大きさは 0 で、Linux の `proc_pid_syscall` と同じく
  読んだときに書きます。読み手が読めるかは `personality` と同じくアタッチできるかで決め
  （`EPERM`）、読むスレッド自身のものは、読んでいるその呼び出しです。ほかのスレッドは、
  動いている（システムコールの中かどうかにかかわらず、待ちで眠っても止まってもいない）なら
  `running`、呼び出しの中で
  眠っているか止まっているなら、Linux の `pt_regs` と同じく、最後にカーネルに入ったときの
  レジスタです。呼び出しの番号と 6 つの引数、スタックポインターと命令ポインター（`syscall`
  命令の次）を 16 進数で並べ、呼び出しでない入り方（ユーザーのコードからの停止）なら `-1` と
  2 つのポインターです（Linux の `handle_userfault` と同じく、`userfaultfd` を待つ
  フォールトの間も眠っていて、こう見えます）。終わったスレッドにはカーネルのスタックが残っていないので
  `-1 0x0 0x0` です。スレッドは、カーネルに入るたびにいくつかのストアでレジスタを記録し、
  ほかのスレッドはそれを欠けずに読みます。新しいスレッドや子は、Linux の `copy_thread` と
  同じく、それを作った呼び出しでの親のレジスタから始まります。

- プロセスやスレッドの `io`（`/proc/<pid>/task/<tid>/io`）は 0400 で大きさは 0 で、
  Linux の `task_io_accounting` が数えるものを示します。`rchar` と `wchar` は読み書きの
  呼び出し（`read`、`pread64`、`readv`、`preadv`、`preadv2`、それらの書き込み版、
  `sendfile` と `copy_file_range` は両方、ホストの stdout と stderr への書き込みも）が
  動かしたバイト数、`syscr` と `syscw` はその呼び出しの数です。Linux の `vfs_read`、
  `do_readv`、`do_preadv` がそれぞれ決めるとおり、ファイル自身の読み書きで失敗した
  呼び出しは数え、その前に断られたものは数えません（`readv` と `preadv` は不正な
  ディスクリプタも、`preadv` は負の位置も数えます。`pread64` はどちらも、位置のない
  ファイルも数えません。`EFAULT` は、`access_ok` と同じく
  ユーザーのメモリーの外のバッファーのときだけ前に断られ、ユーザーのメモリーのページで
  フォルトするコピーはファイルの読み書きの中で失敗します。inotify、fanotify、シグナルファイル、
  eventfd、timerfd の読み出しが読んだものを取ってからフォルトするコピーも同じです。
  `EINVAL` は、ファイル自身の読み書きが返したものなら数えます。eventfd が小さすぎる
  バッファーや大きすぎる値に、`clear_refs` が正しくない数に返すものがそうです。読み書きが
  そもそもないファイルの `EINVAL` は数えません。読み出しを持たないファイルからの `sendfile` は
  数えます。前に `sendfile` のところで述べたとおりです）。`copy_file_range` は、確かめることが済んで
  コピーするものがあれば、失敗しても数えます。`splice`、`tee`、`vmsplice`、
  `recv` と `send` の仲間、`io_uring` は、Linux と同じく何も数えません。ただし
  `IORING_OP_COPY_FILE_RANGE` は `copy_file_range` と同じように数え、投入したスレッドではなく
  プロセスの数に入ります（Linux では、それを動かすワーカーの数です）。exec が実行する
  ファイルを自分で読むことも、Linux の `kernel_read` と同じく 1 回ずつ、exec した
  スレッドに数えます。プログラムと途中の各スクリプトの先頭 256 バイト（`prepare_binprm`）、
  ELF プログラムのプログラムヘッダーとインタープリター名、インタープリターの ELF ヘッダーと
  プログラムヘッダーです。exec がそのあと失敗しても数え、最初のプログラムの分も数えます。
  exec の、位置が `i64::MAX` を超える読み出しはその前に断られるので数えません。`read_bytes`、
  `write_bytes`、`cancelled_write_bytes` は、ファイルがすべてメモリにある Linux と同じく
  0 です。ブロックデバイスがないからです。スレッドのファイルはそのスレッドの数を示し、
  プロセスのファイルは、Linux の `do_io_accounting` と `wait_task_zombie` と同じく、
  スレッド、終わったスレッド、`wait` で回収した子（とその子たちのもの）の数を足します。
  `fork` した子は 0 から始まり、ゾンビは数を残します。中身は、Linux の `seq_file` と
  同じく、読んだときと、`lseek` でほかの位置へ移ったときに作ります。そのとき Linux の
  `ptrace_may_access` が読み手のファイルシステムの ID で決めるとおり、そのプロセスの
  ものでない読み手が読めるかを確かめます（`EACCES`）。そのため、ダンプできる間に開いた
  ディスクリプタでも、ダンプできなくなった後は読めません。その後に回収された
  スレッドやプロセスは `ESRCH` です。こうして失敗した `lseek` は、Linux の
  `seq_lseek` と同じく、ファイルを先頭に戻します。

- `/proc` での `lseek` は、ファイルごとに Linux と同じく動きます。レコードごとに作るもの
  （`seq_lseek`。`status`、`maps`、`/proc/cpuinfo` など、ほとんどのファイル）は、先頭か
  今の位置からだけ動き、`SEEK_END`、`SEEK_DATA`、`SEEK_HOLE` は `EINVAL` です。`cmdline`、
  `environ`、`auxv`、`loginuid`、`sessionid`、`oom_adj`、`coredump_filter` とすべての
  ディレクトリ（`generic_file_llseek`）は、終わりがサイズと同じ 0 で、データも穴もありません
  （負の位置からでも `ENXIO`）。いちばん先の位置は、Linux の `/proc` の `s_maxbytes` である
  2³¹ − 1 です。`oom_score_adj` と `/proc/sys` のファイル（`default_llseek`）も同じですが、
  `i64::MAX` までのどの位置へも動きます。

- `/proc/self/stat` は、括弧に入った名前の後に Linux と同じ 52 の項目を持ちます。状態は
  `R`（読んでいるプロセスは動いているので。ほかのプロセスは上のとおり）、親、プロセスグループ、セッション、制御端末のデバイスとフォアグラウンドのグループ（なければ 0 と -1）、
  プロセスと wait した子の CPU 時間（`USER_HZ` の 100 分の 1 秒単位）、優先度（Linux の
  `task_prio`。nice 値に 20 を足したもの、`SCHED_FIFO` と `SCHED_RR` では -1 から
  リアルタイム優先度を引いたもの、`SCHED_DEADLINE` では -101）と nice 値、
  スレッドの数、マッピングの大きさ、`RLIMIT_RSS` の上限、プログラムのコードの始まりと終わり
  （Linux の `start_code` と `end_code`。`load_elf_binary` と同じく、実行できる `PT_LOAD`
  セグメントの最も低いアドレスと、ファイルにある部分の最も高い終わりです。ゾンビは 0）、
  スタックとヒープの始まり、
  10 進数のシグナルの集合、`wchan`（Linux が root に見せるのと同じく、待っているタスクは
  1。ただし複数のスレッドを持つプロセス全体のものは 0）、`exit_signal`、
  プログラムのデータの始まりと終わり（Linux の `start_data` と `end_data`。
  `load_elf_binary` と同じく、すべての `PT_LOAD` セグメントの最も高いアドレスと、
  ファイルにある部分の最も高い終わりです）、引数と環境変数の文字列の位置、
  マイナーフォールト、常駐ページ、開始時刻、タスクが最後のシステムコールのときにいた CPU
  （Linux の `task_cpu` が最後に動いた CPU であるのと同じです。`getcpu` はすぐにマスクを
  見直すので、`sched_setaffinity` の後の `stat` はタスクの次のシステムコールから
  それに従います）、リアルタイム優先度とポリシーです。`task` の下のパスはそのスレッド自身のもの
  （CPU 時間とフォールトも）で、プロセスの CPU 時間とフォールトはすべてのスレッドの
  もの、ほかはリーダーのものです。`utime` と `stime` は、`getrusage` と同じく CPU 時間を
  分けたものです。Linux の `ptrace_may_access` がファイルシステムの ID で決めるとおり、
  タスクのメモリを見てはいけない読み手には、Linux の `do_task_stat` と同じく、
  `start_code` と `end_code` を 1、スタックの始まり、`wchan`、`start_data` から後の
  項目をすべて 0 として隠します。その最後の `exit_code` は、終わったプロセスでは wait の
  ステータス（終了コードの 256 倍か、シグナル。コアダンプしたものは 0x80 を足します）で、
  止まったプロセスでは、wait がその停止を報告するまで、プロセス自身の `stat` に止めた
  シグナルが出ます（Linux の `group_exit_code`）。`task` の下のスレッドの `stat` には
  停止のものは出ません。ptrace で止まっているタスクは、Linux の `ptrace_stop` と同じく、
  トレーサーの wait が報告するまで（`WNOWAIT` の wait は報告しません）その停止の
  `exit_code`（シグナル。`PTRACE_O_TRACESYSGOOD` のシステムコールの停止では
  `SIGTRAP | 0x80`）を示し、リーダーならプロセスの `stat` にも示します。リーダーがほかのスレッドより先に `exit` で
  終わったプロセスは、それらが動いている間、Linux のリーダーの `exit_code` と同じく
  リーダー自身の終了コードを `stat` に示し、それらが終わると、Linux の
  `synchronize_group_exit` と同じく
  最後のスレッドの `exit` のステータス（`exit_group` や致命的なシグナルではグループの
  もの）になり、`stat` も wait もそれを示します。`stat` は Linux と同じく先頭から読むたびに作るので、
  同じディスクリプターでもそのときのタスクと読み手で決まります。権限を手放した読み手には
  アドレスが隠れ、回収されたタスクは `ESRCH` です。`status`、`statm`、`limits`、
  `cmdline`、`comm` も、Linux の `proc_single_show`・`proc_pid_cmdline_read`・`comm_show` と
  同じく読むたびに作ります。`cmdline`、`coredump_filter`、`loginuid`、`oom_adj`、`oom_score_adj`、
  `sessionid` は、続きを読むときにも作り直します。`status` の ID は開いたプロセスのユーザー名前空間から見たものです。
  `environ` は、Linux の `environ_read` が開いたときの `mm` を読むのと同じく、開いたときの
  アドレス空間を読むので、そのプロセスが `execve` するか終わったあとは何も読めません。
  `auxv` は、そのアドレス空間の `execve` が残したものを読みます（`auxv_read`）。
  このプロセス自身のものも、ほかのプロセスのものと同じく、スレッドが最後のシステムコールで
  公開したものから読むたびに作ります。`cmdline` と `environ` のほかへの
  `pwrite` は、Linux が `seq_open` で作るファイルと同じく `ESPIPE` です。`cmdline` と `environ` は、今メモリにある引数と環境変数の文字列で、
  それぞれ NUL で終わります。`comm` は名前と改行です。

- `/proc/self/exe` と `/proc/self/cwd` はシンボリックリンク（0777、サイズ 0）で、それぞれ
  プロセスが動かしているプログラム（`execve` が読み込んだもので、シンボリックリンクは
  たどった後のパス。最初のプログラムは CLI が与えるパスで、`--mount` の中ならそのパス、ほかは
  `/<ファイル名>`）と、カレント
  ディレクトリを指します。`stat` と `open` はたどり、`O_NOFOLLOW` はたどらず `ELOOP` です。
  `exe` はプログラムのファイルそのものにつながります。その名前を消したあとも、ほかのファイルが
  その名前を取ったあとも、マウントで覆ったあとも、マウントを切り離したあとも同じです。
  `exe`（このプロセスのもの、または見てよいほかのプロセスのもの）への `execve` は、
  リンク先のプログラムを動かします。Linux のパスのたどり方と同じく、ファイルへ直接
  飛び、そのディレクトリは探しません。`AT_SYMLINK_NOFOLLOW` は拒み（`ELOOP`）、リンクで
  ない生成されるファイルは `EACCES` です。独自のルートの下でも、そこにある `/proc` の
  バインドマウントを通して同じく動かします。そのルートの中から `/proc` や `/dev` の
  バインドマウントを指すシンボリックリンク（絶対パスのものは新しいルートから）も、
  どの呼び出しでもそれ自身のパスと同じく生成されるファイルへ届きます。リンクでない
  生成されるファイル（`/proc` 自身も）の `readlink` は `EINVAL` です。

- `/proc/sys/fs/mqueue` には、Linux の `ipc/mq_sysctl.c` と同じく、読むプロセスの IPC
  名前空間の POSIX メッセージキューの上限があります。`queues_max`、`msg_max` と
  `msg_default`（1〜65536）、`msgsize_max` と `msgsize_default`（128〜16 MiB）です。
  モード 0644 の通常ファイルで、IPC 名前空間を持つユーザー名前空間の root のもので、
  書くために開けるのもその root だけです（`EACCES`）。開いたファイルは、IPC 名前空間も
  そのユーザー名前空間も残しません。IPC 名前空間がなくなると、読み書きは `ENOENT` です。
  `/proc/sys` のファイルは、Linux の
  `proc_sys_make_inode` と同じく、それぞれ自分の inode を持ち、サイズは 0 です。そのため、
  別の sysctl からの `copy_file_range` は何も写さず、ほかのファイルシステムからは `EXDEV`
  です。読むと、先頭から値と改行を返し、
  その先では何も返しません。先頭への書き込みは、Linux の `proc_dointvec_minmax` と同じく
  `int` を 1 つ読んで値にします。空白、あってもよい `-`、10 進の数字（`0x` の後は 16 進、
  `0` の後は 8 進）、その後に空白・タブ・改行か終わりです。読んだ分（値の後の空白も含みます）を
  返し、値がない、余計な文字がある、長すぎる、範囲外なら `EINVAL` です（`queues_max` は
  どの `int` も取り、符号なしで比べます）。先頭より後への書き込みは、`sysctl_writes_strict`
  と同じく受け取るだけで何も変えません。

- `/proc/sys/fs/aio-nr`（モード 0444）はマシンの aio コンテキストが用意したイベントの数で、
  `/proc/sys/fs/aio-max-nr`（0644、最初は 65536）はその上限です。書くために開けるのは
  root（どのユーザー名前空間の外でもユーザー ID 0）だけです。どちらも Linux の
  `proc_doulongvec_minmax` と同じく unsigned long として読み書きし、書き込みは `-` を取らず
  （`EINVAL`）、それ以外は `/proc/sys/fs/mqueue` のファイルと同じに読みます。
  `/proc/sys/fs` にあるのはこれらと `dir-notify-enable`、`fanotify`、`inotify`、
  `lease-break-time`、`leases-enable`、`mqueue`、`nr_open`、`pipe-max-size`、
  `pipe-user-pages-hard`、`pipe-user-pages-soft`、`protected_fifos`、
  `protected_hardlinks`、`protected_regular`、`protected_symlinks`、
  `suid_dumpable` だけです。

- `/proc/sys/fs/inotify` はマシンの inotify の上限で、root の持つモード 0644 の
  通常のファイルです。書くために開けるのは root（どのユーザー名前空間の外でも
  ユーザー ID 0）だけで、上のファイルと同じに読み書きします。`max_user_instances`
  （最初は 128）と `max_user_watches`（最初は 31956、下のインスタンスの説明のとおり）は
  0 から `INT_MAX` までの unsigned long で、それ以後に各ユーザーが持てる数です。
  `max_queued_events`（最初は 16384）は 0 以上の `int` で、それ以後に作るインスタンスが
  `IN_Q_OVERFLOW` までに溜めるイベントの数です。

- `/proc/sys/fs/fanotify` も同じく、マシンの fanotify の上限です。`max_user_groups`
  （最初は 128）と `max_user_marks`（最初は 33979。`sysinfo` が示すメモリーの 1% を inode
  2 つ分の大きさで割った数）は 0 から `INT_MAX` までの unsigned long、`max_queued_events`
  （最初は 16384）と `watchdog_timeout`（0）は 0 以上の `int` です。ここと inotify にある
  ユーザーごとの上限は、`/proc/sys/user` に見える、最初のユーザー名前空間の上限と同じものです。

- `/proc/sys/kernel` には、Linux の `ipc/ipc_sysctl.c` と同じく、開くプロセスの IPC
  名前空間の System V IPC の上限があります。新しい名前空間では Linux の既定値で、持ち主と
  書くために開ける者、名前空間がなくなったあとの答えは `/proc/sys/fs/mqueue` のファイルと
  同じです。`shmmax` と `shmall`
  は（`aio-max-nr` と同じ）unsigned long、`shmmni` と `msgmni` は 0 から 32768 までの
  `int`、`msgmax` と `msgmnb` は 0 以上の `int`、`sem` は `semmsl`、`semmns`、`semopm`、
  `semmni` の 4 つの `int` で、タブで区切って読めます。`sem` への書き込みは、Linux の
  `proc_dointvec` がベクトルを読むのと同じく、与えた数だけを設定します。不正な値は
  `EINVAL` で、master と同じくどの値も設定しません（7.0 では、その前の値は設定されたままです）。
  `semmni` が 0 から 32768 の間になければ、`semmni` は元に戻り、ほかの 3 つは設定します
  （`ERANGE`、`proc_ipc_sem_dointvec`）。ほかに、マシンの `max_lock_depth`、
  `perf_cpu_time_max_percent`、`perf_event_max_sample_rate`、`perf_event_mlock_kb`、
  `perf_event_paranoid`、`unprivileged_bpf_disabled` があります。
  エミュレートするマシン全体に 1 つずつで、最初は Linux の既定値（1024、25、100000、516、2、2）です。
  root の持つモード 0644 のファイルで、書くために開けるのは root（どのユーザー名前空間の
  外でもユーザー ID 0）だけです（`EACCES`）。`max_lock_depth`、`perf_event_mlock_kb`、
  `perf_event_paranoid` は任意の `int` を取ります（`proc_dointvec`）。
  `perf_cpu_time_max_percent` は 0 から 100 まで、`perf_event_max_sample_rate` は 1 以上を
  取ります（`EINVAL`）。後者は、Linux の `perf_event_max_sample_rate_handler` と同じく、
  前者が 0 か 100 のあいだは拒まれます（`EINVAL`）。`unprivileged_bpf_disabled` は、Linux の `bpf_unpriv_handler`
  と同じく、`CAP_SYS_ADMIN` のある書き手から（ほかの何よりも先に `EPERM` で、空の書き込みや
  先頭より後ろへの書き込みでも同じです）0 から 2 まで（`EINVAL`）を
  取り、いったん 1 になるとほかの値を取りません（`EPERM`）。`perf_event_open` と `bpf` は
  そのときの値を確かめます。同じく root のファイルの `sched_rt_period_us`（1 以上の `int`）と
  `sched_rt_runtime_us`（制限なしの -1 から period まで。最初は master と同じくどちらも 1000000）は、
  デッドラインのタスクが各 CPU で取れる割合です。書いた後の割合に、いまあるデッドラインのタスクと
  各 CPU の fair server（5%）が収まらない書き込みは `EBUSY` です。ここでは、制限なしは各 CPU の
  全部と数えます。拒まれた書き込みは、どちらのファイルも変えません。`shm_rmid_forced`（0 か 1。持ち主と書ける者は上限と同じ）を
  設定すると、Linux の `shm_close` と `exit_shm` と同じく、セグメントは最後に外れたときに
  消え、作ったスレッドが一度もつながなかったものは、そのスレッドが終わるか名前空間を
  離れたときに消えます。設定したときには、どのマッピングにもない孤児のセグメントを
  消します（`shm_destroy_orphaned`）。`auto_msgmni` は 0 を読め、0 か 1 を書いても何も
  起きません。`threads-max` は、最初に挙げたものと同じくマシンに 1 つで root のファイルです。
  すべての名前空間を合わせたタスク（スレッドと、回収されるまでのプロセス）の数の上限で、
  最初は 32768、つまり `sysinfo` が示す 4 GiB の 128 KiB ごとに 1 つです。1 から
  1073741823 までの `int` を取ります（`EINVAL`）。この数に達すると、`clone` と `fork` は
  root でも `EAGAIN` です。いまの数より小さい値を書いても、いるタスクは終わりません。
  ほかの上限は変わらず、埋め込む側がタスクに決めた上限（[`--max-tasks`](./cli)）のほうが
  小さければ、そちらが効きます。`shm_next_id`、`sem_next_id`、`msg_next_id`（モード 0444。名前空間の
  ユーザー名前空間で `CAP_CHECKPOINT_RESTORE` か `CAP_SYS_ADMIN` を持つ者は書けます）は、
  その種類の次のオブジェクトが一度だけ取る ID で、なければ -1 です。書けるのは 0 から
  `INT_MAX` までで、オブジェクトはそのシーケンス番号と、その添字から 32768 未満で最初の
  空いている添字を取ります。なければ `ENOSPC` で、Linux master の `idr_alloc` が
  `ipc_mni` で止まるのと同じです（7.0 はその先を探しました）。その場合も次の ID は
  使われてなくなります。これらの
  ファイルへの書き込みは、Linux の `proc_sys_call_handler` と同じく、書き込みのときに
  もう一度確かめます。開いたときには書けても、今は書けない書き手は `EPERM` で、
  `unprivileged_bpf_disabled` は開いた者ではなく書き手に `CAP_SYS_ADMIN` を求めます。
  孤児を消すのは `shm_rmid_forced` を設定する書き込みだけで、Linux master の
  ハンドラーと同じです（7.0 は設定したものを読んでも消しました）。
  `/proc/sys/kernel/yama` にあるのは、Linux の `security/yama/yama_lsm.c` と同じく、マシンの
  `ptrace_scope` だけです。最初は 1 で、root の持つモード 0644 のファイルで、書くために開けるのは
  root だけです（`EACCES`）。書き込みは、`yama_dointvec_minmax` と同じく、何よりも先に書き手に
  `CAP_SYS_PTRACE` を求めます（`EPERM`）。何も書かない書き込みや、先頭より後ろへの書き込みでも
  同じです。取るのは 0 から 3 まで（`EINVAL`）で、いったん 3 になるとほかの値を取りません
  （`EINVAL`）。この値はどのアタッチにも効きます（`ptrace`、`process_vm_readv`、`pidfd_getfd`、
  `/proc/<pid>/mem` など、アタッチするファイル）。`yama_ptrace_traceme` と同じく、2 では
  `PTRACE_TRACEME` に、呼び出し元のユーザー名前空間で `CAP_SYS_PTRACE` を持つトレーサーを求め、
  3 では断ります（`EPERM`）。
  `/proc/sys/kernel` には、マシンの定数もあります。root の持つモード 0444 のファイルで、
  書くために開ける者はいません（`EACCES`）。Linux の `kernel/sysctl.c` と同じ
  `cap_last_cap`（40。`prctl` が取る最大のケーパビリティ）と `ngroups_max`（65536。
  `setgroups` が取るグループの最大数）、そして `kernel/seccomp.c` と同じ
  `seccomp/actions_avail`（`SECCOMP_GET_ACTION_AVAIL` が取るアクションの名前）です。
  Linux でその隣にある `actions_logged` は、何もログに残さないので作りません。
  `/proc/sys/kernel/random` には Linux の `drivers/char/random.c` のファイルがあります。
  `poolsize`、`entropy_avail`、`write_wakeup_threshold` は、起動を終えたマシンと同じく
  準備のできたプールのビット数の 256 で、`urandom_min_reseed_secs` は 60 です。このうち
  最後の 2 つはモード 0644 で、root が書いたものを丸ごと受け取り、何も変えません
  （`proc_do_rointvec`）。`boot_id` はマシンが最初に読まれたときに引いて保つ、ランダムな
  バージョン 4 の UUID で、`uuid` は読むたびに新しいものです（`proc_do_uuid`）。これらのうち
  文字列のものは、`proc_dostring` と同じくファイルの今の位置から読め、`int` のものは先頭からしか
  読めません。
  `/proc/sys/kernel` にあるのはこれらと次の 6 つ、そしてディレクトリの `random`、`seccomp`、
  `yama` だけで、`/proc/sys` のどの
  ディレクトリも、Linux の木と同じく、ディレクトリもファイルと混ぜて名前の順に並べます。

- `/proc/sys/kernel` には、Linux の `kernel/utsname_sysctl.c` と同じく、UTS 名前空間の名前も
  あります。`arch`、`ostype`、`osrelease`、`version`（root のモード 0444）と、`hostname`、
  `domainname`（0644）で、それぞれ `uname` が答えるものと改行です。`uname` の答えを変える
  personality は、これらを変えません。名前空間は、ファイルを開いた者ではなく、読み書きする
  スレッドのもので、`--mount` が与える同じ名前のファイルは見えません。`hostname` と
  `domainname` を書くために開けるのは root（どのユーザー名前空間の外でもユーザー ID が 0）
  だけで（`EACCES`）、`CAP_SYS_ADMIN` の有無は問わず、書き込みのときにもう一度確かめます
  （`EPERM`）。ユーザー名前空間の root にできるのは `sethostname` だけです。これらは文字列です
  （`proc_dostring`）。読み込みはファイルの位置から続きます。書き込みは全体を受け取り、NUL か
  改行までのバイトをそのオフセットに、全部で 64 バイトまで置き、その後ろに NUL を置きます。
  その NUL より後ろには前の名前のバイトが残り、`uname` もそれを答えます。`sethostname` は
  それを消します。名前の終わりより後ろへの書き込みは何も変えません。`poll`、`select`、
  `epoll` は、`proc_sys_poll` と同じく `/proc/sys` のファイルを受け付け、いつも用意が
  できています。どの UTS 名前空間でも、`sethostname`、`setdomainname`、または拒まれない
  ファイルへの書き込みで `hostname` か `domainname` が変わると、開いたファイルごとに最初の
  ポーリングが、`POLLOUT` のない `POLLIN`、`POLLRDNORM`、`POLLERR`、`POLLPRI` を返します。
  見たかどうかは `dup` と子で共有します。それを見張る epoll のポーリングも、見たことになります。

- `/proc/sys/user` には、各ユーザーが持てる数の上限が、開いたプロセスのユーザー
  名前空間ごとにあります。名前空間の数（`max_cgroup_namespaces`、`max_ipc_namespaces`、
  `max_mnt_namespaces`、`max_net_namespaces`、`max_pid_namespaces`、
  `max_time_namespaces`、`max_user_namespaces`、`max_uts_namespaces`）と、inotify の
  インスタンスと監視、fanotify のグループとマークの数（`max_inotify_instances`、
  `max_inotify_watches`、`max_fanotify_groups`、`max_fanotify_marks`）で、0 から `INT_MAX`
  までです（それ以外は `EINVAL`）。最初のユーザー名前空間では、名前空間の上限は `sysinfo` が
  示す 4 GiB のマシンと同じく 16384 で始まり、ほかの 4 つは `/proc/sys/fs/inotify` と
  `/proc/sys/fs/fanotify` にあるものと同じです。新しい名前空間では、どれも `INT_MAX` で始まります。root のモード 0644 の
  ファイルに見えますが、書くために開けるのはその名前空間で `CAP_SYS_RESOURCE` を持つ者だけで、
  root でもなければ開けません（`EACCES`）。

  新しい名前空間は、それを持つユーザー名前空間で、作った者（実効ユーザー ID）の分として
  数えます。その上の各ユーザー名前空間では、1 つ下の名前空間を作ったユーザーの分として
  数えます。どれかがすでに上限なら、`unshare`、`clone`、`clone3` は `ENOSPC` で、どの数も
  元のままです。数から外れるのは、名前空間を保つ最後のものがなくなったときです。保つのは、
  タスク、`/proc/<pid>/ns` のファイルの記述子、そのファイルのマウント、その名前空間が持つか親である名前空間です。ネットワーク名前空間ではソケット、IPC 名前空間では共有メモリーの
  セグメントのマッピングと、`/proc/sysvipc` の開いたファイル、PID とユーザーの名前空間では、終わってまだ待たれていないタスクも
  保ちます。ほかの種類は、親がタスクの終わりを知る前に外れます。どこにも付いていないマウントの木
  （`fsmount` と、`OPEN_TREE_CLONE` を付けた `open_tree` が作るもの）も、付けるか最後の記述子を
  閉じるまで、マウント名前空間として数えます（上限では `ENOSPC`）。

  inotify のインスタンスと fanotify のグループも、作ったユーザーの分として、そのユーザーの
  ユーザー名前空間とその上のそれぞれで同じように数えます（上限では `EMFILE`）。どちらも、
  名前空間のファイルの記述子と同じく、そのユーザー名前空間を保ちます。監視とマークは、どの
  プロセスがどこから足しても、インスタンスやグループを作ったユーザーの分です（上限では
  `ENOSPC`）。ただし `FAN_UNLIMITED_MARKS` のグループのマークは数えません。

- `/proc/sys/vm` にあるのは `admin_reserve_kbytes`、`drop_caches`、`max_map_count`、`mmap_min_addr`、
  `overcommit_kbytes`、`overcommit_memory`、`overcommit_ratio`、`unprivileged_userfaultfd`、
  `user_reserve_kbytes` だけなので、ほかの `vm` の sysctl もある Linux とは一覧が
  違います。`mmap_min_addr` はマシン全体のもので、最初は 65536、root のモード 0644 の
  ファイルです。`unsigned long` を受け取り（`proc_doulongvec_minmax`、`-` は `EINVAL`）、
  `mmap_min_addr_handler` と同じく、`CAP_SYS_RAWIO` のない書き手は書けません（何より先に
  `EPERM`。空の書き込みも同じです）。マシンのアドレス空間はすべて、すぐにこれに従います。
  ヒント、配置、`mremap`、スタックの伸び、`userfaultfd` の範囲、`MMAP_PAGE_ZERO` で、`execve` も
  従います。プログラムかインタープリターのセグメントの最初のページがこれより下にあると、
  新しい資格情報に `CAP_SYS_RAWIO` がなければマップせず、exec の引き返せない点の後なので、
  Linux の `elf_map` が `EPERM` を受けるのと同じく、プロセスは `SIGSEGV` で終わります。`max_map_count` は
  マシンのもので、初めは 65530（`DEFAULT_MAX_MAP_COUNT`）、root のモード 0644 のファイルです。
  0 以上の `int` を受け付け（`proc_dointvec_minmax`、ほかは `EINVAL`）、マシンのどのアドレス空間も
  持てる VMA（`/proc/<pid>/maps` に並ぶもの）の数です。これより多いと、新しいマッピング
  （`mmap`、`shmat`）は `ENOMEM` になり、ブレークも伸びません（`brk` は元のブレークを返します）。
  `do_mmap` と `do_brk_flags` が断るのと同じです。これと同じ数なら、VMA を丸ごと変えも隣と
  併合もせずに分ける変更（`mprotect`、`madvise`、`mlock`、`mlock2`、`munlock`、`mseal`、
  `prctl(PR_SET_VMA)`、`userfaultfd` の登録とその解除）と、1 つの VMA に穴を開ける `munmap` や
  固定の `mmap` が `ENOMEM` になります（`madvise` と `prctl(PR_SET_VMA)` は、
  `madvise_vma_behavior` と同じく `EAGAIN`）。`split_vma` と `vms_gather_munmap_vmas` が断るのと
  同じです。`mremap` は、何も動かさないものも含めて、VMA をあと 4 つ（`MREMAP_DONTUNMAP`
  では 5 つ）作る余地がなければ、VMA を探す前に `ENOMEM` にします。Linux master の
  `check_map_count_against_split_early` と同じです。
  1 つの VMA を 2 回分ける変更が 2 回目の分割だけを断られたときは、Linux と同じく 1 回目の
  分割が残ります。同じ性質の 2 つの VMA が、のちの変更で併合されるまで `/proc/<pid>/maps` に
  分かれて並びます。新しい方の VMA はほかの分割と同じく開くので、System V の
  セグメントでは `shm_nattch` に数えられます。
  変更が最後に届く VMA の分割を断られたときは、Linux と同じく、それより前の VMA は変わった
  ままです。断られた `userfaultfd` の登録の解除は、`userfaultfd_unregister` と同じく、
  その VMA の部分の待ちと、ページの書き込み保護を先に終えています。
  分割できないメモリ（perf イベントのリングバッファーや vDSO）を分けるこれらの変更が
  `EINVAL` になるのは、その分割をする余地があるときだけです。`split_vma` が先に余地を
  確かめるのと同じです。
  `overcommit_memory` はマシンのもので、初めは 0、root のモード 0644 のファイルです。
  0 から 2 を受け付け（`proc_dointvec_minmax`、ほかは `EINVAL`）、書いた値を読み返します。
  2（`OVERCOMMIT_NEVER`）では、`do_mmap` と同じく `MAP_NORESERVE` がマッピングを
  勘定から外さなくなります（`VmFlags` は `nr` ではなく `ac`）。
  オーバーコミットに勘定するものは、Linux の `__vm_enough_memory` と同じく縛ります。
  1 では何でも通し、0 ではメモリー（4 GiB。スワップはありません）より多いページの要求を
  一つでも断り、2 では勘定したページ（`Committed_AS`）がコミットの上限から予約を引いた
  ものを下回るものだけを通します。予約は `CAP_SYS_ADMIN` がなければ `admin_reserve_kbytes` と、
  プロセスのページの 32 分の 1 と `user_reserve_kbytes` の小さいほうです。断った要求は `ENOMEM` で、
  何も変えません。
  書き込めるプライベートなメモリーは、`mmap` が作るとき（固定のマッピングは、置き換える
  勘定済みのページを引きます）、`mprotect` が書き込めるようにするとき（VMA ごとで、断った
  VMA より前のものは新しい保護のままです）、ブレークが伸びるとき（`brk` は元のまま）、
  `mremap` が伸ばすとき（伸びる分）と、元を残して動かすとき（`MREMAP_DONTUNMAP`。
  大きさの全部）に勘定します。`fork` は写す勘定済みの VMA を
  勘定し、`MADV_DONTFORK` のものは勘定しません。共有の無名メモリーと System V の
  セグメントは、作るときに全部を勘定し、そのファイルが生きている間、つまりメモリーの最後の
  マッピング（子のものも含みます）がなくなるか、セグメントを消してどこにもアタッチされなく
  なるまで勘定したままです（`Committed_AS` にも入ります）。`MAP_NORESERVE` と `SHM_NORESERVE` は、
  オーバーコミットが厳密でなければ勘定せず、捨てられるメモリーは勘定しません。tmpfs マウント、
  `/dev/shm`、memfd（`MFD_HUGETLB` のものは除きます）のファイルは、書き込み、`fallocate`、
  フォールト、長いシンボリックリンクがページを持ち込むたびにそのページを勘定し、切り詰め、
  穴あけ、ファイルの終わりがページを手放すときに戻します（`shmem_acct_blocks`）。なので
  `Committed_AS` も厳密なオーバーコミットもこれらを数えます（[制限](./limitations) を参照）。
  下へ伸びるマッピングは、勘定するものなら、master と同じく新しいページを最後に量ります
  （`acct_stack_growth`、[制限](./limitations) を参照）。断った伸長のフォールトは `SIGSEGV` です。`execve` は、引き返せない点
  までは古いイメージを勘定したまま、新しいイメージを勘定します。引数を読む前に
  スタックの最初のページ（`ENOMEM`）、次に文字列がさらに使うページを一つずつ（`E2BIG`）です。
  その点より後は、
  ほかのプロセス（`vfork` の親）が使っていなければ古いイメージを戻し、スタックの 128 KiB、
  セグメント、ヒープを断ると、プロセスは `SIGSEGV` で終わります。
  `overcommit_ratio`（初めは 50）と `overcommit_kbytes`（初めは 0）もマシンのもので、
  Linux の `mm/util.c` と同じく root のモード 0644 のファイルです。ratio は `int` なら何でも
  受け付け（`proc_dointvec`）、kbytes は `unsigned long` なら何でも受け付けます
  （`proc_doulongvec_minmax`、`-` は `EINVAL`）。どちらかへの書き込みが通ると、空の書き込みや
  先頭より後ろへの書き込みでも、もう一方は 0 になります。この 2 つがコミットの上限を決め、
  `/proc/meminfo` は `CommitLimit` として示します。`overcommit_kbytes` が 0 でなければそれを
  ページに切り捨てたもの、0 ならメモリーのページ数の `overcommit_ratio` / 100 です（負の
  ratio は Linux の `unsigned long` と同じく折り返します）。足すスワップはありません。
  `user_reserve_kbytes`（初めは 131072）と `admin_reserve_kbytes`（初めは 8192）もマシンのもので、
  root のモード 0644 のファイルです。`unsigned long` なら何でも受け付けます
  （`proc_doulongvec_minmax`、`-` は `EINVAL`）。初めの値は、Linux の `init_user_reserve` と
  `init_admin_reserve` がすべて空いた 4 GiB に決めるもの、その 32 分の 1 で、上限は 128 MiB と
  8 MiB です。厳密なオーバーコミットは、これをページに切り捨てて使います。
  `unprivileged_userfaultfd` は
  マシンのもので、初めは 0、root のモード 0644 のファイルで、書くために開けるのは root
  だけです。0 か 1 を受け付けます（`proc_dointvec_minmax`、ほかは `EINVAL`）。Linux の `fs/drop_caches.c` と同じく、このファイルは root の
  もので、モードは 0200 です。読むためには root でも開けず（`EACCES`。`test_perm` は root
  に持ち主のビットを与えます）、書くために開けるのは root だけです。書き込みは 1 から 4 の
  `int` を 1 つ受け取ります（`proc_dointvec_minmax`。ほかは `EINVAL`）。通った書き込みは、
  先頭より後ろへの書き込みでも（最後に書かれた値で）、`drop_caches_sysctl_handler` と
  同じく捨てます。2（`drop_slab`）は何にも使われていない inode を追い出し、その
  追い出せる fanotify のマークもなくなります（後述）。1 はページキャッシュを捨てますが、
  ここではそれが見えるものはありません。4 はカーネルログの行を止めるだけで、ここには
  その行がありません。

- `/proc/sys/net` には、Linux の `net/ipv4/devinet.c` と `net/ipv6/addrconf.c` が `all`、
  `default`、デバイスごと（`lo` と veth の端）に持つのと同じく、開いたプロセスのネットワーク名前空間の
  設定があります。`ipv4/ip_forward`、`ipv4/conf/<デバイス>/forwarding` と `rp_filter`、
  `ipv6/conf/<デバイス>/accept_dad`、`disable_ipv6`、`forwarding`、`hop_limit`、
  `ipv4/fib_multipath_hash_seed`、`ipv4/fib_multipath_use_neigh`、`ipv4` と `ipv6` それぞれの
  `fib_multipath_hash_policy` と `fib_multipath_hash_fields`、`ipv4/ip_default_ttl`、
  `ipv4` と `ipv6` それぞれの `ip_nonlocal_bind`、
  `ipv4/tcp_shrink_window`、`ipv4/tcp_notsent_lowat`、`ipv6/auto_flowlabels`、
  `ipv4/neigh/<デバイス>` と `ipv6/neigh/<デバイス>` の近隣の表のパラメーター、ICMP の制限の
  `ipv4/icmp_msgs_burst`、`icmp_msgs_per_sec`、
  `icmp_ratelimit`、`icmp_ratemask` と `ipv6/icmp/ratelimit`、`ratemask`、`core` にある
  マシンのソケットのバッファーの上限と既定です。
  ファイルとディレクトリは（`/proc/sys/net` 自体を除いて）、ネットワーク名前空間を持つ
  ユーザー名前空間の root のものです。開いたファイルはその名前空間を残しません。名前空間か装置が
  なくなると、読み書きは `ENOENT` です。ファイルは 0644 です（`core` のものは、最初の名前空間でだけ）。
  書き込みで開けるのは、root と、その名前空間への `CAP_NET_ADMIN` を持つものです
  （`net_ctl_permissions`。開けなければ `EACCES`、書き込みのときに書けなければ
  `EPERM`）。どれも `proc_dointvec` と同じく `int` を 1 つ取ります。最初の名前空間は、
  Linux の組み込みの値と同じく、どれも 0 で始まります。新しい名前空間は、最初の名前空間の
  IPv4 の `all` と `default` を写し、IPv6 のものは組み込みの値で始めます
  （`devconf_inherit_init_net` が 0 のとき）。その `lo` は `default` を写します。
  ハンドラーと同じく:
  - `core/rmem_default`、`rmem_max`、`wmem_default`、`wmem_max` はマシンのもので、
    どのネットワーク名前空間でも同じ値です。新しい名前空間では 0444 で見え、
    誰も書き込みでは開けません（`EACCES`）。`AF_UNIX` のリスナーが `accept` で返すソケットは、
    その `connect`（または `IORING_OP_CONNECT`）が始まったときの既定で始まります。最大は Linux master の 4194304、既定は 212992 で
    始まります。どれもバッファーの最小（受信は 2304、送信は 4608）以上の `int` を取ります
    （`EINVAL`）。TCP のほかのソケットは既定の大きさで始まり、最大を超える既定でも
    そのままです。最大が抑えるのは `SO_SNDBUF` と `SO_RCVBUF` だけで、`SO_SNDBUFFORCE` と
    `SO_RCVBUFFORCE` は抑えません。
  - IPv4 の `forwarding`（`ip_forward` は `all` のもの）には、書き手の `CAP_NET_ADMIN` が
    要ります（`EPERM`、`devinet_sysctl_forward`）。`all` のものが変わると、`default` と
    すべてのデバイスのものも変わります。`default` のものはどのデバイスにも及びません。
    変えた書き込みは、`RTNLGRP_IPV4_NETCONF` のメンバーにその転送の `RTM_NEWNETCONF` で
    伝えます。`all` のものなら `all`、`default`、すべてのデバイスの順に、`default` か
    デバイスのものならそれだけです。
  - デバイスに設定した `rp_filter` はそのデバイスのものになります。`default` に設定すると、
    まだ設定していないすべてのデバイスに及びます。失敗した書き込みでも、設定したことに
    なります（`devinet_conf_proc`）。値を変えた書き込みは、書いた先のものだけを伝え、
    `default` のものを取ったデバイスのものは伝えません。
  - IPv6 の 2 つは、Linux master の `addrconf_sysctl_forward` と `addrconf_sysctl_disable`、
    そして CI のカーネルと同じく、正しくない値を `EINVAL` で知らせます（7.0 は知らせず、
    `all` かデバイスの `forwarding` は 1 を返しました）。`all` のものは `default` とすべてのデバイスのものを変えます。
    `forwarding` は、`addrconf_fixup_forwarding` と同じく、入るか切れるときだけ
    `RTNLGRP_IPV6_NETCONF` のメンバーに伝えます（1 から 2 では伝えません）。`all` の
    ものでは、`default`、切り替わったデバイスのもの（デバイスが登録された順）、`all` 自身の順です。
    `disable_ipv6` はこうして伝えることはありません。
    デバイスの `disable_ipv6` を入れると、そのデバイスは IPv6 のアドレスと経路を失い、
    落ちたときと同じく知らせます（`addrconf_ifdown`）。上がっている間に切ると、
    `NETDEV_UP` と同じく `::1` が戻り、IPv6 自身の `RTM_NEWLINK`（`RTNLGRP_IPV6_IFINFO`）を
    知らせます。入っている間は、`lo` が上がっても IPv6 は何もせず、新しい IPv6 の
    アドレスは `EACCES` です（`addrconf_add_dev`）。
  - `fib_multipath_hash_seed` は、master の `proc_douintvec_minmax` と同じく符号なしの `int` を取り
    （書き込みは読んだバイト数を返してファイルの位置をその後ろへ進めるので、続けて書いても設定しません）、0 はマシンの乱数の種です。新しい名前空間では 0 です。
    `fib_multipath_hash_policy` は 0 から 3（`proc_dou8vec_minmax`）、
    `fib_multipath_hash_fields` は 1 から 0xfff（`proc_douintvec_minmax`）を同じように取り、
    その外は `EINVAL` です。新しい名前空間では、ファミリーごとにポリシー 0、フィールド 7
    （送り元、宛先、プロトコル）です。`fib_multipath_use_neigh` は同じように 0 か 1 を取り
    （`proc_dou8vec_minmax`）、新しい名前空間では 0 です。`auto_flowlabels` は 0 から 3 を取り、
    新しい名前空間では 1 です（`IP6_DEFAULT_AUTO_FLOW_LABELS`）。フィルターが見る
    IPv6 の UDP のデータグラムと TCP のセグメントは、送ったソケットの `IPV6_AUTOFLOWLABEL` が
    オンのとき、また 3 ではそれによらず、ハッシュから作る自動のフローラベルを持ち、0 では持ちません
    （`ip6_make_flowlabel`）。このオプションは IPv6 のソケットだけのもので、設定するまでは名前空間の
    `auto_flowlabels` のとおり 1 と 3 でオンと読めます（`ip6_default_np_autolabel`）。`int` より
    少ないバイトか、値なしで設定するとオフになり、accept したソケットは待ち受けのものを持ちます。
    connect したソケットのフィルターが見る相手のセグメントは、それぞれを送るときの相手のオプションと
    その名前空間の `auto_flowlabels` のとおりにラベルを持ちます（`ip6_xmit`）。
  - `ip_nonlocal_bind` は 0 から 255 を取り（`proc_dou8vec_minmax`）、どの新しい名前空間でも 0 です。
    ほかの値なら、その名前空間のソケットは `IP_FREEBIND` と同じく、名前空間にないアドレスにも
    bind できます。IPv6 のものは、IPv4 射影でない IPv6 のアドレスに効きます。
  - `ip_default_ttl` は 1 から 255 を取り（`proc_dou8vec_minmax`）、どの新しい名前空間でも 64
    （`IPDEFTTL`）です。`IP_TTL` のないソケットが、`hoplimit` のメトリックのない経路で送る IPv4 の
    パケットの TTL で（`ip4_dst_hoplimit`）、そのソケットの `IP_TTL` が経路によらず読む値です。
    `hop_limit` は 1 から 255 を取り（`proc_dointvec_minmax`）、組み込みの値は 64 です。デバイスの
    ものは、`IPV6_UNICAST_HOPS` のないソケットが `hoplimit` のメトリックのない経路でそのデバイスから
    出す IPv6 のパケットのホップ限度で（`ip6_dst_hoplimit`）、
    新しいデバイスは `default` のものを取ります。`all` のものはどのデバイスのものも変えず、
    接続していないソケットの `IPV6_UNICAST_HOPS` が読む値です。
  - ICMP の制限は、名前空間が veth の端から送るエラーのうち、マスクが示す種類のものを抑えます
    （`icmp_send`、`icmp6_send`）。閉じたポートへのデータグラムへの port unreachable と、近隣が
    あきらめたデータグラムへの host unreachable（ICMPv6 では address unreachable）です。後者を
    IPv6 はまだ待っている断片ごとに、IPv4 は最初の断片にだけ、近隣があきらめた時点で送ります。
    その間にソケットが閉じられていても同じです。名前空間のクレジットが
    尽きると、50 分の 1 秒たってから、たった時間（1 秒まで）の分だけ毎秒 `icmp_msgs_per_sec`
    （10000）の割合で `icmp_msgs_burst`（10000）まで足し、送るエラーはそれぞれ乱数で 0、1、2 を
    使います（`icmp_global_allow`、`icmp_global_consume`）。名前空間自身のものでないアドレスへの
    エラーは、そのアドレスのファミリーごとのバケツからも取ります。バケツは一度に 6 つ、その後は
    `icmp_ratelimit`（1000 ミリ秒）、IPv6 では `icmp/ratelimit`（100 ミリ秒）ごとに 1 つを
    通し、0 ならこの制限はありません（`inet_peer_xrlim_allow`）。ループバックから入ったパケットについての
    エラーは常に送ります。`icmp_ratemask` は制限する IPv4 の種類をビットで示し、新しい名前空間
    では 0x1818 です（destination unreachable、source quench、time exceeded、parameter
    problem。fragmentation needed は制限しません）。IPv6 の `icmp/ratemask` は ICMPv6 の種類で
    `0-1,3-127`（packet too big 以外のすべてのエラー）です。ビットの並びとして読み書きします
    （`proc_do_large_bitmap`。先頭より後への書き込みは加えます）。二つの時間は 1 秒 1000 回の
    ティックのカーネルとして持ちます（`proc_dointvec_ms_jiffies`）。master と同じく
    どの `int` も取り、書いたとおりに読み返します。`icmp_msgs_per_sec` と `icmp_msgs_burst` は 0 以上を取ります
    （`proc_dointvec_minmax`）。これらは Linux master の既定値です（7.0 では
    名前空間の二つは 1000 と 50 でした）。
  - `ipv4/neigh` と `ipv6/neigh` には、`neigh_sysctl_register` と同じく、`default` と
    そのファミリーのデバイス（`lo` と veth の端。IPv6 では IPv6 を持つもの）ごとの
    ディレクトリがあります。どれにも `neigh_sysctl_template` の 17 のパラメーター
    （`mcast_solicit` から `base_reachable_time_ms` まで）があり、`default` には表の
    `gc_interval` と `gc_thresh1` から `gc_thresh3` もあります。最初の名前空間では Linux の
    組み込みの値（`arp_tbl`、`nd_tbl`）で、新しい名前空間はそのときの最初の名前空間の表を
    写します（`neigh_table_inherit`。`net.core.neigh_inherit_init_net` は組み込みの 1 で、
    ここにはファイルがありません）。来たデバイスはそのときの `default` の値を受け取ります
    （`neigh_parms_alloc`）。時間は 1 秒に 1000 回刻むカーネル（x86-64 の
    Ubuntu のもの）の刻みで持ち、ファイルごとの単位で読み書きします。秒
    （`base_reachable_time`、`delay_first_probe_time`、`gc_stale_time`、`gc_interval`。
    どの `int` でも受け取ります）、100 分の 1 秒（`retrans_time`、`anycast_delay`、
    `proxy_delay`、`locktime`）、ミリ秒（`retrans_time_ms`、`base_reachable_time_ms`、
    1 秒から 1 日までの `interval_probe_time_ms`）です。IPv6 の `retrans_time` は、
    `ndisc_ifinfo_sysctl_change` と同じく刻みそのものを読み書きします。数は 0 から
    `INT_MAX` までで、`unres_qlen` は `unres_qlen_bytes` を 2090 バイトのパケットの数で
    設定します。範囲の外の値と、カーネルの `int` に入らない値は `EINVAL` です。書き込みで
    設定していないデバイスの値は `default` の値の変化に従います。一度書いた値は、失敗した
    書き込みや先頭より後ろへの書き込みでも、そのデバイスのものになります
    （`neigh_proc_update`）。受け取った基準の到達可能時間は到達可能時間も設定し直します。
    IPv6 の `default` だけはしません（`neigh_proc_base_reachable_time`、
    `ndisc_ifinfo_sysctl_change`）。近隣の表のダンプはこれらをすべて返し、`lo` の
    `IFLA_INET6_CACHEINFO` は IPv6 の到達可能時間と再送の時間を返します。`lo` の IPv6 の
    `retrans_time`、`base_reachable_time`、それらの `_ms` を書くと、
    `RTNLGRP_IPV6_IFINFO` に `lo` を伝えます（`inet6_ifinfo_notify`）。
  - リンクの `IFLA_AF_SPEC` の IPv4 と IPv6 の設定にこれらが出ます。IPv6 は
    `disable_ipv6` が切れているときだけ準備ができています。

- `/proc/self/fdinfo`（0555）は、開いているディスクリプタごとに、Linux の `seq_show`
  と同じ内容のファイル（0444、大きさ 0）を持ちます。開いたままのファイルは、先頭から読むたびに、
  そのときその番号が指すファイルの内容を作り直します（番号が閉じられたあとやプロセスが
  終わったあとは `ENOENT`）。`pos` はファイル記述の位置
  （パイプやソケットでは 0）、`flags` は 8 進のフラグ（`F_GETFL` のものに、
  ディスクリプタの `O_CLOEXEC` を加えたもの）、`mnt_id` は `statx` が返す ID、
  `ino` は `fstat` が返す inode です。inotify のインスタンスでは、`inotify_fdinfo` と
  同じく、新しいウォッチから順に 1 行ずつ加わります。`inotify wd:` にウォッチの
  ディスクリプタ、`ino:` と `sdev:` にファイルの inode とカーネルの番号の付け方
  （`MKDEV`）でのファイルシステムのデバイス、`mask:` に与えたマスクを 16 進で書き、
  `ignored_mask:0` と、`show_mark_fhandle` と同じファイルのハンドルが続きます。
  `fhandle-bytes:` と `fhandle-type:` は 16 進で、`f_handle:` はそのバイトで、
  `AT_HANDLE_FID` の `name_to_handle_at` が返す識別子です。pidfd では、`pidfd_show_fdinfo` と
  同じく `Pid:` と `NSpid:` が加わります。そのプロセス（またはスレッド）の、読んだ proc
  ファイルシステムの PID 名前空間での番号（ゾンビでも同じで、その外のプロセスは 0、回収されると
  -1）と、その下の名前空間それぞれでの自分の名前空間までの番号です。perf のイベントでは、`perf_show_fdinfo` と
  同じく、開いたときの種類、その PMU の種類、設定の値が加わります。ほかの種類のファイルも Linux と同じ行を加えます。
  最初の 4 行の後には `lock:` の行が続きます（`show_fd_locks`）。まずファイル記述の
  `flock` のロック、次にそのファイル記述を通して掛けたレコードロックのうちプロセスの表か
  ファイル記述が持つものがファイルでの順（同じ持ち主のものはまとめて始まりの順、持ち主は
  そのファイルに初めてロックを掛けた順）に、最後にそのリースが並び、全体を通して 1 から番号が付きます。
  各行には `FLOCK`、`POSIX`、`OFDLCK` か `LEASE`、`READ` か `WRITE`（破られている
  リースでは `BREAKING` と、破られた後の種類で、`UNLCK` のこともある）、掛けたプロセスの ID（ファイル記述の
  レコードロックでは -1）、デバイスと inode、範囲（`flock` のロックとリースでは `0 EOF`）が並びます。ファイル記述が持つのと同じ種類の `flock` を頼み直しても
  ロックはそのままです。種類を変えると、`flock_lock_inode` と同じく、新しいロックがぶつかる
  ときでも古いロックを先に外します。ほかのロックにまとめたロックは、
  `posix_lock_inode` と同じく、広げた側のロックのファイル記述に残ります。続いて eventfd では
  `eventfd-count`（16 進）、`eventfd-id`（`ida_alloc` と同じく、ほかの eventfd が持たない
  いちばん小さい番号）、`eventfd-semaphore`、signalfd では `sigmask`、timerfd では
  `clockid`、`ticks`、`settime flags`、`it_value`、`it_interval` です（満了したタイマーは、
  読み込みか `timerfd_gettime` が先へ進めるまで満了した時点にとどまり、`it_value` は 0、
  `ticks` は最初の満了のものです）。epoll では見張るファイルごとに `tfd:` の行が加わります。
  追加したときのディスクリプタ、イベント（`epoll_ctl` が加える `EPOLLERR` と `EPOLLHUP` を
  含み、発火した one-shot ではフラグだけ）、データ、ファイルの位置、inode、デバイス
  （プロセスが持つそのファイルのディスクリプタのもの。なければ 0）です。

- `/proc/loadavg`、`/proc/meminfo`、`/proc/uptime` は、Linux と同じ形式で `sysinfo` と
  合った値を返します。ロードアベレージは 0 で、動いているタスク（`/proc/stat` の
  `procs_running` が数えるスレッド）と生きているタスクの数、読み手の PID 名前空間が最後に順に配った番号が続きます。メモリは合計、空き、使えるものがどれも 4 GiB で、使って
  いる量として、アドレス空間がマップした無名、ファイル、shmem のページ（共有したものは
  一度だけ）、ロックしたページ、タスクのカーネルスタック、オーバーコミットに数える
  メモリーを数えます（制限を参照）。スワップも huge page もありません。行は、zswap、メモリー障害、transparent huge
  page、CMA、unaccepted memory を組み込んだ x86-64 の Linux 7.0 のものに、その後のカーネルが加えた GPU の行を足したもので（どれも 0）、コミットの
  上限は `vm.overcommit_ratio` と `vm.overcommit_kbytes` が決めるもの（初めはメモリーの半分）、vmalloc の領域は 4 段のページングの
  もの、ダイレクトマップは最初の 2 MiB のほかを 2 MiB のページで覆い、CPU に `pdpe1gb` が
  ないので `DirectMap1G` はありません。起動からの時間は単調時計の値で、アイドルの
  時間は数えません。

- ほかのシステムのファイルは、エミュレーターが持つものだけで起動したマシンのもので、
  Linux と同じ形式です。
  - `/proc/version` は、`uname` のシステム名、リリース、バージョンを入れた Linux の
    バナーで、`paludarium@paludarium` が `rustc` でビルドしたとしています。
  - `/proc/cmdline` は決まったコマンドライン `ro` で、Linux が設定するとおり、
    サイズはその行の長さです。
  - `/proc/filesystems` は `sysfs` が番号を付ける種類をその順に並べ、ext4 以外に `nodev` を付けます。
  - `/proc/devices` は、メモリーデバイス、`/dev/tty` と `/dev/ptmx`、misc デバイス、
    疑似端末のマスター（`ptm`）とスレーブ（`pts`）のキャラクターデバイスのメジャー番号に続けて、
    ブロックデバイスのメジャー番号 `blkext` だけを並べます。
  - `/proc/misc` は `/dev/userfaultfd` のマイナー番号を並べます。
  - `/proc/swaps` と `/proc/cgroups` は見出しの行だけです。スワップはなく、エミュレーターには
    コントローラーをひとつも組み込まずにビルドしたカーネルと同じく、cgroup のコントローラーが
    まったくありません（cgroup はバージョン 2 のルートだけです）。
  - `/proc/partitions` と `/proc/diskstats` は空です。ディスクはなく、Linux は
    `/proc/partitions` の見出しの行も最初のディスクの前にしか出力しません。
  - `/proc/execdomains` は、Linux が唯一持つ自分の実行ドメインを示す固定の 1 行
    （`0-0`、`Linux`、`[kernel]`）です。
  - `/proc/consoles` は空です。コンソールを登録するドライバーはなく（`/dev/console` も
    ありません）、Linux は登録されたコンソールごとにしか行を出力しません。

- `/proc/stat` は Linux の `show_stat` と同じ形式です。
  - `cpu` の行と、`sched_getaffinity` が返す CPU ごとの行は、すべてのスレッドが使った CPU 時間を
    クロックティックで示します。回収したプロセスの分も含むので、数は増えるだけです。
    スレッドの時間は、最後のシステムコールのときにいた CPU の分、そのあとほかのスレッドの
    `sched_setaffinity` が移したなら、その CPU の分になります。
    `getrusage` や `times` と同じくユーザー時間とシステム時間で、ほかの時間は 0 です。`/proc/uptime` が
    アイドルの時間を数えないのと同じく、アイドルも 0 です。
  - 続いて `intr 0`、`ctxt`（スレッドが眠った回数）、`btime`（実時間の時計から単調時計を引いた
    秒数で、`ps` はこれで起動時刻を得ます）、`processes`（最初のプロセスとすべてのスレッドを含む、作ったタスクの数）、`procs_running`
    （`/proc/<pid>/stat` が `R` と示す実行中のスレッドの数で、読んでいるスレッドを含みます）、
    `procs_blocked 0`、0 が並ぶ `softirq` の行です。

- `/proc/cpuinfo` は Linux の `show_cpuinfo` と同じ形式で、`sched_getaffinity` が返す
  CPU ごとにレコードがあります。中身は、仮想 CPU の `CPUID` から、Linux がそのような CPU で
  起動したときと同じように作ります。ホストの CPU のものは使いません。
  - `vendor_id`、`cpu family`、`model`、`stepping`、`cpuid level` は `CPUID` の値です。
    `model name` は `Hammer` で、ブランド文字列のないファミリー 15 の AMD の CPU に Linux が
    付ける名前です。
  - `flags` は、Linux がコピーする `CPUID` のワードの機能と、そのような CPU で Linux 自身が
    立てるもの（`nopl`、`cpuid`、`3dnowprefetch`、`vmmcall`）を、Linux の名前と順序
    （`x86_cap_flags`）で並べます。`bugs` は、Linux の表がそのファミリーに付けるもの
    （`fxsave_leak`、`sysret_ss_attrs`、`null_seg`、`swapgs_fence`、`spectre_v1`、
    `spectre_v2`、`spectre_v2_user`）です。
  - `CPUID` はトポロジーを示さないので、CPU はそれぞれ、コアが 1 つの別のパッケージです。
    `physical id` と `apicid` はその番号、`siblings` と `cpu cores` は 1、`core id` は 0 です。
    `initial apicid` は `CPUID` のリーフ 1 が返す 0 です。
  - `clflush size` と `cache_alignment` は 64、アドレスの大きさは物理 36 ビット、仮想 48 ビット
    です。`CPUID` のリーフ 0x80000008 がないときの 64 ビットの Linux の既定値です。
  - `microcode`、`cpu MHz`（`CPUID` はタイムスタンプカウンタを示しません）、`cache size`、
    `TLB size` の行はありません。`power management` は空で、何も較正しないので
    `bogomips` は 0.00 です。

- `/proc/net` は `self/net` へのリンクです。`/proc/<pid>/net` とスレッドのものには、タスクの
  ネットワーク名前空間のファイルがあります。名前は、そのときタスクが持つ名前空間から引き
  （`get_proc_task_net`）、誰でも読めます。ゾンビのものは `ENOENT` で、そのディレクトリの一覧は
  `EINVAL` です。開いたファイルは、開いたときの名前空間のままです。どれも 0444 で、ネットワーク
  名前空間を持つユーザー名前空間のルート（ネットワーク名前空間を作ったときの対応によるもので、
  なければ最初の名前空間のルート。`proc_net_ns_init`）のもので、5 つ（上を参照）を除いて
  読むためだけに開け（`EACCES`、`seq_open_net`）、読むたびに作ります。
  - `dev`（`dev_seq_show`）はデバイスとそのカウンタです（下を参照）。`if_inet6`（`if6_seq_show`）は IPv6 の
    アドレス、`route`（`fib_route_seq_show`）は IPv4 の main の表で、表がなければ空です。
    IPv6 のゲートウェイ（`RTA_VIA`）は 00000000 で、その先頭 4 バイトが 0 でなければ `RTF_GATEWAY` です（`fib_flag_trans`）。
    `ipv6_route`（`ipv6_route_native_seq_show`）は IPv6 の表ごとの経路で、参照はどれも 1 です。
    `arp`（`arp_seq_show`）は、ARP の要る IPv4 の近隣です。
  - `dev` のカウンタは、リンクの `IFLA_STATS64` と `IFLA_STATS` のもの（`dev_get_stats`）と同じく、
    各デバイスが送ったものと受け取ったもののパケットとバイトの数です。ループバックは、各パケットを
    IP ヘッダから、送りと受けで 1 回ずつ数えます（`loopback_xmit`）。veth の端は、送るものを
    Ethernet ヘッダ込みで数え（`veth_xmit`）、ピアが送るものを、ピアがどの名前空間にあっても
    受け取ったものとして数えます（`veth_get_stats64`）。数えるのは、UDP のデータグラム
    （デバイスの MTU を超えるものは断片ごと。`__ip_append_data`、`__ip6_append_data`）が出ていく
    ところです。自身のアドレスへのものはループバックを通り、veth の端からのものはピアへ行きます。
    ブロードキャストやグループへのものは、受け取る者がいてもいなくても 1 回で、送り手自身の
    コピーは数えずに戻ります（`dev_loopback_xmit`）。それに答える ICMP の port unreachable
    も、それ自身の経路が通る端で数えます。元のパケットは 576 バイト（IPv6 は 1280）に
    収まる分だけ引用します（`icmp_send`、`icmp6_send`）。ARP の要求とその答え（`arp_send`）、
    要請ノードのグループへの近隣要請とそれに答える要請された近隣広告（どちらもリンク層のアドレス付き。
    `ndisc_send_ns`、`ndisc_send_na`）と、TCP の各セグメント（いくつかをまとめた GSO のバッファは 1 つ。
    `__tcp_transmit_skb`）も数えます。TCP ヘッダは、SYN と SYN-ACK がそのオプション込み、閉じたポートへの
    リセットがオプションなし（`tcp_v4_send_reset`）、ほかはタイムスタンプとその SACK ブロック込み
    （`tcp_options_write`）です。キャリアのない veth の端は、これらのどれも送りません。キューイング規律の
    `noop` が各パケットを捨て（`noop_enqueue`）、`tx_dropped` がそれを数えます。断片に分けたデータグラムは
    最初のものだけで、それが残りを止めるからです（`ip_do_fragment`）。データグラムのパケットがピアの
    MTU より 4 バイトを超えて長く、ピアが受け取らないとき（`is_skb_forwardable`）も、最初のものだけを
    捨て、ピアはそれを `rx_dropped` で数えます。セグメントに分けて送るもの（`UDP_SEGMENT`）は、
    1 つのパケットと数え、長さにかかわらず受け取ります。数えないものは
    [制限事項](./limitations) にあります。
  - `igmp`（`igmp_mc_seq_show`）は、デバイスごとの IPv4 のグループで、新しいものから順に、
    その利用者の数と並びます。その上には、デバイスの行があり、グループの数と問い合わせ元の
    `V3` を示します。IGMP のレポートは受け取らず、タイマーで送り直しもしないので、タイマーは
    動かず、レポートしたデバイスもありません。`igmp6`（`igmp6_mc_seq_show`）は、IPv6 を持つ
    デバイスごとの IPv6 のグループで、新しいものから順に、利用者の数とフラグと並びます。
    フラグは、ff02::1 とリンクより狭いスコープのグループが `MAF_NOREPORT`、ほかは入ったときか
    デバイスが上がったときから下がるまで `MAF_LOADED` です。MLDv1 のレポートを待たないので、
    タイマーはありません。
    `mcfilter` と `mcfilter6`（`igmp_mcf_seq_show`、`igmp6_mcf_seq_show`）は、
    各グループのメンバーシップが挙げる送信元で、それぞれを含めるものと除くものの数と並びます。
    Linux と同じく、最も新しいグループが送信元を挙げる最初のデバイスから始まります。
  - `dev_mcast`（`dev_mc_seq_show`）は、各デバイスがパケットを受け取るリンク層のマルチキャスト
    アドレスで、デバイスはインデックスの順、各デバイスのものは加わった順に、そこに対応づくグループの
    数と、グローバルかどうか（どれも違います）と並びます。veth の端は、フィルタにある IPv4 の
    グループを Ethernet のアドレスに（`ip_eth_mc_map`）、リンク以上のスコープの IPv6 のグループも
    （`ipv6_eth_mc_map`）、入ったときかデバイスが上がったときに対応づけます。上がるときは全ホストの
    グループが先で、残りは新しいものから順です（`ip_mc_up`、`ipv6_mc_up`）。下がるか IPv6 を
    止めると外れます（`ip_mc_down`、`ipv6_mc_down`）が、その間に入ったグループはそのまま加わります。
    ループバックは何も対応づけません。
  - `tcp`、`tcp6`、`udp`、`udp6` は、`sock_diag` が伝えるソケットで、バインドしただけの TCP の
    ものを除きます。形式は Linux 7.0 の `tcp4_seq_show` などと同じで、待ち受けるもの、続けて
    `TIME_WAIT` のものを含む接続の順です。`unix`（`unix_seq_show`）には、まだ受け付けていない
    接続もあり、`netlink`（`netlink_native_seq_show`）には、バインドしたソケットがあります。
    所有者は、開いたプロセスのユーザー名前空間での ID です。
  - `sockstat`（`sockstat_seq_show`）と `sockstat6`（`sockstat6_seq_show`）は、Linux master と同じ形で、
    名前空間のあらゆるファミリーのソケット（それぞれ作られた名前空間で数えます。`sock_inuse_get`。閉じた
    AF_UNIX のソケットも、ほかのソケットが相手として持つ間と、送ったものがまだ読まれていない間は数えます）、
    表にある TCP と UDP のソケット（`sock_prot_inuse_get`。TCP は listen か接続を始めてから、閉じるか
    `TIME_WAIT` で保たれるまで、UDP はポートがある間）、`TIME_WAIT` で保たれる接続（`tw`、両方の
    バージョンのもの）を示します。足りないものは [制限](./limitations) にあります。
  - `protocols`（`proto_seq_show`）は、Linux と同じ形で、ここで作るソケットのプロトコル（TCP、UDP、
    TCPv6、UDPv6、UNIX、UNIX-STREAM、NETLINK、MCTP）を、メソッドと、それぞれの名前空間のソケットのうち
    使われているものの数（`sock_prot_inuse_get`）とともに並べます。TCP と UDP は `sockstat` と同じく表にある
    もの、AF_UNIX はすべて（ストリームは UNIX-STREAM、ほかは UNIX）と、ほかのソケットが相手として持つ間の閉じたもの
    （もう一方の端が開いている接続やペアの端、接続されているデータグラムソケット）と、送ったものがまだ読まれていない
    閉じたもの（`sk_free` は `sk_wmem_alloc` を待ちます）、netlink は
    プロセスが作ったすべて、MCTP は Linux が数えないので 0 です。足りないものは [制限](./limitations) にあります。
  - `snmp` と `snmp6`（`snmp_seq_show`、`snmp6_seq_show`）は、Linux master と同じ形で名前空間のカウンターを
    示し、そのうち UDP のもの（`Udp` と `Udp6`）、TCP のもの（`Tcp`）、ICMP のもの（`Icmp`、`IcmpMsg`、`Icmp6`）を
    数えます。ICMP では、ここで作るメッセージを、出ていく側（`OutMsgs` と種類ごと）と届く側（`InMsgs`）で数えます。
    port unreachable と host unreachable、近隣探索の要請とその答え、ルーター要請、MLD のレポートです。届いても
    どのソケットにも伝わらなかったエラー（`InErrors`）と、制限が止めたエラーも数えます。名前空間の制限は
    `OutRateLimitGlobal`（ICMPv6 のものも）、アドレスの制限は `OutRateLimitHost` です。UDP では、送ったデータグラム（`OutDatagrams`）、のぞき見
    ではなく読んだもの（`InDatagrams`）、どのソケットも持たないポートに送られたもの（`NoPorts`）、いっぱいの
    受信バッファー（`RcvbufErrors` と `InErrors`）、ソケットのフィルター、
    データの終わりまで書けないバッファへの読み出し（どちらも `InErrors`）で捨てられたもの、
    どのソケットも受け取らないブロードキャストやグループへのもの（`IgnoredMulti`）、送るときに veth の端が
    捨てたもの（`SndbufErrors`。エラーを `IP_RECVERR` か `IPV6_RECVERR` で求めたソケットには `ENOBUFS` で
    伝わります）を、それぞれデータグラム
    自身の IP のバージョンのカウンターで数えます。IPv6 のソケットが IPv4 にマップされたアドレスへ送るものは
    `Udp` で数えます。TCP のものは IPv4 と IPv6 を合わせた値で、`tcp_mib_init` が設定する定数のあとに続きます。
    `connect` で開いた接続（`ActiveOpens`）、リスナーが開いた接続（`PassiveOpens`）、開く前に失敗したもの
    （`AttemptFails`）、こちら側が終える前に断たれたもの（`EstabResets`）、今開いているもの（`CurrEstab`、
    `ESTABLISHED` か `CLOSE_WAIT`）、フィルターの前に数える届いたパケット（`InSegs`）、送ったセグメント
    （`OutSegs`）と送り直したもの（`RetransSegs`）、送ったリセット（`OutRsts`）、開いた接続に届いた SYN
    （`InErrs`）です。`Ip` には名前空間の `forwarding` と `ip_default_ttl` があり、IP のものでは、出ていくときに
    経路が見つからなかったパケット（`OutNoRoutes`、`snmp6` では `Ip6OutNoRoutes`）を数えます。経路を探して
    見つからなかった（`ENETUNREACH`）TCP と UDP の `connect` と UDP の送信、そして出ていくときに経路が見つからなかった
    TCP のセグメントの各回です。IPv4 では経路のエラーが何でも数え、IPv6 では経路が見つからなかったときだけ数えます。
    IPv6 では送り直しでも数えますが、IPv4 の送り直しは数えません（`inet_sk_rebuild_header`）。足りないものは
    [制限](./limitations) にあります。
  - `netstat`（`netstat_seq_show`）は、`TcpExt`、`IpExt`、`MPTcpExt` の行を、Linux master の
    項目とその順で示します。`MPTcpExt` には Linux 7.0 より 10 個多い項目があります。値は名前空間の
    カウンターです。そのうち、TCP の再送のタイムアウトと、接続中のソケットと要求の SYN-ACK のタイムアウト
    （`TCPTimeouts`）、送り直した SYN と SYN-ACK（`TCPSynRetrans`）、listen のキューがいっぱいで捨てた SYN と要求の最後の確認応答
    （`ListenOverflows`、`ListenDrops`）、接続済みのソケットに来た SYN（`TCPSYNChallenge`）、それに答える確認応答
    （`TCPChallengeACK`）と、前の答えから 500 ミリ秒たたずに来たので答えなかったもの（`TCPACKSkippedChallenge`）、
    同じく答えなかった古いセグメントへの答え（`TCPACKSkippedSeq`）、ウィンドウのプローブ（`TCPWinProbe`）、
    ウィンドウ（`BeyondWindow`、`TCPZeroWindowDrop`）や空き（`TCPRcvQDrop`）を超えて捨てたデータを
    数えます（[制限](./limitations) を参照）。
  - `raw`、`raw6`、`icmp`、`icmp6`、`packet` は、ここにない種類のソケットのもので、見出しだけ
    です。Linux master と同じく UDP-Lite がないので、`udplite` はありません（[制限](./limitations) を参照）。
  - ほかの名前は、`--mount /:/` でも `ENOENT` です。ホストのソケットとデバイスは、ゲストの
    ものではありません。

- `/proc/sysvipc` には `msg`、`sem`、`shm` がこの順に並びます。どれも 64 ビットのカーネルでの
  Linux の `sysvipc_*_proc_show` と同じ形式です。
  - 見出しの行に続けて、開いたプロセスの IPC 名前空間のキュー、セット、セグメントを、
    インデックスの順に 1 行ずつ並べます。
  - Linux の `seq_file` と同じく、`read` のたびに、読み手が進んだインデックスから、そのときの
    オブジェクトで行を作ります。読み込みの合間に作ったオブジェクトや消したオブジェクトが見えるか
    どうかは、読み手がどこまで進んだかで決まります。IPC 名前空間を `unshare` する前に開いた
    ファイルは、開いたときの名前空間を読み続けます。`lseek` は先頭か今の位置からで、`SEEK_END` は
    `EINVAL` です。
  - 行にはキー、ID、モードがあります。セグメントのモードには `SHM_DEST` と `SHM_LOCKED` も
    入ります。
  - 数、開いたプロセスの PID 名前空間での PID（見えないものは 0）、開いたプロセスのユーザー
    名前空間での所有者と作成者、時刻も入ります。
  - セグメントの行には、メモリにあるページのバイト数と、スワップした 0 も入ります。
  - セグメントやキューの PID は、`IPC_STAT` が返すものも、そのプロセスがなくなっても見えます。
    オブジェクトがその `struct pid` を持ち続けるためです。

- これらのシステムのファイル（`cpuinfo`、`key-users`、`keys`、`loadavg`、`locks`、`meminfo`、`stat`、`uptime`、前述のうち `cmdline` 以外のもの、`sysvipc` の中のもの）の
  サイズは、Linux の `proc_create` が作るものと同じく 0 です。読み込みは中身の終わりまで進みます。
  プロセスやスレッドのディレクトリのファイルも、Linux の `proc_pid_make_inode` が残すとおり、
  読み込みが何を返しても（`stat` でも `fstat` でも）サイズは 0 です。

- root はこれらのシステムのファイルを書き込み用に開けますが、書き込みは `EIO` です。書き込みの
  操作がないファイルに Linux の `pde_write` が返すのと同じです。プロセス自身のファイルへの書き込みは
  `EINVAL` です。その `net` のうち `netstat`、`snmp`、`snmp6`、`sockstat`、`sockstat6` は
  開けて、書き込みが `EACCES` になり、ほかは開けません（`EACCES`）。`pwrite` は、読むためだけに開いたものでも `ESPIPE` ですが、
  プロセスの `auxv`、`cmdline`、`environ`、`pagemap`、`sessionid` では書き込みと同じ結果です。
  `/proc/sys` を除く `/proc` のファイルへの aio の書き込み、`sendfile`、`splice`、
  `copy_file_range` は、書き込めるファイルでも `EINVAL` です。
  `ftruncate` とパスによる `truncate` は、2 GiB より 1 バイト小さい大きさまで受け付けて
  （それより大きいと `EFBIG`）何も変えません。`/sys` のファイルではどの大きさも受け付けます。
  `truncate` は書き込みの許可を確かめます。root はどのファイルにも許可がありますが、書き込みビットの
  ない `/proc/sys` のファイルだけは `EACCES` です。

- `/proc/self/maps` は VMA を Linux の形式で並べます。隣り合うマッピングの併合と
  分割も Linux と同じです。項目は、範囲、保護、`s` か `p`、ファイル内のオフセット、
  `stat` と同じファイルのデバイス（glibc の `major` と `minor` と同じく分けます）と inode、
  Linux と同じ桁に置く名前です。名前は
  ファイルのパス（中の改行は `\012` で、ファイルやその上のディレクトリの名前の変更に
  ついて動き（`d_move`）、別のマウントからの名前変更で開いたときのマウントのルートの外へ出ている間は `/` で（`d_path` がファイルシステムのルートで止まります）、その名前がどのマウント名前空間のどのマウントから消されても空白と `(deleted)` が付きます（`d_delete`））、`/memfd:<名前> (deleted)`、共有の無名メモリの `/dev/zero (deleted)`、
  `[heap]`、`[stack]` です。プログラムとインタープリターのセグメントは、Linux の
  ファイルの `d_path` と同じく、`/proc/self/exe` がプログラムを示すのと同じ名前で示します。
  シンボリックリンクを解決したパスで、名前の変更について動き、別のマウントからの名前変更で
  開いたときのマウントのルートの外へ出ている間は `/` で、その名前が消されると
  `(deleted)` が付きます。コアの `NT_FILE` ノートも同じ名前で示します。
  名前の変更は、どのルート（`chroot`）で行っても名前を動かします。読み手（コアでは書き出す
  プロセス）のルートの下にある名前は、`d_path` と同じくそのルートから示します。
  ファイルを開いた、またはプログラムを動かしたマウント名前空間が終わると（`put_mnt_ns`。
  中にタスクがなく、その記述子も開いていないとき）、そのマウントは切り離され、ファイルは
  それがあるマウントのルートから名付けられます（`/alias` のバインドマウント越しの
  `/alias/again` は `/again`）。マップ、`/proc/<pid>/fd`、`exe`、`NT_FILE` のどれでも
  同じで、ロックされたマウントでも変わりません。名前空間のルートのマウント上のファイルは、
  名前が変わりません。
  Linux の `seq_file` と同じく、読むときに内容を作ります。
  `read` は 1 ページまでの行全体を集め、最後に示した VMA の終わりから（残りがなければゲート領域から）続け、その時点の
  マッピングを示します。`lseek` は先頭か現在位置からだけで（末尾からは `EINVAL`）、
  大きさは 0 です。ディスクリプタが示すのは開いたときのアドレス空間で、fork した
  子が読んでもそのアドレス空間を示します。`execve` の後のように、そのアドレス空間を
  使うスレッドがなくなると何も示しません。マップはできません（`ENODEV`）。
  各行は Linux の VMA で、`is_mergeable_anon_vma` と `can_vma_merge_right` のとおりに
  まとまります。ほかに違いのない 2 つの VMA は、プライベートなメモリの `anon_vma` が同じか、
  片方にないときだけ 1 つになります。VMA は最初の書き込み（`mlock` のフォールトも）で
  `anon_vma` を得ます。後ろの、なければ前の VMA と、保護、名前、登録先の `userfaultfd` のほかに
  違いがなければそのもの、なければ自分のものです。`fork` した子の VMA はそれぞれ自分の
  ものを持ち、`anon_vma` のない VMA とはまとまりません。書き込まれた後に `mremap` で動いた
  無名メモリはページオフセット（`vm_pgoff`）を保つので、移った先の隣とまとまりません。
  `fork` した子は VMA をそのまま受け取り（`dup_mmap`）、`MREMAP_DONTUNMAP` が元の場所の
  すぐ隣に動かしたものは元とは別の VMA です（`copy_vma`）。こうして分かれたまま同じに
  なった VMA（子がロックを失ったものなど）は、Linux が後で VMA をまとめる変更（`mprotect`、
  `mlock`、`madvise` など）がつなぐまで分かれたままです。

- `/proc/self/smaps` は、`maps` の各行のあとに Linux の `show_smap` と同じ項目を
  続け、`maps` と同じように読めます。大きさ、ページの中身（`Rss`、`Pss`、`Pss_Dirty`、
  共有とプライベートそれぞれの clean と dirty のページ、`Anonymous`、`Locked`。
  ヒュージページ、スワップ、KSM は 0）、`THPeligible`、`VmFlags` です。ページは
  エントリーを持てば数えます。読んだだけの匿名のプライベートメモリはゼロページを示すので
  数えず、書いたプライベートメモリは匿名で dirty です。このプロセスでもほかのプロセスでも
  2 つ以上のページテーブルのエントリーがマップするページ（`fork` が書き込みまで共有する
  ページや、2 つのマッピングが見せるファイルのページ）は共有として数え、Linux の
  `smaps_account` が正確なマップ数を使うのと同じく、`Pss` にはその大きさをその数で割って足します。
  ファイルのマッピングで読み込みのフォールトが起きると、Linux の `do_fault_around` と
  同じく周りのページにもエントリーを作ります。`get_user_pages` を通してフォールトする
  読み込み（コアダンプ、トレーサーの `PTRACE_PEEKDATA`）も
  同じです。フォールトしたページを含む 16 ページの
  そろった区切りから（VMA の始まりがそれより後ならそこから）最大 16 ページ（既定の
  `fault_around_bytes`、64 KiB）で、VMA、そのページテーブル、ファイルの中に限り、ページ
  キャッシュにあるページだけです。memfd では書いたページ、共有メモリではどれかの
  プロセスが触れたページ、ほかのファイルでは大きさの中のすべてのページです。読み込んだ
  プログラムのセグメントも周りをマップします。Linux がプログラムをマップするのと同じく、
  そのページははじめて触れたときにファイルから読み込みます。エントリーや
  マーカーのあるページはそのままです。System V の共有メモリと秘密のメモリは、Linux で
  `map_pages` がないので周りをマップしません。`userfaultfd` が書き込みかすべてのアクセスか
  マイナーフォールトを見ている VMA もマップしません。`pagemap` の present の
  ビットも同じページを示します。`VmFlags` は VMA の Linux の
  フラグを Linux と同じ順番で並べます。保護とそのなれる先（`mr`、`mw`、`me`、`ms`。
  読むためだけに開いたファイルと書き込みを封じたファイルには `mw` がなく、AIO と
  `io_uring` のリングと秘密のメモリには、何も実行しない疑似ファイルシステムなので
  `me` がありません）、`sh`、最初のスタックの `gd`、`userfaultfd` が登録した範囲の
  `um`、`uw`、`ui`、`ur`、ロック（`lo`、`lf`）、ガード
  （`gu`）、アドバイス（`sr`、`rr`、`dc`、`wf`、`dd`、`hg`、`nh`、`mg`）、リングと秘密の
  メモリの `de`、`mm`、`dd`、課金（`ac`。書き込めたプライベートメモリが持ち、
  `MAP_NORESERVE` なら代わりに `nr` を持ちます。一度も書いていない匿名メモリは書き込め
  なくなるときに返します）、`MAP_STACK` のマッピングの `nh`、`MAP_DROPPABLE` のマッピングの
  `nr`、`wf`、`dd`、`dp`、封印（`sl`）、最初の
  スタック以外の、作られてから `clear_refs` に消されていない VMA の `sd`（`VM_SOFTDIRTY`）
  です。新しい VMA とつながった VMA は、Linux の引き継がれるフラグと同じく、また `sd` を持ちます。

- `/proc/self/pagemap`（モード 0400、大きさ 0）は、Linux の `pagemap_read` と同じく、
  ユーザー空間のページごとに 8 バイトのエントリーを持ちます。あるアドレスのページの
  エントリーは、そのアドレスをページの大きさで割って 8 を掛けた位置にあります。どの
  マッピングにもないページのエントリーは 0 です。マッピングの中のページは、VMA が `sd`
  を持つあいだ soft-dirty（ビット 55）で、エントリーのあるページは `clear_refs`（後述）の
  あとに書き込まれたときもそうです。Linux の書き込みのフォールトが `_PAGE_SOFT_DIRTY` を
  付けるのと同じです。ガード領域のページ
  （`MADV_GUARD_INSTALL`）はさらにスワップのエントリー（ビット 62）でガードのビット（58）を
  持ち、何かのアクセスでエントリーを得たページは存在します（ビット 63）。プライベートな
  匿名メモリを読んだだけで見えるゼロページは、それだけです。ほかの存在するページは、
  `smaps` の数え方で匿名でなければファイルか共有メモリのもの（ビット 61）です。このプロセスでも
  ほかのプロセスでも、そのページをマップするページテーブルのエントリーがちょうど 1 つのあいだは、
  Linux が正確なマップ数 1 を見るのと同じく、ここだけにマップされています（ビット 56）。`fork` が
  共有したページは、どちらかが自分の写しに書き込むか手放すまで 2 回マップされ、2 つのマッピングが
  見せるファイルのページも 2 回マップされています。
  `userfaultfd` が書き込みか、すべてのアクセスから守るページはビット 57 を持ちます。フレーム番号（ビット 0 から
  54）は、Linux が `CAP_SYS_ADMIN` のない読み手に返すとおり 0 です。`read` と `pread` は
  エントリーの区切りから始め、エントリー単位で読む必要があり（`EINVAL`）、ユーザー空間の
  終わりから先や、開いたときのアドレス空間をどのスレッドも使わなくなったあとは何も
  返しません。`lseek` は Linux の `mem_lseek` と同じく、始めか今の位置からどの位置にも
  動かせ、負の位置にもなります。そこからの `read` は `EINVAL` です。終わりからは
  `EINVAL` です。書き込めません（`EINVAL`。読むためだけに開いたディスクリプタでは `EBADF`）。
  その ioctl の `PAGEMAP_SCAN` は、Linux master の `do_pagemap_scan` と同じく、範囲の
  ページを種類で探します（Linux 7.0 との違いは制限事項を参照）。
  - 種類は `PAGE_IS_WPALLOWED`、`WRITTEN`、`FILE`、`PRESENT`、`SWAPPED`（ガード、
    ポイズン、uffd-wp のマーカー）、`PFNZERO`、`SOFT_DIRTY`、`GUARD` で、エントリーと
    同じ状態から決まります。`HUGE` もありますが、そのページはありません。それに `ACCESSED` です。
    - `PAGE_IS_WPALLOWED`：VMA が `UFFD_FEATURE_WP_ASYNC` を持つ `userfaultfd` に
      書き込み保護で登録されていて、プライベートな匿名メモリでないか、
      `UFFD_FEATURE_WP_UNPOPULATED` を持ちます。
    - `PAGE_IS_WRITTEN`：書き込み保護に登録された VMA の中の、書き込み保護されて
      いないページです。空のページ（ページテーブルのないところも）と、uffd-wp の
      ない存在するページやマーカーです。ほかの VMA には書き込まれたページは
      ありません。
    - `PAGE_IS_ACCESSED`：読み書きの保護に登録された VMA（`UFFDIO_REGISTER_MODE_RWP`）の
      中の、どのアクセスからも保護されていない存在するページやマーカーです。
      `UFFD_FEATURE_RWP_ASYNC` で、`UFFDIO_RWPROTECT` が保護したあとにアクセスされた
      ページがこれです。空のページは違い、ほかの VMA にはそのページはありません。
  - ページは `category_mask`、`category_anyof_mask`、`category_inverted` で選ばれ、
    `return_mask` の種類で知らされます。同じ種類で接するページは 1 つの領域に
    まとまります。
  - スキャンは `vec_len` 個の領域か `max_pages` 個のページで早めに止まります。
    止まった場所は `walk_end` でわかり、結果は領域の数です。
  - `PM_SCAN_WP_MATCHING` では、選ばれた書き込まれたページを `UFFDIO_WRITEPROTECT`
    と同じく保護し直し、保護できない VMA は飛ばします。バッファーがなければ、Linux
    ならページテーブルがあるところのページをすべて保護します。
  - `PM_SCAN_CHECK_WPASYNC` では、そうした VMA でスキャンが止まります（`EPERM`）。
  - 要求は `pagemap_scan_get_args` と同じく確かめます。大きさ、フラグ、種類
    （`EINVAL`）、ページの区切りから始まること（`EINVAL`）、範囲とバッファーが
    ユーザー空間にあること（`EFAULT`）、長さがあればバッファーがあること（`EINVAL`）です。
  - ほかの ioctl は `ENOTTY` で、アドレス空間がなくなったあとのスキャンは `ESRCH`
    です。

- `/proc/<pid>/mem`（モード 0600、大きさ 0。スレッドのものも）は、Linux の `mem_rw` が
  `FOLL_FORCE` 付きの `access_remote_vm` でするのと同じく、位置が示すアドレスでタスクの
  メモリを読み書きします。保護がどうであってもページに届き、プライベートなページには
  そのページだけの写しを作って書き、1 ページずつ進みます。1 バイトも動かせない呼び出し
  （ページがなく、呼び出し元がそこまで伸ばせるスタックもない、`get_user_pages` が拒む `perf` のリングや `memfd_secret` のファイルのページ）は
  `EIO` で、途中で止まった呼び出しはそこまでの数を返します。`lseek` は `SEEK_SET` と
  `SEEK_CUR` だけを受け付け（`EINVAL`）、位置は符号なしです（`FOP_UNSIGNED_OFFSET`）。
  `lseek` は `i64::MAX` を超えて進め、そこでの読み書きはそのアドレスのバイトを動かします。
  `pread64`、`pwrite64`、`preadv`、`pwritev` も、Linux master と同じくそのような位置を
  受け付けます（Linux 7.0 は拒みます。制限事項を参照）。最後のバイトを超える長さは
  `EOVERFLOW` です。開くとそのときのタスクのメモリを取ってそれを持ち続けるので、
  `execve` やタスクの終わりの後は、そのメモリがなくなり何も動きません。読み手自身のメモリか、アタッチできるタスクの
  もの（`PTRACE_MODE_ATTACH` とファイルシステムの ID での `mm_access`。`EACCES`）で、
  メモリのないタスク（ゾンビ）は `ESRCH` です。これも、`pagemap` と `clear_refs` も、
  マップはできません（`ENODEV`）。

- `/proc/<pid>/clear_refs`（モード 0200、大きさ 0。スレッドのものも）は、Linux の
  `clear_refs_write` と同じく、書き込みの先頭の多くて 12 バイト（書き込みはこれを返します）を、
  `kstrtoint` が 10 進で読むとおりに数として読みます（前後の空白を除き、符号と改行 1 つまで。
  ほかは `EINVAL`、`int` を超えれば `ERANGE`）。数は 1 から 5 で（`EINVAL`）、そのあと
  プロセスがまだある必要があります（`ESRCH`）。4 は、プロセスがそのとき持つアドレス空間の
  すべての VMA とページの soft-dirty のビットを消します。ページは次の書き込みで、また
  `mremap` が動かしたページ、`UFFDIO_COPY`、`UFFDIO_CONTINUE`、`UFFDIO_MOVE` がマップした
  ページもビットを得ます。`fork` の子は各ページのビットを引き継ぎます。5
  （`CLEAR_REFS_MM_HIWATER_RSS`）は、`reset_mm_hiwater_rss` と同じく、常駐するメモリの
  最大値（`status` の `VmHWM`）をいま常駐するメモリにします。1 はすべてのページを、
  2 はファイルのない VMA のページを、3 はファイルのある VMA（共有メモリも）のページを
  未参照にします。`smaps` と `smaps_rollup` の `Referenced` は、次のアクセス（命令の
  フェッチも）までそのページを数えません。`fork` の子は、受け取ったページをどれもまだ参照して
  いません（`pte_mkold`）。読み出しの操作はなく
  （`EINVAL`。書くためだけに開いたディスクリプタでは `EBADF`）、`lseek` は 0 のままです。

- `/proc/self/fd`（モード 0500。大きさは Linux の `proc_fd_getattr` と同じく開いている
  ディスクリプタの数）は、`.`、`..` と、開いているディスクリプタごとのリンクを並べます。名前は番号で、Linux と同じく先頭に 0 のない形で読みます。各リンクの
  `lstat` は、ユーザーのビットでディスクリプタのアクセスを示し（`O_PATH` ではなし）、大きさは 64 です。`stat`
  はリンクをたどってファイルを示します。`readlink` は Linux と同じ名前を返します。
  `.`、`..` とシンボリックリンクを解決したファイルのパスで、ファイルやその上のディレクトリを
  どのプロセスが名前変更しても移った先を指し（`d_move`）、開いたときのマウントのルートの外へ出ている間は `/` です。シンボリックリンク越しに
  開いたものも同じです（このプロセスのものは
  `/proc/<pid>/…`、procfs のルートは `/proc`）で、どこからも指されなくなれば空白と `(deleted)` が付きます。ほかに
  `pipe:[<inode>]`、`socket:[<inode>]`、`anon_inode:[eventfd]`・`[eventpoll]`・
  `[timerfd]`・`[signalfd]`・`[perf_event]`・`[pidfd]`（無名 inode の名前で、Linux 6.9 からの pidfs も同じ
  名前を返します）、`anon_inode:inotify`（Linux と同じく角括弧なし）、`anon_inode:bpf-map`、`/memfd:<名前> (deleted)` です。
  そのためにパイプとソケットは自分の inode 番号を持ちます。それらの無名 inode のファイル
  （eventfd、epoll、timerfd、signalfd、inotify と fanotify のインスタンス、perf イベント、
  seccomp のリスナー、BPF のマップとプログラム、Landlock のルールセット、ファイルシステムの
  コンテキスト）は、Linux の `anon_inode_getfd` が与えるとおり 1 つの inode を共有します。
  `fstat` と、`/proc/<pid>/maps` での BPF マップのマッピングは、無名 inode のデバイスとその
  inode の番号を示します。番号は Linux と同じく、パイプのものと同じように一度だけ取られます。リンクを開くと、ファイルを
  パスで開き直します。どのパスもそのファイルを指さなくなったとき（消された、または
  名前が変わった）は、同じファイルをそのハンドルから開き直し、オフセットは別に持ちます。
  memfd なら同じファイルとシールへの新しいハンドルを返します。パイプは、Linux の
  `fifo_open` と同じく、どちらの端のリンクからでもどちらの端も開けます。`O_RDONLY` なら
  読み手、`O_WRONLY` なら書き手、`O_RDWR` なら両方を、自分の状態フラグ（`O_NONBLOCK`）を
  持つ新しいオープンファイル記述として開きます。`O_RDWR` の記述は自分の書いたものを
  読め、自分が両方の端なので、パイプの終わりも `EPIPE` も見ません。記述がすべて閉じた
  端も開き直せるので、書き手がいなくなったパイプにもまた書き手ができます。
  FIFO と違い、反対の端を待つことも、読み手のいない書き手を断ることもありません。
  端は最後の記述を閉じたときに閉じます。
  シグナルの持ち主と `O_ASYNC` は、Linux と同じく記述ごとに持ちます。データ
  （`POLL_IN`）は `O_ASYNC` のある読み手の記述すべてに、空き（`POLL_OUT`）は書き手の
  記述すべてに知らせ、`O_RDWR` の記述はその両方です。Linux の `kill_fasync` と同じく、
  最後に `O_ASYNC` を付けた記述から順に知らせます。標準のストリームは、持っている
  アクセスなら、新しい記述として開きます。ほかのアクセスは `ENXIO` です
  （[制限事項](./limitations)）。
  `O_CREAT | O_EXCL` はリンクがあるので `EEXIST`、`O_NOFOLLOW` はリンクをたどらず
  `ELOOP` です。`O_PATH` も付けると、ほかのシンボリックリンク（`/dev` のものや
  ファイルシステムのもの）と同じく、リンクそのものを開きます。その `fstat`
  （`AT_EMPTY_PATH` の `fstatat` も）と `fstatfs` はリンクのもので、
  `readlinkat(fd, "")` はリンク先を読み（ほかのものの `O_PATH` のディスクリプタでは
  `ENOENT`。プロセスの `/proc` ディレクトリのリンク、つまり `fd/<n>`、`exe`、`cwd`、
  `root` では、Linux の `proc_pid_readlink` と同じく、開いたプロセスのリンクが
  そのとき指す先を、読み手のルートから見たパスで読みます）、自分のリンクはそのリンクを指し、そこから読むことはできません（`EBADF`）。
  自分のリンクをたどって開くと、そのリンクに着くので `ELOOP` です（`O_DIRECTORY` なら
  `ENOTDIR`）。ソケットは Linux と同じく `ENXIO` です。eventfd、epoll、timerfd、
  signalfd、inotify のインスタンスも、Linux がその無名 inode を `no_open` で開くので
  `ENXIO` です。何も開かない `O_PATH` なら、そのソケットや inode そのもののディスクリプタに
  なり、`O_DIRECTORY` なら、パイプや pidfd と同じく `ENOTDIR` です。pidfd は、
  root が開いたときと同じく、そのプロセスの別の記述として開きます（pidfs は
  自分の `open` を持ちません）。
  アクセスは開いたときのもので、`O_NONBLOCK` も自分で持ち、プロセスが回収された後でも
  開けます。`O_PATH` で開くとパスだけのディスクリプタになり、pidfd を取る呼び出し
  （`pidfd_send_signal`、`waitid` の `P_PIDFD`、`pidfd_getfd`、`process_madvise`、
  `process_mrelease`、`setns`、`ioctl`）はそれを `EBADF` で断り、その fdinfo は
  プロセスを示しません。Linux は先に inode のモード（root の 0600、pidfd は 0700）を確かめるので、
  ほかのユーザーは `EACCES` になりますが、paludarium は root と同じように開きます。
  Linux 以外のホストからマウントしたディレクトリの消されたファイルは、Linux なら
  開けますが、ここでは `ENXIO` です。

- `/dev`（モード 0755）は、メモリのデバイスと、Linux のシステムがそこに置くリンクと、
  疑似端末の `ptmx` と `pts`（後述）を持ち、それだけを並べます。ゲストが `/dev` の下に作ったファイルは、開いたり `stat`
  したりできますが、一覧には出ません。各エントリは 1 つの inode 番号を持ち、`stat` と
  `getdents` は同じ番号を返します。`/dev` は、`/dev/pts` や `/proc` の
  ディレクトリと同じく、読み込み用にしか開けず（`EISDIR`）、デバイスは `O_DIRECTORY` では
  開けません（`ENOTDIR`）。擬似端末のスレーブも、ここのほかのファイルと同じく、モードと
  所有者が許す相手だけが開けます（`EACCES`）。これは端末の状態（`EIO`、`EBUSY`）より先に
  確かめます。`/proc` のファイルを書き込み用に開くときも、マウントが読み取り専用か
  （`EROFS`）より先に許可を確かめます。ただし、スーパーブロックが読み取り専用のときと
  `O_TRUNC` を付けたときは、`EROFS` が先です。`null`、`zero`、`full`、`random`、`urandom` は
  キャラクタデバイス（モード 0666）で、`st_rdev` に Linux と同じ番号（1:3、1:5、1:7、
  1:8、1:9）を持ちます。`null` は何も読めず、`zero` と `full` は 0 を、`random` と
  `urandom` はホストの乱数を読みます。`full` は書き込みを `ENOSPC` で拒み、ほかは
  受け取ります。`random` と `urandom` は、書き込み専用で開いたときも、random(4) の `ioctl` に答えます。
  `RNDGETENTCNT` は 256 を返します。`RNDADDTOENTCNT`、`RNDADDENTROPY`、`RNDZAPENTCNT`、`RNDCLEARPOOL`、
  `RNDRESEEDCRNG` には `CAP_SYS_ADMIN` が必要で（なければ `EPERM`）、引数は確かめますが、乱数はホストのものなので
  何も変えません。ほかの要求は `EINVAL` です。`zero` のマッピングは無名のメモリで、`MAP_SHARED` なら共有です。
  `userfaultfd` は root の misc デバイス（10:122、モード 0600）で、モードが許す者だけが
  開け（`EACCES`）、`userfaultfd` のコンテキストを作ります（上の `userfaultfd` を参照）。
  `tty`（5:0、モード 0666、udev が残すとおり root とグループ 5（`tty`）のもの）は、
  制御端末の有無にかかわらずあります。その `open` は制御端末を開きます（下の疑似端末を参照）。
  `fd`、`stdin`、`stdout`、`stderr` は `/proc/self/fd` とその最初の 3 つへのリンク
  （0777）で、`open` や `stat`、それを通るパス（`/dev/fd/3`）はリンクをたどります。
  リンクに `O_NOFOLLOW` を付けると `ELOOP` で、`O_PATH` も付けると `/proc/self/fd` と
  同じくリンクそのものを開きます。ホストのマウントのファイルはデバイス番号を
  持ちません。

- **疑似端末**は、Linux の devpts、`pty.c`、N_TTY の行規則と同じに動きます。
  `/dev/ptmx`（5:2、モード 0666、udev が残すとおり root とグループ 5（`tty`）のもの。devpts 自身の
  `/dev/pts/ptmx`（モードはマウントし直しや `chmod` で変えるまで 0、root のもの。`CAP_DAC_OVERRIDE` がなければ `EACCES`）も）を開くたびに
  組が 1 つできます。`/dev` のほかのマウントを通すと、そこで `ptmx` の隣の `pts` にマウントされた
  devpts の端末になります。何もマウントされていなければ `ENODEV`、`/dev/ptmx` だけの
  バインドマウントなら `ENOENT` です。マスターの `fstat` は、開くときに通ったノードのものです。
  そのスレーブは空いている最も小さい番号の `/dev/pts/<n>` です。
  スレーブはキャラクタデバイス（136:n、モード 0620、グループ 5、持ち主は開いた
  ユーザー。devpts のオプションをマウントし直して変えるまで）で、マスターが開いている間 `/dev/pts` に並びます。スレーブは
  `TIOCSPTLCK` で解くまでロックされています。これと `TIOCGPTN`、`TIOCGPTLCK` で
  `posix_openpt`、`grantpt`、`unlockpt`、`ptsname`、`openpty` が動き、
  `TIOCGPTPEER` はマスターから、マスターを開いたマウントの devpts にあるスレーブを開きます。ロックされたスレーブや、マスターが
  閉じたスレーブを開くと `EIO` です。
  - マスターが書いたものはスレーブの入力になり、スレーブが書いたものをマスターが
    読みます。スレーブの行規則は、カノニカルモードの行を編集し（`VERASE`、`VWERASE`、
    `VKILL`、`VLNEXT`、`VREPRINT`、`VEOF`、`VEOL`、`VEOL2`）、`ECHO`、`ECHOE`、
    `ECHOK`、`ECHOKE`、`ECHONL`、`ECHOCTL`、`ECHOPRT` のとおりにエコーします。
    エコーは 4096 バイトのバッファで待ち、出るときの出力モードで形が決まります
    （`echo_buf`）。止めた出力が持っていたエコーは、`^Q` ではすぐに、`TCOON` では次の
    入力か書き込みのときに出て、多すぎれば古いものから失われます。`EXTPROC` があれば、
    `ISTRIP` と `IUCLC` のほかは、入力は来たまま渡します。
    非カノニカルモードでは `VMIN`（64 を超えるときは、Linux のバッファと同じ 64 バイトがそろえば戻ります）と
    `VTIME` のとおりに読みます。入力（`ICRNL`、
    `INLCR`、`IGNCR`、`ISTRIP`、`IUCLC`）と出力（`OPOST`、`ONLCR`、`OCRNL`、
    `ONOCR`、`ONLRET`、`OLCUC`、`XTABS`）を変換し、出力を止めて再開し（`IXON`、
    `IXANY`）、`ISIG` があれば `SIGINT`、`SIGQUIT`、`SIGTSTP` をフォアグラウンドの
    プロセスグループに送って、`NOFLSH` がなければ入力を捨てます。マスター側は
    バイトをそのまま渡します。
  - `TCGETS`、`TCSETS`、`TCSETSW`、`TCSETSF`、その `termios2` 版（`TCGETS2`
    など）と古い `struct termio` 版（`TCGETA`、`TCSETA`、`TCSETAW`、`TCSETAF`。
    各フラグの下位 16 ビットと最初の 8 文字を設定します）は、どちらの側からでも
    スレーブの `termios` に届きます。`termios` はパリティなしの `CS8 | CREAD` を
    保ち、速さは `CBAUD` か `BOTHER` から決め、`TIOCSLCKTRMIOS` でロックした部分は
    変えません（ロックには `CAP_SYS_ADMIN` が要り、`TIOCGLCKTRMIOS` で読めます）。
    `TIOCPKT` でマスターはパケットモードで読みます。スレーブのフラッシュ、出力の
    停止と再開、`^S` と `^Q` で出力を止めるかどうか（と `EXTPROC`）の変化は、
    状態のバイト 1 つだけで届き、`poll` には `POLLPRI` として見えます。データは
    0 のバイトの後に続きます。`poll`、`select`、`epoll_wait` のうち、停止と再開が
    終わらせるのは `POLLIN` の待ちだけです。`POLLPRI` か `POLLRDNORM` だけを待って眠る
    `poll` と、例外を待つ `select` は眠り続け、時間が切れたとき、シグナルが来たとき、
    トレーサーが割り込んだとき、一緒に待つほかのファイルに起こされたときに見つけます。`POLLWRNORM` だけの待ちが
    見つける書き込みの空きも同じです。`TIOCGPKT` はモードを返します。
    `TIOCGWINSZ` と `TIOCSWINSZ`（変わるとフォアグラウンドのグループに `SIGWINCH`
    を送ります）、`FIONREAD`、`TIOCOUTQ`、`TCFLSH`、`TCXONC`、`TCSBRK`、`TIOCEXCL`、
    `TIOCGEXCL`、`TIOCGETD` と `TIOCSETD`（N_TTY だけ）、`TIOCGDEV`、`TIOCSIG` は
    Linux と同じに動きます。`TIOCSTI` も `dev.tty.legacy_tiocsti` が無効のときと同じで、
    入力を押し込めるのは `CAP_SYS_ADMIN` だけで、ほかは `EIO` です。
  - `O_ASYNC`（後述のシグナル駆動の入出力）を付けると、スレーブはカノニカル
    モードでは 1 行が読めるようになったとき、それ以外では 1 バイトが入ったときに
    `POLL_IN` を送り、マスターはスレーブの出力（やエコー）が届いたときに送ります。
    書き切れなかった書き込みは、相手の側がバッファを 128 バイトまで読み減らすか、
    出力が再開すると `POLL_OUT` を送ります。パケットのイベントでは送りません。
    `O_ASYNC` を付けると、持ち主のないファイルには持ち主が決まります。スレーブの
    フォアグラウンドのプロセスグループ、なければ呼んだプロセスです。
  - 制御端末のないセッションリーダーは、`TIOCSCTTY` か、スレーブを `O_NOCTTY`
    なしに読み込み用に開くと、それを制御端末にします。子はそれを継ぎ、`setsid` で
    なくなります。`/dev/tty`（5:0、モード 0666、udev が残すとおり root とグループ 5 のもの）は制御端末を開きます（なければ `ENXIO`。エミュレーターの
    外のセッションのプロセスは、マウントがホストの `/dev/tty` を見せていればそれを開き、
    なければやはり `ENXIO` です）。`O_PATH` では、制御端末のあるなしにかかわらず、ノードだけを開きます。`TIOCSPGRP`、
    `TIOCGPGRP`、`TIOCGSID` はフォアグラウンドのグループとセッションを決めて返します。
    バックグラウンドのグループが読むと `SIGTTIN`、`TOSTOP` のもとで書くか
    `termios` を変えると `SIGTTOU` を受け、グループが再開すると呼び出しをやり直します。
    シグナルを無視しているか、ブロックしている（ただし `SIGTTOU` ならそのまま進みます）
    か、グループが孤立しているときは `EIO` です。`TIOCNOTTY` は制御端末を手放し、
    リーダーならセッション全体が手放して、フォアグラウンドのグループに `SIGHUP` と
    `SIGCONT` を送ります。
  - スレーブの記述がすべて閉じると、マスターは残りを読んだ後 `EIO` になり、`poll` では
    切断された状態です。マスターが閉じるとスレーブは切断され（何も読めず、書き込みと
    リクエストは `EIO`）、名前も消えます。それが制御していたセッションは制御端末を
    失い、セッションリーダーに `SIGHUP` と `SIGCONT` が届きます。セッションリーダーが
    終わると、その端末のフォアグラウンドのグループに `SIGHUP` が届きます。
  - `TIOCVHANGUP`（`CAP_SYS_ADMIN` が要り、なければ `EPERM`）は、マスターが開いたまま
    スレーブを、マスターが閉じたときと同じに切断します。`vhangup`
    （`CAP_SYS_TTY_CONFIG`）は呼んだプロセスの制御端末を切断します。そのとき開いている
    スレーブの記述は切断されて `O_ASYNC` を失い、もう付けられません（`ENOTTY`）。
    入力は捨てられ、`termios` は新しいスレーブのものに戻り、行規則はスレーブがまた
    開かれるまでなくなります。その間にマスターが書いたものはエコーされずに待ち、
    開いた後のマスターの次の書き込みで一緒に届きます。マスターへの `TIOCVHANGUP` は
    マスターのファイルだけを切断し、そのファイルは何も読めなくなりますが、スレーブは
    書き続けられます。`TIOCCONS`（`CAP_SYS_ADMIN` が要ります。マスターなら `EINVAL`、
    書き込み用に開いていないスレーブなら `EBADF`）は、コンソールの出力をスレーブが
    受け取るようにし、そのスレーブが切断されるまで開いたまま持ちます。ほかの端末が
    持っている間は `EBUSY` です。

- CPU 時間は、ホストが測れるところ（Linux・macOS・Windows）では、ゲストのスレッドの
  始まりから終わりまでの、ホストのスレッドの CPU 時間（ユーザーとシステムの合計）
  です。WebAssembly などそれ以外では、代わりに経過時間を数えます。
  `CLOCK_THREAD_CPUTIME_ID` はそのスレッドの時間、`CLOCK_PROCESS_CPUTIME_ID` は
  プロセスのスレッドの合計を返します。ほかのスレッドが読むスレッドの時計、プロセスの時計、
  `/proc`、`getrusage`、`times`、wait の rusage、`perf` の時計は、`task_sched_runtime` と
  同じく、システムコールなしに動いているスレッドがそのときまでに使った時間を含み、終わった
  スレッドは最後の時間のままです。どれも戻ることはありません。バックグラウンドでコンパイルする
  JIT のスレッドのような、エミュレータ自身のスレッドの時間は、どのゲストのスレッドのものでも
  ないので数えません。子は 0 から
  始まり、待たれたときに親の「子の時間」に足されます。`getrusage`、`times`、`wait4` と
  `waitid` の rusage は、スレッドのシステムコールにかかった時間をシステム時間、残りを
  ユーザー時間として返し、どちらも戻ることはありません（分け方の近似は制限事項を
  見てください）。`ru_maxrss` は、`VmHWM` と
  同じ常駐の大きさの最大値（KiB）です。プロセス（`RUSAGE_SELF`。`RUSAGE_THREAD` も同じ）
  では、アドレス空間のものと、`execve` で離れたアドレス空間や終了したときのアドレス空間の
  もののうち最大です。`RUSAGE_CHILDREN` では、待たれた子とその子たちのもののうち最大です。
  wait の rusage は、Linux の `RUSAGE_BOTH` と同じく、CPU 時間も `ru_maxrss` も、子のものと
  その子たちのものを合わせて返します。トレーサーがトレース先を待つときも同じです。fork した
  子は 0 から始まり、`execve` はどちらも保ちます。`ru_minflt` は、Linux の
  `mm_account_fault` がタスクに足すのと同じくマイナーフォールトを数えます。スレッドが
  ページを初めて読み書きしたとき、`fork` が共有したページやファイルのプライベートな
  マッピングのページに書いたとき（自身のコードでも、システムコールのコピーやシグナル
  フレーム、`rseq` の領域の更新のようなカーネルのアクセスでも。起きたときに数えます）と、
  `get_user_pages` がそのスレッドのために読み書きしてフォールトしたときです。後者は
  `perf` は数えません。`mlock`、`mlockall`、`MAP_POPULATE` が取り込むとき、
  `MADV_POPULATE_READ` と `MADV_POPULATE_WRITE`、`process_vm_readv` と
  `process_vm_writev`（呼び出し元に数えます）、トレーサーの `PTRACE_PEEKDATA` と
  `PTRACE_POKEDATA`（トレーサーに数えます）、コアダンプ（ほかのスレッドが待つあいだに
  ダンプする、シグナルで終わったスレッドに数えます。最後に終了するスレッドがどれかは関係ありません。
  一度も触れていないプライベートな無名メモリは穴として残し、フォールトしません）です。
  オペランドを読んで書く命令は、x86-64 と同じく書き込みのフォールトを 1 回だけ起こします。
  `RUSAGE_SELF` はプロセスのスレッドの合計、
  `RUSAGE_THREAD` はそのスレッドのもの、`RUSAGE_CHILDREN` と wait は CPU 時間と同じく
  子のものです。fork した子は 0 から始まり、`execve` は保ちます。`ru_nvcsw` は
  Linux の `nvcsw` と同じく自発的なコンテキストスイッチ、つまりスレッドが眠った回数を、
  同じプロセスとスレッドについて数え、wait と `RUSAGE_CHILDREN` では子のもの（`cnvcsw`）を
  数えます。どれも各スレッドの最後のシステムコールの時点の値です。`ru_majflt` は、
  同じプロセスとスレッドと子（`cmaj_flt`）について、メジャーフォールトを数えます。
  `userfaultfd` のところに書いたとおり、`userfaultfd` がやり直させたカーネルのアクセスの
  フォールトで、やり直しが終わるときに一度ずつ数え、マイナーフォールトには数えません。ほかの値
  （非自発的なコンテキストスイッチ、ブロック）は 0 です。`/proc/<pid>/stat` は同じ数を
  `minflt` と `majflt`（`task` の下ではそのスレッドのもの）、`cminflt` と `cmajflt` に
  示します。

- 負の時計 ID は、Linux の `pid_for_clock` が分けるのと同じく、タスクの CPU 時計を指します。
  呼び出し元の PID 名前空間でのタスクの番号（`~id >> 3`。0 は呼び出し元）、スレッドの時計か
  （ビット 2）プロセスの時計か、下位 2 ビットの時間の種類（`CPUCLOCK_PROF`、
  `CPUCLOCK_VIRT`、`CPUCLOCK_SCHED`。ここではどれも同じ時間）です。`clock_gettime` は、
  どのプロセスの時計も（ゾンビのものも）、プロセスの時計として渡した呼び出し元自身の
  スレッドの番号も、呼び出し元のプロセスのスレッドの時計も読めます。`clock_getres` は、
  はじめの 2 種類にはティック（1 ms）、3 つめには 1 ns を返します。ほかのタスクのスレッド、
  プロセスの時計として渡したスレッドの番号（読むときの呼び出し元自身のものを除く）、
  ないタスク、4 つめの種類は `EINVAL` です。PTP デバイスのファイルが要る動的な時計
  （下位 3 ビットが `3`）も `EINVAL` です。時計 ID は、Linux のシステムコールと同じく
  `int` として受け取るので、上位 32 ビットは見ません。

- `clock_gettime` は、`CLOCK_MONOTONIC_RAW`、粗い時計、`CLOCK_BOOTTIME`、
  アラームの時計、`CLOCK_TAI`（TAI のずれは 0）も読めます。粗い時計は、Linux と同じく直近のティックの時刻を返し、`time` は
  `CLOCK_REALTIME_COARSE` の秒を返します。そのため、どちらも `CLOCK_REALTIME` や
  `gettimeofday` より最大 1 ティック遅れます。ティックはホストのもので、ホストの
  `CLOCK_MONOTONIC_COARSE` の分解能です（ホストが教えない macOS、Windows、WebAssembly では
  1 ms）。スケジューラの呼び出しも同じティックを使います。ここでは、ティックは
  単調時計でその倍数ちょうどに来て、Linux の時刻管理がティックごとに両方を更新するのと
  同じく、2 つの粗い時計は同じ瞬間に進みます。`clock_getres` は 1 ns、粗い時計では
  ティックの長さを返します。単調時計と起動時刻の時計は、Linux と同じくホストの起動から
  数え、起動時刻の時計はホストが休止した時間も足します。Linux ではホストの
  `CLOCK_BOOTTIME`、macOS では眠った時間を含む稼働時間（`CLOCK_MONOTONIC_RAW`）で、
  単調時計は含まない稼働時間（`CLOCK_UPTIME_RAW`）です。`/proc/uptime` と `sysinfo` の
  稼働時間、`/proc/stat` の `btime`、`/proc/<pid>/stat` の開始時刻は、Linux と同じく
  起動時刻の時計のものなので、ホストのものになります。ブラウザーが起動を教えない
  WebAssembly では、どちらの時計もエミュレーターが始まったときから数えます。
  起動時刻の時計の POSIX タイマーは、終わりをその時計の時刻で持ちます。そのため、
  ホストの休止で終わりを過ぎたタイマーは、Linux と同じくホストが再開したときに切れます。
  そうしたタイマーがある間は、ホストのスレッドが 10 ms ごとに時計を見て、ホストが再開したら
  プロセスの待ちを起こします。

- `clock_nanosleep` と `timer_create` は、`CLOCK_REALTIME`、`CLOCK_MONOTONIC`、
  `CLOCK_BOOTTIME`、`CLOCK_TAI`、プロセスの CPU 時計で動きます。`timer_create` は、
  スレッドの CPU 時計でも動きます。Linux と同じく、`CLOCK_MONOTONIC_RAW` と
  粗い時計は読むことしかできないので `EOPNOTSUPP` になり、スレッドの CPU 時計で眠る
  ときも `EOPNOTSUPP` です。`clock_nanosleep` は、`flags` のうち `TIMER_ABSTIME`
  しか見ません。アラームの時計でも動き、`CLOCK_REALTIME_ALARM` は実時間の時計、
  `CLOCK_BOOTTIME_ALARM` は起動時刻の時計で動きます。CI のランナーのようにマシンを起こせる
  RTC がある Linux の `alarmtimer.c` と同じく、`CAP_WAKE_ALARM` が要ります。眠る場合は、
  要求を読み、次に `TIMER_ABSTIME` 以外の `flags` を断り（`EINVAL`）、そのあとで
  ケーパビリティのない呼び出し元を断ります（`EPERM`）。`timer_create` は、断る前に
  タイマーの ID を書き出します。書き出せない場合（`EFAULT`）と同じく、その ID は
  使われたことになります。タイマーの ID は、前に配ったものの続きから空いている最初のもので、
  `INT_MAX` を過ぎると 0 に戻ります。Linux の `posix_timer_add` が `good_sigevent` の確認より
  前に ID を配るので、断った `sigevent`（`EINVAL`）もその ID を使ったことになります。
  `prctl(PR_TIMER_CREATE_RESTORE_IDS)` を有効にすると（チェックポイントを戻すためのもの）、
  `timer_create` は呼び出し元が ID の書き出し先に書いておいた ID を使います。その ID は
  時計を確かめたあとで読み、読めなければ `EFAULT`、`INT_MAX` を超えれば `EINVAL`、使われて
  いれば `EBUSY` です。そのあとに配る ID はその続きからです。この設定はプロセスのもので
  （`PR_TIMER_CREATE_RESTORE_IDS_GET` で読め、後ろの引数は 0 でなければなりません）、
  `fork` した子は無効で始まり、`execve` は無効にしますが、ID を配る続きの位置は残します。
  `timer_create` は、呼び出し元のプロセスとスレッドの CPU 時計を
  番号で指しても、ほかのプロセスの CPU 時計を番号で指しても動きます。ほかのプロセスの CPU
  時間でのタイマーは、Linux でそのプロセスのティックが満了させるのと同じく、設定されている
  間はそのプロセスのチェックポイントが満了させ、シグナルは作ったプロセスに届きます。その
  プロセスが回収されたあとは、設定すると `ESRCH` で、読んでも何も見えません。Linux の `posix_cpu_timer_create` と同じく ID を書き出したあとで
  タスクを探すので、ないタスクは `EINVAL` で、その ID は使われたことになります。動的な時計は
  タイマーを持てず、眠れもしません（`EOPNOTSUPP`）。番号で指した CPU 時計で眠る場合は、
  要求を読み、呼び出し元自身のスレッドの時計を断り（`EINVAL`）、次にないタスクを断ります
  （`EINVAL`）。そのあとは下に書くとおりに眠り、呼び出し元のプロセス、ほかのプロセス
  （ゾンビの時計は進みません）、呼び出し元のプロセスのほかのスレッドのどれかがその時間を
  使うまで待ちます。待つ間は、そのタスクのスレッドが CPU 時間を数えます。待つ間にタスクが
  いなくなると、眠りはシグナルを待ちます。そのシグナルでほかの眠りと同じく終わりますが、
  残りの時間には頼んだ時間をそのまま書き出します。Linux の `posix_cpu_timer_set` がタスクを
  見つけられないとき、`do_cpu_nanosleep` が頼まれた時間を書き出すのと同じです。停止の
  あとの再開では、タスクが見つからず `EINVAL` になります。
  `timer_settime` がタイマーを設定し直したとき、または `timer_delete` が消したときに
  まだ保留中のタイマーのシグナルは、取り出すときに捨てます。Linux（6.13 から）が前の設定の
  シグナルを届けるときに捨てるのと同じです（`it_signal_seq`）。それまでは `rt_sigpending`
  に見えますが、`rt_sigtimedwait`、シグナルファイルの読み込み、ハンドラーへの配送は、
  それを飛ばします。保留中に新しい設定で満了すると、また今の設定のものになり、1 回届きます。

- プロセスの CPU 時計での眠りは、Linux の `do_cpu_nanosleep` と同じく、プロセスの
  スレッドが合わせてその時間を使うと終わります。過ぎた時刻や 0 の時間ならすぐに戻ります。
  眠っているスレッド自身は CPU 時間を使わないので、ほかに動くスレッドのないプロセスは
  シグナルが来るまで眠ります（CPU 時間を測れない WebAssembly では、眠っているスレッドの
  経過時間も数えます）。ハンドラのあるシグナルは `EINTR` で眠りを終わらせ、相対時間
  なら残りの時間を書き出します。ただし、そのときもう時間を使い終えていれば 0 を返します。
  停止からは、ほかの眠りと同じように再開します。

- プロセスの実時間のインターバルタイマー（`ITIMER_REAL`）は、Linux と同じく、満了すると
  `SIGALRM` を送り、間隔の分だけ次に進みます。`setitimer` はタイマーより先に新しい値を読んで
  確かめ、古い値はタイマーを設定してから書き出すので、古い値を書けないときはタイマーを設定した
  うえで `EFAULT` を返します。値が 0 なら止めて間隔も捨て、Linux の `KTIME_MAX` を超える値は
  そこで止めます。`getitimer` は Linux の `itimer_get_remtime` と同じく、残りの時間を
  マイクロ秒に切り捨てて返します。設定中で時間が来たタイマーは 1 µs、残りが 1 µs に満たない
  タイマーは 0 と見せます。`alarm` は Linux の `alarm_setitimer` と同じく、間隔なしの秒単位で
  設定し、残っていた秒数を四捨五入して返します（設定中だったなら少なくとも 1）。シグナルで終わる
  待ちは、`wait4` と `waitid` のものも含め、タイマーのシグナルが来ると終わります。致命的なシグナル
  だけで終わる待ち（`vfork` の親、fanotify の許可イベント、`WAIT_KILLABLE_RECV` の seccomp の
  リスナー、`userfaultfd` へのカーネル自身の待ち）も、タイマーのものなら終わりますが、コアを
  ダンプするシグナルでは終わりません（`complete_signal` はそれ以外を `SIGKILL` にします）。

- プロセスの CPU 時間のインターバルタイマー（`ITIMER_VIRTUAL` と `ITIMER_PROF`）は、Linux の
  `check_cpu_itimer` と同じく、プロセスのスレッドが合わせてその時間を使うと、カーネルから
  （`SI_KERNEL`）`SIGVTALRM` と `SIGPROF` を送ります。`ITIMER_VIRTUAL` はユーザー時間を、
  `ITIMER_PROF` はユーザー時間とシステム時間を数えます。満了するたびに間隔ひとつ分だけ進み、
  新しい値は 1 ティック遅れて始まり、時間が来たタイマーは残り 1 ティックと見せます。値が 0
  なら止めますが間隔は残し、`KTIME_MAX` を超えて設定した値は、Linux の `ns_to_timespec64`
  と同じく負の秒数に見えます。`fork` の子はどちらも持たずに始まり、`execve` は引き継ぎます。
  CPU 時間は CPU の時計と同じく数えるので、それを測れない WebAssembly では経過時間を数えます。

- `CLOCK_REALTIME` での `adjtimex` と `clock_adjtime` は、時計の NTP の状態を読みます。
  ネイティブの Linux では実時間の時計はホストのものなので、状態もホストのものです。結果、
  ステータス、誤差、補正、ティック、TAI のオフセットを、ホスト自身の `adjtimex` が読むとおりに
  返します。それ以外（WebAssembly、macOS、Windows、またはその読み取りもサンドボックスが拒む
  ホスト）では、Linux が起動したときの状態です。
  同期しておらず（`STA_UNSYNC` なので結果は `TIME_ERROR`）、誤差は 16 秒、オフセットと
  周波数の補正はなく、時定数は 2、ティックは 10,000 µs、PPS と TAI のオフセットはありません。
  時刻は実時間の時計のもので、ステータスに `STA_NANO` があればナノ秒です。Linux と同じく
  モードを確かめたうえで、読むこと（モードなし、または adjtime の `ADJ_OFFSET_SS_READ`）
  だけを受けます。`adjtimex` は結果にかかわらず構造体を書き戻し、`clock_adjtime` は時計を
  見る前に構造体を読みます（ほかの時計は `EOPNOTSUPP`、知らない時計は `EINVAL`）。
  `settimeofday` と `clock_settime`（`CLOCK_REALTIME` だけで、ほかは `EINVAL`）は、Linux と
  同じく時刻を確かめ（`KTIME_MAX` の 30 年前より先は `EINVAL`）、そのうえで `EPERM` を
  返します。CPU 時計（負の時計 ID）での `clock_settime` は、まず時刻を読み（`EFAULT`）、
  時計が表すタスクを探して（なければ `EINVAL`）、CPU 時計は設定できないので `EPERM` を
  返します。動的な時計（`CLOCKFD`）では時刻を読んでから `EINVAL` を返します。ここには
  動的な時計のファイルがないためです。

- `/sys/devices/system/cpu` は、マシンにどの CPU があるかを示します。どれもオンラインです。
  一覧 `online`、`present`、`possible`、`enabled`、`preferred`（`0-3` と改行）、空の一覧
  `offline`、`isolated`、`nohz_full`、`housekeeping`、そして 8191 の `kernel_max` があります。
  どれも root のモード 0444、大きさ 4096 のファイルで、root でも書き込みには開けません
  （`EACCES`）。ある CPU ごとにディレクトリー `cpu<n>` があり、`cpu_capacity`（1024）と、
  最初の CPU 以外にはモード 0644 の `online` があって、`1` と読めます。真偽値でないものを書くと
  `EINVAL` で、オンだと書いても何も変わりません。Linux の sysfs のほかのファイルは実装中です
  （[制限](./limitations.md)）。

- 補助の時計 `CLOCK_AUX`（16）から `CLOCK_AUX_LAST`（23）は、CI のランナーのように
  `CONFIG_POSIX_AUX_CLOCKS` で作ったカーネルと同じくあり、マシンのものです。Linux と同じく、
  どれも root が有効にするまでは無効です。
  - **スイッチ：** `/sys/kernel/time/aux_clocks/<n>/aux_clock_enable` は、起動時から `/sys` に
    マウントされる sysfs（systemd と同じく `nosuid`、`nodev`、`noexec`、`relatime`）にある、
    root のモード 0644、大きさ 4096 のファイルです。読むと `0` か `1` と改行です。書き込みは
    `CAP_SYS_TIME` を求め（`EPERM`）、次に `kstrtobool` と同じく真偽値を読み（`1`、`y`、`on`、
    `0`、`n`、`off` など。ほかは `EINVAL`）、時計を有効か無効にして、書いたものをすべて受け取ります。
  - **無効の間**は、`clock_gettime` で読むと `ENODEV` で、`clock_getres` は 1 ns を返します。
    `clock_settime` は時刻を読んで `CLOCK_REALTIME` と同じく確かめ（`EINVAL`）、
    `CAP_SYS_TIME` を求め（`EPERM`）、そのうえで `ENODEV` を返します。`clock_adjtime` は
    構造体を読んで Linux と同じく確かめます。変更には `CAP_SYS_TIME` が要り（`EPERM`）、
    範囲外のティック、設定するオフセット、周波数は `EINVAL` で、補助の時計にはないうるう秒、
    TAI のオフセット、PPS も `EINVAL` です。そのうえで `ENODEV` を返し、何も書き戻しません。
  - **有効にすると**、時計は 0 から始まり、ホストの単調時計の速さで進みます。`clock_settime` で
    設定でき、`clock_adjtime` はシステムの時計とは別の、その時計の NTP の状態を持ちます。
    `ADJ_SETOFFSET` は時刻をずらし（0 より前になるなら `EINVAL`）、周波数、ティック、状態、
    時定数、誤差、`adjtime` のオフセットは保たれて返り、時刻は呼び出しが見たときのものです。
    時計の 1 秒は、そのときから、ティックの 100 倍に周波数の補正を足した長さです。時計を有効や
    無効にしたとき、設定したとき、ずらしたときは、周波数、ティック、時定数を除く NTP の状態を
    消します。
  - **少しずつの調整：** 時計自身の秒は、どの時刻に設定しても、有効にしたときから数えます。
    秒が始まるたびに、`maxerror` が 500 マイクロ秒増え（16 秒を超えると `STA_UNSYNC`）、
    次の 1 秒で動かす量が決まります。`adjtime` のオフセットは 500 マイクロ秒まで、`ADJ_OFFSET`
    は時定数で決まる割合（0 なら 4 分の 1、1 増えるごとに半分）です。二つが逆向きなら、重なる分は
    時計を動かさずに打ち消し合います。`ADJ_OFFSET` は `STA_PLL` のもとでだけ、0.5 秒まで効き、
    前回からの時間に応じて周波数もその場で直します。PLL として直し、2048 秒を超えたとき、または
    `STA_FLL` のもとで 256 秒からは FLL としても直します（`STA_MODE`）。`STA_FREQHOLD` の
    もとでは直しません。
  - `clock_nanosleep` と `timer_create` は、Linux でもどちらもないので `EOPNOTSUPP` です。

- `sysinfo` は、空きが 4 GiB でスワップのない固定のメモリを返し、ホストのメモリは
  見せません。起動からの時間は単調時計の値で、Linux と同じく秒単位に切り上げます。

- `iopl` と `ioperm` は Linux と同じく引数を確かめ（3 を超えるレベルや、空の範囲、
  ポート 65,535 を越える範囲は `EINVAL`）、スレッドのレベル 0 を保つことと、持っていない
  ポートを手放すことは受け、それ以上はポートへのアクセスをロックダウンしたカーネルと同じく
  `EPERM` を返します。`acct` は `CAP_SYS_PACCT` を求め（`EPERM`）、そのうえで、いつも
  切れているアカウンティングを切ることは受け、ファイルには `EPERM` を返します。

- `syslog` が読むカーネルのログは空です。ログに書くものがないためです。Ubuntu の
  `kernel.dmesg_restrict` が 1 であるのと同じく、どの操作にも `CAP_SYSLOG` が要ります
  （`EPERM`）。そのあとは Linux の `do_syslog` と同じく、知らない操作と 1 から 8 の外の
  コンソールのレベルは `EINVAL` です。読む操作には、バッファと負でない長さ（`EINVAL`）、
  ユーザー空間の中のバッファ（`EFAULT`）が要ります。`SYSLOG_ACTION_READ` は来ることの
  ないメッセージを、シグナルが来るまで待ちます（`ERESTARTSYS`）。ほかの読む操作は何も
  写さず 0 を返します。バッファの大きさは 256 KiB（`CONFIG_LOG_BUF_SHIFT` が 18）で、
  未読のものはありません。

- `sysfs` はファイルシステムの種類に番号を付けます。種類は `sysfs`、`tmpfs`、`proc`、`sockfs`、`bpf`、
  `pipefs`、`devpts`、`ext4`、`mqueue` で、paludarium が渡すファイルの種類（ホストの
  ファイルは `ext4`）を、Linux が登録する順に並べています。オプション 1 は名前の番号を、
  2 は番号の名前を、3 は種類の数を返します。知らないオプション、名前、番号は `EINVAL`
  で、`PATH_MAX` バイトのうちに終わらない名前も `EINVAL` です。

- セキュリティモジュールは paludarium にあるもので、Ubuntu の設定で Linux が始める順に、
  Lockdown（Ubuntu では early のモジュールで、paludarium はこれによってポートへの
  アクセスを断ります）、capability モジュール、Landlock、Yama です。`lsm_list_modules` はこれを並べます
  （バッファが小さければ、要る大きさを書いて `E2BIG`）。どれもタスクの属性を持たない
  ので、`lsm_get_self_attr` と `lsm_set_self_attr` は、引数が Linux の確認をその順に
  通ったあと `EOPNOTSUPP` を返します（大きさは 0 にします）。

- uprobe が置かれることはないので、プローブのトランポリンもありません。そのため、
  Linux でトランポリンの外から呼んだときと同じく、`uretprobe` は `SIGILL`（`SI_KERNEL`）
  を送って -1 を返し、`uprobe` は `EPROTO` を返します。

- 管理の syscall は、Linux master の確認をその順に行います。カーネルは、Ubuntu が
  Secure Boot のときと同じく integrity でロックダウンしています（`iopl` と `ioperm` が
  ポートへのアクセスを断るのもこのためです）。なので、カーネルにコードを読み込むことは
  できません。tmpfs と同じく、どのファイルシステムにもスワップとクォータはありません。
  - `reboot` には、呼び出し元の PID 名前空間を持つユーザー名前空間での `CAP_SYS_BOOT`
    （`EPERM`）と、Linux のマジックナンバー（`EINVAL`）が要ります。再起動
    （`LINUX_REBOOT_CMD_RESTART` か `RESTART2`）は名前空間の init を止め、init は
    `SIGHUP` で終わります。停止と電源断も同じで、init は `SIGINT` で終わります。これは
    Linux の `reboot_pid_ns` と同じで、呼んだスレッドは状態 0 で終わります。入れ子の
    PID 名前空間では、ほかのコマンドは `EINVAL` です。最初の名前空間では init は最初の
    プロセスなので、実行が終わります。`RESTART2` の文字列はその前に読みます（`EFAULT`）。
    最初の名前空間では、`CAD_ON` と `CAD_OFF` は成功し、`KEXEC` は読み込まれた
    カーネルがないので `EINVAL`、`SW_SUSPEND` はロックダウンしたカーネルを休止
    できないので `EPERM` です。
  - `swapon` はフラグ（`EINVAL`）と `CAP_SYS_ADMIN`（`EPERM`）を確かめ、パスを読み書き
    用に開き（その open のエラーを返します）、そのあと `EINVAL` を返します。tmpfs には
    スワップに要るページの読み込みがないためです。`swapoff` は `CAP_SYS_ADMIN` を確かめて
    パスを開き、スワップが使われていないので `EINVAL` を返します。
  - `init_module`、`finit_module`、`delete_module` には `CAP_SYS_MODULE` が要ります
    （`EPERM`）。`init_module` は ELF ヘッダーより短いイメージを断り（`ENOEXEC`）、
    イメージを読みます（`EFAULT`）。`finit_module` はフラグを確かめ（`EINVAL`）、
    Linux の `kernel_read_file` と同じくファイルを読みます（読むために開いていない
    ディスクリプタは `EBADF`、通常のファイルでないものと空のものは `EINVAL`）。その
    あと、`mod_check_sig` が断る署名はそのエラー（`EBADMSG`、`ENOPKG`）で、ほかの
    モジュールは `EPERM` です。署名を確かめられる鍵がなく、署名のないモジュールは
    ロックダウンが断るためです。`delete_module` は名前を読み（`EFAULT`）、モジュールが
    ないので `ENOENT` を返します。
  - `kexec_load` には `CAP_SYS_BOOT` が要り、そのあとロックダウンが断ります（どちらでも
    `EPERM`）。`kexec_file_load` には `CAP_SYS_BOOT`（`EPERM`）と知っているフラグ
    （`EINVAL`）が要ります。何も読み込まれていないので、`KEXEC_FILE_UNLOAD` は成功
    します。それ以外は、カーネルのファイルを `finit_module` と同じく読みます。4 GiB より
    上に置ける 64 ビットの bzImage でないものは `ENOEXEC`、そうであるものは確かめる鍵が
    ないので `EPERM` です。
  - `quotactl` はクォータの種類を確かめます（`EINVAL`）。デバイスを指定しないときは
    `Q_SYNC` が成功し、ほかは `ENODEV` です。デバイスのパスはそのエラーとともに探し、
    ブロックデバイスはないので `ENOTBLK` を返します。`quotactl_fd` はどのディスクリプタも
    受け付け（`EBADF`）、種類を確かめ（`EINVAL`）、クォータのないファイルシステムに
    対する Linux の `do_quotactl` と同じく `ENOSYS` を返します。

- `perf_event_open` は、Linux の `kernel/events/core.c` の順に引数を確かめます。知らない
  フラグ、次に構造体です（`perf_copy_attr`。サイズ 0 は最初の版の 64 バイトで、それより
  小さいか 1 ページより大きいと `E2BIG` になり、Linux master の知るサイズ 176 を書き戻します。
  それより大きくても、その先のバイトが 0 でなければ同じです。続いて予約フィールド、知らない
  サンプルと読み込みの形式、分岐のない分岐サンプリング、DS・ES・FS・GS や予約ビットを含む
  レジスタのマスク、大きすぎるか 8 バイト境界でないユーザースタック、両方の weight、
  `inherit` なしの `inherit_thread`、`enable_on_exec` と一緒の `remove_on_exec`、
  `remove_on_exec` なしの `sigtrap` がどれも `EINVAL` です）。次はマシンの
  `perf_event_paranoid`（root が `/proc/sys/kernel/perf_event_paranoid` に書くまでは
  Linux の既定の 2）です。1 より大きければカーネルのイベント（`exclude_kernel` なし、
  `text_poke`、カーネルのコールチェーン、物理アドレス、カーネルかハイパーバイザーの
  分岐）に、0 より大きければ CPU のイベントに、`CAP_PERFMON` か `CAP_SYS_ADMIN` が要ります
  （`EACCES`）。`namespaces` にはいつも要ります。そのあと、
  ビット 63 の立った周期や `perf_event_max_sample_rate`（最初は 100000）を超える周波数は `EINVAL`、
  CPU とタスクのない `PERF_FLAG_PID_CGROUP` は `EINVAL`、イベントでないグループの
  ディスクリプタは `EBADF`、ないタスクは `ESRCH`、タスクも CPU もないときや最後より先の
  CPU は `EINVAL`、知らない `clockid` は `EINVAL` です。数えるイベントは、ソフトウェアの
  `cpu-clock` と `task-clock`（スレッドの CPU 時間をナノ秒で。CPU のイベントは経った時間で、
  次からのものは、終わったものも含めてそこでのマシンのすべてのスレッドの分を数え、スレッドごとに
  サンプリングします）、
  スレッドの `page-faults` と `minor-faults`（ページへの最初の読み書きと、`fork` で共有した
  ページやファイルのプライベートなマッピングへの書き込み。スレッドのコードのフォルトは
  `exclude_user` で、システムコールのコピーやシグナルフレーム、`rseq` の領域の更新のような
  カーネルのアクセスのフォルトは `exclude_kernel` で除きます）、
  `context-switches`（眠るたび）と `cpu-migrations`（`getcpu` の返す CPU が変わるたび）。
  後の二つはカーネルが起こすので、Linux と同じく `exclude_kernel` で除きます。
  `userfaultfd` がやり直させたカーネルのアクセスのフォールトを数える `major-faults`
  （`page-faults` も数え、`minor-faults` は数えません。シグナルが `userfaultfd` の待ちを
  終わらせたスレッドのコードのフォールトはやり直さないので、`page-faults` だけが数えます。
  `SIGSEGV` や `SIGBUS` で終わるフォールトも、Linux がユーザーのアドレスと `vsyscall`
  のページのフォールトを始めるときに数え、失敗したものはほかに数えないので、`page-faults`
  だけが数えます。システムコールのコピーが `EFAULT` になるときのように、失敗したカーネルの
  アクセスのフォールトも同じです。カーネルのアドレスは何も数えず、`access_ok` が断る
  ユーザー空間の外へのシステムコールのアクセスや、フォールトを無効にしたアクセスも数えません）と、
  x86-64 と同じく何も数えない
  `alignment-faults`、`emulation-faults`、`dummy`、`bpf-output` もあります。
  `perf record` が CPU ごとに開くような、一つの CPU のスレッドのイベントは、スレッドが
  その CPU にいる間だけ数えて動き（`event_filter_match`）、有効な時間はその間ずっと
  進みます。移動はスレッドが移った先の CPU で数え、`sched_setaffinity` は、ほかの
  スレッドのものも、戻る前にスレッドを移します。フォールトも動いた時間もすぐに移った先の
  CPU で数えます（その前に眠ったことは眠った CPU で数えます）。それらの分岐サンプリングや XMM レジスタは `EOPNOTSUPP` です。ハードウェア、
  キャッシュ、raw のイベントは、PMU のないマシンと同じく `ENOENT` です。ほかのプロセスの
  イベントには `CAP_PERFMON` か、それを読めること（`ptrace_may_access`、`EACCES`）が
  要ります。`read` は、読み込みの形式に従って、数に有効な時間と動いた時間、ID、失った
  サンプルを付けて返し、`PERF_FORMAT_GROUP` ではグループ全体を返します。バッファが
  小さすぎると `ENOSPC` です。グループのメンバーはリーダーと同じタスク、CPU、クロックで、
  pinned でも exclusive でもないこと（`EINVAL`）が要り、リーダーが有効な間だけ数えます。
  ioctl は `PERF_EVENT_IOC_ENABLE`、`DISABLE`、`RESET`（イベントか、`PERF_IOC_FLAG_GROUP`
  ならそのグループ）と `PERF_EVENT_IOC_ID` があります。`SET_FILTER`、`SET_BPF`、`QUERY_BPF`、
  `MODIFY_ATTRIBUTES` は、トレースポイント、アドレスフィルターのあるイベント、
  `BPF_PROG_TYPE_PERF_EVENT` の BPF プログラム、ブレークポイントだけが受け取るもので、Linux と
  同じく引数を確かめてから、ソフトウェアのイベントでの Linux と同じく断ります。読めない
  フィルターの文字列は `EFAULT`、1 ページを超えるものは `EINVAL`、それから `EINVAL` です。ない
  記述子は `EBADF`、BPF プログラムでないものは `EINVAL`、それから `EINVAL` です。`QUERY_BPF` は
  `CAP_PERFMON` も `CAP_SYS_ADMIN` もなければ `EPERM`、それから `EINVAL` です。新しい属性は
  `perf_event_open` と同じく確かめ、それから種類が違えば `EINVAL`、同じなら `EOPNOTSUPP` です。
  `cpu-clock` と `task-clock` のイベントの種類は、`PERF_TYPE_SOFTWARE` ではなく、その PMU のもの
  です。Linux は起動するときに `cpu_clock` と `task_clock` の PMU に `PERF_TYPE_MAX` の次から
  6 と 7 を付け、クロックのイベントはその PMU の種類になり、`SIGTRAP` の `si_perf_type` もそれを
  示します。種類 6 か 7 のイベントは対応するクロックとして開き、もう一方のものは `ENOENT` です。
  サンプリングしないイベントでは `PERIOD`
  は `EINVAL` で、サンプリングするイベントには新しい周期（`freq` なら新しい頻度）を
  与え、周期は初めからになります。`REFRESH` は、サンプリングしないか、新しい
  タスクが引き継ぐイベントでは `EINVAL` で、そうでなければその数だけオーバーフローを
  許してイベントを有効にします（`event_limit`）。その最後でイベントは無効になり、数えるのも
  そこで止まり、`POLL_HUP` を知らせます。`enable_on_exec` は、`perf stat` が使うように、無効な
  イベントをそのタスクの `execve` で有効にし、`remove_on_exec` は、Linux master と同じく、そのとき
  イベントを以後ずっと取り除きます。イベントは数えなくなり、最後の数と時間は読めるまま残り、
  持ち主がなくなり、グループを離れます。それがグループを率いていたなら、メンバーはそれぞれで
  数えます。そうしたイベントは新しいグループを率いられません（`ENODEV`）。`execve` なしで
  終わったスレッドは、開いたイベントの持ち主でなくなります（`perf_event_exit_task`）。それを
  数えるイベントは Linux の `EXIT` の状態になり、数えなくなり、最後の数と時間は読めるまま残り、
  グループに残り、新しいグループを率いられません（`ENODEV`）。プロセスがユーザーとしては
  ダンプできなくなる `execve`（セット ID のプログラム、実 ID と実効 ID が違うとき、
  持っていなかった許可されたケーパビリティを得るとき）も、
  `begin_new_exec` が新しい資格情報を入れた後に `perf_event_exit_task` を呼ぶのと同じく、
  そうします。スレッドを数えるイベントは、新しいプログラムの `PERF_RECORD_COMM`、次に
  `PERF_RECORD_EXIT` を受け取って切断され（`POLLHUP`）、新しいプログラムのマッピングは
  届かず、CPU のイベントにだけ届きます。`inherit` があると、
  `perf_event_init_task` と同じく、新しいスレッドかプロセスは、それを作ったスレッドを数える
  グループを引き継ぎます。その一つ一つのイベントが、新しいタスクを数える自分のものを得て、
  元のものと同じく有効か無効になります。`inherit_thread` は新しいプロセスには、`sigtrap` は
  `CLONE_CLEAR_SIGHAND` では引き継がせません。開いたイベントの読み込みは、引き継いだ
  イベントと、終わったタスクのものが返したものを、数と時間に加えます。グループではメンバー
  ごとです（タスクが引き継いだあとでメンバーが変わったグループは `ECHILD`）。`inherit_stat`
  では、タスクの終わりに、引き継いだイベントごとに、そのイベントだけの数と時間の
  `PERF_RECORD_READ` を書きます（`perf_event_read_event`）。新しいものから順で、書いた
  イベントはグループを離れます。その `ENABLE`、
  `DISABLE`、`RESET`（終わったタスクが返したものは残します）と下の `prctl` は、引き継いだ
  イベントにも及びます。
  `prctl` の `PR_TASK_PERF_EVENTS_DISABLE` と `ENABLE` は、
  呼んだスレッドが開いたすべてのイベントを、どのタスクを数えるものでも（無効で開いたものも）
  無効または有効にし、ほかの引数は読みません。`execve` を実行したスレッドは、開いたイベントを
  そのまま持ちます。`sample_simd_regs_enabled` があると、Linux master の構造体の SIMD
  レジスタのフィールドを、x86 の `perf_simd_reg_validate` と同じく確かめます（`EINVAL`）。
  XMM か YMM（2 か 4 クワッドワード）は 16 個すべて、ZMM（8）は 32 個すべて、opmask（1）は
  8 個すべてか、どれもないかです。正しく使っても、ソフトウェアのイベントは取らないので
  `EOPNOTSUPP` です。イベントの `mmap` は、Linux の `perf_mmap` と同じく
  リングバッファをマップします。共有のマッピング（`EINVAL`）で、ユーザーページと 2 の
  べき乗の数のデータページ、またはデータページなし（`EINVAL`）です。新しいタスクが
  引き継ぐ、すべての CPU のイベントはマップできません（`EINVAL`）。最初のマッピングが
  バッファを作り、後のマッピングは同じ大きさでなければならず（`EINVAL`）、それを
  共有します。バッファより先のオフセットは AUX 領域を求めます。AUX 領域はユーザー
  ページの `aux_offset` と `aux_size` の示す、データページより先の場所にあり、2 の
  べき乗のページ数でなければなりません（`EINVAL`）。ソフトウェアのイベントには
  ありません（`EOPNOTSUPP`）。ページは、CPU ごとに `perf_event_mlock_kb` まで
  マッピングのユーザーに課され、残りはアドレス空間の固定したページに課されます。
  後者は、`perf_event_paranoid` が -1 か、呼び出し元が `CAP_IPC_LOCK` を持つので
  なければ、`RLIMIT_MEMLOCK` を超えられません（`EPERM`）。後のマッピングも、Linux
  master と同じくユーザーに課され、返されません。マッピングは `fork` した子に写されず、
  コアダンプにも含まれず（`VM_DONTCOPY`、`VM_DONTDUMP`）、ページのないメモリ
  （`VM_IO | VM_PFNMAP`）なので `get_user_pages` はこれを拒みます。`process_vm_readv` と
  `process_vm_writev` は `EFAULT`、`PTRACE_PEEKDATA` と `PTRACE_POKEDATA` は `EIO`、
  `MADV_POPULATE_READ` と `MADV_POPULATE_WRITE` は `EINVAL` です。ディスクリプタが閉じられても
  イベントを数え続けさせます。最後にアンマップされると、バッファと課したものは
  なくなります。これはイベントのファイルのマッピングで、`/proc/<pid>/maps` と `MMAP2`
  の記録は、ディスクリプタの `fstat` が示すデバイスと inode（無名 inode のもの）を付けて
  `anon_inode:[perf_event]` と示します。Linux の `VM_PFNMAP` のマッピングの規則
  （`perf_mmap_vmops`）に従い、データページは読み込み専用で、書き込むと `SIGBUS` です。
  一部だけのアンマップ、上へのマップ、移動、保護やほかのフラグの変更、封印はできません
  （`EINVAL`）が、呼び出しで変わらない一部なら受け付けます。コアの mm が支えるメモリでは
  ないので、`MADV_DOFORK` と `MADV_DODUMP` は受け付けず、`MADV_DONTNEED` と
  `MADV_DONTNEED_LOCKED` にページを渡さず（`EINVAL`）、`mlock` してもロックされません。
  ユーザーページは `struct perf_event_mmap_page` で、バージョン 0、
  `size` 96、データのオフセットと大きさ、`cap_bit0_is_deprecated` があり
  `cap_user_rdpmc` はなく、インデックス 0、そしてシーケンスロックの 2 回の増加の間に
  数と有効な時間と動いた時間があります。これらは `mmap`、イベントの有効化、
  リセットのとき、そしてスレッドが眠りやほかの CPU への移動の後でまた動くとき、
  つまり Linux がイベントをスケジュールするとき（`perf_swevent_add`、時計の `add`）に更新し、
  眠らないシステムコールでは変わりません。`PERF_EVENT_IOC_SET_OUTPUT` と、開くときに
  グループのディスクリプタで指す `PERF_FLAG_FD_OUTPUT` は、Linux の
  `perf_event_set_output` と同じく、イベントの出力をほかのイベントのバッファへ向けます。
  相手はイベントで（`EBADF`）、同じイベントではなく、同じ CPU の、すべての CPU の
  イベントなら同じタスクのもので、時計と `write_backward` が同じで、自分のものか
  書き込み先のバッファを持たなければなりません。イベント自身のバッファをマップして
  いるときも断ります（`EINVAL`）。-1（`SET_OUTPUT` だけ）は出力先をなくします。こうした
  イベントはユーザーページを共有しますが、マップすると `EBUSY`（大きさが違えば
  `EINVAL`）で、バッファの最後のマッピングがなくなると、書き込んでいたイベントは
  どれも自由になります。サンプリングするイベントは、Linux の `perf_swevent_event` と
  `perf_swevent_hrtimer` と同じく、オーバーフローのたびに `PERF_RECORD_SAMPLE` を
  バッファへ書きます。`sample_period` 回ごと、`PERF_SAMPLE_PERIOD` ならそれぞれ（周期 1）、
  `cpu-clock` と `task-clock` は数えたナノ秒の周期ごとで、少なくとも 10 µs ごとです。
  `freq` では、クロックの周期は 1 秒を頻度で割ったもので、ほかのイベントの周期は 1 から
  始まり、数える速さへ 8 分の 1 ずつ近づきます（`perf_adjust_period`）。サンプルは
  `sample_type` の求めるフィールドを `perf_output_sample` の順に持ちます。識別子、
  アドレス、開いたタスクの PID 名前空間でのプロセスとスレッド、イベントの時計での時刻、
  ID とストリーム ID、CPU、周期、`PERF_SAMPLE_READ` の読む値（`PERF_FORMAT_GROUP`
  ならグループのもの）、コールチェーン（`PERF_CONTEXT_USER`、アドレス、`rbp` の
  連なりがたどる戻りアドレスで、`sample_max_stack` まで。0 なら `perf_event_max_stack`
  （127）で、それより多いと `EOVERFLOW`）、空の raw データ、マスクのユーザーレジスタ、
  ページがメモリにある限りのユーザースタックの写し、そして残りはソフトウェアイベントの
  とおりです（重みなし、データソースは `PERF_MEM_NA`、ルートの cgroup）。記録は読み手が
  空けたところ（`data_tail`）まで、前へ、`write_backward` なら 0 から後ろへ書かれます。
  入らない記録は失われて数えられ、次に入る記録の前に、それらの数の `PERF_RECORD_LOST`
  が、`sample_id_all` の足す `sample_id` を付けて書かれます。読み取り専用でマップした
  バッファは中身を上書きし、何も失いません。`PERF_EVENT_IOC_PAUSE_OUTPUT` はバッファを
  止め、また動かし（バッファがないか、データページがなければ `EINVAL`）、止まっている
  バッファは受け取らない記録を失ったものと数えます。引き継いだイベントは、元のイベントの
  バッファへ書きます。`wakeup_events` 回のサンプルごと、`watermark` なら
  `wakeup_watermark` バイトごと（ないときはデータの半分）に、バッファは `poll` や
  `epoll` で待つものを起こします。そのとき一度だけ読める（`POLLIN`）ようになり、
  `perf_poll` が起こされた状態を取るので、次まではまた読めません。バッファのない
  イベントと、タスクが終わり引き継いだイベントも残っていないイベントは、切れています
  （`POLLHUP`）。`O_ASYNC` では、オーバーフローのたびに、バッファがあってもなくても、
  ファイルの持ち主（`F_SETOWN`）へ `POLL_IN` を知らせ、`F_SETSIG` のシグナルは
  `si_code`、`si_band`、`si_fd` を持ちます。`sigtrap` では、オーバーフローはスレッドに
  `TRAP_PERF` の SIGTRAP を送り、`si_perf_data` と `si_perf_type` に `sig_data` と
  イベントの型を、`si_addr` に（`PERF_SAMPLE_ADDR` のサンプルと同じ）フォルトのアドレスを、スレッドがそれをブロックしていれば `TRAP_PERF_FLAG_ASYNC` を
  持たせます。それを求めるイベントは、`perf_iterate_sb` が渡すように、サイドバンドの記録を
  受け取ります。記録を作るスレッドの CPU の有効なイベント（pid が -1。どのプロセスの
  スレッドでも）、次にそのスレッドを数えるイベントの順で（`EXIT` はスレッドのものが先）、
  どちらも新しいものからで、そのスレッドの `sample_id` が付きます。マッピングの記録は、有効か
  どうかによらず `mmap` か `mmap_data` のあるイベントが開いている間だけです（`nr_mmap_events`。
  `mmap2` だけでは数えられません）。実行できるマッピングの `PERF_RECORD_MMAP`（`mmap`）か
  `MMAP2`（`mmap2`）と、`mmap_data` ではほかのマッピングのもの
  （`PERF_RECORD_MISC_MMAP_DATA`）を、`mmap`、`brk` が伸ばしたとき、`shmat`、
  `remap_file_pages`、`mprotect`（保護を変えた VMA ごとに順に）が残した、隣と合わさった
  VMA について書きます。アドレス、長さ、オフセット（ファイルのもの、プライベートな
  無名メモリーではアドレス）を、`MMAP2` ではさらにファイルのデバイスと inode、保護と
  共有、`d_path` が与える名前（`[heap]`、`[stack]`、`//anon`、共有の無名メモリーでは
  `/dev/zero (deleted)`）を持ちます。`perf record` が既定で求めるように `build_id` が
  あれば、ELF の実行ファイルか共有オブジェクトの `MMAP2` の記録は、デバイスと inode の
  代わりに GNU のビルド ID を与えます（`PERF_RECORD_MISC_MMAP_BUILD_ID`。大きさ、
  3 バイトの 0、20 バイト）。Linux の `build_id_parse_nofault` と同じく、最初の 256 個の
  プログラムヘッダーの `PT_NOTE` から探します。Linux はページキャッシュしか読まないので、
  秘密のメモリーや、tmpfs のファイルや memfd が持たないページからは与えません。
  `PERF_RECORD_COMM`（`comm`）は `PR_SET_NAME`、
  `/proc/<pid>/comm` への書き込み（書き込んだスレッドを数えるイベントへ、名前を変えた
  スレッドのものを）、`execve`（`PERF_RECORD_MISC_COMM_EXEC`）で書き、`execve` はそのあと新しい
  プログラムのスタックとマッピングを書きます。`PERF_RECORD_FORK` と `EXIT`
  （`task`、またはほかのどれか）は、スレッドが作られたときと終わったときに書きます。
  `namespaces`（`CAP_PERFMON` が要ります）では、スレッドの名前空間の
  `PERF_RECORD_NAMESPACES` を書きます。net、uts、ipc、pid、user、mnt、cgroup の
  `/proc/<pid>/ns` のファイルそれぞれのデバイスと inode を含みます。新しいスレッドや子のものは
  作ったスレッドが書きます。スレッドのものは、成功した `unshare` のたびに（新しい名前空間が
  なくても）、また `setns` のたびに書きます。
  `context_switch` では、スレッドが眠るたびに `PERF_RECORD_SWITCH`（CPU のイベントには、
  代わりに動いたスレッドを含む `SWITCH_CPU_WIDE`）を書きます。
  `PERF_RECORD_MISC_SWITCH_OUT` の付いたものと、ふたたび動くときの付かないものの二つです。
  新しいスレッドや子が初めて動くときには、付かないものを一つだけ書き、
  継承したイベントがそれを受け取ります。
  `cpu-clock` と `task-clock` のイベントは、ティックの割り込みが
  `perf_event_max_sample_rate` を `HZ` で割った数に届くと次のティックまで抑えられ、
  そのあいだは数えません。グループのリーダーの `PERF_RECORD_THROTTLE` と `UNTHROTTLE`
  （時刻、ID、`stream_id`）を書きます。グループのほかのクロックも止まり
  （`perf_event_throttle_group`）、その時間を数えず、サンプリングするものは、リーダーも、
  そのあいだは発火せずに周期の初めからやり直します。
  ディスクリプタのリンクは
  `anon_inode:[perf_event]` で、読み書きで開かれ、書き込みは `EINVAL` です。ないものは
  [制限](./limitations) を参照してください。

- `bpf` は、プログラムとマップの型の情報である BTF を Linux master と同じく読み込みます（`BPF_BTF_LOAD`）。
  型の種類は `BTF_KIND_LOCSEC` までのすべてで、ヘッダーには layout セクションがあってもなくてもよく、その
  中身は見ません。検査の順とログは master のものです。まずフラグと `btf_token_fd` より後ろのフィールド
  （`EINVAL`）、ログの置き場所（`EINVAL`）、トークン（ディスクリプタがなければ `EBADF`、あれば `EINVAL`。
  ここにトークンはありません）、`CAP_BPF`（`EPERM`）、16 MiB を超える大きさ（`E2BIG`）を確かめ、次に
  ヘッダーとセクション、型を一つずつ、そして型が指すものを ID の順に、ただし構造体、共用体、配列をほかの型より先に
  確かめます。名前は 4,096 バイトまでで、場所の番地の型はセクションの名前を持てます。ポインターから構造体への
  道を通らずに自分へ戻る型は `EEXIST`（"Loop detected"）、まだ確かめていない型が 32 を超えて続く鎖と、
  1,048,574 を超える数の型は `E2BIG` です。ログのレベルがあれば、ログにはヘッダーとすべての型、断る理由が
  入ります。ディスクリプタは close-on-exec で、読み込み用に開かれますが、読むと `EINVAL` です。リンクは
  `anon_inode:btf` で、fdinfo には `btf_id` があります。`BPF_OBJ_GET_INFO_BY_FD` は、`btf_size` が求める
  だけの中身と、全体の大きさ、ID、空の名前を返します。`BPF_BTF_GET_NEXT_ID` と `BPF_BTF_GET_FD_BY_ID` は
  `CAP_SYS_ADMIN` に、ID で BTF を見つけさせます。BTF から作られるものはケース
  bpf-btf-object が Linux と、確かめる内容は `latest` のケース bpf-btf-types、bpf-btf-header、
  bpf-btf-random が Linux 7.4 と比べます。[そのあと master で変わった所](./limitations)は除きます。次の項のとおりプログラムは BTF を
  使えます。マップの型は[実装中](./limitations)です。

- `BPF_PROG_LOAD` は、プログラムの BTF（`prog_btf_fd`）と関数の型（`func_info`）を Linux master と同じく
  受け取ります。ディスクリプタを見るのは、関数、行、再配置のどれかのレコードがあるときだけです（なければ
  `EBADF`、BTF でなければ `EINVAL`）。レコードは 8 から 252 バイトの 4 の倍数で（"invalid func info rec size
  %u"）、先頭の 8 バイトより後ろは 0 です（`E2BIG`、"nonzero tailing record in func info"）。最初のレコードは
  命令 0 に、続くレコードは前のものより後ろにあり、どれも `BTF_KIND_FUNC` を指します（"invalid type id %d in
  func info"）。次に、レコードの場所は呼び出し先と同じく関数の始まりになり、レコードはすべての関数に一つずつ
  要ります（"number of funcs in func_info doesn't match number of subprogs"）。ログには関数の名前が出ます。
  `BPF_OBJ_GET_INFO_BY_FD` は BTF の ID と、書き換えたあとの関数の場所でのレコードを返します。`CAP_BPF` が
  なければレコードは 0 個です。BTF はプログラムがある間なくなりません。ケース bpf-prog-btf-information と、
  `latest` のケース bpf-prog-btf-attributes、bpf-prog-btf-functions、bpf-prog-btf-random で Linux と比べます。
  関数の型が言う引数と戻り値は、[実装中のもの](./limitations)にだけ関わります。

- `BPF_PROG_LOAD` は、プログラムのソースの行（`line_info`）も Linux master と同じく受け取ります。レコードは
  16 から 252 バイトの 4 の倍数で（`EINVAL`）、先頭の 16 バイトより後ろは 0 です（`E2BIG`、"nonzero tailing
  record in line_info"）。レコードの場所は順に大きくなってプログラムの中にあり、64 ビット定数の後半ではなく、
  行の文とファイルの名前は BTF の文字列の中にあり、どの関数にも始まりの行が要ります（"missing bpf_line_info
  for func#%u"）。ログには、別の行が始まる命令の前にソースの行を書きます（"; return sub(); @ file.c:12"）。
  拒否の説明は、関数、ファイル、行、桁を示し、前後 2 行と、行の文の下の印を書きます。
  `BPF_OBJ_GET_INFO_BY_FD` は、書き換えたあとの命令の場所でのレコードを返します。命令がなくなったレコードは、
  次の命令にレコードがなければその命令のものになります。`latest` のケース bpf-prog-btf-lines、
  bpf-prog-btf-sources、bpf-prog-btf-lines-random と、ケース bpf-prog-btf-information で Linux と比べます。

- `bpf` は、Linux の `kernel/bpf/syscall.c`、`arraymap.c`、`hashtab.c`、`bpf_lru_list.c`、
  `lpm_trie.c`、`queue_stack_maps.c`、`bloom_filter.c` と同じくマップを持ちます。どのコマンドも、まず union のサイズ（1 ページより大きいか、Linux master の 168
  バイトより先に 0 でないバイトがあれば `E2BIG`）と、コマンド自身のフィールドより先
  （`CHECK_ATTR`、`EINVAL`）を確かめます。`BPF_MAP_CREATE` は `BPF_MAP_TYPE_ARRAY`
  （4 バイトのキーで、どの要素も初めからあって 0）か `BPF_MAP_TYPE_HASH` を、Linux の検査の
  順に作ります。BTF の型 ID、`map_extra`、NUMA ノード（0 の一つです。-1 はどれでもよいという意味です）、型、型ごとのサイズと
  フラグ（`EINVAL`。大きすぎるハッシュの要素は `E2BIG`、`CAP_SYS_ADMIN` なしの
  `BPF_F_ZERO_SEED` は `EPERM`）、マシンの `kernel.unprivileged_bpf_disabled`
  （root が書くまでは Linux の既定の 2。0 でなければマップには `CAP_BPF` か
  `CAP_SYS_ADMIN` が要ります、`EPERM`）、名前（英数字、`_`、`.`）、
  BTF（まだ受け取りません、`EINVAL`）、`BPF_F_RDONLY` と `BPF_F_WRONLY` の
  両方（`EINVAL`）の順です。ディスクリプタは close-on-exec で、`BPF_F_RDONLY` と
  `BPF_F_WRONLY` に従って読み込み、書き込み、その両方で開かれ、リンクは
  `anon_inode:bpf-map`、読み書きは `EINVAL` です。`BPF_MAP_LOOKUP_ELEM`、`UPDATE_ELEM`
  （`BPF_ANY`、`BPF_NOEXIST`、`BPF_EXIST`。いっぱいのハッシュと配列の終わりより先の
  添字は `E2BIG`）、`DELETE_ELEM`（配列では `EINVAL`）、`GET_NEXT_KEY`、
  `LOOKUP_AND_DELETE_ELEM`（配列ではカーネルの `ENOTSUPP`、524）、`BPF_MAP_FREEZE`
  （どのディスクリプタからの書き込みも止めるので、2 回目も `EPERM`）は、ディスクリプタのアクセスを
  要ります（`EPERM`）。バッチのコマンドは、数を指定して検索、更新、削除、検索して削除を行い、
  `count` を書き戻します（配列は削除できません、`ENOTSUPP`）。キーや値がマップされていない
  ページにかかると、そのページの前までを書き、`count` を 0 のまま `EFAULT` になります。ハッシュは
  `out_batch` を `count` の前に、配列は後に書きます。`BPF_OBJ_GET_INFO_BY_FD` は
  マップの `struct bpf_map_info` を求められた長さまで返します（ディスクリプタがなければ
  `EBADFD`、マップでなければ `EINVAL`）。呼び出し側の構造体から読むのは `hash` と
  `hash_size` だけで、Linux の master（458575e1f2dd から）と同じく、それぞれ長さにまるごと入るときだけ
  読みます。そのため、マップが何も持たないフィールド（マップの BTF、オフロード先のデバイス）は 0 で、
  マップされていないページにかかる構造体は、そのページの前までを書いて `EFAULT` になります。`hash` は配列の値の SHA-256 を
  求めます。値はそれぞれ 8 の倍数のバイト数を取り、マッピングが値の後ろに書いたバイトも入ります。
  `hash_size` は 32 で、ほかの型のマップにはありません（`EINVAL`）。配列は凍結していなければ
  なりません（`EPERM`）。凍結した配列にもプログラムは書けるので、求められるたびに計算し直します。
  ほかのフィールドより先に書き、書けなければ何も続けて書かずに `EFAULT` です。プログラムは最後に
  求めたものをマップ自身の構造体の先頭で読み、一度も求めていなければ 0 です。`LOOKUP_ELEM` や
  `LOOKUP_AND_DELETE_ELEM` の値、`GET_NEXT_KEY` のキーがマップされていないページにかかるときも、
  そのページの前までを書いて `EFAULT` になります。`LOOKUP_AND_DELETE_ELEM` はそのとき要素を
  もう取り出しています。どのマップにもマシンの ID があり、Linux の
  `idr_alloc_cyclic` と同じく 1 から順に渡され、マップの最後の参照がなくなると空きます。
  `BPF_MAP_GET_NEXT_ID` は `start_id` より後の最初の ID を返し（最後より後は `ENOENT`、
  `INT_MAX` からは `EINVAL`）、`BPF_MAP_GET_FD_BY_ID` はマップの新しい close-on-exec の
  ディスクリプタを `open_flags`（`BPF_F_RDONLY` か `BPF_F_WRONLY`）に従って開きます
  （どのマップの ID でもなければ `ENOENT`）。どちらも、フィールドを確かめた（`EINVAL`）あとで
  `CAP_SYS_ADMIN` が要ります（`EPERM`）。`BPF_PROG_BIND_MAP` はマップをプログラムの
  マップに加えます。プログラムがある間は、マップ自身のディスクリプタを閉じても、マップとその ID が
  残ります。すでにプログラムのマップにあるものはそのままです。`flags` は 0 でなければならず
  （`EINVAL`）、プログラムやマップでないディスクリプタは `EBADF` か `EINVAL` で、プログラムのものを
  先に確かめます。プログラムにもマップとは別の ID があり、同じように渡され、空きます。
  `BPF_PROG_GET_NEXT_ID` は `BPF_MAP_GET_NEXT_ID` と同じく `start_id` より後の最初の ID を返し、
  `BPF_PROG_GET_FD_BY_ID` はプログラムの新しい close-on-exec のディスクリプタを読み書きで開きます
  （どのプログラムの ID でもなければ `ENOENT`）。こちらは `open_flags` を取らないので、`prog_id` より
  後ろのバイトは `EINVAL` です。どちらも、その確認のあとで `CAP_SYS_ADMIN` が要ります（`EPERM`）。
  `BPF_OBJ_GET_INFO_BY_FD` は、JIT のないカーネルと同じくプログラムの `struct bpf_prog_info` を
  返します。型、ID、tag、名前、ライセンス、ロードした人とロードした時刻、`nr_map_ids` が求める数までの
  マップの ID（`BPF_PROG_BIND_MAP` で足したものは最後）、verifier がたどった命令の数、Linux の
  レコードの大きさ、そして関数一つと tag 一つで、tag は求められれば `prog_tags` に書きます。
  `attach_btf_id` より後ろの 0 でないバイトは、master とテストのマシンのカーネルと同じく `E2BIG` で、
  Linux と違うレコードの大きさは `EINVAL` です。`CAP_BPF` がなければ、書き出せるものの長さと数は
  0 です。マップが取るメモリは、Linux master が x86-64 で与えるものです。配列は 304 バイトのヘッダーと、8 バイトに切り上げたすべての値です（マップできる
  ものはそれぞれをページに揃えます）。ハッシュは
  832 バイトのヘッダー、バケット一つに 16 バイト（`max_entries` を 2 のべき乗に切り上げた数。
  2^31 を超えるエントリや 4 GiB を超えるバケットは `E2BIG`）と要素で、要素は 16 バイト（キーが 8 バイトより
  長ければ 24 バイト、LRU ハッシュでは 48 バイト）と、
  それぞれ 8 バイトに切り上げたキーと値です。事前に確保するものはすべての要素と CPU ごとに
  予備を一つ、それを指す CPU ごとの 8 バイトを、`BPF_F_NO_PREALLOC` では持っている要素と
  一つにつき 8 バイトを数えます。そのメモリがマシンのメモリ（`sysinfo` の 4 GiB）を、
  `vmalloc` と同じ確かめ方で超えるマップは `ENOMEM` です。ホストに置くメモリがない大きさの値を
  探すときと更新するときも `ENOMEM` です。fdinfo には `map_type`、
  `key_size`、`value_size`、`max_entries`、`map_flags`、`map_extra`、`memlock`
  （そのメモリ）、`map_id`、`frozen` があります。`BPF_F_MMAPABLE` を付けて作った配列は、
  Linux の `bpf_map_mmap` と `array_map_mmap` と同じく `mmap` できます。値の共有の
  マッピングで、値は `value_size` を 8 バイトに切り上げた間隔で並び、システムコールと
  プログラムが読み書きするものを見せます。マッピングは、ページに切り上げた値の終わりより先には
  届きません（`EINVAL`）。ほかのマップの型はカーネルの `ENOTSUPP`（524）、フラグのない配列は
  `EINVAL` です。プライベートなマッピングと、読み込みだけで開いたディスクリプタの共有の
  マッピングも `EINVAL`、書き込みだけで開いたディスクリプタのマッピングは `EACCES`、実行する
  マッピングは `EPERM` です。書き込むマッピングは、凍結したマップ（`EPERM`）と
  `BPF_F_RDONLY_PROG` を付けて作ったマップ（`EACCES`）にはできず、それがある間は、子のコピーも
  含めて `BPF_MAP_FREEZE` が `EBUSY` です。VMA は `/proc/<pid>/maps` で
  `anon_inode:bpf-map` と名付けられ、`VM_DONTEXPAND`、`VM_DONTDUMP`、`VM_MIXEDMAP` で、
  実行することはなく、書き込むようにマップしたものでなければ書き込みません（`mprotect` は
  `EACCES`）。マップのディスクリプタが閉じたあとも、マップを持ち続けます。`BPF_MAP_TYPE_LRU_HASH` は、いっぱいに
  なると `E2BIG` にせず、新しいキーのために一つのキーを手放すハッシュで、手放すキーは Linux の
  `bpf_lru_list.c` と同じ選び方です。要素は空き、active、inactive のリストと、CPU の
  ローカルな空きと保留のリストのあいだを動くので、手放すキーは、更新が拒まれたときや
  キーを置き換えたとき（どちらも先に要素を取ります）も Linux と同じです。どのユーザーでも
  マップを作れる設定でも `CAP_BPF` が要り（`EPERM`）、いつも事前に確保され
  （`BPF_F_NO_PREALLOC` は `ENOTSUPP`）、`BPF_F_NO_COMMON_LRU` では CPU ごとにリストを持ちます
  （`max_entries` を CPU の数の倍数に切り上げ、どの CPU も同じ数です。`BPF_F_NUMA_NODE` で
  -1 でないノードを選ぶと `EINVAL`）。メモリは予備のない要素だけを数えます。`BPF_MAP_TYPE_QUEUE` と
  `BPF_MAP_TYPE_STACK` は、Linux の `queue_stack_maps.c` と同じく、キーのない値を持ちます
  （`key_size` は 0 で、null でないキーのポインタは `EINVAL`）。`UPDATE_ELEM` は積み
  （いっぱいなら `E2BIG`。`BPF_EXIST` ならいちばん古い値を手放して場所を空けます。
  `BPF_NOEXIST` は `EINVAL`）、`LOOKUP_ELEM` は見るだけ、`LOOKUP_AND_DELETE_ELEM` は
  取り出します。キューはいちばん古い値を、スタックはいちばん新しい値を返します（なければ
  `ENOENT`）。`DELETE_ELEM` と `GET_NEXT_KEY` は `EINVAL`、バッチのコマンドは
  `ENOTSUPP` です。`CAP_BPF` が要り、フラグは `BPF_F_NUMA_NODE` とアクセスのものだけで、
  4 MiB を超える値と、`max_entries` と値の大きさの積が 32 ビットを超えるものは、Linux
  master と同じく `E2BIG` です。304 バイトのヘッダーと `max_entries + 1` 個の値の場所を
  取ります。`BPF_MAP_TYPE_BLOOM_FILTER` も、Linux の `bloom_filter.c` と同じく、キーのない
  値を取ります。`UPDATE_ELEM`（`BPF_ANY` だけ）はハッシュごとにビットを立て（ハッシュの数は
  `map_extra` の下位 4 ビットで、0 なら 5。それより上のビットは `EINVAL`）、`LOOKUP_ELEM`
  は値を読んで、どのビットも立っているかを答えます（そうでなければ `ENOENT`。何も書き
  戻しません）。ハッシュは Linux も使う Bob Jenkins の lookup3 で、値が 32 ビットの
  ワードの並びならそのワードの、そうでなければバイトのハッシュです。シードはランダムか、
  `BPF_F_ZERO_SEED` なら 0 です。そのため、0 のシードの
  フィルタは Linux と同じ偽陽性を返します。ビットの数は `max_entries` とハッシュの数の積の
  7 / 5 倍を、64 以上の 2 のべき乗にしたものです（2^31 を超えれば 2^32）。`DELETE_ELEM` と
  `GET_NEXT_KEY` は `EOPNOTSUPP`、`LOOKUP_AND_DELETE_ELEM` とバッチのコマンドは
  `ENOTSUPP` です。`CAP_BPF` が要り、304 バイトのヘッダーと、8 バイトのワードにした
  ビットを取ります。`map_extra` は fdinfo と `bpf_map_info` に出ます。
  `BPF_MAP_TYPE_LPM_TRIE` は、Linux の `lpm_trie.c` と同じくプレフィックスを持ちます。キーは
  プレフィックスの長さ（`u32`）と、上位のバイトから並べた 1 から 256 バイトのデータで、
  `LOOKUP_ELEM` はキーを含むいちばん長いプレフィックスの値を返します（なければ `ENOENT`。
  データのビット数を超えるプレフィックスの長さも `ENOENT`）。`GET_NEXT_KEY` は Linux と
  同じ順でキーを返します。一方がもう一方を含む二つのプレフィックスでは、より細かいほうが
  先で、そうでなければ最初に違うビットが 0 のほうが先です（キーがないとき、
  データのビット数を超えるプレフィックスの長さのとき、どの要素のキーでもないときは最初から
  返します）。どのキーも、プレフィックスより後ろのバイトは最後の更新で与えられたものです。
  `UPDATE_ELEM` は `BPF_ANY`、`BPF_NOEXIST`、`BPF_EXIST` を取り（ほかのフラグとデータの
  ビット数を超えるプレフィックスの長さは `EINVAL`、いっぱいなら `ENOSPC`）、`DELETE_ELEM` は
  同じプレフィックスを消し（なければ `ENOENT`）、`LOOKUP_AND_DELETE_ELEM` とそのバッチは
  `ENOTSUPP` で、ほかのバッチのコマンドは次のキーをたどります。`CAP_BPF` と
  `BPF_F_NO_PREALLOC` が要り、フラグはそれと `BPF_F_NUMA_NODE` とアクセスのものだけで、
  値は 1 バイトから 4 MiB より 280 バイト小さい大きさまでです（`EINVAL`）。メモリは要素ごとに、
  20 バイトとデータを 8 バイト単位に切り上げたものと値で、ヘッダーと中間のノードは数えません。
  `BPF_MAP_TYPE_ARRAY_OF_MAPS` と `BPF_MAP_TYPE_HASH_OF_MAPS` は、Linux の `map_in_map.c` と
  同じくほかのマップを持ちます。値は 4 バイトのディスクリプタで（ほかの大きさは `EINVAL`）、
  `inner_map_fd` のマップが、持つマップの手本になります（ディスクリプタがなければ `EBADF`、
  マップでなければ `EINVAL`、マップのマップは一段だけなので `EINVAL`）。型、キーと値の大きさ、
  フラグが手本と同じマップが合い、配列は、手本に `BPF_F_INNER_MAP` がなければ要素の数も
  同じでなければなりません（合わなければ `EINVAL`）。`UPDATE_ELEM` はそのようなマップの
  ディスクリプタを取り、`LOOKUP_ELEM` は要素が持つマップの ID を返します。外側のマップは、
  ディスクリプタが閉じたあとも、消されるか置き換えられるまでマップを持ち続けます。
  マップの配列は `BPF_ANY` だけを取り（ディスクリプタを見る前に `EINVAL`）、インデックスは
  `max_entries` より小さくなければなりません（`E2BIG`）。マップを持たないインデックスは
  `ENOENT` で、次のキーは配列と同じです。バッチの検索はマップを持たないインデックスを飛ばし、
  バッチの削除はありません（`ENOTSUPP`）。`BPF_F_RDONLY_PROG`、`BPF_F_WRONLY_PROG`、
  `BPF_F_MMAPABLE`、`BPF_F_INNER_MAP` は取りません（`EINVAL`）。マップのハッシュは、
  フラグより先にディスクリプタを見ます。フラグはハッシュと同じです。ハッシュのバッチの
  コマンドを持ちますが `LOOKUP_AND_DELETE_ELEM` はなく（`ENOTSUPP`）、事前に確保するときも
  予備の要素は数えません。どちらも `CAP_BPF` は要りません。`BPF_MAP_TYPE_PROG_ARRAY` は、
  マップの配列がマップを持つのと同じようにプログラムを持ちます。値はプログラムの 4 バイトの
  ディスクリプタで、フラグも `BPF_ANY` だけを取ることも同じで、`LOOKUP_ELEM` はプログラムの ID を
  返します。値として、またはそれを名指すプログラムの読み込みとして最初に出会ったプログラムが
  持ち主になり（fdinfo の `owner_prog_type` と `owner_jited`）、ほかのプログラムは持ち主と同じ型と
  アタッチの型でなければなりません（`EINVAL`）。`bpf_tail_call` 以外の helper はこれを取らず、
  バッチのコマンドはなく、マップのマップの手本にもなりません（`ENOTSUPP`）。`CAP_BPF` が要り、
  最後のディスクリプタかピンがなくなると持っているプログラムを手放します（そのプログラムが
  この配列を持っていることもあるからです）。
  `excl_prog_hash` を付けて作った
  マップは、Linux master と同じく、どのマップの内側のマップにもなりません（`ENOTSUPP`）。
  テストのマシンの Linux 7.0 は受け入れます。`BPF_F_RDONLY` と `BPF_F_WRONLY` はマップではなく
  ディスクリプタのものなので、Linux の `bpf_map_flags_retain_permanent` と同じく、
  `map_flags`（fdinfo、`bpf_map_info`、手本）には入りません。ないものは
  [制限](./limitations) を参照してください。

- `BPF_OBJ_PIN` は BPF ファイルシステムのファイルにマップかプログラムを残し、`BPF_OBJ_GET` は
  そのディスクリプタを再び返します。Linux の `bpf_obj_pin_user` と `bpf_obj_get_user` と同じです。
  BPF ファイルシステムは `mount` か `fsopen` で作る型 `bpf` のマウントです。`FS_USERNS_MOUNT`
  ですが、最初のユーザー名前空間の外からは `bpf_fill_super` がそこでの `CAP_SYS_ADMIN` を
  求めます（`EPERM`）。`uid`、`gid`、`mode` がルートを決め、既定は 0777 とスティッキービット
  です。共通のスーパーブロックのフラグが効き、ほかのオプションは Linux と同じく無視します。
  `delegate_cmds`、`delegate_maps`、`delegate_progs`、`delegate_attachs` は、Linux master の
  UAPI の列挙の名前（大文字小文字を問わず、`BPF_`、`BPF_MAP_TYPE_`、`BPF_PROG_TYPE_` の
  接頭辞を除いたもの）、数（`EINVAL`、`ERANGE`）、`any` を `:` でつないで受け取り、
  それぞれのビットを足し合わせます。`CAP_SYS_ADMIN` を求めます（`EPERM`）。mountinfo は `bpf_show_options` と同じく、マウントの
  ルートの今の所有者とモード（`chmod` や `chown` のあとのもの）に続けて、名前か `any` で
  見せます。`statfs` は `BPF_FS_MAGIC` で、大きさも inode もなく、
  マウントし直しはスーパーブロックのフラグだけを変えます。どちらのコマンドも自分のフラグ
  （`BPF_F_PATH_FD`、取得では `BPF_F_RDONLY` か `BPF_F_WRONLY` のどちらか一方）だけを受け取り、
  `path_fd` は `BPF_F_PATH_FD` があるときだけです（`EINVAL`）。ピンは、どのアクセスのものでも
  マップのディスクリプタか、プログラムのディスクリプタ（ほかは `EINVAL`）を取り、次に
  新しい名前（`EEXIST`、後ろにスラッシュがあれば `ENOENT`）を、書き込めるマウント（`EROFS`）の
  BPF ファイルシステムのディレクトリ（ほかは `EPERM`）で、スレッドが書き込めるもの（`EACCES`）に
  作ります。作るのは、umask を除いたモード 0600 の、スレッドのものの通常のファイルで、
  ディスクリプタがなくなっても、名前がある間はマップかプログラム（とプログラムが使うマップ）を
  持ちます。取得はパスのリンクをたどり、ファイルに求めるアクセス（`EACCES`）と、
  ファイルがマップかプログラムを持つこと（ほかのファイルは `EACCES`）を求めます。マップの新しいディスクリプタはそのアクセスを持ち、
  プログラムのものは求めたアクセスによらず読み書きです。どちらのコマンドもケーパビリティは
  要りません。ファイルを開くと `EIO` で、これは Linux の `bpffs_obj_fops` がプログラムと、
  見せる BTF のないマップに返すものです。
  ディレクトリは `bpf_dir_iops` と同じくディレクトリ、シンボリックリンク、ハードリンク、
  名前の変更を作り、ほかのファイルは作りません。新しい通常のファイルは `EOPNOTSUPP`、ノード
  （FIFO、ソケットの `bind`）は `EPERM`、`O_TMPFILE` は `EOPNOTSUPP` です。ない名前で
  ドットを含むものは、モードのビットがあるディレクトリでそれを探すどの経路でも `EPERM` で、
  `stat`、`open`、`unlink` でもそうです（`bpf_lookup`）。そこへの経路の `EACCES` が先です。
  ファイルとディレクトリは Linux master の 7.2 からのものと同じく（`bpf_fs_xattr_handlers`）
  `trusted.*` と `security.*` の拡張属性を持ち、ほかは持ちません（`EOPNOTSUPP`）。`security.*`
  は inode ごとに 128 個、値の合計 128 KiB までで、置き換える前に新しいものを数えます
  （`simple_xattr_set_limited`、`ENOSPC`）。

- `BPF_PROG_LOAD` はソケットフィルター（`BPF_PROG_TYPE_SOCKET_FILTER`）を読み込み、
  Linux と同じく検証器で確かめます。アタッチしたソケットで、インタープリタが
  動かします（下を参照）。引数は Linux の
  `bpf_prog_load` と同じく、master の順に同じエラーで確かめます。最初はログの引数です
  （サイズのないバッファとバッファのないサイズ、レベルのないバッファ、知らないレベルは
  `EINVAL`。テストのマシンのカーネル、Ubuntu の Linux 7.0 は検証器を始めるときに確かめます）。
  続いて、コマンドより先のフィールド（`EINVAL`）、プログラムのフラグ（`EINVAL`）、トークンの
  ディスクリプタ（ないものは `EBADF`、ほかのファイルは `EINVAL`。ここにトークンはありません）、
  `CAP_BPF` のないときの `kernel.unprivileged_bpf_disabled`（`EPERM`）、命令の数（0 か、
  `CAP_BPF` なしで 4096、ありで 1,000,000 を超えると `E2BIG`）、ソケットフィルターと cgroup
  skb 以外の型の `CAP_BPF`、それを求める型の `CAP_NET_ADMIN` と `CAP_PERFMON`（`EPERM`。
  どれも `CAP_SYS_ADMIN` で代えられます）、アタッチ先のプログラムか BTF ID、または master の
  複数の関数にアタッチする型（ここではどの型も `EINVAL`）、命令とライセンスの読み込み
  （`EFAULT`）、結び付けるデバイス（`EINVAL`）、そして型です。ソケットフィルター以外の型は、
  それを組み込まずにビルドしたカーネルと同じく `EINVAL` です。名前は、マップと同じく最後に
  確かめます（`EINVAL`）。
  `BPF_F_STRICT_ALIGNMENT` があり `BPF_F_ANY_ALIGNMENT` がないとき、検証器は Linux の
  `check_ptr_alignment` と同じく、どのアクセスも大きさに揃っていることを求めます。
  コンテキスト（"misaligned context access off %s+%d size %d"）、マップの値
  （"misaligned value access ..."）、null を確かめる前のルックアップの結果、スカラー
  （"misaligned access ..."。アクセスを断る前に確かめます）を通したアクセスで、どれも
  `EACCES` です。スタックと `BPF_ATOMIC` は、フラグにかかわらず揃っていなければなりません。

- 検証器（`kernel/bpf/verifier.c`）は、テストが知る二つのカーネル、master と 7.0 の
  どちらも受け入れるプログラムだけを受け入れ、どちらかが断るものは断ります。ただし、
  [制限](./limitations)に master だけの動作として挙げたものは master に従います。最初に構造を
  master の順に確かめます。どれも `EINVAL` です。最後の命令が `BPF_LD_IMM64` の半分でないこと、
  ジャンプがプログラムの中に収まり（"jump out of range from insn %d to %d"）、最後の命令が
  exit かジャンプであること、命令ごとのレジスタ、オペコード（"unknown opcode %02x"）、
  予約フィールド（クラスごとの "... uses reserved fields"）、`BPF_LD_IMM64` の後半、そして
  命令のあいだの辺です。どの命令にも届き（"unreachable insn %d"）、`BPF_LD_IMM64` の
  途中へのジャンプがないことを確かめます。そのあと、最初の命令からのすべての道を、各レジスタの
  中身（R1 はコンテキスト、R10 はフレームポインタ、ほかはまだ何もない）と 2048 バイト（JIT のある Linux master と同じ）の
  スタックとともにたどります。書く前に読んだレジスタ（"R%d !read_ok"、`EACCES`）、
  フレームポインタへの書き込み、即値 0 での割り算と幅を超えるシフト（`EINVAL`）、
  Linux が許すポインタの演算（スタックかコンテキストのポインタへのオフセットの足し算、
  ポインタからポインタの引き算、32 ビットの引き算。スタックのポインタからの引き算と
  32 ビットの足し算は `EACCES`。2^29 を超えるオフセットは `EINVAL`。ほかの演算子は、Linux master と
  同じく、ポインタを何もわからない数にします）、スタックへの
  読み書き（大きさに揃っていて 2048 バイトに収まること、`EACCES`）、スタックにまるごと書いて
  まるごと読むポインタ、Linux がわかるところでのスタックからの読み込みの値（書いた 0 か、
  スピルしたスカラーをその先頭からスピル以下の幅で読んだもの。ロードがゼロ拡張か符号拡張
  します）、スカラーを通した読み込み（"R%d invalid mem access 'scalar'"、
  `EACCES`）、exit のときの R0（値は何でもかまいません）です。スカラーについては、Linux
  master と同じく、わかっているビットと、符号なしと符号付きを一つにした値の範囲を下位半分の
  ものとともに持ち、値どうしの間隔も持ちます。ゼロ拡張か符号拡張する幅の
  狭いロードの後、64 ビットか 32 ビットの足し算、引き算、掛け算、AND、OR、XOR、わかっている量の
  シフト、わかっている値での（符号付きかどうかを問わず）割り算と余りの後（32 ビットの結果は 2^32
  未満です）、符号反転、バイトの入れ替え、符号拡張する move の
  後、コピーやスピルを通しても、条件ジャンプの両側でも（大小の比較は両方のオペランドを狭め、
  等しさは二つを同じにし、わかっている値との `!=` や `BPF_JSET` はもう一方の範囲かビットを狭めます。
  32 ビットのジャンプは下位半分を狭めて後の 32 ビットの処理に使い（32 ビットの演算と、64 ビットの
  足し算、引き算、掛け算、ビット演算、32 未満の定数での左シフト、符号反転は下位半分を求め直し、
  下位半分をそのままにするバイトの入れ替えはそれを持ちます）、
  下位半分が制限する分だけレジスタも狭めます。
  ジャンプがレジスタについて教えることは、move、スピル、フィルが作ったそのコピーにも、それに定数を
  足したものにもその分ずらして教えます）
  わかります。これでわかる条件ジャンプは一方へだけ進み、ほかは
  両方をたどります。それぞれの側では、ジャンプからわかったことを使います。Linux と同じく、1,000,000 命令か、
  たどるのを待つジャンプが 8,192 個を超えるとあきらめます（`E2BIG`）。

- プログラムは、Linux の検証器が許すとおりにマップを使えます。マップのディスクリプタの
  `BPF_LD_IMM64`（`BPF_PSEUDO_MAP_FD`）はマップを、その値の `BPF_LD_IMM64`
  （`BPF_PSEUDO_MAP_VALUE`）は要素が一つの配列の値へのポインタを与えます。マップでない
  ディスクリプタは `EBADF` か `EINVAL`（"fd %d is not pointing to valid bpf_map"）、ほかの型の
  値は `EINVAL`、要素が二つ以上の配列の値は `ENOTSUPP`、値の先は `EINVAL` です。同じマップを
  二度名指しても一つで、一つのプログラムが使えるのは 64 個までです（`E2BIG`）。そのポインタ
  からは、マップ自身の構造体をカーネルの BTF が描くとおりに読めます（型によって
  `struct bpf_array`、`bpf_htab`、`lpm_trie`、`bpf_queue_stack`、`bpf_bloom_filter` で、どれも
  `struct bpf_map` から始まります）。マップの名前までの数（型、大きさ、`max_entries`、
  `map_extra`、フラグ、ID、NUMA ノード、名前）は検証器の知らない数になり、実行ではマップの値を
  読みます。構造体の手前（"R%d is %s invalid negative access: off=%d"）、数の終わりの先
  （"access beyond the end of member %s (mend:%u) in struct %s with off %u size %u"）、
  ポインタの一部（"cannot access ptr member %s with moff %u in struct %s with off %u size %u"）
  の読み出しは `EACCES`、書き込みとアトミック操作は "only read from %s is supported"（`EACCES`）です。
  同じ二つの読み込みは、読み込み手の `fd_array` の添字でもマップを名指せます
  （`BPF_PSEUDO_MAP_IDX`、`BPF_PSEUDO_MAP_IDX_VALUE`）。そこのディスクリプタは命令が名指すたびに
  読み、上と同じく確かめます。`fd_array` がなければ `EPROTO`（"fd_idx without fd_array is
  invalid"）、読めなければ `EFAULT` です。`fd_array_cnt` があれば、配列は読み込みの始めに
  命令より先にまとめて読み、そこのマップはどれも、命令が名指さなくてもプログラムのものに
  なります。マップでない要素は "fd %d is not pointing to valid bpf_map or btf"（`EBADF` か
  `EINVAL`）、読めない要素は `EFAULT` です。`excl_prog_hash` を付けて作ったマップは、その
  SHA-256 のプログラムだけのものです。SHA-256 は読み込んだままの命令から、マップのディスクリプタと
  値の中の位置の即値を 0 として求めます。ほかのプログラムが名指すか `fd_array_cnt` で結び付けると、
  "program's hash doesn't match map's excl_prog_hash"（`EACCES`）です。`BPF_PROG_BIND_MAP` は
  Linux と同じくハッシュを比べません。呼べるのは
  `bpf_map_lookup_elem`、`bpf_map_update_elem`、`bpf_map_delete_elem` で、R1 にマップ
  （"R1 type=%s expected=map_ptr"。0 か null かもしれないポインタなら、ポインタが必要なほかの
  引数と同じく "Possibly NULL pointer passed to trusted R1"。どちらも `EACCES`）、キーと値はスタックかマップの値に、その大きさに
  収まるように置きます。呼び出しのあと R1 から R5 はなくなり、R0 が結果です。
  `BPF_F_RDONLY_PROG` を付けて作ったマップの更新と削除は "write into map forbidden"
  （`EACCES`）です。`bpf_map_push_elem` も呼べ、これは値を読みます。`bpf_map_pop_elem` と
  `bpf_map_peek_elem` も呼べ、検証器は Linux と同じく、ブルームフィルタの peek も含めて値を
  書くものとみます。値は一度も書いていないスタックでもよく、呼び出しの後、そのバイトと、それが
  触れるスピルは、プログラムの知らないバイトになります。`BPF_F_RDONLY_PROG` を付けて作った
  マップへの push と pop は "write into map forbidden"（`EACCES`）です。引数を確かめた後、
  マップの型が受け付けないヘルパーは "cannot pass map_type %d into func %s#%d"（`EINVAL`）です。
  pop はキューとスタック、push と peek はブルームフィルタも受け付け、マップのマップは検索だけを
  受け付けます。その検索はキーにあるマップか null を返します。0 と比べて null でないとわかると、
  結果はマップのマップの内側のマップ（`inner_map_meta`。型、大きさ、フラグ）と同じ形のマップに
  なり、マップのヘルパーはほかのマップと同じく受け付けます。それまでは、それを通した読み出しや
  足し算を、master と同じく型を `map_ptr_or_null` と呼んで断ります（v7.0 のタグは
  `map_value_or_null` と呼びます）。キュー、スタック、ブルームフィルタのキーは 0 バイトなので、その検索、更新、
  削除はそれより前に "invalid zero-sized read"（`EACCES`）です。検索の結果は null かもしれません。64 ビットの `BPF_JEQ` か `BPF_JNE` で
  0 と比べるまで、それを通した読み書きもオフセットの足し算もできません。0 は即値でも、master と同じく
  検証器が 0 とわかっているレジスタでもかまいません（Linux 7.0 は即値からだけわかります。
  [制限事項](./limitations)）。比べると、その結果と、レジスタや
  スタックにあるそのすべての写しが、一方では値へのポインタ、もう一方では 0 になります
  （"R%d invalid mem access 'map_value_or_null'"、`EACCES`）。配列の要素は、Linux の
  `get_constant_map_key` がわかる形でスタックがキーを持ち、それが配列の要素の数の内なら、
  確かめなくてもかまいません。その形とは、スピルでない形で書いた 0 か、スロットの先頭へスピルした
  スカラーで、キーからのスピルのバイトがキーの 4 バイトちょうどのものです（そのため、8 バイトの
  スピルはスロットの中ほどから、レジスタ全体の値がキーになります）。`BPF_F_INNER_MAP` を付けて
  作った配列は除きます。その配列が代わりを務める配列の要素の数は同じとは限らないからです
  （master の 53040a81ae57）。値やマップへのポインタを 64 ビットの `BPF_JEQ` か `BPF_JNE` で
  0 と比べると、Linux はそうしたポインタが 0 でないと知っているので、一方へだけ進みます。32 ビットで
  比べると、master と同じく両方へ進みます（e51179a4e098）。検索の結果をそうしたポインタと
  64 ビットの `BPF_JEQ` か `BPF_JNE` で比べると、二つが等しい側では、そのレジスタが値への
  ポインタになります（`mark_ptr_not_null_reg`）。写しはそのままです。master と同じく、スタックへの
  ポインタなど、ほかのポインタと比べてもわかりません（Linux 7.0 はそれらからもわかります）。値の読み書きはその大きさに
  収まり（"invalid access to map value"、`EACCES`）、マップが `BPF_F_RDONLY_PROG` なら書けず、
  `BPF_F_WRONLY_PROG` なら読めません（`EACCES`）。値へのポインタは、検証器が値を知らない
  スカラーを足すか引いて動かすこともできます。そのスカラーの最小値は -2^29 より大きく 2^29 未満
  でなければなりません（"math between map_value pointer and register with unbounded min value
  is not allowed"、"value %lld makes map_value pointer be out of bounds"、`EINVAL`）。そうした
  ポインタを通した読み書きやヘルパーの引数は、ポインタが取りうるどのオフセットでも値に収まる
  必要があります。値の先頭より前はなく（"R%d min value is negative, either use unsigned index
  or do a if (index >=0) check."、または "invalid access to map value" の行に続く "R%d min value
  is outside of the allowed memory range"）、最大のオフセットは 2^29 未満で（"R%d unbounded
  memory access, make sure to bounds check any such access"）、値の終わりを越えません
  （"R%d max value is outside of the allowed memory range"）。いずれも `EACCES` です。厳密な
  アラインメントでは、オフセットのわかっているビットで揃っていなければなりません。master は
  これらの行のあとに助言の行を加えます。ポインタのオフセットは、master と同じく固定のものと
  変わるものを一つにまとめて持ち、命令のオフセットをそれに足します。そのため、値の先頭より前に
  動かしたポインタも、戻るオフセットで読めます。負になりうる索引といっしょに足した定数で、最大の
  オフセットがまた小さくなることもあります。"map forbidden" の行は最小のオフセットを示します。
  7.0 は固定のオフセットを分けて持ち、変わるオフセットの符号なしの最大値を使うので、ここでは
  違う決め方をします（[制限](./limitations)）。動かした
  あとのポインタの最小のオフセットは、固定のものと変わるものを合わせて、-2^29 より大きく 2^29
  未満でなければなりません（"map_value pointer offset %lld is not allowed"、`EINVAL`）。master が
  そう求めるためで、7.0 は二つのそれぞれに求めます。そうしたポインタは、
  オフセット全体が 0 から 2^29 の内にあるとき 0 でないとわかります。master がそう求めるためで、7.0 は値へのポインタにそれを求めません。プログラムは
  使うマップを持ち続けます。

- スタックへのポインタも同じように、検証器が値を知らないスカラーを足して動かせます。
  スカラーの検査（"math between fp pointer and ..."）も、オフセット全体の検査も
  同じです。そうしたポインタを通したロードやストアは、最小のオフセットから最大のオフセットまでのどのバイトにも届きえます。
  オフセットの最大値と最小値はどちらも 0 から 2^29 の内で（"invalid unbounded variable-offset
  read from stack R%d"、または "write to"）、どのバイトも 2048 バイトに収まり（"invalid
  variable-offset read from stack R%d var_off=%s off=%d size=%d"、`EACCES`。フレームポインタを
  越えると `EINVAL`）、オフセットのわかっているビットで揃っていなければなりません
  （"misaligned stack access off %s+%d size %d"、`EACCES`）。そうしたストアは、届きうる
  どのバイトも検証器の知らないものにします。0 だったバイトに 0 を書くときは 0 のままです。
  そうしたロードは、どのバイトも 0 なら 0、そうでなければわからない値です。master はここで
  スピルした 0 もゼロとして扱いますが、7.0 は扱いません。検証器は断るほうのカーネルである 7.0 に
  合わせます。スタックの深さは最小のバイトまでです。master はレジスタとオフセットと大きさを
  別の言い方で示します。そうしたポインタは、マップのヘルパーのキーや値として、また
  `bpf_skb_load_bytes` が書き込む先としてヘルパーに渡せます。ヘルパーが届きうるどのバイトにも
  同じ範囲の検査をします（検証器が知らない長さなら、その最大値で確かめます）。このとき検証器は
  そこにあるキーを知らないので、配列の検索も NULL を返しうるとみます。ヘルパーの書き込みは、
  届きうるどのバイトも検証器の知らないものにし、そのどれかがスピル自身のバイトに触れるなら、
  そのスピルを値のわからないスカラーにします。狭いスピルは、スロットのほかのバイトにしか
  触れないなら、7.0 とも master とも同じく残ります。そうしたポインタを使うアトミック演算は、
  最初の読み出しがどのレジスタにも入らないので、アラインメントと範囲の検査を通った後に
  断ります（"variable offset stack pointer cannot be passed into helper function;
  var_off=%s off=%d size=%d"、
  `EACCES`）。オフセットは 7.0 と同じく固定部分と命令のオフセットの和です。master は固定部分を
  `var_off` に含め、その後に行を足します。そうしたポインタでスピルの上に書くと、master や
  テストのマシンの Linux（master の修正が入った Ubuntu の 7.0）と同じく、スロット全体を
  プログラムの知らないバイトにします（0 も含めて）。0 のスピルに 0 を書くときはスピルが
  残ります。v7.0 のタグは、ストアの届かないスピルのバイトをレジスタのないまま残し、それらの
  読み出しを断りますが、検証器はそうしません。

- `BPF_ATOMIC` の読み出し・変更・書き込みの演算は、スタックかマップの値の 4 バイトか
  8 バイトを一度に変えます。確かめ方は Linux の `check_atomic` と同じです。加算、OR、AND、
  XOR（それぞれ `BPF_FETCH` ありとなし）、`BPF_XCHG`、`BPF_CMPXCHG` を受け付けます。ほかの
  演算は "BPF_ATOMIC uses invalid atomic opcode %02x"、これらのほかの大きさは "invalid atomic
  operand size" です（`EINVAL`）。ソースと
  デスティネーションのレジスタ、`BPF_CMPXCHG` では R0 も、書かれていなければなりません。
  コンテキストへは "BPF_ATOMIC stores into R%d ctx is not allowed" です（`EACCES`）。古い値を
  受け取るレジスタ（`BPF_FETCH` ではソース、`BPF_CMPXCHG` では R0）は、メモリを読む前に値の
  わからないものになり、読んだあとはその読み取りの値になります。それがデスティネーションでも
  同じで、そのときはスカラーを通して読むことになります。メモリは読んでから書き、プログラムの
  フラグにかかわらず大きさに揃っていなければなりません。こうして書いたスタックのスロットは、
  ポインタを退避していたところでも、ただのバイトになります。
  `BPF_LOAD_ACQ` と `BPF_STORE_REL` は、どの大きさでも、ロードとストアと同じに確かめ、
  フラグにかかわらず揃っていなければなりません。コンテキストを通したものは断ります
  （"BPF_ATOMIC loads from R%d ctx is not allowed"、"BPF_ATOMIC stores into R%d ctx is not
  allowed"、`EACCES`）。ロードは、master とテストのマシンの 7.0 と同じく、ソースを読んだ
  すぐあと、アクセスを確かめる前に断ります。ストアはアクセスを確かめたあとに断ります。

- コンテキストは、プログラムが始まるときの R1 で、パケットの `struct __sk_buff` です。
  Linux がソケットフィルターに許すとおりに読み書きできます。4 バイトのフィールドは、
  まるごとか、その大きさの倍数のオフセットでより狭く読めます。`cb[0]` から `cb[4]` は、
  その中に収まればどの大きさでも読み書きでき、ほかは書けません。`data`、`data_end`、
  `data_meta`、`tc_classid`、ソケットのアドレスとポート、`tstamp`、`wire_len`、`hwtstamp`、
  `flow_keys` はソケットフィルターのものではありません（"invalid bpf_context access off=%d
  size=%d"、`EACCES`）。読み書きやヘルパーへの受け渡しに使えるのは、受け取ったままの
  コンテキストだけです（"dereference of modified ctx ptr R%d off=%d disallowed"、`EACCES`）。
  検証器が値を知らないスカラーでも、値へのポインタと同じ検査のもとで動かせますが、そのあとは
  読み書きにもヘルパーにも使えません（"variable ctx access var_off=%s disallowed"、`EACCES`）。
  二つのオフセットは、master と同じく一つにまとめて確かめます。検証器がわからないものを先に、
  次に 0 より小さいものと大きいものを断ります。Linux 7.0 は固定のオフセットを先に確かめるので、
  行が違うことがあります（制限事項を参照）。
  ある経路でコンテキストを通して読み書きする命令は、別の経路でほかのポインタを通しては
  使えません（"same insn cannot be used with different pointers"、`EINVAL`）。マップの
  ヘルパーのほかに呼べるのは次のものです。`bpf_skb_load_bytes` と
  `bpf_skb_load_bytes_relative` には、コンテキスト、オフセット、スタックか書き込めるマップの
  値にあるバッファ、そしてその大きさを渡します。大きさは 1 から 2^29 - 1 で、バッファに
  収まらなければなりません。検証器が値を知らない大きさは、取りうる最大の値がバッファに
  収まればよく、そのときバッファのバイトはすべて不明になります（どれも Linux 7.0 の行で
  `EACCES`、フレームの先に出るバッファは `EINVAL`。master と同じく、その後に
  "R3 and R4 memory, len pair leads to invalid memory access" の行が続きますが、master の助言の
  行はありません）。`bpf_get_socket_cookie` と `bpf_get_socket_uid` にはコンテキストを、
  `bpf_get_netns_cookie` にはコンテキストか 0 を渡します（"R1 type=%s expected=ctx"、
  `EACCES`）。引数のないヘルパーは、`bpf_ktime_get_ns`、`bpf_ktime_get_boot_ns`、
  `bpf_ktime_get_coarse_ns`、`bpf_ktime_get_tai_ns`、`bpf_get_prandom_u32`、
  `bpf_get_smp_processor_id`、`bpf_get_numa_node_id`、`bpf_get_current_pid_tgid`、
  `bpf_get_current_uid_gid` です。`bpf_tail_call` には、コンテキスト、プログラムの配列（ほかの
  マップは "expected prog array map for tail call" で、Linux はこの行を改行で終えません。
  `EINVAL`）、インデックスを渡し、呼んだ後の R0 は読めません。インデックスの下位 32 ビットに
  あるプログラムへ移り、そのプログラムが同じコンテキストで呼び出し元の代わりに動いて結果を
  返します。終わりより先のインデックス、空のスロット、一度の実行で 33 回移った後の呼び出しは、
  次の命令へ進みます。プログラムをコンパイルするカーネルと同じく、関数を持つプログラムも
  呼べます。ソケットフィルターが呼べないヘルパーは "program of this
  type cannot use helper %s#%d"、ヘルパーでない番号は "invalid func %s#%d" です（`EINVAL`）。

- `BPF_LD_ABS` と `BPF_LD_IND` は、パケットの 1、2、4 バイトを、`imm` か、ソースレジスタに
  `imm` を足したところから R0 に読みます。Linux の `check_ld_abs` と同じに確かめます。
  予約されたフィールド（宛先、オフセット、`BPF_LD_ABS` ではソース）は、master と同じく
  どの経路をたどるより前に "BPF_LD_[ABS|IND] uses reserved fields" で断り、8 バイトは
  未知のオペコードです（`EINVAL`）。R6 は書き込まれていて（"R6 !read_ok"、`EACCES`）、
  コンテキストでなければなりません（"at the time of BPF_LD_ABS|IND R6 != pointer to skb"、
  `EINVAL`）。その後、`BPF_LD_IND` のソースが書き込まれていること、R6 のコンテキストが
  受け取ったままであることを確かめます（"dereference of modified ctx ptr R6 off=%d
  disallowed"、`EACCES`）。読んだ後の R1 から R5 は読めず、R0 は数です。

- `BPF_PSEUDO_CALL` の `BPF_CALL` は、呼び出しの `imm` 命令後にあるプログラムの関数を
  呼びます。BTF がなければ関数はどれも静的で、Linux が静的な関数の呼び出しを確かめるのと
  同じに確かめます。呼び出し先はそれぞれ関数の始まりです（プログラムの外は "call to
  invalid destination"、`EINVAL`。256 を超えると "too many subprograms"、`E2BIG`）。関数の
  ジャンプはその関数の中にとどまり（"jump out of range from insn %d to %d"）、最後の命令は
  exit かジャンプです（"last insn is not an exit or jmp"）。メインプログラム以外の関数に
  `BPF_LD_ABS`、`BPF_LD_IND`、`bpf_tail_call` は置けません（"LD_ABS is not allowed in
  subprogs without BTF"、"tail_call is not allowed in subprogs without BTF"。master と同じく、
  上の二つより先に断ります）。どれも、どの経路をたどるより前に `EINVAL` で断ります。呼ばれた関数は、
  呼び出し元の R1 から R5 と、自分のフレームポインタと 2048 バイトのスタックで始まります。
  その R0 と R6 から R9 は書くまで読めず、呼び出し元の R0 から R5 は呼び出しの後は読めません。
  呼び出し元の R0 には呼ばれた関数の R0 が入ります。呼ばれた関数は、スタックへのポインタを
  返すことも（"cannot return stack pointer to the caller"）、呼び出し元のフレームに置くことも
  できません（"cannot spill pointers to stack into stack frame of the caller"、どちらも
  `EINVAL`）。呼び出し元のスタックは、そこへのポインタを通して読み書きできます。呼び出しの
  深さは 16 フレームまでです（"the call stack of %d frames is too deep"、`E2BIG`）。再帰呼び出しは、
  経路をたどる前に断ります（"recursive call from () to ()"、`EINVAL`）。どちらも Linux master と
  同じです。経路を
  たどった後、呼び出しの連なりのどれでも、各関数のスタックの深さを JIT と同じく 16 バイトに
  切り上げた和は 2048 バイトまでです（"combined stack size of %d calls is %d. Too large"、
  `EACCES`）。`BPF_LOG_STATS` では、ログに呼び出しの連なりが使う最大の深さ（"stack depth max %d"）と、
  関数ごとに、その関数自身と呼び出し先を含めて処理した命令の数とスタック（"subprog %d (%s) %s
  insns_self %d insns_total %d stack %d"）が、Linux master と同じく出ます。

- 経路をたどった後のプログラムの長さは、Linux の書き換えが作る長さです。ただしインタープリタは
  読み込んだままの命令を動かします。片側をどの経路も通らなかった条件ジャンプはジャンプになり、
  どの経路も届かなかったコードと、0 のジャンプが除かれます（`opt_remove_dead_code`、
  `opt_remove_nops`）。コンテキストへのアクセスは、x86-64 のカーネルが作る `struct sk_buff`
  の読み込みになり、狭い読み込みにはシフトとマスク、符号拡張には移動が付きます
  （`convert_ctx_accesses`）。レジスタによる除算と剰余には 0 と -1 の確認が付き、
  `BPF_LD_ABS` と `BPF_LD_IND` には呼び出しが付き、`bpf_get_smp_processor_id` と、一つの
  配列・ハッシュ・LRU ハッシュの検索はインライン化されます（`do_misc_fixups`）。R0 を 64
  ビットとして読む 32 ビットの `BPF_CMPXCHG` はゼロ拡張され、`BPF_F_TEST_RND_HI32` では、
  それ以上の幅で読まない 32 ビットの結果に、上位の半分を埋める 3 命令が付きます
  （`opt_subreg_zext_lo32_rnd_hi32`）。`bpf_fastcall` の退避と復帰は除かれません。
  ソケットフィルターの `bpf_get_smp_processor_id` は `bpf_get_raw_smp_processor_id_proto` で、
  `bpf_fastcall` がないためです。書き換えの後にジャンプが 16 ビットで届かなくなるものは `ENOMEM`
  です（"insn %d cannot be patched due to 16-bit range"）。プログラムのメモリは書き換えが作る
  命令まで増え（`bpf_prog_realloc`）、ソケットにはその分を課金します。

- `BPF_PROG_TEST_RUN` は、呼び出し元が渡すパケットでソケットフィルターを、Linux master の
  `bpf_prog_test_run_skb` と同じく走らせます。パケットは Ethernet ヘッダーで始まり、
  ループバック（またはコンテキストの `ifindex` が指すデバイス。なければ `ENODEV`）が
  受け取るように `eth_type_trans` がそれを外し、パケットの種類とプロトコルを決めます
  （長さなら master と同じく IPX なしで `ETH_P_802_2`）。Linux のヘッドルームとテールルームを
  除いて 1 ページに収まる分（3712 バイト）か、コンテキストの `data_end` が言う分がリニア部に
  入り、残りはページに入ります。ページは最大 `MAX_SKB_FRAGS` 個です（`ENOMEM`）。
  プログラムは同じパケットで `repeat` 回（0 なら 1 回）走り、`cb[]` を次の回のために
  変えられます。回の間にシグナルが来ると終わります（`EINTR`）。`retval` は結果、`duration` は
  1 回にかかった時間、`data_out` は Ethernet ヘッダーをゼロにしたパケットで、`data_size_out`
  に入る分だけ、リニア部から書きます（入らなければ大きさを書いたあとで `ENOSPC`）。
  書き出しが呼び出し側の書けないページに当たると、そのページの手前まで書いて `EFAULT` になり、
  その後は何も書きません。
  コンテキスト（`struct __sk_buff`、入出力）は `mark`、`priority`、`ingress_ifindex`、
  `ifindex`、`cb[]`、`wire_len`、`gso_segs`、`gso_size` を渡し、ほかの場所は 0 でなければ
  ならず（`EINVAL`）、192 バイトより後ろも 0 でなければなりません（`E2BIG`）。返ってくるのは
  Linux が返すフィールドです。その前に呼び出しの確認があります。アドレスのないコンテキストの
  大きさとその逆、プログラム（`EBADF`、`EINVAL`）、`BPF_F_TEST_SKB_CHECKSUM_COMPLETE` 以外の
  フラグ、プロセッサー、バッチの大きさ、Ethernet ヘッダーに満たないバイト数、そして master と
  同じくヘッダーに満たない IPv4 と IPv6 のパケットです（`EINVAL`）。ソケットフィルターは
  パケットを変えられないので、チェックサムは変わりません（`EBADMSG`）。プログラムが読む
  実行のソケットはそれ専用のもの（`bpf_dummy_proto`）で、専用のクッキーを持ちます。持ち主は
  ネットワーク名前空間を持つユーザー名前空間の root を、その名前空間から見たもので、0 か、
  root を対応づけていないあいだはオーバーフロー ID です。

- ソケットフィルターは `SO_ATTACH_BPF` で、古典的なものは `SO_ATTACH_FILTER`（後述）で、
  AF_UNIX の `SOCK_DGRAM` か `SOCK_SEQPACKET` の
  ソケットにアタッチし、送られてくるメッセージごとに、Linux の `sk_filter` と
  `unix_dgram_sendmsg` と同じく動きます。送り手自身のシャットダウンと送信バッファの確認の
  後、受け手の確認の前に、メッセージをどうするか決めます。0 なら捨て、それでも送信は長さを
  返します。それ以外の値なら、その数のバイトを残します。インタープリタは、Linux の
  `___bpf_prog_run` が検証器の書き換えの後に動かすのと同じくプログラムを動かします。0 の
  レジスタによる除算は 0 で、剰余は被除数のままです。-1 による符号付き除算は符号を反転し、
  符号付き剰余は 0 です。32 ビットのアトミック演算は、スロットの下半分をソースの下半分で変え、
  R0 の下半分と比べます。古い値はゼロ拡張して返ります。マップの値への読みと書きの間に、
  その値へのほかのアクセスは、mmap できる配列の値へのマッピングの書き込みも含めて入りません。ロードアクワイアはゼロ拡張して返り、ストアリリースは
  ソースの下位のバイトを書きます。呼ばれた関数は自分のフレームで動き、その後の呼び出し元の
  R6 から R9 は元のままです。`BPF_LD_ABS` と `BPF_LD_IND` は、Linux の
  `bpf_gen_ld_abs` が `bpf_skb_load_helper_8`、`_16`、`_32` の呼び出しに書き換えるのと
  同じく、ビッグエンディアンで読みます。オフセットは `int`（レジスタと `imm` の和の下半分）で、
  メッセージの先頭から、`SKF_NET_OFF` からはネットワークヘッダ（メッセージの先頭）からです。
  そのバイトがメッセージにないとき、オフセットが設定されていない MAC ヘッダからのものか
  それより下のときは、プログラムはその場で 0 を返します。コンテキストはメッセージの `__sk_buff` です。`len`、0 から始まる
  `cb[]` があり、AF_UNIX のメッセージが設定しないフィールドは 0 です。
  `bpf_skb_load_bytes` はメッセージを読み、相対形はネットワークヘッダ（メッセージの先頭）
  から読みます。MAC ヘッダはありません（`EFAULT`）。プログラムが更新するマップは、
  ユーザー空間が読むものと同じです。
  - `SO_ATTACH_BPF` は 4 バイトの記述子を取ります（ほかの大きさは `EINVAL`）。記述子が
    なければ `EBADF`、ソケットフィルターでなければ `EINVAL` です。新しいフィルターは古い
    ものに置き換わります。
  - `SO_DETACH_FILTER`（`SO_DETACH_BPF`）はフィルターを外します。ないときは `ENOENT` です。
  - `SO_LOCK_FILTER` は、ソケットがなくなるまでフィルターを今のままにします（`EPERM`）。
    ロックは外せません。
  - `SO_GET_FILTER` は、フィルターがなければ 0 ブロック、`SO_ATTACH_BPF` でアタッチした
    ものには `EACCES` を返します。古典的なものには、アタッチしたときの命令と、その数を
    ブロック単位で `*len` に返します。`*len` が 0 なら数だけを問い合わせ、足りなければ
    `EINVAL` です。
  - `SO_BPF_EXTENSIONS` は 64（`SKF_AD_MAX`）を返します。

- UDP のソケット（IPv4 と IPv6）でも、フィルターは同じオプションを取り、ループバックか
  veth ペアを通って届くデータグラムごとに、Linux の `udp_queue_rcv_one_skb` と
  `udpv6_queue_rcv_one_skb` が `sk_filter_trim_cap` を動かすのと同じく動きます。受信
  バッファの確認の前なので、捨てたデータグラムはキューに入りません。0 なら捨て、それ以外の
  値なら UDP ヘッダから数えてその数のバイトを残し、ヘッダはいつも残します。受け取るもの
  （と `FIONREAD`）はその残りです。データグラムは、届いたときの大きさの分だけ受信
  バッファを使います。フィルターによるものも、バッファがいっぱいなためのものも、捨てた
  数は `sk_drops`（`INET_DIAG_SKMEMINFO`）に数えます。フィルターは Linux 7.0 が作る
  `sk_buff` の上で動きます。
  - `skb->data` は UDP ヘッダにあり、その前に IP ヘッダ（`SKF_NET_OFF`、
    `BPF_HDR_START_NET`）、さらにその前に MAC ヘッダ（`SKF_LL_OFF`、
    `BPF_HDR_START_MAC`）があります。MAC ヘッダは、ループバックではゼロの Ethernet
    ヘッダ、veth の端ではそのアドレスから相手のアドレス（かブロードキャストアドレス）への
    もの、送った端で折り返すブロードキャストの写し（`dev_loopback_xmit`）ではネットワーク
    ヘッダそのものです。ヘッダからの `BPF_LD_ABS` と `BPF_LD_IND` はデータグラムの終わり
    まで、`bpf_skb_load_bytes_relative` は線形部分の終わりまで届きます。線形部分は
    データグラム全体ですが、`__ip_append_data` か `__ip6_append_data` がページに置く
    とき（ヘッダと確保する余白を合わせて `SKB_MAX_ALLOC` を超えるとき）は UDP ヘッダの
    終わりまでです。
  - IPv4 のヘッダには `IP_TOS`、`IP_MTU_DISCOVER` に従う `DF` と ID（下の経路 MTU）、`IP_TTL`、なければ経路の `hoplimit` のメトリック、それも
    なければ `net.ipv4.ip_default_ttl` の TTL と、接続したソケットなら `connect` が決める乱数から
    続く ID（ほかは乱数）が入ります。IPv6 のヘッダには `IPV6_UNICAST_HOPS`、なければ経路の
    `hoplimit` のメトリック、それもなければ出ていくデバイスの `hop_limit` のホップ限度（グループへの
    データグラムは経路によらず `IP_MULTICAST_TTL` か `IPV6_MULTICAST_HOPS`）、`IPV6_TCLASS` の
    トラフィッククラスと、`net.ipv6.auto_flowlabels` とソケットの `IPV6_AUTOFLOWLABEL` が付けるときはデータグラムのハッシュから作る自動の
    フローラベルが入ります。フィルターから見た TCP のセグメントのものは 64 です。UDP のチェックサムは、
    残りをデバイスが計算する擬似ヘッダの分だけ（`CHECKSUM_PARTIAL`）で、フラグメントに
    分けて送るデータグラムでは全体のものです。
  - コンテキストの `len` は UDP ヘッダとペイロードの長さ、`protocol` は `ETH_P_IP` か
    `ETH_P_IPV6`、`pkt_type` は `PACKET_HOST`、`PACKET_BROADCAST` か
    `PACKET_LOOPBACK`、`ifindex` と `ingress_ifindex` はループバック（1）か、届いた veth
    の端、`priority` と `mark` は送り手の `SO_PRIORITY` と `SO_MARK`、または `sendmsg` で
    渡した値（veth ペアを越えると 0。`mark` は別の名前空間へ越えたときだけ。
    `____dev_forward_skb`）、`hash` は接続したソケットの `sk_txhash`、IPv6 ではフロー
    のもの、ほかは 0 で、残りは 0 です。古典的な読み出しも同じものを見て、`SKF_AD_HATYPE`
    は `ARPHRD_LOOPBACK` か `ARPHRD_ETHER`、`SKF_AD_PAY_OFFSET` は 8 です。ヘルパーは
    送ったタスクとして動きます。Linux のソフト割り込みが受信をそのコンテキストで動かすため
    です。

- TCP の待ち受けソケット（IPv4 と IPv6）では、フィルターはループバックか veth ペアを
  通って届く SYN ごとに動きます。`tcp_v4_rcv` と `tcp_v6_rcv` が `tcp_v4_do_rcv` に
  渡す前に `tcp_filter` を動かすのと同じで、受け入れキューの確認より前です。捨てた SYN
  は待ち受けソケットの `sk_drops` に数え、キューがいっぱいで捨てたものと同じく、
  ハンドシェイクの間隔で送り直されます。SYN は最新の Linux のものです。40 バイトの TCP
  ヘッダに、乱数のシーケンス番号、受信バッファの半分を MSS の倍数に切り下げたウィンドウ、
  オプションとして MSS（デバイスの MTU からヘッダを引いたもの）、SACK の許可、
  タイムスタンプ（乱数と 0）、`tcp_rmem[2]` の 32 MiB による 10 のウィンドウスケール（ゲストが受信バッファを設定していれば、その半分に合うもの）が入ります。IP ヘッダ、MAC ヘッダ、
  `__sk_buff` のフィールドは UDP のデータグラムと同じ（上を参照）で、ハッシュは接続する
  ソケットのフロー（`connect` が与え、送り直す SYN ごとに引き直す。`sk_rethink_txhash`）、
  `SKF_AD_PAY_OFFSET` は 40 です。送り直す SYN も、接続するソケットのオプションで作ります。受け入れたソケットは、`sk_clone_lock`
  がコピーするのと同じく、待ち受けソケットのフィルターとそのロックを引き継ぎます。セグメントの
  ヘルパーは、ソケットの持ち主ではなく、それを送った呼び出しのタスクとして動きます。SYN、
  SYN-ACK とハンドシェイクの最後の確認応答は接続するタスク（SYN-ACK は `connect` がソケットを
  持っている間に届き、`release_sock` がそれに答えます）、データは書いたタスクです。
  フィルターが動く対象のソケット（`skb->sk`。`bpf_get_socket_cookie` と
  `bpf_get_socket_uid` が尋ねるもの）は、そのフィルターを持つソケットです。SYN と、接続が
  要求（`TCP_NEW_SYN_RECV`）の間の最後の確認応答では待ち受けソケット、その後に届くものでは
  接続です。
  - 答えの SYN-ACK を残すかどうかは、クライアントのフィルターが決めます。捨てると、クライアントは
    試し続けます。SYN-ACK は待ち受けソケットの `IP_TOS` か `IPV6_TCLASS` と、その `SO_PRIORITY`
    を伴います（`tcp_v4_send_synack`、`tcp_v6_send_synack`）。`tcp_make_synack` が
    `__tcp_transmit_skb` とは別に作るので、送り直したものも `gso_segs` は 0 です。接続は、この
    2 つのシーケンス番号とタイムスタンプから続きます。
  - ハンドシェイクの最後の確認応答には、また待ち受けソケットのフィルターが動きます。捨てると、
    クライアントは接続済みで、待ち受けソケットには要求だけがあり（`sock_diag` では `SYN_RECV`）、
    受け入れるものはありません。SYN-ACK は 1 秒後、その後は 2、4、8、16 秒おいて送り直し、
    クライアントがそれに答えます（`tcp_send_challenge_ack`）。その時の待ち受けソケットの
    フィルターが残した最初のセグメント（データや終わりも）で接続になり、その順に受け入れられます。
    リセットは要求を捨て、63 秒でもなくなります。その後、または待ち受けソケットを閉じた後に
    届いたものには、リセットで答えます。

- ループバックか veth ペアをまたぐ TCP の接続では、フィルターは、`tcp_v4_rcv` と
  `tcp_v6_rcv` が `tcp_filter` を動かすのと同じく、ソケットに届くセグメント（データ、
  確認応答、終わり、リセット）ごとに動きます。ソケットを閉じ、その終わりに確認応答が来るまでです。
  - 見えるのは、TCP ヘッダ（タイムスタンプ付きで 32 バイト、SACK のブロックがあればそれ以上）と、
    その後のデータです。シーケンス番号はそれぞれの側の SYN か SYN-ACK のものから続き、フラグ（書き込みの最後の `PSH`、緊急の
    バイトまでの `URG` とそのポインタ）、その側が示すウィンドウ（スケールしたもの）、擬似ヘッダの
    チェックサム、`gso_segs` と `gso_size` を含む `sk_buff` のフィールドがあります。古典的な
    読み出しも同じものを見て、`SKF_AD_PAY_OFFSET` はデータの始まりです。
  - 0 はセグメントを捨て、捨てたものは数えません（`tcpi_segs_in`）。ほかの値は TCP ヘッダから
    そのバイト数を残し、ヘッダは必ず残します。その先のデータは届いておらず、セグメントの終わりは
    残したものと一緒に届きます。
  - 捨てたり切り詰めたりしたものは、Linux 7.0 のとおりに送り直されます。末尾の損失プローブ、
    後に送ったものの SACK（RACK）、または 201 ms から倍になる再送タイムアウトによるもので、
    先頭の小さいセグメントは 1 つにまとめます（`tcp_retrans_try_collapse`）。呼び出しが
    あってもなくても、その時刻に届きます。`tcp_info` は、回復の状態、失われた・SACK
    された・送り直したセグメント、輻輳ウィンドウとそのしきい値（cubic のもので、減らし方は
    比例レート削減）、タイムアウト、相手が知らせた重複（D-SACK。減らしたウィンドウを戻す
    ことがあります）、順序どおりでなく届いたものを返します。
  - 接続は `TCP_USER_TIMEOUT` の後、なければ 15 回のタイムアウトの後（`tcp_retries2`、
    ソケットを閉じたものは 8 回）、`ETIMEDOUT` で終わります。リセットを捨てると接続は開いたまま
    で、その後に送るセグメントごとにまたリセットが来ます。
  - veth の組を通る接続は、経路がない間、送るものを同じように失います。経路がないとは、端が
    落ちた、消えた、別の名前空間に移った、相手のアドレスが消えた、経路がない、のどれかです。経路は、
    名前空間のリンク、アドレス、経路が変わるたびに見直します。Linux がキャッシュした経路を
    見直すのと同じです（`ipv4_dst_check`、`ip6_dst_check`）。経路のない再送は送らず、そのエラーが
    タイムアウトで接続が終わるときのエラーになります。`ETIMEDOUT` の代わりです（`sk_err_soft`）。
    ACK が来ると、そのエラーは消えます。経路が戻ると、次の再送が届きます。
  - 初めて送るときに経路のないセグメントは、送らずに待たせ、プローブのタイマーで送り直します
    （`tcp_write_xmit`、`tcp_probe_timer`）。試すたびに、送ったセグメントとして数え（`tcpi_segs_out`、
    `tcpi_data_segs_out`、`tcpi_bytes_sent`、`OutSegs`）、再送としては数えません。Linux は、経路を
    引く前に数えるからです。プローブは数えます（`tcpi_probes`、ソケット診断と
    `/proc/net/tcp` のプローブのタイマーの回数）。プローブごとに待ち時間は倍になり、上限は
    120 秒です。最初のプローブから `TCP_USER_TIMEOUT` が過ぎるか、プローブが 15 回
    （`tcp_retries2`）になると、接続は終わります。IPv4 では、送れなかったときにエラーを残さないので
    `ETIMEDOUT` で終わり、IPv6 では、送れなかったときに残した経路の検索のエラーで終わります
    （`inet6_csk_xmit`）。保留中のエラーがないとき、`SO_ERROR` はこのソフトエラーを、再送が残したものと同じく
    返して消します（`sk_err_soft`）。
  - 相手のウィンドウがいっぱいのときも、同じくプローブで確かめます。プローブのタイマー（4）は、
    まだ確認応答のない最初のバイトの 1 つ前の番号で、データのないセグメントを送ります
    （`tcp_xmit_probe_skb`）。これはセグメントとして数え、データとしては数えません。プローブとしても
    数えます（`TCPWinProbe`）。確認応答を待つ緊急データがあると、その前に、まだ確認応答のない最初の
    バイトの番号で、もう 1 つ送ります（`tcp_write_wakeup`）。相手は
    すぐに答えますが、500 ms に 1 回までです（`tcp_oow_rate_limited`）。答えのたびにプローブの
    回数は 0 に戻るので、答える相手との接続は続きます。それでも `TCP_USER_TIMEOUT` があれば、
    最初のプローブからその時間で終わります。答えでは、プローブが始まった時刻は戻らないからです。
    答えない相手とは、15 回で終わります。その時間が過ぎてから答えが来ると、タイマーは 2 ms に
    なります。Linux master と同じです（Linux 7.0 はプローブの待ち時間をまるごと待ちました）。
  - 相手のウィンドウにまるごと入らないセグメントは、ウィンドウが開いていても、小さく分けて送らずに待ちます
    （`tcp_snd_wnd_test`）。何も飛んでいなければ、プローブのタイマーが入る分を送ります（`tcp_write_wakeup`）。
    損失のプローブも、新しいデータは入るときだけ送ります。ウィンドウより大きい書き込みはウィンドウで切り、
    最後のセグメント未満の端を Nagle のアルゴリズムが止めるなら、それは残します（`tcp_mss_split_point`）。
    セグメントは、相手が示した最大のウィンドウの半分までにするので（`tcp_bound_to_half_wnd`）、小さい
    ウィンドウにもまるごと入ります。
  - 読み手の側は、Linux の `__tcp_select_window` と同じようにウィンドウを決めます。空きをセグメントの
    倍数に切り（ウィンドウスケールがあれば、その刻みに切り上げます）、空きがバッファの半分未満で、
    しかも 1 セグメント未満かバッファの 16 分の 1 未満なら 0 にし、前に示したウィンドウの残りより
    小さくはしません。読み出しで送り手に伝えるのは、示すウィンドウが前のものの残りの 2 倍以上に
    なったときだけです（`__tcp_cleanup_rbuf`）。`net.ipv4.tcp_shrink_window` が 1 でウィンドウスケールが
    あれば、ウィンドウは空きをスケールの刻みに切り下げたもので、前に示したものより手前で終わることも
    あります。このファイルは 0 か 1 を取り（`proc_dou8vec_minmax`）、新しいネットワーク名前空間では 0 です。
  - スケールの刻みに切り上げたウィンドウで空きを超えて入る分は、Linux のメモリには入る余地があるので
    受け取ります。それより先まで空きを超えて来たデータ（小さい `SO_RCVBUF` の前に示したウィンドウで
    入りうるもの）は捨てて、送り手に送り直させます（`tcp_try_rmem_schedule`、`TCPRcvQDrop`）。ただし、
    次に来るはずのもので、読まれるのを待つものがなければ受け取ります。そのあと読み手は、読むまで
    ウィンドウを示しません（`ICSK_ACK_NOMEM`）。最後に示したウィンドウを超えるデータも捨てますが
    （`TCPZeroWindowDrop`、`BeyondWindow`）、これまでで最も先まで示したウィンドウの中で終わるものは、
    そうして数えます（`tcp_sequence` の `rcv_mwnd_seq`）。Linux master と同じです。7.0 は、
    読まれるのを待つものがあれば数えずに捨てました。送り直すセグメントはウィンドウで切り、
    ウィンドウが閉じていれば 1 セグメントまるごと送ります（`tcp_retransmit_skb`）。
  - 側が `TIME_WAIT` に入るか `LAST_ACK` を終えたときのものは、Linux の `tcp_metrics` と同じく
    （`tcp_update_metrics`）、そのネットワーク名前空間で同じ 2 つのアドレスの間の次の接続のために
    覚えます。往復時間（長くなればすぐに、短くなれば 8 分の 1 ずつ）、そのばらつき、しきい値と
    ウィンドウ、並べ替えの度合いです。次の接続は、そのしきい値と並べ替えの度合いから始まり、
    覚えた往復時間がハンドシェイクのものより長ければ、最初のタイムアウトも長くなります
    （`tcp_init_metrics`）。往復時間を測れなかったか、バックオフした側は、覚えた往復時間を
    消します。1 時間たったものは初めからやり直します。

- 古典的なフィルター（`SO_ATTACH_FILTER`、`struct sock_fprog`。ほかの大きさは `EINVAL`）は、
  Linux の `bpf_check_classic` と同じく確かめ、eBPF に変換し、変換したものをインタープリタが
  動かします。変換した命令は paludarium 独自のものですが、古典的な命令 1 つから
  `bpf_convert_filter` と同じ数の命令になり、ジャンプの位置も同じです。プログラムの長さは
  ソケットに課される大きさで、ジャンプの位置と合わせて、長すぎて変換できないプログラムを
  決めるからです。
  - 命令がないか 4096 より多いとき、Linux が知らないコード、定数 0 による除算か剰余、32 以上の
    定数のシフト、16 番目より後のスクラッチワード、どこかの経路で書いていないスクラッチワードの
    読み込み、終わりを越えるジャンプ、Linux が知らない補助ロード、返さない最後の命令は
    `EINVAL` です。命令が読めなければ `EFAULT`、ロックしたソケットでは `EPERM` です。
    TCP のソケットでは、そのネットワーク名前空間を持つユーザー名前空間に `CAP_NET_ADMIN` が
    なければ、Linux の `sk_setsockopt` と同じく、プログラムを読む前に `EPERM` です。
  - 変換は、変換後のプログラムの 16 ビットのオフセットに収まらないジャンプと、その 32,767 番目より
    後に置かれたジャンプを `EINVAL` にします。後者は、すべての飛び先を 0 とみなす Linux の
    最初のパスが断るためです。ソケットには、Linux と同じく変換後のプログラムの大きさを課金
    します（`ENOMEM`）。
  - アキュムレータと X は 32 ビットで、ジャンプは符号なしで比べます。0 の X による除算と剰余は
    0 を返し、X によるシフトは回数を 32 で割った余りにします。
  - メッセージの読み込みはバイトをビッグエンディアンで返し、終わりを越えるときは 0 を返します。
    `SKF_NET_OFF` からの負のオフセットはネットワークヘッダ（メッセージの先頭）から読みます。
    AF_UNIX のメッセージが設定しない MAC ヘッダ（`SKF_LL_OFF`）からのものは 0 を返します。
  - 補助ロードは AF_UNIX のメッセージのものです。プロトコル、パケットの種類、マーク、キュー、
    ハッシュ、VLAN のフィールド、ペイロードのオフセットは 0 です。インターフェースの番号と
    ハードウェアの種類は、デバイスがないので、アキュムレータをそのまま返します。netlink の
    属性の検索は Linux の `nla_find` と同じで、ページにあるメッセージには 0 を返します。

- ログ（`log_level`、`log_buf`、`log_size`）には、プログラムを断った理由の行（Linux
  master の言い方）、レベル 1 ではその前に、拒否した経路の命令と、それぞれが読んだか変えた
  レジスタとスタックの枠を、さらにプログラムの形、helper、経路のレジスタとメモリの一部の拒否について
  そのあとに master の説明（"Verification failed: " と、断った命令の前後を master のログと同じ形で
  書いたもの。経路の拒否には、経路がそれまでにしたことも）、
  "processed %d insns" の行を、固定
  （`BPF_LOG_FIXED`）か回転するバッファに書きます。小さすぎるログは `ENOSPC`、マップされていない
  ページにかかるログは、はじめからそのページの前までを書いて `EFAULT` で、読み込みの結果に代わります。`log_true_size` はログの長さです。
  master の `BPF_COMMON_ATTRS` では、このログを `struct bpf_common_attr` で渡せます。
  `BPF_MAP_CREATE` にも渡せ、どの属性が誤りかを書きます。読み込んだ
  プログラムは `anon_inode:bpf-prog` の close-on-exec のディスクリプタです。その fdinfo は、
  型、タグ（Linux の `bpf_prog_calc_tag` と同じく、マップのディスクリプタを除いた命令の
  SHA-256 の先頭 8 バイト）、メモリ（96 バイトのヘッダーと命令をページで。書き換えで命令が増えれば、その数で）、ID（マップとは
  別のプログラムの ID）、検証器が通った命令の数を示します。`prog_jited` と実行の統計は 0 です。
  Linux が受け入れるのに検証器が断るものは [制限](./limitations) を参照してください。

- timerfd は `CLOCK_REALTIME`、`CLOCK_MONOTONIC`、`CLOCK_BOOTTIME` で動き、
  絶対時刻と周期の指定ができます。読むと前回からの
  満了の回数を返し、満了すると `poll` と `epoll` から読めるように見えます。`CLOCK_REALTIME` の
  相対時刻は、Linux のタイマーと同じく単調時計で動くので、時計が設定されても動きません。
  `CLOCK_REALTIME_ALARM` の相対時刻は realtime の時計のままです。epoll は、前に見てから
  最初の満了を、epoll が後で気づいたときでも、Linux のタイマーのコールバックと同じく満了した時刻の
  場所に並べます。`CLOCK_REALTIME` のタイマーの満了は、epoll が前に見てからのホストの realtime の
  時計の設定をまたいで単調時計の時刻に直すので、設定で時刻を過ぎたものは設定の時刻に並びます。
  `CLOCK_BOOTTIME` のタイマーの満了は、前に見たときにその時計が単調時計からどれだけ進んでいたかで
  直します。`TFD_TIMER_CANCEL_ON_SET` を付けた `CLOCK_REALTIME` と `CLOCK_REALTIME_ALARM` の
  絶対時刻のタイマーは、ホストの realtime の時計が、タイマーが前に見た（作られたときか、前の
  取り消しを読んだときの）単調時計との差と違う差に設定されると取り消されます。読めるように見え、
  読むと一度だけ `ECANCELED` で失敗します。その前に設定し直す `timerfd_settime` も `ECANCELED` を
  返します。満了した一度きりのタイマーは、Linux と同じく満了の時刻を持ち続けるので、
  realtime の時計がその時刻より前に戻されると、`timerfd_gettime` はまた残り時間を示します。
  `ioctl` の `TFD_IOC_SET_TICKS` は、読むと返る満了の回数を設定し（0 は `EINVAL`）、読めるように
  見せます。満了した周期つきのタイマーは、そのあと過ぎた周期の数をさらに足します。設定で取り消された
  タイマーでは一度だけ `ECANCELED` で失敗します。ほかの要求は `ENOTTY` です。
  ゲスト自身は時計を設定できません。Linux のホストは、同じように設定した自分の
  timerfd で設定をすぐに知らせます。macOS のホストは、カレンダーの時計が変わるたびの Mach の
  知らせで、Windows のホストは、エミュレーターの隠れたウィンドウに送る `WM_TIMECHANGE` で、
  すぐに知らせます。WebAssembly では、タイマーを見るときに二つの時計を
  比べます（[制限](./limitations)を参照）。アラームの時計は `CLOCK_REALTIME` と `CLOCK_BOOTTIME` として動き、
  `CAP_WAKE_ALARM` が要ります（`EPERM`。知らないフラグの `EINVAL` が先です）。

- signalfd（`signalfd`、`signalfd4`）は、読むスレッドに保留されているシグナルのうち
  マスクにあるものを、ブロックされていてもいなくても、Linux の `dequeue_signal` と
  同じ順で読みます。スレッド自身のものが先で、次にプロセスのもの、それぞれ番号の
  小さいものからです。1 回の読み込みで、入るだけの 128 バイトの
  `struct signalfd_siginfo` を返し（1 つも入らなければ `EINVAL`）、それぞれに
  Linux がシグナルの種類ごとに写す欄を入れます。`kill` と `sigqueue` なら送り手の
  プロセスとユーザー（と値）、`SIGCHLD` なら子のプロセス・状態・CPU 時間、タイマー
  なら ID・オーバーラン・値、フォールトならアドレス、ポーリングなら帯域と
  ディスクリプタです。シグナル自身に意味のない 1 から `NSIGPOLL`（6）までの
  コード（コード 1 でキューに入れた `SIGUSR1` など）も、Linux の
  `siginfo_layout` と同じくポーリングとして読みます。非ブロッキングでなければ
  最初の 1 つを待ち、配送できるシグナルが来るとその待ちは終わります（`EINTR` で、
  `SA_RESTART` なら再開します）。`poll`・`select`・`epoll` は、呼んだスレッドに
  マスクのシグナルが保留されている間、Linux と同じく読めると見ます。そのため
  スレッド自身へのシグナルはそのスレッドにだけ見え、fork した子が受け継いだ
  ファイルは子のシグナルを読みます。エッジトリガーの `epoll` は、ファイルのシグナルが
  待つスレッドに保留されている間、プロセスかそのどれかのスレッドにシグナルが積まれる
  たびにエッジを受けます。
  Linux の `signalfd_notify` が、そのたびにファイルを起こすのと同じで、ほかのスレッドが
  まだ取り込んでいなくても、送られたときに数え、すでに `epoll`、`poll`、`select`、io_uring、aio で待っているスレッドも
  そのときに起こします。同じ番号が
  待っているリアルタイムシグナルも数え、すでに保留されている標準のシグナルや、
  ブロックされずに無視されるシグナルは数えません。入れ子の PID 名前空間の init が、
  ハンドラがないのでブロックされていなければ捨てるシグナル（`SIGNAL_UNKILLABLE`）も
  数えません。一つの signalfd のマスクを変えると、プロセスのすべての signalfd の
  エッジになります。シグナルかマスクの変更が、一つの epoll で待つ signalfd を複数起こすときは、最後に加えたものが
  先に並びます。
  `CLONE_THREAD` なしの `CLONE_SIGHAND` でシグナルの動作を共有するプロセスは、このエッジも
  共有します。`signalfd_notify` が起こす `sighand_struct` の `signalfd_wqh` は、それらの
  プロセスのどのシグナルファイルも待つものだからです。もう一方のプロセスにシグナルが積まれる
  のも、ファイルのシグナルが待つスレッドに保留されている間はこのファイルのエッジで、
  `execve` でプロセスが自分の動作を持つまで続きます。
  signalfd のディスクリプタに `signalfd` を呼ぶと
  マスクが変わります（ほかのファイルなら `EINVAL`）。`SIGKILL` と `SIGSTOP` は
  マスクに入りません。アクションが `SA_IMMUTABLE`（下に書きます）のシグナルは、Linux master の
  `refine_sigmask` が除くのと同じく、読み込みでも poll でも取りません（v7.0 は取ります）。
  書き込みは `EINVAL`、`pread` と `pwrite` は `ESPIPE`、`lseek` は
  Linux の `noop_llseek` と同じく 0 を返します。

- Linux の `dnotify.c` と同じく、ディレクトリの通知（dnotify）を扱います。ディレクトリの
  ディスクリプタに `fcntl` の `F_NOTIFY` を使うと、そのディレクトリかその中のファイルが
  読まれたとき（`DN_ACCESS`）、書かれたとき（`DN_MODIFY`）、作られたか移されてきたとき
  （`DN_CREATE`）、消されたか移されていったとき（`DN_DELETE`）、中で名前を変えたとき
  （`DN_RENAME`）、属性が変わったとき（`DN_ATTRIB`）にシグナルを送ります。
  - シグナルはオープンファイルの持ち主へ送ります。持ち主のないオープンファイルは、
    呼んだプロセスを持ち主にします。
  - カーネルからの `SIGIO`、`F_SETSIG` があればそのシグナルで、`POLL_MSG`、その band、
    頼んだディスクリプタを `si_fd` に付けます。
  - 一度送るとなくなります。`DN_MULTISHOT` があれば残ります。
  - 同じオープンファイルに同じディスクリプタ表から頼み直すと、イベントを足し、新しい
    ディスクリプタを使います。1 つのディレクトリの見張りは、新しいものから送ります。
  - その表からそのオープンファイルのディスクリプタをどれか閉じると、その見張りは
    なくなります。イベントなしで頼んだときと、表がなくなったときもなくなります。
  - 一度だけの見張りがシグナルで最後の見張りを外しても、ディレクトリのマークは残ります。
    その後、どの表からでも、表がなくなるときでも、そのディレクトリのディスクリプタを
    どれか閉じるとマークは外れます（`dnotify_flush`）。これでディレクトリの `IN_UNMOUNT`
    の順での位置が変わります。
  - ディレクトリでないファイルは `ENOTDIR`、`O_PATH` のディスクリプタは `EBADF` です。
    知らないビットは無視します。
  - マシンの `/proc/sys/fs/dir-notify-enable`（最初は 1）は、どんな `int` も取る
    （`proc_dointvec`）root のモード 0644 のファイルです。これが 0 の間は、`F_NOTIFY` は
    イベントがなくても、ほかのどの確認よりも先に `EINVAL` です。すでにある見張りは
    シグナルを送り続けます。

- inotify のインスタンス（`inotify_init`、`inotify_init1`。`IN_NONBLOCK` と
  `IN_CLOEXEC` が使えます）は、ファイルをデバイスと inode で見張ります。
  `inotify_add_watch` は Linux の `inotify_find_inode` と同じくファイルを探します。
  `IN_DONT_FOLLOW` でなければ最後のシンボリックリンクをたどり、`IN_ONLYDIR` なら
  ディレクトリでなければならず（`ENOTDIR`）、呼び手が読めるものでなければなりません
  （`EACCES`）。エラーは Linux と同じ順で、マスク（知らないビットか、ビットがなければ
  `EINVAL`）、ディスクリプタ（`EBADF`。`O_PATH` のものも）、`IN_MASK_ADD` と
  `IN_MASK_CREATE` の両方（`EINVAL`）、別の種類のファイル（`EINVAL`）、そしてパスです。
  すでに見張っているファイルは同じウォッチディスクリプタのままで、マスクが新しいもの
  になります。`IN_MASK_ADD` なら前のものと合わせ、`IN_MASK_CREATE` なら `EEXIST`
  です。ウォッチディスクリプタは Linux の `idr_alloc_cyclic` と同じく 1 から番号が付き、
  一回りするまで使い回されません。`INOTIFY_IOC_SETNEXTWD` で次の番号を決められます。
  ウォッチのないディスクリプタの `inotify_rm_watch` は `EINVAL` です。1 人のユーザーが
  持てるのは、インスタンスが 128（`EMFILE`）、ウォッチが 31956（`ENOSPC`）で、
  `sysinfo` が示す 4 GiB から Linux が出す数です。インスタンスが溜めるイベントは
  16384 です。どれも `/proc/sys/fs/inotify` で変えられます。
  ゲスト自身のシステムコールによる変更がイベントになり、Linux の `fsnotify` のフックと
  同じ順で届きます。新しいファイル、ディレクトリ、シンボリックリンク、FIFO、ソケット、
  リンクは `IN_CREATE` です（リンクではリンクされたファイルの `IN_ATTRIB` の後）。
  消したものは `IN_DELETE` で、その前にファイルの `IN_ATTRIB`、最後のリンクか
  ディレクトリならそのファイルの `IN_DELETE_SELF` と `IN_IGNORED` が来ます。これは、
  そのファイルの開いている記述があれば、Linux の dentry と同じく最後に閉じるまで
  待ちます（マッピングは解除されるまで記述を持ちます）。それをプログラムとして
  実行しているプロセスがなくなるまでも待ちます。プログラムが使う ELF インタープリタは、
  それをマッピングしているプロセスがなくなるまで待ちます（マッピングは解除、exec、
  終了で終わり、fork でコピーされます）。
  ディレクトリは、それを作業ディレクトリにしているプロセスがなくなるまでも待ちます。名前の
  変更は同じクッキーの `IN_MOVED_FROM` と `IN_MOVED_TO` で、続いて置き換えられた
  ファイルの `IN_ATTRIB`、動いたファイルの `IN_MOVE_SELF`、置き換えられたファイルの
  `IN_DELETE_SELF` で、同じように待ちます（`RENAME_EXCHANGE` では 2 回。同じファイルの別のリンクへの
  変更では何もありません）。モード、所有者（どちらも指定しない `chown` では何も
  ありません）、両方の時刻、拡張属性を変えると `IN_ATTRIB`、アクセス時刻だけなら
  `IN_ACCESS`、更新時刻だけなら `IN_MODIFY`、切り詰めは `IN_MODIFY` です（通常の
  ファイルを空にする `O_TRUNC` も、その `IN_OPEN` の後に。set-ID ビットも消えるなら
  `IN_MODIFY | IN_ATTRIB` です）。開く（`O_PATH` 以外。
  `/proc/self/fd` のリンクからも）と `IN_OPEN`、開いたファイル記述の最後の参照が
  なくなると `IN_CLOSE_WRITE` か `IN_CLOSE_NOWRITE` です（マッピングは解除される
  まで参照を持ちます）。バイトを動かした `read`、`write`、`pread64`、`pwrite64`、
  `readv`、`writev`、`preadv`、`pwritev`、`preadv2`、`pwritev2`（`readv`、`preadv`、`preadv2` は何も読まなくても）、
  `sendfile` と `copy_file_range`（入力の後に出力）、`fallocate`、毎回の `getdents` と `getdents64` は
  `IN_ACCESS` か `IN_MODIFY` です。バイトを動かした `splice` は出力の `IN_MODIFY` の後に
  入力の `IN_ACCESS`、`tee` は入力の後に出力、`vmsplice` は書き込み側なら `IN_MODIFY`、
  読み込み側なら `IN_ACCESS` です。カーネルが `/proc` と `/dev` に作るファイルも、
  開く、読む、書く、最後のクローズを、自身のウォッチとディレクトリのウォッチに知らせます。ただし
  Linux master と同じく、デバイスの読み書きはディレクトリのウォッチには届きません。
  `/proc/<pid>/net` のファイルは、名前がそのたびに新しい inode を指すので、ディレクトリの
  ウォッチと、それを開いているディスクリプタのリンクで付けたウォッチだけに知らせます。
  名前空間のファイルと疑似端末のマスターは何も知らせません。
  `/proc` のファイルの `O_TRUNC` と `ftruncate` は `IN_MODIFY` です。
  メッセージキューのファイルとそのファイルシステムのルートは、`mq_open` と `mq_unlink` でも
  パスでも、通常のファイルとそのディレクトリと同じことを知らせます。`mq_send`、`mq_receive`、
  `mq_notify` と、`mq_open` の `O_TRUNC` は何も知らせません。マウントしたものとは別の
  IPC 名前空間のキューには、知らせるディレクトリがありません。
  パイプにはウォッチがありませんが、パスで開いた FIFO はほかと同じ開いたファイルです。
  開き終えると `IN_OPEN`（書き手の `ENXIO` のように失敗したものは何もなし）、
  ファイル記述の最後のクローズで `IN_CLOSE_WRITE` か `IN_CLOSE_NOWRITE`
  です。読み書きは FIFO 自身のウォッチだけに届き、Linux と同じくディレクトリのウォッチには
  届きません（`d_is_special`）。イベントはファイルと同じく名前の変更が名前を移した先に届きます。
  `/proc/self/fd` から開くと、どの名前も指さなくなった後でも、同じ名前のところでパイプを
  もう一度開きます（`IN_OPEN` があり、パスで開くときと同じく相手側を待ちます）。削除した
  FIFO の `IN_DELETE_SELF` は、その最後のクローズを待ちます。どの名前も指さない memfd は、
  何も持たなくなる（ファイル記述も、マップも、それを実行するプロセスもなくなる）と
  `IN_DELETE_SELF` を受けます。`memfd_create` 自身のファイル記述には `IN_OPEN` も
  クローズもありません。exec が実行するファイルも
  開いたファイルです。`execve` か `execveat` がプログラム（ディスクリプタだけが持つ memfd や
  削除したファイルも）、各スクリプト、ELF インタプリタを開くと `IN_OPEN`、先頭の
  バイトを読むと `IN_ACCESS`（空のファイルではなし）、使うものがなくなると
  `IN_CLOSE_NOWRITE` です。プログラムは実行するプロセスがなくなったときに、インタプリタは
  マップするプロセスがなくなったときに閉じます。スクリプトは呼び出しの終わりに、exec が
  置き換えたプログラムとそのインタプリタの後に閉じます。Linux が遅らせる `fput` は新しい
  ものから走るからです。失敗した exec は、諦めるときに開いたファイルを最後に開いたものから
  閉じます。プログラムは、見つけたインタプリタより先です。`IN_EXCL_UNLINK` のウォッチは、開いた後に
  （`unlink`、`rmdir`、上書きする rename で）消えた名前を通してファイルを開く・閉じる・
  読み書きすることを受けません。別のリンクがファイルを残していても同じです。
  `truncate` と `mknod` は何も開きません。ファイルの変更は、そのディレクトリのウォッチに
  名前付きで先に届き、次にファイル自身のウォッチに届きます（開いたファイルでは、開いたときの
  名前を、ファイル自身や上のディレクトリの名前の変更に合わせて動かしたもの、または消える前の
  最後の名前です）。ディレクトリのものには
  `IN_ISDIR` が付きます（`IN_DELETE_SELF` と `IN_MOVE_SELF` には Linux と同じく
  付きません）。`IN_ONESHOT` のウォッチは最初のイベントの後に `IN_IGNORED` とともに
  消えます。tmpfs のスーパーブロックが最後のマウントとともに消えると（バインドマウントが
  残っていれば消えず、切り離したものはそこで開いている最後のファイルが閉じられたときに
  消えます。開いているファイルシステムのコンテキストも、閉じられるまでスーパーブロックを
  持ち続けます）、そのファイルのウォッチはどれも、何を求めていても `IN_UNMOUNT`
  （ディレクトリなら `IN_ISDIR` 付き）を受け取り、`IN_IGNORED` とともに消えます。
  Linux の `fsnotify_sb_delete` と同じです。ファイルは `fsnotify_unmount_inodes` と同じく
  新しいコネクタから順に扱います。これは、ファイルが今も持つマーク（inotify のインスタンス、
  dnotify、fanotify のどれのものでも）の最初のものを得た順で、1 つのインスタンスが見張った
  順ではありません。インスタンスはイベントを溜め、直前のイベントと同じもの（ディスクリプタ、
  マスク、名前）は、それが `IN_IGNORED` か名前の変更でなければまとめます。16384 個
  溜まると、読まれるまで `IN_Q_OVERFLOW`（ディスクリプタは -1）を 1 つだけ溜めます。
  読み込みは入るだけの `struct inotify_event` を返し、名前は 16 バイトの倍数まで NUL で
  埋めます。最初の 1 つが入らなければ `EINVAL` です。非ブロッキングでなければ最初の
  1 つを待ち、シグナルでその待ちは終わります（`EINTR` で、`SA_RESTART` なら再開
  します）。Linux の `inotify_read` と同じく、1 つ取り出すたびにそれを書き出します。
  プロセスが書けないページに届いたものも取り出され、そのページの手前までのバイトを
  書き、それまでに読んだものにかかわらず読み込みは `EFAULT` です（ユーザーの半分の
  外のアドレスは、何も取り出さずに `EFAULT` です）。インスタンスには `read_iter` が
  ないので、`readv` と `preadv2` はバッファを 1 つずつこの読み込みで読み、埋まらない
  ものか失敗したもので止まります（`EFAULT` になるのはそれが最初のときだけです）。
  0 バイトなら 0 を返し、`RWF_HIPRI` 以外のフラグは受けません（`EOPNOTSUPP`）。`FIONREAD` は溜まっているバイト数を返し、`poll`・`select`・`epoll` は
  イベントが溜まっている間読めると見ます。エッジトリガーの `epoll` は、イベントが
  1 つ溜まるたびにエッジを受けます。インスタンスの最後のディスクリプタを閉じると
  ウォッチも消えます。書き込みは `EBADF`、`pread` は `ESPIPE`、`lseek` は 0 です。

- fanotify のグループ（`fanotify_init`）は Linux の `fs/notify/fanotify` と同じです。
  フラグはその順に確かめ（CAP_SYS_ADMIN がなければ `EPERM`。ただしファイルハンドルか
  マウントを報告するグループは作れ、ディスクリプタもほかのプロセスの ID も報告しません）、
  ユーザーのグループを数え（`EMFILE`）、ファイルは読み書きできる `anon_inode:[fanotify]`
  で、`O_NONBLOCK` と `O_CLOEXEC` は求められたとおりです。`fanotify_mark` はファイル、
  マウント、ファイルシステムへのマーク（マウントのイベントのために、`/proc/<pid>/ns` の
  ファイルかそのディスクリプタでマウント名前空間へのものも受け付けます。ほかの名前空間の
  ファイルは、`mnt_ns_from_dentry` が何も見つけないので `EINVAL` です）を足し、外し、
  まとめて消します。マウントへのマークはマウントの ID で持ち、同じファイルシステムの
  バインドマウントではなくそのマウントの中のパスのイベントだけを受け、fdinfo はその ID を
  示します。マウントが解放されるとそのマークもなくなるので（`fsnotify_vfsmount_delete`）、
  次にその ID を得たマウントにはマークがありません。tmpfs のスーパーブロックが最後の
  マウントとともに、または開いている最後のファイルシステムのコンテキストとともに消えると、
  そのファイルとスーパーブロック自身のマークもなくなるので
  （`fsnotify_sb_delete`）、次にそのデバイスを得たものにはマークがありません。追い出せるマーク
  （`FAN_MARK_EVICTABLE`）は inode への参照を持たず、`/proc/sys/vm/drop_caches` が inode を
  追い出すと、`fsnotify_inode_delete` がマークを外すのと同じくなくなります。対象は、
  tmpfs（dentry が残ります）の外にあり、開いたファイル記述、作業ディレクトリ、動いている
  プログラム、inotify のウォッチ、`FAN_MARK_EVICTABLE` のないマークのどれも持っておらず、
  開いている途中でもない（パスの検索から後は、FIFO がもう一方の端を待つ間も、Linux で検索の
  dentry の参照が inode を保つのと同じく使われています）ファイルです。追い出しが調べている間に使われたものも、マークが
  残ります。exec がプログラムとそのインタープリターを
  開くことは、`do_open_execat` が `__FMODE_EXEC` で開くのと同じく `FAN_OPEN_EXEC` 付きの
  `FAN_OPEN` として伝わり、inotify には `IN_OPEN` として伝わります。その前に、そうした
  オープンはそれぞれ `FAN_OPEN_EXEC_PERM`、`FAN_OPEN_PERM` を、exec によるそのファイルの
  読み出し（`kernel_read`）は 1 回ごとに `FAN_ACCESS_PERM` を、exec が確定する前に
  この順に尋ねます（バイトを読んだ読み出しは続いて `IN_ACCESS` です）。スクリプトは
  先頭のバイトを 1 回、ELF のプログラムはそれに加えてプログラムヘッダーと `PT_INTERP`
  の名前を、続いてインタプリタの ELF ヘッダーとプログラムヘッダーを読みます（x86-64 は
  `PT_GNU_PROPERTY` を読みません）。拒まれると `execve` は `EPERM` で失敗し、そのあとの
  ものは尋ねません。そのあとで失敗する exec（インタプリタがない、
  引数が読めない）も同じように尋ね終えています。拒まれたときの `EPERM` が先に返り、
  通されたオープンはそのオープンとクローズを伝えます。確認もその順です。フラグとマスク（`EINVAL`）、ディスクリプタ
  （`EBADF`、`EINVAL`）、グループのクラスとモード、パス（`ENOENT`、`ENOTDIR`）、
  ファイルシステムが受け付けるイベント（/proc への許可イベントと、カーネル自身のファイル
  システムへのマウントとファイルシステムのマークは `EINVAL`。`nsfs_init` が `SB_NOUSER`
  を外すので、nsfs はこれに入りません。新しいフラグでのファイルへの
  ディレクトリのイベントは `ENOTDIR`）、読む許可（`EACCES`）、FID モードでのファイル
  システムの ID とハンドル（`ENODEV`、`EOPNOTSUPP`、`EXDEV`）、無視マスクの規則
  （`EISDIR`、`EEXIST`。書くために開かれているファイルには何もしません）、ユーザーの
  マーク（`ENOSPC`）です。マークは Linux と同じく `FAN_EVENT_ON_CHILD` と `FAN_ONDIR` を
  持ち（ディレクトリのマーク以外では前者を外し、`FAN_REPORT_DIR_FID` ではディレクトリと
  名前がわかるように足します）、無視マスクは `FAN_MARK_IGNORED_SURV_MODIFY` がなければ
  変更で消えます。
  グループは inotify と同じフックで、Linux の `fsnotify` と同じくイベントを受けます。
  ファイル、そのマウント、そのファイルシステムのマーク、子を見ているときのディレクトリの
  マーク、`FAN_RENAME` では新しいディレクトリのマークです。FIFO やデバイスの読み書きは、
  `__fsnotify_parent` がディレクトリの関心から外すのでディレクトリには届きませんが、
  ディレクトリと名前が要るグループには、`FAN_EVENT_ON_CHILD` なしでそれらをつけて届きます。
  イベントは `fanotify_handle_event` と同じに作って溜めます。FID モードでなければ、通常のファイルか
  ディレクトリを開く、読む、変える、閉じることだけで、グループのフラグで開き直した
  ディスクリプタがつきます。`dentry_open` と同じく、`F_GETFL` には `O_CLOEXEC` が残り、
  ディレクトリも書くために開きます（どのウォッチにも何も知らせないもの。開けなければ
  `FAN_REPORT_FD_ERROR` ではそのエラー、それ以外は read のエラーです）。FID モードでは
  ファイルのハンドル（`name_to_handle_at` の識別子）、ディレクトリのハンドルと名前、
  名前の変更での古いと新しいディレクトリと名前、ディレクトリ自身のイベントでの `.` の
  レコードがつきます。まだ溜まっている同じ対象、同じプロセス、同じ種類のイベントが、
  マージ用ハッシュの同じバケットの新しい 128 個の中にあれば、それにまとめます
  （`fanotify_merge`）。バケットは `fanotify_alloc_event` が混ぜるハッシュで決まります。
  ファイルシステムの ID、ハンドル、名前は Linux と同じくハッシュするので（x86-64 の
  `full_name_hash`）、1 つのタスクが 1 つのディレクトリで出す名前のイベントは、Linux と
  ちょうど同じときに同じバケットに入ります。Linux がカーネルのアドレスでハッシュする
  プロセスと、FID でないモードのパスは、独自のハッシュで扱います。
  イベントの `pid` は、読む側の PID 名前空間でのプロセスの番号（`FAN_REPORT_TID` では
  スレッドの番号）です。Linux が `struct pid` を持つのと同じくイベントが番号を持つので、
  プロセスが回収された後も変わりません（読む側の名前空間に番号がなければ 0 です）。
  `max_queued_events` を超えると `FAN_Q_OVERFLOW` を 1 つ溜め、
  `FAN_REPORT_PIDFD` では、プロセスの pidfd（`FAN_REPORT_TID` も付ければ、`PIDFD_THREAD` の
  スレッドの pidfd）を足します。Linux の master と同じく、回収された後でも足し、
  `PIDFD_GET_INFO` がその終了を示します。`FAN_REPORT_MNT` のグループは、マークしたマウント名前空間にマウントが
  入る（`FAN_MNT_ATTACH`）、そこから出る（`FAN_MNT_DETACH`）、その中で動く（両方）
  ことを、変更のあとに Linux の `mnt_notify_add` が溜める順に受けます。新しいマウント、
  バインド、伝播が作るそれぞれのコピーは、どれもその上のものより先です。アンマウントは、
  伝播したものも遅延のものも、その上のものより先に出し、その前に親へ滑り落ちるマウントが
  動きます。`move_mount` と `MS_MOVE` は動かした木の根だけが動き、切り離された木を付ける
  ときはそのマウントがそれぞれ入ります。`pivot_root` は古いルート、新しいルートの順に
  動きます。名前空間が終わるとき（`put_mnt_ns`。中のプロセスも、それを指す最後の
  ディスクリプタもなくなったとき。`exit_task_namespaces` が `exit_notify` より先なので、
  タスクは終わるときに、親の wait が終わりうる前にそれを手放し、イベントはそのタスクを
  示します）は、`umount_tree` がそのルートから取り出す順に、
  ルートの下のマウントを先に、続いてそれぞれのマウントをその上のものより先に出し、
  そのあとでそのマークがなくなります（`free_mnt_ns` の `fsnotify_mntns_delete`。Linux master の
  1a116222acdc 以降と同じです。その変更より前のカーネルは、最後の passive な参照がなくなるとき、
  RCU の猶予期間のあとでようやく取り除きます）。
  切り離された木はどの名前空間にもなく、何も知らせません。こうしたイベントには
  ディスクリプタがなく、pidfd のものがあればそのあとに、マウントのユニーク ID のレコード
  （`FAN_EVENT_INFO_TYPE_MNT`。`statx` の `STATX_MNT_ID_UNIQUE` のもの）がつき、
  まとめられることはありません。read はイベントを丸ごと取り（最初のイベントが入らないバッファーは
  `EINVAL`）、ノンブロッキングでなければ待ちます。`FIONREAD` は溜まったバイト数を返し、
  `/proc/self/fdinfo` は `fanotify_show_fdinfo` と同じくフラグと各マークを新しい順に
  示します。write は許可イベントへの応答で、Linux と同じに確かめ、そのディスクリプタが指す読まれた
  イベントに答えます（待つものがなければ `ENOENT`）。`open`、`openat`、`openat2`、`creat`、
  `open_by_handle_at` で（`/proc/self/fd` のリンクからも）開くファイルについて、コンテンツかプレコンテンツのグループのマークが `FAN_OPEN_PERM` を
  求めると、`fanotify_get_response` と同じく、プレコンテンツのものから順にそれぞれのグループの
  答えを待ちます。`FAN_DENY` は `EPERM` で失敗させ、`FAN_ALLOW` とグループの最後のクローズは
  通します。待つのを止めるのは致命的なシグナルだけです。`FAN_OPEN` は通ってから届き、`O_TRUNC` は
  そのあとで、名前が変わっていても開いたそのファイルを空にします。拒まれたものは開かれないので、
  ファイルを空にせず、クローズも伝えません。許可イベントはまとめません。キューがいっぱいなら
  溢れのイベントのあとに通し、ディスクリプタを渡せない読み出しはそれを拒みます。
  `do_dentry_open` が `security_file_open` を先に呼ぶのと同じく、このオープンの
  `FAN_OPEN_PERM` は Landlock の確認を通ってから尋ねます。グループのマークが
  `FAN_ACCESS_PERM` を求めていたときに開いたファイル記述の読み出し（`read`、`pread64`、
  `readv`、`preadv`、`preadv2`、`sendfile`・`splice`・`copy_file_range` の入力）も、
  `rw_verify_area` と同じくディスクリプタ、バッファ、大きさ、位置の確認のあとに同じように
  答えを待ちます。`vfs_readv` と同じく、0 バイトの `readv` と `preadv` は何も尋ねず、
  0 バイトの `read` と `pread64` は尋ねます。AIO の読み出し（`IOCB_CMD_PREAD`、
  `IOCB_CMD_PREADV`）は、`aio_read` が `rw_verify_area` を呼ぶのと同じく `io_submit` の
  ときに、0 バイトでも尋ねます。拒まれたものは、`io_submit` がほかの失敗と同じく
  その要求で失敗させます（最初のものなら `EPERM`）。
  `statfs` の `f_fsid` はイベントが示すファイルシステムの ID と同じです。カーネル自身の
  ファイルシステム、/proc、devpts、mqueue では `simple_statfs` と同じくデバイス番号、
  ほかのファイルシステムでは、tmpfs が UUID を引くように、ファイルシステムごとに引いた
  数です。

- POSIX タイマーは上の時計で動き、プロセスへの
  シグナル（`SIGEV_SIGNAL`。`SI_TIMER` の siginfo とオーバーランつき）か、プロセスの
  中の 1 つのスレッドへのシグナル（`SIGEV_THREAD_ID`）で知らせるか、何も知らせません
  （`SIGEV_NONE`）。`SIGEV_THREAD` は、Linux と同じく `SIGEV_SIGNAL` として扱います
  （スレッドは C ライブラリが `SIGEV_THREAD_ID` を使って作ります）。スレッドへの
  タイマーのシグナルは、そのスレッドがまだ受け取っていない間だけオーバーランに足され、
  スレッドが終わっていれば失われます。無視されて捨てられるはずのシグナルは、送るときでも
  `sigaction` が無視にしたときでも（スレッドがもう受け取ったものも、そのスレッドが追いついたときに）、
  周期のあるタイマーのものなら取っておき、その後の満了を
  オーバーランとして数えます（Linux の `signal->ignored_posix_timers`）。`sigaction` が `SIG_IGN` を
  ほかに変えるともう一度キューに入れ、既定で無視されるものはタイマーの次の満了で戻します。1 回だけのタイマーのものは捨て、取っておいたものもタイマーを設定し直すか
  消すと捨てます。`CLOCK_PROCESS_CPUTIME_ID` のタイマーはプロセスの
  CPU 時間を、`CLOCK_THREAD_CPUTIME_ID` のタイマーはそれを作ったスレッドの CPU 時間を、
  Linux の `posix_cpu_timer_*` と同じように数えます。値はその時間で表し
  （`TIMER_ABSTIME` なら絶対時刻）、`KTIME_MAX` で頭打ちにします。止めると間隔も含めて
  何も示さず、`SIGEV_NONE` のタイマーは読んだときに間隔の分だけ進めます。時計の
  スレッドが終わったあとは、`timer_settime` は `ESRCH` を返し、`timer_gettime` は何も
  示しません。ほかの時計では、Linux の `common_timer_set` と同じく、`timer_settime` は
  `flags` のうち `TIMER_ABSTIME` しか見ず、値と間隔は `KTIME_MAX` で頭打ちにし、相対時間で
  `KTIME_MAX` を超える満了もそこで止めます。相対時間の `CLOCK_REALTIME` のタイマーと、その時計の
  相対時間の `clock_nanosleep` は、Linux が相対時間の realtime の hrtimer をすべて単調時計の
  ものにするのと同じく単調時計で数えるので、ホストの realtime の時計を設定してもどちらも
  動きません。realtime 系の時計の絶対時刻のタイマーと、`CLOCK_REALTIME_ALARM` か `CLOCK_TAI`
  の相対時間のタイマーは realtime の時計で数えます。時計を戻すと遅れ、越えて進めるとシグナルを
  送り、周期のあるタイマーは設定で越えた周期をオーバーランに数えます。Linux が動かさない
  `SIGEV_NONE` のタイマーは読むときだけ見るので、満了した一度きりのタイマーも、時計を戻すと
  また残り時間を示します。実時間のどの時計でも、過ぎた絶対時刻に設定した周期のあるタイマーは、
  すぐにシグナルを 1 つ送り、それまでに過ぎた周期をそのオーバーランに数え、与えた時刻からの周期を
  保ちます。タイマーは
  `fork` では受け継がれず、`execve` で消えます。`rt_sigtimedwait` は、プロセス全体に
  届いてブロックされているシグナルも受け取ります。

- `clone` は、スレッドのフラグの下位 1 バイトが名指す終了シグナルを無視します。スレッドにも
  `CLONE_VFORK` を付けられます。作った側はそのスレッドが終わるか別のプログラムを実行するまで
  眠り、スレッドは vfork の子と同じく、作った側の代替シグナルスタックを受け継ぎます。

- `clone3` は、`struct clone_args` を Linux と同じように確かめ（後ろに足された部分が
  0 でない長い構造体には `E2BIG`）、それが表す `clone` として動きます。
  `CLONE_CLEAR_SIGHAND` は、`execve` と同じように子のシグナルの処理の設定を戻します。`set_tid` は上の PID
  名前空間で書いたとおりで、`CLONE_INTO_CGROUP` は、cgroup のものでないディスクリプターに
  Linux が返すのと同じ `EBADF` です（ここには cgroup を開けるファイルシステムがありません）。
  Linux master と同じく、
  `CLONE_AUTOREAP` で作った子は、そのときの親が誰であっても終わったときに刈り取られ、
  シグナルを送りません（その子を待つ wait は `ECHILD` で終わります）。ただし親が
  トレースしているあいだは、親がトレーサーとしてその子を待ち、親がトレースをやめたときに、
  Linux の `__ptrace_detach` と同じく刈り取られます。終了シグナルと
  `CLONE_PARENT` は付けられず、その子自身も `CLONE_PARENT` を使えません（`EINVAL`）。
  `CLONE_NNP` は子に `no_new_privs` を付けます。どちらも `CLONE_THREAD` とは使えません
  （`EINVAL`）。`CLONE_PIDFD` は、子の close-on-exec の pidfd（`CLONE_THREAD` では
  そのスレッド自身のもの）を、子が写した表ではなく呼んだ側の表に入れ、その番号を書きます。
  `clone` は `CLONE_PARENT_SETTID` が ID を書く場所に書くので、この二つは一緒に使えません。
  `clone3` は専用の場所に書き、そこが `CLONE_PARENT_SETTID` の場所と同じではいけません。
  `CLONE_DETACHED` とも使えません（`EINVAL`）。番号を書けないときは子を作りません
  （`EFAULT`）。Linux master の `CLONE_PIDFD_AUTOKILL` は、`CLONE_PIDFD` と
  `CLONE_AUTOREAP` が要り、`CLONE_THREAD` とは使えず（`EINVAL`）、`CLONE_NNP` が
  なければ CAP_SYS_ADMIN が要ります（`EPERM`）。その pidfd は `F_GETFL` に `O_TRUNC` を
  示し、最後の記述子が閉じると子に `SIGKILL` が届きます。`clone` そのものは、Linux と同じく
  flags の下位 32 ビットだけを読むので、`CLONE_CLEAR_SIGHAND`、`CLONE_AUTOREAP`、
  `CLONE_NNP`、`CLONE_PIDFD_AUTOKILL` は `clone3` でしか使えません。

- `prctl` は `PR_SET_NAME`／`PR_GET_NAME`（スレッドごとの 15 バイトまでの名前。
  `execve` でプログラムのファイル名になり、新しいスレッドとプロセスに受け継がれます）、
  `PR_SET_PDEATHSIG`（スレッドごとで、新しいスレッドとプロセスにはありません。
  Linux の `forget_original_parent` と同じく、各スレッドのシグナルは、そのプロセスを
  作った親のスレッドが終わったときに、親が動き続けていてもプロセスに送り、そのあと
  親になったスレッドが終わるたびにまた送ります）、`PR_SET_DUMPABLE`
  （0 か 1 で、ほかは `EINVAL`。`fs.suid_dumpable` の 2 がそうしたあとは
  `PR_GET_DUMPABLE` が 2 も返します。`execve` は、上に書いた場合のほかは、また
  ダンプできるようにします。メモリーを共有するプロセス（`vfork`、`CLONE_VM`）は
  1 つの値を持ちます。子が作られてからプログラムを実行するまで、どれかがこの呼び出しや
  ID の変更で決めた値を、どれも読みます。終わってまだ待たれていないプロセスも、ほかが
  決めた値のままです。`fork` の子は親の値で始まり、そのあとは自分の値を持ちます。
  新しいプログラムも同じです）、
  `PR_SET_KEEPCAPS`（スレッドごとで、`execve` で消えます）、ケーパビリティモジュールの
  `PR_CAPBSET_READ`、`PR_CAPBSET_DROP`（`CAP_SETPCAP` が要ります）、`PR_GET_SECUREBITS`、
  `PR_SET_SECUREBITS`（ロックされたビットは変えません。`CAP_SETPCAP` がなければ、
  ユーザー空間で exec を確かめるための 2 つのビットだけを、変えるときだけ変えられます）、
  `PR_CAP_AMBIENT`（上げるケーパビリティは許可と継承の両方になければならず、
  `SECBIT_NO_CAP_AMBIENT_RAISE` があれば断ります）（どれもスレッドごと）、
  `PR_SET_CHILD_SUBREAPER`（`fork` では受け継がれず、`execve` では残ります）、
  `PR_SET_TIMERSLACK` と `PR_GET_TIMERSLACK`（スレッドごと。`/proc/<pid>/timerslack_ns` を
  見てください）、`PR_SET_TSC` と `PR_GET_TSC`（スレッドごと。上の `RDTSC` を見てください）、
  `PR_TIMER_CREATE_RESTORE_IDS`（プロセスごと。`timer_create` を見てください）、
  `PR_FUTEX_HASH`（アドレス空間ごと。上の futex を見てください）、
  `PR_SET_NO_NEW_PRIVS`（スレッドごと。スレッドが作るスレッドやプロセスはそれを持って始まり、
  `execve` でも残ります。それを持つスレッドの seccomp の `SECCOMP_FILTER_FLAG_TSYNC` や Landlock の
  `LANDLOCK_RESTRICT_SELF_TSYNC` は、ほかのすべてのスレッドにも与えます。
  `/proc/<pid>/task/<tid>/status` はスレッドごとの値を示します）、`PR_SET_SECCOMP`（下の seccomp を見てください）と、
  それぞれの `PR_GET_*`、そして Yama の `PR_SET_PTRACER` に対応します。`PR_SET_PTRACER` は
  ほかの引数を読みません。0 で消え、`PR_SET_PTRACER_ANY`（`int` として -1 も同じ）でどの
  プロセスもアタッチできるようになります。ほかの値は `int` として、呼び出し元の PID 名前空間の
  タスクを指します（なければ `EINVAL`）。そのタスクがある間、そのプロセスとその子孫が
  アタッチできます。どのスレッドが設定してもプロセスのもので、子には受け継がれません。
  `PR_SET_VMA` の `PR_SET_VMA_ANON_NAME` は、Linux の `set_anon_vma_name` と同じく無名メモリに
  名前を付けます。名前は NUL まで含めて 80 バイトまで（超えると `EINVAL`、読めなければ
  `EFAULT`）の、`` \`$[] `` を除く表示できる ASCII で（`EINVAL`）、なければ名前を消します。
  ページ境界の開始アドレス（`EINVAL`）から、ページ単位に切り上げた大きさの範囲の VMA が
  それぞれ名前を受け取ります。範囲が VMA の途中で始まったり終わったりすればそこで分け、
  ロックと `userfaultfd` は保ちます。ファイルのマッピングに着くと `EBADF` で、穴があれば
  ほかに名前を付けてから `ENOMEM` です。`/proc/<pid>/maps` と `smaps` はこれを
  `[anon:<名前>]`、共有の無名メモリでは `[anon_shmem:<名前>]` と示し、ヒープとスタックは
  それぞれの名前のままです。名前の違う VMA はまとまらず、`fork` した子も名前を保ちます。
  `PR_SET_THP_DISABLE` と `PR_GET_THP_DISABLE` は、Linux の `MMF_DISABLE_THP_*` と同じく
  アドレス空間のもので、スレッドは共有し、`fork` した子と `execve` は保ちます。2 番目の
  引数が 0 でなければ透過的ヒュージページを止め、3 番目が
  `PR_THP_DISABLE_EXCEPT_ADVISED`（2）なら `MADV_HUGEPAGE` が求めていないところだけを
  止めます。フラグなしの 0 でふたたび使えるようにします（ほかのフラグ、使えるようにする
  ときのフラグ、4 番目か 5 番目の引数は `EINVAL`）。`PR_GET_THP_DISABLE` は引数を取らず
  （`EINVAL`）、0、1、または求めたメモリーを除く種類なら 3 を返します。すべての VMA で
  止めたときは、Linux の `vma_thp_disabled` と同じく `MADV_COLLAPSE` を断ります（`EINVAL`）。
  ほかに変わるものはありません。どちらでも、Linux と同じくヒュージページが入るところに
  マップを置くためです。
  `PR_SET_MEMORY_MERGE` と `PR_GET_MEMORY_MERGE` も、Linux の `MMF_VM_MERGE_ANY` と
  同じくアドレス空間のもので、`fork` した子と `execve` は保ちます。どのプロセスも使えます。
  2 番目の引数が 0 でなければ、KSM が統合できるすべてのマッピングと、そのあと `mmap` や
  `brk` が作るマッピングで KSM を有効にします（`VM_MERGEABLE`、smaps の `mg`）。そのため
  `execve` のあとはプログラムのマッピングに付き、スタックと vDSO には付きません。0 なら
  すべてのマッピングから、`MADV_MERGEABLE` が付けたものも含めて外します。すでにその状態なら
  何も変えないので、`MADV_UNMERGEABLE` で外したマッピングは外れたままです。3〜5 番目の
  引数、または `PR_GET_MEMORY_MERGE` への引数は `EINVAL` です。`PR_GET_MEMORY_MERGE`
  は 0 か 1 を返します。どちらでも KSM はページを統合しません（制限事項を参照）。
  ほかの指定には `EINVAL` を返します。

- プロセスが終わると、その子は、`PR_SET_CHILD_SUBREAPER` を設定していてまだ終わって
  いない一番近い祖先に、いなければ PID 名前空間の init にあたる最初のプロセスに
  引き取られます。Linux の `forget_original_parent` と同じです。その後 `getppid` は
  新しい親を返し、新しい親はその子を待てて、子の終了シグナルは `SIGCHLD` になります。
  すでに終わっていた子は、すぐに新しい親に知らせます（その親が `SIGCHLD` を
  無視していれば、すぐに回収します）。

- 最初のプロセスが終わると、PID 名前空間の init が終わったとき（Linux の
  `zap_pid_ns_processes`）と同じように、ほかのすべてのプロセスがカーネルから
  `SIGKILL` を受け取り、実行もそこで終わります。

- 終わったプロセスのせいでプロセスグループが孤児になり（同じセッションの別のグループに
  親を持つメンバーがいなくなり）、そのグループに止まっているメンバーがいれば、Linux の
  `kill_orphaned_pgrp` と同じように、すべてのメンバーにカーネルから（`SI_KERNEL` で）
  `SIGHUP`、続けて `SIGCONT` を送ります。最初のプロセスの親はエミュレータの外にあり、
  最初のプロセスが動いている間は、そのような親として数えます。最初のプロセス自身も、
  ほかの親と同じように、自分の子のグループをつなぐ親として数えます。Linux が数えない
  のはシステム全体の init の子だけで、最初のプロセスは、コンテナと同じく PID
  名前空間の init として振る舞うからです。

- `kill` は、Linux の `kill_something_info` と同じように、PID かそのスレッドの ID
  でそのプロセスに、0 で呼び出し元のプロセスグループに、`-pgid` でほかのグループに、
  -1 で最初のプロセスと呼び出し元以外のすべてのプロセスに届きます。終わったプロセスも、
  回収されるまでは数えますが、シグナルは積みません。`tkill` と `tgkill` は、
  Linux の `do_send_specific` と同じようにどのプロセスのスレッドにも届き、`tgkill` はプロセス `tgid` のスレッドにだけ届きます。0 以下の
  ID は先に `EINVAL` を返します。送る相手がなければ、`kill`・`tkill`・`tgkill`・
  `rt_sigqueueinfo`・`rt_tgsigqueueinfo`・`pidfd_send_signal` は無効なシグナルでも `ESRCH`
  を返し（`pidfd_send_signal` は先に、呼び手の PID 名前空間がタスクに番号を付けているかを見て、
  付けていなければ `EINVAL` を返します）、相手がいれば無効なシグナルは許可より先に `EINVAL` を
  返します。終わった最初のスレッドも、プロセスが回収されるまでは残っていて、そこへの `tkill`、`tgkill`、
  `rt_tgsigqueueinfo` は成功し、何も積みません。Linux の
  `check_kill_permission` と同じく、スレッドがほかのプロセスに送れるのは、実ユーザー ID か
  実効ユーザー ID が相手の実 ID か保存 ID と同じか、`CAP_KILL` があるときで、`SIGCONT` は
  同じセッションの中でも送れます。そうでなければ `kill`、`tkill`、`tgkill`、`rt_sigqueueinfo`、
  `rt_tgsigqueueinfo`、`pidfd_send_signal` は、シグナル 0 やゾンビでも `EPERM` を返します。
  確かめる資格情報は ID が指すスレッドのものです。グループはどれかのメンバーに届けば
  成功とし、-1 は送れない相手を報告しません。`kill` や `pidfd_send_signal` で送った
  シグナルの `si_pid` と `si_uid` は送り主の PID と実ユーザー ID に（`tkill` と `tgkill`
  も同じです）、`PR_SET_PDEATHSIG` のシグナルでは親の PID と、終わった親のスレッドの実ユーザー ID に
  なります。このシグナルにも、終わったスレッドからシグナルを設定したスレッドへの同じ許可が要ります。
  受け手が別のユーザーの名前空間にいるときは、`kill` の `si_uid` は、Linux の master と
  同じく、送り手の ID を受け手の名前空間が見せるもので、送り手の `uid_map` を書く前でも
  同じです。`tkill`・`tgkill`・
  `pidfd_send_signal` の `si_uid` は、Linux の `send_signal_locked` と同じく、送り手の
  名前空間が見せる ID をその名前空間でもう一度読んだものです。そのため自分の ID が
  まだ対応していない（`uid_map` を書く前の）送り手からは、オーバーフロー ID になります。

- `rt_sigqueueinfo`（`sigqueue` の中身）は、呼び出し元の siginfo をそのままプロセスに
  送り、`rt_tgsigqueueinfo` は 1 つのスレッドに送ります。そのためシグナルは値を運び、
  リアルタイムシグナルは送った数だけ届きます。Linux と同じく、カーネルや `kill`、
  `tkill` が付ける `si_code` を付けられるのは、自分自身に送るスレッドだけです（相手を
  探す前に `EPERM`）。Linux が形を知らない `si_code` では、siginfo の残りを 0 にして
  おく必要があります（`E2BIG`）。受け手の PID 名前空間の外からは、送り手を表す形の
  siginfo（`SI_QUEUE` など、プロセスが付けるコード）は `si_pid` を 0 にし、強制して
  送ります。そのため SIGKILL や SIGSTOP は入れ子の init に届きます。POSIX タイマーの
  もの（`SI_TIMER`）や `SI_SIGIO` のものは、そこにほかのフィールドを持つので、その
  バイトをそのまま残し、強制しません。そのため init はその SIGKILL を捨てます。
  受け手が別のユーザーの名前空間にいるときは、送り手を表す形の siginfo の `si_uid` を
  送り手の名前空間で読み、受け手の名前空間で見える ID にします。対応がなければ
  オーバーフロー ID です。

- 資源の上限は Linux の既定値（`RLIMIT_NOFILE` は 1024／4096、`RLIMIT_STACK` は
  8 MiB／無制限など）から始まります。`RLIMIT_NPROC` と `RLIMIT_SIGPENDING` は 16384 で、
  `sysinfo` が示す 4 GiB のマシンに Linux が許すスレッドの数の半分です。上限は `fork` で
  受け継がれ、読み書きできます。ハードの `RLIMIT_NOFILE` は `fs.nr_open`（最初は 1048576 で、root が `/proc/sys/fs/nr_open` で
  変えられます）まで、埋め込む側がそれより低い天井を決めたときはその値まで上げられます。ハードの上限を上げるには
  `CAP_SYS_RESOURCE` が必要です（`EPERM`）。`RLIMIT_NPROC` は、呼んだ側の実ユーザーが持てる
  タスクの数です。スレッドは終わるまで、プロセスは回収されるまで数えます。超えると `fork`、
  `vfork`、`clone`、`clone3` は `EAGAIN` です。実ユーザー ID が 0 のとき、または最初の
  ユーザー名前空間で `CAP_SYS_RESOURCE` か `CAP_SYS_ADMIN` があるときは止まりません。ユーザー
  名前空間の中のタスクは、外にいるその持ち主のタスクとしても数え、そこでの上限は、名前空間を
  作ったときの作り手の上限です（最初の名前空間の root が作ったものには上限がありません）。
  `setuid`、`setreuid`、`setresuid` は、上限を超えているユーザーへの変更でも通ります。そのあと
  そのスレッドが最初にする `execve` は、ユーザーがまだ上限を超えていれば、ほかの何よりも先に
  `EAGAIN` になります。ほかのスレッドへの `prlimit64` は、読むにも
  書くにも、`CAP_SYS_RESOURCE` があるか、呼んだ側の実ユーザー ID と実グループ ID が相手の
  実、実効、保存の ID すべてと同じであることが必要です（`EPERM`。知らない資源より先に
  確かめます）。スレッドの ID はそのプロセスを指します。Linux と同じく
  守らせるのは、ほかに次の 5 つです。
  - `RLIMIT_SIGPENDING`：ユーザーのプロセスに積まれたシグナルの数の上限です。送ったときの
    受け手の実ユーザーで数え、受け手のソフトの上限と比べます。誰が送っても同じで、root も
    例外ではありません。標準のシグナルは 1 つと数え、POSIX タイマーは `timer_create` から
    削除まで 1 つずつ数えます。`execve` はタイマーを削除し、その送ったシグナルで残っている
    ものも消します。上限に達していると、`timer_create` と、リアルタイムシグナルの
    `sigqueue`、`tgkill`、`tkill` は `EAGAIN` です。標準のシグナルは届きます。`kill` と
    カーネルのものは情報ごと届いて上限を超えて数え、ほかのものは番号だけになります
    （`si_code`、`si_pid`、`si_uid` は 0）。`kill` のリアルタイムシグナルも番号だけです。
    `F_SETSIG` のリアルタイムシグナルは普通の `SIGIO` になり、`mq_notify` のものは失われます。
    終わったプロセスのシグナルは、回収されるまで数えます。スレッドだけに宛てたものは、その
    スレッドが終わるまでです。ユーザー名前空間の中のものは、タスクと同じく外の持ち主の
    分としても数えますが、誰が作った名前空間でも上限があります。
    `/proc/<pid>/status` の `SigQ` は、ユーザーの数と上限を示します。
  - `RLIMIT_NOFILE`：ソフトの上限を超える新しいディスクリプタは `EMFILE`（`open` は
    何も作りません）、上限を超える番号への `dup2`／`dup3` は `EBADF`、上限を超える
    番号からの `F_DUPFD` は `EINVAL` になります。
  - `RLIMIT_FSIZE`：通常のファイルへの書き込み（`O_APPEND` なら末尾から書く `write`、
    `writev`、`pwrite`、`pwritev` と、`copy_file_range`、`sendfile`、`splice`）はソフトの上限で
    止まります。上限かその先から始まる
    書き込みと、ファイルを上限より大きくする `truncate`／`ftruncate` と `fallocate` は、
    呼び出したスレッドだけに `SIGXFSZ` を送り、`EFBIG` で失敗します。`/proc` と `/sys` のファイルへの
    書き込みには上限がかかりませんが、`ftruncate` と `truncate` にはかかります。
  - `RLIMIT_CPU`：Linux の `check_process_timers` と同じく、プロセスの CPU 時間がハードの
    上限に届くと `SIGKILL` を送ります。ソフトの上限に届くと `SIGXCPU` を送ってソフトの
    上限を 1 秒上げるので、その後も 1 秒ごとに送ります。秒からナノ秒へは、Linux と同じく
    桁あふれする 64 ビットの掛け算で直すので、2^55 秒以上のソフトの上限ですぐに届くことが
    あります。`fork` の子は上限を引き継ぎ、子自身の CPU 時間をそれと比べます。
  - `RLIMIT_CORE`：コアダンプするシグナル（`SIGSEGV`、`SIGABRT` など）で終わる
    プロセスは、ソフトの上限が 1 ページ以上で、`PR_SET_DUMPABLE` でダンプを止めて
    いなければ、Linux の `do_coredump` が既定の `core_pattern` でするのと同じように、
    作業ディレクトリに `core` という名前の ELF のコアを書きます（モードは 0600 から
    umask を除いたもので、前のコアは置き換えます）。シグナルで終わったスレッドが、自分の
    権限とファイルシステム ID でファイルを作るので、書けない場所や置き換えられないファイル
    があるときは何も書きません。コアには、各スレッドのレジスタ（`NT_PRSTATUS`）、
    プロセスとそのリーダーの実ユーザー、実グループ（`NT_PRPSINFO`）、致命的なシグナル（`NT_SIGINFO`）、
    exec が保存した補助ベクトル（Linux の `saved_auxv`。プログラムがスタックに何をしても
    変わりません）、マップしたファイル（`NT_FILE`）、メモリが入ります。`NT_FILE` は
    ファイルをマップした VMA ごとに、`/proc/<pid>/maps` と同じく名前の変更について動いた
    パス（別のマウントからの名前変更で開いたときのマウントのルートの外へ出ている間は `/`）を、プロセスのルートの下ならそのルートから示し、その名前が消されるとパスの後に
    `(deleted)` を付けます。共有の無名メモリは、Linux と同じく
    `/dev/zero (deleted)` と示します。`NT_X86_XSTATE` ノートはありません。Linux は
    XSAVE のない CPU では書かず、仮想 CPU には XSAVE がないからです。メモリは、
    Linux の `vma_dump_size` がプロセスの `coredump_filter`（下記。既定は `0x33`）で
    選ぶのと同じように選びます。hugetlb のマッピングは private か共有の hugetlb のビットで
    丸ごと入り、I/O のマッピングは入りません。private なマッピングは、その VMA の
    ページが一度でも書かれていれば（Linux の `anon_vma`。分割、`MADV_DONTNEED`
    の後も残り、`fork` した子の VMA はそれぞれ自分のものを持ち、VMA に併合された
    マッピングも共有し、書き込めるマッピングのページを取り込むと付きます。`MAP_POPULATE`、`MAP_LOCKED`、フォールト時でないロックです）無名 private のビットで丸ごと入ります。
    そうでなければ、ファイルのマッピングはファイル private のビットで丸ごと入り、
    それもなければ、ファイルを先頭からマップしたもので、コアを書くときにファイルに実行のビットがあるか、それがなくても ELF のマジックで始まるもの（ELF のライブラリーは実行できるとは限りません）だけが、ELF ヘッダーのビットで最初のページだけ入ります。
    共有のマッピングは、そのファイルをどの名前もリンクしていなければ（無名のもの、
    memfd、後から unlink したファイル）無名共有のビットで、そうでなければファイル共有の
    ビットで丸ごと入ります。プログラム自身のイメージでは、スタックと書き込めるセグメントは
    書かれたものとし、最初のページは ELF ヘッダーです。
    マッピングが読めるかどうかは ELF のヘッダーのページにしか関わらず、Linux はほかを
    保護に関係なく読みます。セグメントは VMA ごとに 1 つで、併合された隣の
    マッピングも同じセグメントに入ります。
    そのとき `wait` は `CLD_DUMPED` とコアのフラグを
    返します。上限より大きいコアはそこで切りますが、Linux が書き始めたコアを
    ダンプしたと報告するのと同じように、ダンプしたと返します。

  プロセスグループとセッションも同じように持ち、`wait4` と `waitid` でプロセス
  グループを選んで待てます。最初のプロセスは PID 名前空間の最初のプロセスと同じで、
  そのグループとセッションはエミュレータの外で始まったものなので、`getpgrp` と
  `getsid` は、Linux が PID 名前空間の外の ID を示すのと同じく 0 を返し、自分の
  セッションを始めることもできます。`setsid` は、PID がグループを指すプロセス
  では `EPERM` で失敗し、それ以外のプロセスを新しいセッションとグループの先頭に
  します。`setpgid` は Linux と
  同じくセッションを確かめ、セッションの先頭、別のセッションの子、別のセッションの
  グループには `EPERM` を、`execve` を済ませた子には `EACCES` を返します。グループは、
  まだ回収されていない終わった子も含め、メンバーが残っている間は存在します。

- nice 値は Linux と同じくスレッドごとに持ちます。新しいスレッドやプロセスは作った
  スレッドの値を受け継ぎ、`execve` は呼んだスレッドの値を保ちます。`getpriority` は
  見つけたスレッドのうち最も高い優先度を `20 - nice` で返し、`setpriority` はそれらを
  すべて -20〜19 に収めた値にします。`PRIO_PROCESS` は 1 つのスレッド（0 は呼んだ
  スレッド）、`PRIO_PGRP` はプロセスグループのすべてのスレッド、`PRIO_USER` は実ユーザー
  ID が同じすべてのスレッド（0 は呼んだスレッドの ID）です。まだ回収されていない
  終わったプロセスも見つかります。スレッドがなければ `ESRCH`、知らない `which` は
  `EINVAL` です。値は報告するだけで、スケジューリングは変えません。

- `setpriority` は、Linux の `set_one_prio` と同じくスレッドごとに確かめます。呼んだ側の
  実効ユーザー ID が相手の実または実効ユーザー ID と同じか、`CAP_SYS_NICE` があることが
  必要で、なければ `EPERM` です。nice 値を下げるには、`CAP_SYS_NICE` があるか、
  `20 - nice` が相手の `RLIMIT_NICE` のソフトリミット以内であることが必要で、なければ
  `EACCES` です。変えられるスレッドは変わり、そのうえで最後に断られた理由を返します。

- どれかの子を待つ wait（-1 の `wait4`、`P_ALL` やプロセスグループの `waitid`）は、Linux の
  `do_wait` と同じ順に子を見ます。呼び出したスレッドの子を、そのスレッドに来た順（その
  `children` ファイルが並べる順）に見て、次にほかのスレッドの子を順に見ます。`__WNOTHREAD`
  では呼び出したスレッドの子だけを見るので、ほかのスレッドの子を待てるのは、そのスレッドが
  終わり、その子が最初の生きているスレッドのものになってからです。

- 待ちが見つけるのは、終了シグナルが `SIGCHLD` の子です。`__WCLONE` を付けると、`clone` で別の
  シグナルを指定したか何も指定しなかった子だけを、`__WALL` を付けると両方を見つけます。トレース
  している子は、どの場合も見つけます。プロセスの先頭でないスレッドは、トレースしていなければ
  見つけません（`ECHILD`）。子の終了シグナルは、子がプログラムを実行すると `SIGCHLD` になります。

- `CLONE_PARENT` は、呼び出したプロセスの親の子を作ります。その終了シグナルは、呼び出しで何を
  指定しても、呼び出したプロセスのものと同じです（`clone3` では、指定すると `EINVAL`）。
  PID 名前空間の init は使えず（`EINVAL`）、`CLONE_THREAD` と一緒なら何も変わりません。

- 子が終わると、`clone` で指定したシグナルを、`SIGCHLD` と同じ siginfo を付けて親に送ります。
  何も指定していなければ送りません。子を作ったあとで親がプログラムを実行していれば、
  `SIGCHLD` を送ります。親が `SIGCHLD` を無視しているか `SA_NOCLDWAIT` を付けているときに
  すぐ回収されるのは、`SIGCHLD` を送り、親がトレースしていない子だけです。親がトレースしている
  子は親が待つもので、親がトレースをやめたときに回収されます。停止と再開は、いつも `SIGCHLD` で
  知らせます。

- `waitid` は、Linux と同じ確かめ方と書き出し方をします。報告する子がないときは、
  エラーのときも含めて siginfo の項目を 0 にします。終わった子は、`WEXITED` か
  `WCONTINUED` がないと待てません（`ECHILD`）。停止と再開は、`WUNTRACED`
  （`WSTOPPED`）か `WCONTINUED` を付けた待ちにそれぞれ一度だけ報告し（`WNOWAIT` なら
  残します）、親が `SA_NOCLDSTOP` を付けていなければ `SIGCHLD` で知らせます。
  `SIGCHLD` の siginfo には、子の PID、`CLD_*` のコード（`CLD_EXITED`、`CLD_KILLED`、
  `CLD_STOPPED`、`CLD_CONTINUED`）、状態、`si_utime` と `si_stime` としての CPU 時間が入ります。
  `si_uid` と `waitid` の `si_uid` は子の実ユーザー ID で、`SIGCHLD` が保留中に届いた次の
  `SIGCHLD` は、Linux と同じく捨てます。
  `SIGCHLD` を無視するか `SA_NOCLDWAIT` を設定したプロセスの子は、終了シグナルが
  `SIGCHLD` でトレースされていなければ、Linux の `do_notify_parent` と同じく終わったその場で
  回収します。
  待ちはそうした子が終わるまで待ってから `ECHILD` で失敗し、その CPU 時間は親の
  子の分に足しません。`SIGCHLD` を無視しているときは、ブロック中でも `SIGCHLD` を
  保留しません。それより前にできたゾンビは、待ちのために残ります。
  `pidfd_open` の pidfd の `fstat` は、pidfs と同じくモード 0700 で、ファイルの種類を
  示しません。inode は、pidfs が `struct pid` ごとに一度だけ番号を付けるのと同じく、指すタスク
  （そのプロセス、`PIDFD_THREAD` ならそのスレッド）の ID を配るたびに別のものです。`fstatfs` は
  pidfs（`PID_FS_MAGIC`）を返します。pidfd は、そのプロセスが終わると読めるようになり
  （回収されると切断も示します。自動で回収された子では両方を同時に示します）、`epoll` で
  待てます。ノンブロッキングの pidfd での `waitid(P_PIDFD)` は `EAGAIN` を返します。`PIDFD_THREAD`（`F_GETFL` には Linux と同じく
  `O_EXCL` として表れます）を付けると、`pidfd_open` はどのスレッドも受け付け、その pidfd は
  そのスレッドだけを指します。付けなければ、プロセスの先頭でないスレッドは `ENOENT` です。
  そのようなスレッドの pidfd は、スレッドが終わるとすぐに読めるようになり切断も示します。
  `pidfd_send_signal` はそのスレッドに `tkill` と同じく送り、`setns` はその名前空間を使います。
  `pidfd_getfd` は、Linux がタスクをその ID で探すのと同じく、そのプロセスの記述子を取り出します。
  `waitid(P_PIDFD)` はそこに子を見つけず（`ECHILD`）、Linux の `pidfd_get_task` と同じく
  `process_madvise`・`process_mrelease` もプロセスを見つけません（`ESRCH`）。
  `pidfd_send_signal` は、呼び手の PID 名前空間が番号を付けていないタスクの pidfd には、フラグの次に、
  ほかの何より先に `EINVAL` を返します。タスクがもうないときも同じです。
  pidfd の代わりに Linux の特別な値も受け付けます。
  `PIDFD_SELF_THREAD`（-10000）は呼んだスレッドに `tkill` と同じく（`SI_TKILL`）、
  `PIDFD_SELF_THREAD_GROUP`（-10001）はそのプロセスに `kill` と同じく送ります。
  範囲のフラグを 1 つ付けると、その範囲に置き換わります（知らないフラグや 2 つ以上は、
  pidfd を調べる前に `EINVAL`）。`PIDFD_SIGNAL_THREAD` は ID が指すスレッド
  （pidfd ならそのプロセスの先頭のスレッド、`PIDFD_THREAD` ならそのスレッド自身）に `tkill` と同じく、
  `PIDFD_SIGNAL_THREAD_GROUP` はそのプロセスに `kill` と同じく、
  `PIDFD_SIGNAL_PROCESS_GROUP` はその ID が率いるプロセスグループの各プロセスに送ります
  （率いるグループがなければ `ESRCH`）。siginfo を渡すと、Linux の
  `do_pidfd_send_signal` と同じく `rt_sigqueueinfo` のものと同じように送ります。
  `si_signo` はシグナルと同じでなければならず（`EINVAL`）、`kill`・`tkill`・カーネルが
  付ける `si_code` は呼んだスレッド自身にしか送れません（`EPERM`）。自身とは
  `PIDFD_SELF_THREAD` か、呼んだスレッドが先頭のスレッドであるプロセスの pidfd か
  `PIDFD_SELF_THREAD_GROUP` で、`PIDFD_SIGNAL_PROCESS_GROUP` では送れません。

- pidfd は pidfs の `ioctl` の要求に、Linux の master と同じく答えます。10 個の
  `PIDFD_GET_*_NAMESPACE` は、タスクの名前空間（`/proc/<pid>/ns` のもの）を close-on-exec
  で開きます。`PIDFD_GET_PID_FOR_CHILDREN_NAMESPACE` は、その名前空間にまだタスクがなく、
  リンクがどこにもつながらないときにも開きます。引数は取りません（`EINVAL`）。
  そのディレクトリのリンクと同じく、タスクを読める呼び出し元でなければなりません
  （`PTRACE_MODE_READ_FSCREDS`、`EACCES`）。終わったタスクには、PID とユーザーのものも含めて
  名前空間が残っていません（`ESRCH`）。読めるかどうかは、Linux の master と同じく、
  ゾンビに対しても先に確かめます（9688a4680293。stable カーネル向けの修正で、x86-64 の
  CI ランナーのカーネルにも入っています。Linux 7.0 はどのゾンビにも `ESRCH` を返します）。その前に、呼んだ側の PID 名前空間の
  外のタスクを、Linux の master と同じく `EREMOTE` で断ります（ee8323fdc827）。
  `PIDFD_GET_INFO` は、要求が示す大きさ（64 バイト以上。でなければ `ENOTTY`、
  構造体がなければ `EINVAL`）の `struct pidfd_info` を埋めます。タスクがある間
  （ゾンビも含みます）は、タスク・そのプロセス・親の ID を呼んだ側の PID 名前空間での
  番号で、8 つのユーザー ID とグループ ID を呼んだ側のユーザー名前空間での見え方で、
  cgroup の ID をここで唯一のグループであるルートのもの（1）で返します。
  `PIDFD_INFO_COREDUMP` を付けると、プロセスがコアをどうダンプするか
  （`PR_SET_DUMPABLE` と `fs.suid_dumpable` が決める `PIDFD_COREDUMP_USER`・
  `PIDFD_COREDUMP_ROOT`・`PIDFD_COREDUMP_SKIP`）を、`PIDFD_INFO_SUPPORTED_MASK` を
  付けると master の持つビットを、master の 88 バイトの構造体（`PIDFD_INFO_SIZE_VER3`）で
  返します。タスクが回収された後は `PIDFD_INFO_EXIT`
  だけが答えを返し（なければ `ESRCH`）、回収のときに開いていた pidfd のために残した
  待ちの状態を返します。スレッドなら、終わったときのそのスレッド自身のものです。
  呼んだ側の PID 名前空間の外のタスクは `EREMOTE` です。呼んだ側の構造体に
  入らない欄はマスクにビットを立てず、調べている間に回収されたタスクは終了の情報を
  返します。`FS_IOC_GETVERSION` は、64 ビットのカーネルと
  同じく世代 0 を返します。

- 不正なポインタを渡されたときは `EFAULT` を返します。

## ネットワーク {#network}

組み込む側が行き先を許可しない限り、ゲストはネットワークを使えません
（`Config::with_network`、コマンドの `--allow-net`、JavaScript の `network` の指定。
ブラウザでは [中継](./relay) を通します）。許可の一覧には、ホスト名
（`github.com`）、そのすべてのサブドメイン（`*.github.com`）、IPv4 アドレス、IPv6
アドレス（`[::1]`）を書きます。どれもポートを付けるか（`github.com:443`）、付けずに
すべてのポートを許します。

- **TCP のクライアントのソケット**：`socket(AF_INET` または `AF_INET6, SOCK_STREAM)`
  （`SOCK_NONBLOCK`、`SOCK_CLOEXEC` も付けられます）は、ホストを通して接続するか、
  ループバックの上の[ゲスト自身のサーバー](#loopback-servers)に接続します。
  - **`connect`**：ブロッキングなら接続を待ちます。ノンブロッキングなら
    `EINPROGRESS` を返し、そのあとソケットが書き込めるようになり、`SO_ERROR` が結果を
    1 回だけ返します。2 回目の呼び出しは `EALREADY`、接続したあとは 0、その次からは
    `EISCONN` です。失敗した接続はその誤りを返し、`SO_ERROR` が取ったあとは
    `ECONNABORTED` です。`shutdown` したあとは、接続を解除するまで `EINVAL` です。IPv6 のソケットは、IPv4 のアドレスに `::ffff:a.b.c.d` として
    届きます。
  - **方針が許さない行き先**は `ENETUNREACH` です。ただし 53 番ポートは DNS の代わりに
    届き（下を参照）、ゲストのソケットが待ち受けていないループバックのアドレスは
    拒まれます（`ECONNREFUSED`。ノンブロッキングのソケットなら `EINPROGRESS` のあと
    `SO_ERROR` で）。
  - **データ**：`read`、`write`、`send`／`recv`、`sendto`／`recvfrom`、
    `sendmsg`／`recvmsg` を、`MSG_PEEK`、`MSG_WAITALL`、`MSG_DONTWAIT`、
    `MSG_NOSIGNAL` とともに使えます。TCP でブロックする `MSG_WAITALL` 付きの受信は、
    Linux と同じく、求めたバイトがすべて届くまで待ちます。`MSG_PEEK` も付いていれば、データを
    残します。時間切れ、入力の終わり、エラー、シグナル、すぐ次に来た緊急バイトでは、それより
    少なくても返します。バッファーに書き込めないバイトが届いたときは、その手前までを返します。
    そのエラー、緊急バイト、書き込めなかったバイトは、次の呼び出しが受け取ります。`SO_PEEK_OFF` は、
    覗き見が見つけた分ずつ進みます。書き込みはすべて送るまで続きます。相手が
    リセットした接続は、その誤りを 1 回返し、そのあとは入力の終わりです。その前に相手の
    終わりが来ていれば、返すのは終わりだけです（`tcp_recvmsg_locked`）。読み取りを
    閉じた接続でも、中で待っているものは読め、そのあとに来ることもあります。両方向を
    閉じ、相手がまだ終えていない接続だけは、来たバイトにリセットで答え、自分も
    `ECONNRESET` で失敗します。接続したことの
    ないソケットや、`shutdown(SHUT_WR)` のあとの送信は `EPIPE` で、`SIGPIPE` も
    送ります。接続したことのないソケットの受信は `ENOTCONN`、読み込みを閉じたあとなら
    入力の終わりです。
  - **準備状態**：`poll`、`select`、`epoll` は Linux の `tcp_poll` と同じものを
    見ます。接続する前は切断と書き込み可能、接続している間は何もなし、データか入力の
    終わりがあれば `POLLIN`（終わりなら `POLLRDHUP` も）、送信のバッファの空きが
    待っている分の半分以上あり、書いてまだ送っていない分の 2 倍が低水位より
    小さければ `POLLOUT`（`tcp_stream_memory_free`）、両方向を閉じたら `POLLHUP`、誤りが残っていれば
    `POLLERR` です。相手の終わりは、`tcp_fin` の `sk_state_change` と同じくすべての待ち手を起こすので、
    出力だけを待つエッジトリガーの `epoll` も、まだ書ける接続をもう一度報告します。
  - **`SO_PEEK_OFF`**：`MSG_PEEK` が読み始める位置で、TCP と UDP でも AF_UNIX のソケットと同じです。
    呼び出しが返した分だけ、覗くたびに進み、読み込むたびに戻ります（0 より下には戻りません）。
    接続の緊急バイトは数えずに飛ばします。接続の `splice` では動かず、切断すると -1 になります。UDP では
    データグラム単位で先へ進み、一度覗いた空のデータグラムも飛ばします。受け付けた接続は
    リスナーの値を引き継ぎます。
  - **`SO_RCVLOWAT`**：ループバックの TCP 接続で、Linux の `tcp_set_rcvlowat` と同じに働きます。
    `poll`、`epoll`、`SIGIO` が接続を読めると見るのは、そのバイト数が待っているとき、バッファーが
    いっぱいのときのように読むまでそれ以上届かないとき、入力の終わり、エラーのときだけです。ブロックする `recv` と `read` は、この値
    （バッファーのほうが短ければその長さ、`MSG_WAITALL` ではバッファーの長さ）だけ読むまで続けます。
    眠っている読み込みを起こすのは、この値ぶんのバイト、緊急バイト、入力の終わり、エラーです。
    時間切れになると、そこにあるだけを読みます。いくらか読んだあとに来たエラーは、次の呼び出しに
    残ります。値は `SO_RCVBUF` の半分までです。ゲストが `SO_RCVBUF` を設定していなければ、バッファーが
    伸びられる最大の半分までで、バッファーは値の 2 倍に伸びます。0 は 1、負の値は最大です。
    バイトがもう待っているところに設定すると、待っている側を起こし、エッジトリガーの `epoll` にも
    伝わります。
  - **`TCP_NOTSENT_LOWAT`**：ソケットの低水位です。どんな値でも取り（設定したとおりに読み返し、
    初めは 0）、0 の間はネットワーク名前空間の `net.ipv4.tcp_notsent_lowat`（新しい名前空間では
    `UINT_MAX`、`proc_douintvec`）を使います。書き込みは最後のバッファを満たし、
    新しいバッファは、送っていない分（相手のウィンドウがすぐ送らせる分を除く）が低水位より小さい
    ときだけ取ります（`sk_stream_memory_free`）。ホストが運ぶ接続では、送っていない分は、ホストに
    渡るのを待っている分（`SIOCOUTQ` が読む分）で、32 KiB（その `TCP_INFO` の送信 MSS）のバッファで
    数えます。すぐ送らせるウィンドウはありません。設定すると、それで書けるようになった書き手を起こします。
    データが出ていって空きができたときの起こしと、`O_ASYNC` のソケットの `SIGIO` も低水位を待ち、
    送らずに残る分の 2 倍が低水位より小さくなってから来ます（`sk_stream_write_space`）。この `SIGIO` は、
    書き込みか poll が空きのないことを見つけたあとにだけ来ます。送るたびに、そのことは忘れられます。
    `tcp_sendmsg_locked` が `SOCKWQ_ASYNC_NOSPACE` を消すからです。
  - **接続のないソケットの `shutdown`** は `ENOTCONN` ですが、待っている人を起こし、
    覚えられます。読み込みを閉じると、ソケットは入力の終わりとして読めます
    （`POLLIN`、`POLLRDHUP`）。あとの接続は同じように閉じた状態で始まり、`bind` した
    ソケットなら `INET_DIAG_SHUTDOWN` がそれを示します。
  - **接続の `shutdown`**、`getsockname`（接続したあとはホストのアドレスとポート）、
    `getpeername`、`bind`、`FIONREAD`／`SIOCINQ`、`SIOCOUTQ`。
  - **オプション**：`SO_TYPE`、`SO_DOMAIN`、`SO_PROTOCOL`、`SO_ERROR`、
    `SO_ACCEPTCONN`、`SO_KEEPALIVE`、`SO_REUSEADDR`、`SO_REUSEPORT`、`SO_SNDBUF`、
    `SO_RCVBUF`、`SO_RCVTIMEO`、`SO_SNDTIMEO`、`SO_PEEK_OFF`、`SO_RCVLOWAT`（ループバックの接続）、`SO_LINGER`、`SO_PRIORITY`、
    `SO_MARK`（`CAP_NET_RAW` か `CAP_NET_ADMIN` が要り、なければ `EPERM` です。変えると、
    接続が持つ経路を手放します。ここでは、どのポリシールールにも当たりません）、
    `SO_DONTROUTE`（IPv4 の経路を引くとき、リンクより狭いスコープの経路だけを使います。
    `MSG_DONTROUTE` を付けた送信も同じです。設定するたびに、接続が持つ経路を手放します。
    IPv6 は値を保持するだけです）、`SO_BROADCAST`、`SO_OOBINLINE`、`TCP_NODELAY`（ホストにも伝えます）、
    `TCP_CORK`（ホストには伝えません）、`TCP_KEEPIDLE`、`TCP_KEEPINTVL`、
    `TCP_KEEPCNT`、`TCP_QUICKACK`、`TCP_USER_TIMEOUT`、`TCP_NOTSENT_LOWAT`、`TCP_DEFER_ACCEPT`、
    `TCP_LINGER2`、`TCP_INQ`（`recvmsg` のたびに、読み残したバイト数を `TCP_CM_INQ` の
    メッセージで返します。相手の終わりは 1 と数えます）、`TCP_CONGESTION`（既定の `cubic` か
    `reno`。ほかの名前は `ENOENT`）、`TCP_CC_INFO` と `TCP_ULP`（空で読め、設定できる
    プロトコルはなく `ENOENT`）、`TCP_FASTOPEN` と `TCP_FASTOPEN_CONNECT`
    （`MSG_FASTOPEN` を付けた送信は先に接続します。Linux の既定の `tcp_fastopen` と同じく、
    クッキーを渡す待ち受けはないので、SYN と一緒にデータは送りません）、`SO_MAX_PACING_RATE`、`SO_BUF_LOCK`、`SO_NO_CHECK`、
    `TCP_INFO`（読み出しのみ）、`UDP_CORK`、`UDP_SEGMENT`、`UDP_GRO`、`IP_TOS`、`IP_TTL`、`IP_MINTTL`、`IP_RECVTTL`、
    `IP_RECVTOS`、`IP_PKTINFO`、
    `IP_RECVORIGDSTADDR`、`IP_RECVOPTS`（ここのパケットはオプションを持たないので、
    メッセージを加えません。`IP_RETOPTS` と `IP_CHECKSUM` も同じです）、`IP_RECVERR`、
    `IP_RECVERR_RFC4884`、`IPV6_UNICAST_HOPS`、
    `IPV6_MINHOPCOUNT`、`IPV6_TCLASS`、`IPV6_RECVHOPLIMIT`、`IPV6_RECVTCLASS`、
    `IPV6_RECVPKTINFO`、`IPV6_RECVORIGDSTADDR`、`IPV6_RECVERR`、`IPV6_RECVERR_RFC4884`、
    `IPV6_V6ONLY`、下の経路 MTU のオプション。既定値と範囲の確かめ方は Linux と同じです。`IP_TTL` は -1（名前空間の
    `ip_default_ttl` で、そのときはそれを読みます）か 1 から 255 を、1 バイトでも取ります。
    `IPV6_UNICAST_HOPS` は `int` で -1 から 255 を取り、-1 のときは、接続したソケットなら経路の
    `hoplimit` のメトリック、なければそのデバイスの `hop_limit`、ほかは `all` のものを読みます
    （`do_ipv6_getsockopt`）。ゲストのネットワーク上の TCP の接続は、最後のセグメントが引いた経路の
    ものを読みます。新しい `IP_TOS` や `IPV6_TCLASS`、`SO_BINDTODEVICE` で経路を手放すと
    （`sk_dst_reset`）、次のセグメントまでは `all` のもの、経路が変わると、次のセグメントまでは古い
    経路のものです（`__sk_dst_check`）。`IPV6_TCLASS` は `int` で -1（0 になります）から 255 を取り、
    それより少ないバイトは `EINVAL` で、TCP は自分の ECN の 2 ビットを残します。IPv6 の
    ソケットのデータグラムとセグメントはそれを伴い、`sock_diag` もそれを示します
    （`INET_DIAG_TCLASS`）。`IP_MINTTL` は 0 から 255 を 1 バイトでも、`IPV6_MINHOPCOUNT` は
    `int` で 0 から 255 を取ります。TCP のソケットは、それより低い TTL の、IPv6 のものはそれより
    低いホップ限度のセグメントを捨てます（`tcp_v4_rcv`、`tcp_v6_rcv`）。IPv6 のソケットの IPv4 の
    接続は `IP_MINTTL` に従います。リスナーはそうした SYN を、クライアントはそうした SYN-ACK を
    捨てるので、接続は SYN を送り直しながら待ちます。接続したソケットはデータも確認応答も
    捨て、受け取るようになれば送り直されたものが届きます。接続がまだ要求の間に届くものは、
    ハンドシェイクの最後の確認応答も、データも、RST も、Linux master と同じくリスナーのもので
    確かめます（[制限](./limitations) を参照）。
    受け入れたソケットはリスナーのものを引き継ぎます。セグメントの TTL はソケットの `IP_TTL` か
    `IPV6_UNICAST_HOPS`、なければ経路の `hoplimit` のメトリック、ほかは名前空間かデバイスの
    既定値で、ソケットのフィルターもそれを読みます。もういないクライアントに代わって答える RST は、
    どのソケットも送らないので、閉じたソケットの値を使いません。そのため要求は、クライアント自身の
    RST を TTL で捨てても、この RST は受け取ることがあります。`IP_RECVTTL` が
    あると IPv4 のアドレスからのデータグラムは（IPv6 のソケットへも）TTL（`IP_TTL`）を、
    `IPV6_RECVHOPLIMIT` があると IPv6 のアドレスからのものはホップ限度（`IPV6_HOPLIMIT`）を、
    それぞれ `int` でタイムスタンプのあとに伴い、`put_cmsg` と同じく制御バッファに収まる分に
    切ります。DNS の代わりの答えは 64 を伴います。続けて、`IP_RECVTOS` があると IPv4 のものは
    サービス種別（`IP_TOS`、1 バイト）を、`IPV6_RECVTCLASS` があると IPv6 のものはトラフィック
    クラス（`IPV6_TCLASS`、`int`）を伴います。データグラムの届き先は TTL より前に伴います。
    IPv6 のソケットの `IPV6_RECVPKTINFO` は `IPV6_PKTINFO` で宛先（IPv4 のものは IPv4 射影
    アドレス）とデバイスを、続けて `IP_PKTINFO` は IPv4 のものの `in_pktinfo` で、デバイス、
    答えるアドレス（宛先。ブロードキャストやグループへのものは送り手へ戻る経路の送信元）、
    宛先を渡します。デバイスは届いたデバイスで、IPv4 のものがこの名前空間のアドレスに
    送られたときは、そのアドレスのデバイスです。どちらのオプションもないあいだに届いた IPv4 の
    ものは、`ipv4_pktinfo_prepare` と同じく、デバイスも答えるアドレスも 0 です。最後に
    `IP_RECVORIGDSTADDR` と `IPV6_RECVORIGDSTADDR` は宛先とポートを `sockaddr_in`
    （`IP_ORIGDSTADDR`）か `sockaddr_in6`（`IPV6_ORIGDSTADDR`。リンクローカルのものはデバイスを
    スコープ ID に）で渡します。`IP_RECVERR` があると、IPv4 のデータグラムへの ICMP の
    port unreachable をソケットのエラーキューに積み、接続していなくても保留中のエラーにします
    （`__udp4_lib_err`）。`IPV6_RECVERR` は IPv6 のものへの ICMPv6 のものを同じく扱います
    （`__udp6_lib_err`）。ARP があきらめるまで近隣を待ったデータグラムごとの ICMP の host
    unreachable、近隣探索があきらめたときの ICMPv6 の address unreachable（最初の問い合わせの
    3 秒後）も、データグラムが出たアドレスから来たものとして同じく積みます。オプションがなければ、
    接続していてもいなくても保留中のエラーにはならず、ループバックが下がっていれば届きません。
    ほかへ接続したソケットはどちらも受けません。どのパケットにも収まらない
    長さのデータグラム（IPv4 のアドレスへは 65,507 バイトを超えて 65,535 バイトまで、IPv6 の
    ものへは 65,527 バイトを超えるもの）と、経路 MTU のオプションが許すより長いものは、経路のデバイスの MTU（IPv4 では 65,535 まで）を伴う
    ローカルの `EMSGSIZE` を
    積み、これは保留中のエラーにはなりません（`ip_local_error`、`ipv6_local_error`）。
    `MSG_ERRQUEUE` の受信は TCP でも最初のエラーを取り、なければすぐ `EAGAIN` です。ICMP の
    エラーが持っていた分のデータグラムのペイロード（IPv4 で 520 バイト、IPv6 で 1,184 バイト）を、
    宛先とポートを名前に（ローカルの IPv4 のエラーは接続した相手のポートで、相手がなければ
    0）、フラグに `MSG_ERRQUEUE` を立てて渡し、ソケットのファミリーによって
    `IP_RECVERR` か `IPV6_RECVERR` の `sock_extended_err` と、エラーを送ったアドレス（offender。
    ローカルのエラーにはありません）を伴います。その前に、ソケットがタイムスタンプを
    求めていれば時刻（ICMP のエラーが届いた時刻、ほかは読んだ時刻）が、また、データグラムと
    同じく、ソケットが求める ICMP のパケットの制御メッセージが来ます。パケットの情報（届いた
    デバイス、0 の応答アドレス、宛先すなわちデータグラムの送信元）、TTL かホップ数の上限（送った
    スタックのもの）、サービス種別（データグラムのものに internetwork control の優先度を加えた
    もの）かトラフィッククラス（0）、最後に、宛先と、エラーが持つペイロードの 3 バイト目と
    4 バイト目をポートとしたもの（4 バイト未満なら付きません）です（`ip_recv_error`、
    `ipv6_recv_error`、`ip_cmsg_recv_dstaddr`）。
    `IP_RECVERR_RFC4884` は 0 か 1 を 1 バイトでも、`IPV6_RECVERR_RFC4884` は 0 か 1 を
    `int` で取ります。ここの ICMP のエラーには拡張がないので、`ee_rfc4884` は 0 のままです。
    保留中のエラーはそのあと、次に積まれた ICMP の
    エラーのものになるか、なくなります（`sock_dequeue_err_skb`）。積まれたエラーは `POLLERR` で、
    どちらかのオプションを切るとキューは空になります。積まれたエラーは、取られるまで、x86-64 の
    Linux 7.0 が `sk_buff` の `truesize` として数える分（ICMP のパケットのもの、ローカルのエラーでは
    IP ヘッダーの長さのもの）を、データグラムと同じ受信バッファから取ります。`SO_RCVBUF` に達する
    ものは、キューが空でも捨てられますが、ICMP のものは保留中のエラーにはなります
    （`sock_queue_err_skb`）。データグラムの `sendmsg` は、`udp_sendmsg` と
    `udpv6_sendmsg` と同じく、アドレスの確かめとソケットのポートのあとで制御メッセージを読みます。
    まず各メッセージの長さを `CMSG_OK` と同じく、`SOL_UDP` のもの（`UDP_SEGMENT` だけ）を確かめ、
    続いて宛先のファミリー（IPv4 射影アドレスは IPv4）によって、`IP_TTL`（`int` で 1 から 255）と
    `IP_TOS`（`int` か 1 バイトで 0 から 255、優先度も決めます）、または `IPV6_HOPLIMIT`、
    RFC 2292 のもの、`IPV6_TCLASS`（`int` で -1 から 255。ホップ限度の -1 はソケットのものですが、
    トラフィッククラスの -1 は、Linux 7.0 が 1 バイトに収めるので 0xff になります）を、ソケットの値より
    優先して取ります。グループへのものも同じです。ほかのレベルのものは読み飛ばし、ファミリーの
    レベルか `SOL_SOCKET` の Linux の知らない種類は `EINVAL` です。`SO_SNDBUF` と `SO_RCVBUF` は、そのときの `net.core.wmem_max` と `rmem_max`（前述）までを
    2 倍にします。新しい `IP_TOS` は、その TOS ビットから `SO_PRIORITY` も決め
    （`rt_tos2priority`）、`int` の代わりに 1 バイトでも設定できます（`do_ip_setsockopt`）。
    ECN の 2 ビットは、データグラムのソケットでは渡された値になり、TCP では自分のものを
    保ちます（`__ip_sock_set_tos`）。負の長さはどのレベルでも `EINVAL` です。`SOL_SOCKET` では、
    `SO_BINDTODEVICE` を除き、`int` より短い長さ（`EINVAL`）と読めないポインター（`EFAULT`）を、
    名前を見る前に調べます。`SO_PRIORITY` は 0 から 6 までで、`CAP_NET_RAW` か `CAP_NET_ADMIN` が
    あればどの値でも設定できます（なければ `EPERM`）。パケットは送り手の `SO_MARK` と
    `SO_PRIORITY` を運びます。veth ペアを越えると優先度は消え、別のネットワーク名前空間へ越えると
    マークも消えます。データグラムでは、`sendmsg` の同じ名前の
    制御メッセージがその代わりになり、同じケーパビリティが要ります。`IP_TOS` のメッセージも優先度を
    決めます。`SO_RCVMARK` や `SO_RCVPRIORITY` を設定した UDP のソケットは、それらを制御メッセージ
    （`SO_MARK`、`SO_PRIORITY`）として、タイムスタンプの次に受け取ります。TCP と AF_UNIX は両方の
    オプションを保持するだけで、何も渡しません。データグラムの `IP_PKTINFO` と、IPv4 のアドレスへ
    送る IPv6 のソケットの `IPV6_PKTINFO` は、ソケットが bind したアドレスの代わりの送信元
    （`ipi_spec_dst`）と、0 でなければソケットのデバイスの代わりに通るデバイス（`ipi_ifindex`）を
    決めます。送信元が `0.0.0.0` なら経路のもの、名前空間にないアドレスなら `ENETUNREACH`、
    グループか制限ブロードキャストのアドレスなら `EINVAL`、ないデバイスなら `ENODEV` です。
    IPv6 のアドレスへの `IPV6_PKTINFO` も同じで、送信元が `::` ならソケットのものを使います。
    名前空間にない送信元、そのデバイスのものでないリンクローカルの送信元、宛先のスコープやソケットが
    決めたものと違うデバイスは `EINVAL` です。`IPV6_V6ONLY` はヌルポインターなら 0 です。
    ソケットにないレベルを読むと、IPv4 のソケットでは `EOPNOTSUPP`、IPv6 のソケットでは
    `ENOPROTOOPT` です。`SO_TIMESTAMP` とその仲間、`SO_TIMESTAMPING` は AF_UNIX のソケットと同じく
    設定して読み出せ、`SOF_TIMESTAMPING_OPT_ID` には TCP のソケットの接続が要ります
    （閉じているか待ち受けている間は `EINVAL`）。`SO_BINDTODEVICE` はデバイスの名前を
    15 バイトまで取り（ないデバイスは `ENODEV`）、なしか空の名前ならデバイスなしです。
    `SO_BINDTOIFINDEX` はインデックスを取ります（負なら `EINVAL`、ほかはどれでも受け付け
    ます）。`CAP_NET_RAW` がなければ、デバイスに結び付いたソケットはそのままです（`EPERM`、
    `sock_bindtoindex_locked`）。読み出すと、`SO_BINDTODEVICE` は名前が丸ごと入る大きさに
    名前を返し（それより小さければ `EINVAL`、デバイスのないインデックスなら `ENODEV`）、
    デバイスなしなら何も返しません。結び付いたソケットはそのデバイスから入ってきたものだけを
    受け取ります。デバイスなしのものは何でも受け取り、そのデバイスに結び付いたものは、
    デバイスなしのものより先で、接続済みのものより後に選ばれます（`compute_score`）。
    名前空間自身のアドレスへのパケットは、IPv4 でも IPv6 でも、そのアドレスのデバイス
    （そのローカル経路のもの、なければ `lo`）から入ってきます。IPv4 の
    パケットは、そのデバイスを通る経路だけで進み、どれも通らなければ、そのデバイスの
    リンク上にあるものとしてそこから出ます。224.0.0.0/24 のグループと limited broadcast の
    アドレスは、そのままそこから出ます（`ip_route_output_key_hash_rcu`）。デバイスが
    なくなれば `ENODEV`、落ちている間は `ENETUNREACH` です。こうして `lo` から
    出るものは、宛先がどのアドレスでも `lo` から入ってきます（`rt_dst_alloc`）。
    データグラムはそこで受け取るものに届きます。接続の SYN への答えは、名前空間自身の
    ものでないアドレスからは経路がなく、自身のアドレスからはそのアドレスのデバイスから
    入ってきます。受け付けた接続は、
    リスナーと同じデバイスに結び付きます。リスナーにデバイスがなければ、リンクローカルの
    アドレスからの接続は、入ってきたデバイスに結び付きます（`tcp_v6_init_req`）。IPv6 の
    ソケットで受け付けた接続の `IPV6_MULTICAST_IF` は、どれも入ってきたデバイスです
    （`tcp_v6_syn_recv_sock`）。IPv6 のソケットの `IPV6_MULTICAST_IF`（TCP では
    `ENOPROTOOPT`）と `IPV6_UNICAST_IF`（ネットワークバイトオーダー）は、デバイスの
    インデックスを取り（ないデバイスは `ENODEV` と `EADDRNOTAVAIL`）、0 ならなしです。
    `IPV6_PKTINFO`（設定のみ。UDP の送信と同じく、アドレスは使いません）はどのインデックスも
    取ります。ソケットが結び付いたデバイスと違えばどれも `EINVAL` で、`IPV6_UNICAST_IF` は
    結び付いていればどのデバイスでも `EINVAL` です（`do_ipv6_setsockopt`）。スコープ ID のない
    アドレスへの UDP のデータグラムと UDP の `connect` は、ソケット自身のデバイス、なければ
    `IPV6_PKTINFO` のもの、なければグループへは `IPV6_MULTICAST_IF` のもの、ほかのアドレスへは
    `IPV6_UNICAST_IF` のものを通ります（`udpv6_sendmsg`、`ip6_datagram_flow_key_init`）。
    ソケットがデバイスを持つとき、アドレスに結び付いていないとき、宛先がグループ、リンクローカル、`::1` の
    ときは厳密に通り、ほかは、プレフィックスとメトリックが同じ経路の中でそれを優先する
    だけです（`rt6_score_route`）。デバイスのないソケットをリンクのグループに `connect`
    すると、`IPV6_MULTICAST_IF` のものがソケットのデバイスになります。接続済みの
    ソケットは、`connect` が見つけた経路をホップごと持ち続けます（`ip6_sk_dst_lookup_flow`。
    Linux の master と同じで、アドレスを渡す `sendto` は経路を引きます）。`send` は、これらの
    オプションがほかのデバイスを指していない間、その経路がなくなるか、そのノードが変わる
    （`ip6_dst_check`）まで、それを使います。ノードは、そこかそれより長いプレフィックスに経路が
    足されたとき、ホップが死んだとき、アドレスがなくなったとき、アドレスの重複検出が終わった
    ときに変わります。`SO_BINDTODEVICE`、`SO_BINDTOIFINDEX`、違う `IP_TOS` は、その経路を
    捨てます。そのあとは、引いた経路を持ちます。`IP_FREEBIND` と `IP_TRANSPARENT`、それと同じものを
    IPv6 のソケットで指す `IPV6_FREEBIND` と `IPV6_TRANSPARENT` は、どの値も（IPv4 のものは 1 バイトでも、
    IPv6 のものは `int` で）取り、0 か 1 を読みます。`IP_TRANSPARENT` を入れるには `CAP_NET_RAW` か
    `CAP_NET_ADMIN` が要ります（`EPERM`）。どちらかか `ip_nonlocal_bind` があれば、ソケットは
    名前空間にないアドレスにも bind でき、そのアドレスができれば、そこへ来るものを受け取ります。
    そうしたアドレスから IPv4 のアドレスへ送ったり接続したりできるのは `IP_TRANSPARENT` のときだけで
    （ほかは `ENETUNREACH`。IPv6 のソケットでは、bind したのが IPv4 射影のアドレスの場合です）、
    IPv6 のアドレスへはいつでもできます。答えはそのアドレスへ行くので、そこからの
    接続は時間切れになり、DNS の代わりにも問い合わせません。veth の端からは何も送りません（`ENETUNREACH`）。ループバックの外への接続がソケットに
    取ったアドレスは、こうしたアドレスには当たりません。accept したソケットは、待ち受けソケットのオプションを持ちます。
    `IP_UNICAST_IF` は、IPv4 と IPv6 の
    ソケットでも TCP のものでも、デバイスのインデックスをネットワークバイトオーダーで、
    ちょうど `int` の大きさで取り（ほかの長さは `EINVAL`、ないデバイスは
    `EADDRNOTAVAIL`）、0 ならなしです。デバイスに結び付いたソケットでは `EINVAL` です
    （`do_ip_setsockopt`）。グループでない IPv4 のアドレスへの UDP のデータグラム（IPv6 の
    ソケットの IPv4 射影アドレスへのものも）と UDP の `connect` は、ソケット自身のデバイスが
    なければ、`SO_BINDTODEVICE` のものと同じようにそのデバイスを通ります（`udp_sendmsg`、
    `__ip4_datagram_connect`）。TCP は経路のとおりです。IPv4 では送るたびに経路を引きますが、
    Linux の接続済みのソケットは、`connect` のあとでこのオプションが変わっても、経路が
    変わるまでは `connect` で見つけた経路を使い続けます（`sk_dst_check`）。
  - **`TCP_INFO`** は、Linux の 280 バイトの `struct tcp_info` を、渡された大きさの分だけ
    返します（`tcp_get_info`）。リスナーは状態、待っている接続とバックログ、まだ接続して
    いないソケットは Linux の既定値、ハンドシェイク中は再送の回数（タイムアウトは
    `tcp_syn_linear_timeouts` を超えてから倍になります）を返します。接続は、状態、
    オプション（タイムスタンプ、SACK、ウィンドウスケーリング）、両端のウィンドウスケール（10、
    ゲストがハンドシェイクの前に受信バッファーを設定していればそれ以下）、送ったバイト、確認応答を受けた
    バイト、受け取ったバイト（ハンドシェイクと終わりを含む）、まだ送っていないバイト、
    セグメント、データを最後に送ってから・受け取ってからの時間を返します。ループバックの
    セグメントは Linux が送るとおりです。書き込みごとに 1 つですが、小さいものが確認応答を
    待つ間（Nagle のアルゴリズム。`TCP_NODELAY` と緊急データを除く）や、`MSG_MORE`
    や `TCP_CORK` の続きを待つ間（201 ms まで、または `TCP_CORK` を外すか
    `TCP_NODELAY` を設定するまで）は留まります。確認応答は、最初の 16 個はすぐに、
    その後は返事のデータと一緒に、または読んだとき、または 40 ms 後です（`TCP_QUICKACK` で選べます）。はじめは
    確認応答のないものを 10 個まで送れます。末尾の損失プローブは最後のものを送り直します。
    終わりは、その前に留まっていたデータと一緒に送ります。終わりの確認応答が来るまでは
    `FIN_WAIT1` です。留まっているデータは、そのときに呼び出しがあってもなくても、Linux と同じ
    時に、その時刻で相手に届きます。それを知らせる `SIGIO` はスリープも終わらせます。UDP のソケットには TCP のオプションがありません（`EOPNOTSUPP`）。
  - **タイムスタンプ**：`recvmsg` は、Linux の `udp_recvmsg`（`sock_recv_timestamp`）と同じく、
    UDP のデータグラムに届いた時刻を付けます。受け手がいつオプションを設定したかによりません。
    `SO_TIMESTAMP` などの制御メッセージを付け、`SO_TIMESTAMPING` のフラグがソフトウェアの
    タイムスタンプを報告し、受信したものを除いていなければ `SCM_TIMESTAMPING` も続けます。
    UDP では `SCM_TIMESTAMPING` だけでも付きます。どちらも AF_UNIX と同じく、制御バッファに
    収まる分に切ります。DNS の代わりの答えには、読んだ時刻を付けます。TCP のバイトにも、
    ループバックでもホストを通しても、届いた時刻を付けます。読み込みと覗き見、それにバイトが
    待っているときの長さ 0 の読み込みは、Linux の `tcp_recvmsg`（`tcp_recv_timestamp`）が
    セグメントの時刻を返すのと同じく、読んだバイトの時刻を受け取ります。入力の終わりには
    付きません。読まれずに待っているバイトがあるときに届いたバイトは、Linux の
    `tcp_try_coalesce` が前のセグメントにつなげるときと同じく、待っているバイトにも
    自分の時刻を与えます。
  - **送信のタイムスタンプ**：`SO_TIMESTAMPING` の `SOF_TIMESTAMPING_TX_SCHED` か
    `_TX_SOFTWARE` が求める UDP のデータグラムには、ループバックか veth の端から出るときに
    タイムスタンプを付けます。Linux 7.0 が `__dev_queue_xmit` とドライバー
    （`skb_tx_timestamp`）で付けるのと同じです。
    - タイムスタンプはエラーキューに積みます。デバイスのキューに入るとき
      （`SCM_TSTAMP_SCHED`）のものが先で、デバイスが送るとき（`SCM_TSTAMP_SND`）のものが
      後です。どれも `ENOMSG` の `SO_EE_ORIGIN_TIMESTAMPING` の通知で、`POLLERR` を起こします
      （`__skb_complete_tx_timestamp`）。
    - タイムスタンプは、送った最初のパケットを Ethernet ヘッダーから持ち、そのパケットが
      取った分を `SO_RCVBUF` から取ります。`SOF_TIMESTAMPING_OPT_TSONLY` があれば何も持たず、
      どのデバイスからも来ません。受信バッファーに入らないものは捨てます
      （`sock_queue_err_skb`）。
    - `SOF_TIMESTAMPING_OPT_ID` があれば、`ee_data` はデータグラムのキーです。ソケットの
      次のキー（そのフラグを設定すると 0 から始まります）か、`SCM_TS_OPT_ID` の制御メッセージの
      ものです。
    - `sendmsg` の `SO_TIMESTAMPING` の制御メッセージは、ソケットのフラグの代わりに、
      そのデータグラムが求めるタイムスタンプを決めます。タイムスタンプを求めない
      フラグは `EINVAL` で、`OPT_ID` のない `SCM_TS_OPT_ID` も `EINVAL` です
      （`__sock_cmsg_send`）。近隣を待つデータグラムには、最初のパケットが出たときに
      付けます。ループバックで戻すコピーには付けません。
    - `MSG_ERRQUEUE` はタイムスタンプに名前を付けません（`ipv4_datagram_support_addr`）。
      制御メッセージは `sock_recv_timestamp` のものが先で、`IP_RECVERR` か `IPV6_RECVERR` が
      後です。`SCM_TIMESTAMPING` は、フラグがソフトウェアのタイムスタンプを報告すれば、
      受信したものを除いていても付きます。パケットの送り元を offender とするのは、
      デバイスから来たタイムスタンプだけで、IPv4 のソケットでは
      `SOF_TIMESTAMPING_OPT_CMSG` があるときだけです（`ipv4_datagram_support_cmsg`、
      `ip6_datagram_support_cmsg`）。
    - ここのデバイスはハードウェアと完了のタイムスタンプを付けません。それでも
      データグラムにはキーを振ります。
    - タイムスタンプを求める TCP の書き込みは、ループバックか veth のペアを通る接続で、
      `tcp_tx_timestamp` が書き込みキューの最後のバッファーに付けるのと同じく、最後のバイトに
      印を付けます。タイムスタンプは、そのバイトを運ぶパケットが出るたびに付き、
      `SOF_TIMESTAMPING_TX_ACK` があれば、相手がそのバイトに確認応答したときにも付きます
      （`SCM_TSTAMP_ACK`、`tcp_ack_tstamp`）。こちらはパケットのデータだけを持ち、どの
      デバイスからも来ません。
    - まだ送っていないバッファーに続けて書いた TCP の書き込みは、前の書き込みの印を自分の
      最後のバイトに移します。ただし前の書き込みが `MSG_EOR` で終わっていれば、新しい
      バッファーから始まるので移しません。`OPT_ID` があれば、TCP のタイムスタンプのキーは、
      そのフラグを設定したときの `snd_una`（`SOF_TIMESTAMPING_OPT_ID_TCP` があれば
      `write_seq`）から数えたバイトの位置です。
    - TCP の `sendmsg` は、`sock_cmsg_send` と同じく `SOL_SOCKET` の制御メッセージを確かめ、
      どのエラーも `EINVAL` にします（`tcp_sendmsg_locked`）。その `SO_TIMESTAMPING` は
      その書き込みのタイムスタンプを求め、`SCM_TS_OPT_ID` は `EINVAL` です。
  - **何も送らない送信と、存在しないメモリからの送信**：送信は、先にソケットを確かめます。送信を
    終えたソケットは `EPIPE`（TCP と AF_UNIX のストリームでは `SIGPIPE` も）、つながっていない
    ソケットはそれぞれのエラー、空きのないノンブロッキングのソケットは `EAGAIN` で、ブロッキングの
    ソケットは空きを待ちます。メモリの `EFAULT` も、`userfaultfd` にページを求めるのも、
    そのあとです。0 バイトの `writev` はどのソケットでも 0 で、データグラムを
    送りません。0 バイトの `write`、`sendto`、`sendmsg` は送ります。netlink のソケットでは、この
    3 つは `ENODATA` です。io_uring と `io_submit` の書き込みは、ベクターでも `write` と同じです。
  - **データを読まないまま閉じた相手**：AF_UNIX のストリームとパケットのソケットには `ECONNRESET` が残り、
    次の読み込みか `SO_ERROR`、パケットのソケットでは次の送信、閉じたときに空きを待っていた
    送信のどれかが、1 度だけそれを返します。`shutdown` でも送信の待ちは終わり、`EPIPE` です。
  - **フォールトする書き出し**：受け取ったデータは、`read` と `readv` でも、`skb_copy_datagram_msg` と同じく、
    フォールトするページの前まで写します。マップされていないページがデータより後ろにある
    バッファーには全部を写します。そのページにかかる UDP のデータグラムは、`udp_recvmsg` と
    同じく、それでも受け取られ、その前までのバイトを書き、落としたものとして数えます
    （`/proc/net/udp` の `drops` と `InErrors`）。覗き見では数えません。そのページにかかる TCP のデータは、
    `tcp_recvmsg_locked` が写し終えたセグメントだけを受け取るのと同じく、残ります。どちらの
    呼び出しも `EFAULT` を返し、ほかには何も書きません。アドレスは `recvfrom`、`recvmsg`、
    `getsockname`、`getpeername`、`accept` のどれでも、`move_addr_to_user` と同じく、先に
    全体の長さを書き、続いてアドレスをフォールトの前まで書きます。`getsockopt` も値を
    フォールトの前まで書きます。長さは、`SOL_SOCKET` では `sk_getsockopt` と同じく値のあとに、
    IP、IPv6、TCP のレベルでは `do_ip_getsockopt` などと同じく値の前に書きます。
- **名前解決**：組み込みの DNS の代わりが、ゲストのリゾルバが 53 番ポートへ送る UDP の
  問い合わせに、宛先のアドレスによらず答えます。宛先は `/etc/resolv.conf` のサーバー、
  またはその既定です。許可した名前の `A` と `AAAA` の問い合わせには、ホストが引いた
  アドレスを（60 秒の有効期間で）返し、ほかの名前には `NXDOMAIN` を返します。許可した
  名前について返したアドレスへの接続は、最後に返してから 10 分の間、その名前と同じ
  ように許可します。データグラムの答えは 512 バイトまでです。すべてのアドレスが
  入らない答えには切り詰めの印（`TC`）を付け、TCP で問い合わせ直せるようにします。
  53 番ポートへの TCP の接続も、宛先のアドレスによらず DNS の代わりに届きます。
  2 バイトの長さを前に付けた問い合わせを受け取り、1 つずつ、すべてのアドレスを入れて
  答えます。
- **名前で届くのはグローバルなアドレスだけ**：ループバック、プライベート（RFC 1918 と
  ユニークローカル）、リンクローカル、共有（RFC 6598）、マルチキャスト、予約済みの
  アドレス（NAT64 や 6to4 のアドレスに含まれる IPv4 のアドレスとしても）は、DNS の代わりが答えから除き、名前の規則でも届きません。DNS がそこを指す
  名前（DNS リバインディング）で、ホスト自身やその内側のネットワークに届かないように
  するためです。アドレスが 1 つも残らない名前は `NXDOMAIN` です。`localhost` と
  そのサブドメインは、ループバックにも届きます。ほかのそういうアドレスに届くには、
  アドレスそのものを許可します（`127.0.0.1:8080`）。

### ループバックのサーバー {#loopback-servers}

TCP のソケットは、ゲスト自身のループバックの上で Linux と同じく `bind`、`listen`、
`accept` できます。UDP のソケットも、そこで `bind` してデータグラムをやり取りできます。ゲストのソケットが、待ち受けているループバックのアドレスに接続すると、
方針によらずカーネルの中で届き、ゲストの外には出ません。ホストもほかのマシンも、
ゲストの待ち受けには届きません。待ち受けていなければ、許可したアドレスはこれまで
どおりホストに届き、ほかは拒まれます。何も許可しないネットワーク（JavaScript の
`allow: []`、Rust の `NetworkPolicy::new()`）にもループバックはあります。コマンドで
ネットワークを作るには `--allow-net` が要ります。

- **`bind`** はネットワーク名前空間のアドレス（ループバックの `127.0.0.0/8` と `::1`、
  veth の端のもの、IPv6 のソケットでは IPv4 を IPv4-mapped にしたもの）か未指定の
  アドレスに、ポートを付けて、ポート 0 なら
  32768〜60999 の一時的なポートを取ります（ポートを指定した `--allow-net` の項目が
  ホストのループバックに届くポートは除きます。そこへの接続はホストのソケットに届くためです。
  すべてのポートを許す項目では何も除きませんが、ゲストのソケットが持つループバックの
  ポートへの接続はホストに送らず、ゲストのループバックが拒否します）。確かめ方とその順序は Linux と同じです。
  ほかのアドレスは、`IP_FREEBIND`、`IP_TRANSPARENT`、`ip_nonlocal_bind` のどれかが bind を許さないかぎり `EADDRNOTAVAIL`（IPv4 の場合。IPv6 では次の二つのあと）、ネットワーク
  名前空間のユーザー名前空間で `CAP_NET_BIND_SERVICE` を持たずに 1〜1023 のポートを
  指定すると `EACCES`（Linux の `ip_unprivileged_port_start` の初期値）、`bind` 済みなら `EINVAL`、両方が覆うアドレスで
  ほかのソケット（待ち受け、それが受け付けた接続、クライアント）がポートを持って
  いれば `EADDRINUSE` です。ただし、両方が `SO_REUSEADDR` を付けていて相手が待ち
  受けていないとき、両方が `SO_REUSEPORT` を付けているとき、二つが別のデバイスに結び付いて
  いるとき（`inet_bind_conflict`、`udp_lib_lport_inuse`）は共有できます。`::` の
  IPv6 のソケットは、`IPV6_V6ONLY` でなければ IPv4 のポートも持ちます。`::` でも
  IPv4 のものでもない IPv6 のアドレスに `bind` すると、`__inet6_bind` と同じく
  `IPV6_V6ONLY` が付きます。リンクローカルのアドレスと、ノードかリンクのグループ
  （グループはどれも UDP のソケットだけが `bind` します）にはデバイスが要ります。
  スコープ ID（28 バイトのアドレスの `sin6_scope_id`）のデバイスで、それがソケットの
  デバイスになり、`bind` が失敗しても残ります。なければソケットが持つデバイスです。
  どちらもなければ `EINVAL`、ないデバイスは `ENODEV`、ほかのデバイスのリンクローカルか
  ループバックのアドレスは `EADDRNOTAVAIL` です（`ipv6_chk_addr`）。`getsockname` と
  `getpeername` は、スコープ ID の要るアドレスに、ソケットのデバイスをスコープ ID として
  付けます。`recvfrom` は、データグラムが入ってきたデバイスを付けます。UDP の `sendto`
  は、スコープ ID の要るアドレスならそのデバイスを、なければソケットのデバイスを、
  厳密に通ります（それを通る経路がなければ `ENETUNREACH`）。アドレスに結び付いて
  いなければ、そのデバイスのアドレスから送ります。UDP と TCP の `connect`
  も同じで、スコープ ID がソケットのデバイスになります。`connect` が失敗しても、TCP では
  残り、UDP では Linux master と同じく元に戻ります。
  ソケットが持つデバイスと違うスコープ ID と、ソケットにデバイスがなくスコープ ID も
  ないときは `EINVAL` です（`__ip6_datagram_connect`、`tcp_v6_connect`）。
- **どのポートを取るか**：ソケットのために選ぶポートは 32768 から 60999 のどれかです。
  `IP_LOCAL_PORT_RANGE` があれば、その両端のあいだから選びます。この範囲にない端と 0 の端は
  ないものとして扱い、最初が最後より大きければ `EINVAL` です。`IP_BIND_ADDRESS_NO_PORT` が
  あれば、ポート 0 への `bind` はアドレスだけを取り、やり直すこともできます。ポートは、それが
  要る `connect`、`listen`、送信が取ります。`IP_PROTOCOL` はポートを返します。Linux は、raw
  ソケットのプロトコルと同じ場所にポートを置くからです。
- **`listen`** は `backlog` + 1 本までの接続を待たせます（多くて 4096、
  `net.core.somaxconn`）。`bind` していないソケットは、すべてのアドレスで一時的な
  ポートを取ります。待ち受けているソケットは、接続が待っている間は読めます
  （`poll`、`select`、`epoll`、`O_ASYNC` の `POLL_IN`）。`SO_ACCEPTCONN` を示し、
  `FIONREAD` は `EINVAL`、`connect` は `EISCONN` で、`shutdown(SHUT_RD)` か
  `AF_UNSPEC` の `connect` で待ち受けをやめます。
- **`connect`** は、待ち受けの列が接続を受け取った時点で、`accept` の前に戻ります。
  ノンブロッキングなら Linux と同じく `EINPROGRESS` です。列がいっぱいなら接続は
  捨てられ、クライアントは、Linux が既定の `tcp_syn_linear_timeouts`（4）で
  するのと同じく、始めてから 1、2、3、4、5、7、11、19、35、67 秒後に試し直します。
  試し直しは、そのときそこで待ち受けているものに届き、列がまだいっぱいならまた
  捨てられ、待ち受けがなければ拒まれ（`ECONNREFUSED`）、131 秒でクライアントは
  `ETIMEDOUT` であきらめます。これは `TCP_SYNCNT`
  （1 から 127、既定は 6）で変えられます。上の時刻のうち、1 から 6 ならそれぞれ
  3、7、15、31、63、127 秒が過ぎた最初の時点で、6 より大きければ 1 つごとに 120 秒遅く
  あきらめます。ブロッキングの `connect` が待つのは `SO_SNDTIMEO`
  までで、そのあとは `EINPROGRESS`、すでに進んでいたなら `EALREADY` です。
- **`accept`** と **`accept4`**（`SOCK_NONBLOCK`、`SOCK_CLOEXEC`）は、最初に
  待っている接続と相手のアドレスを返します。待ち受けているソケットがノンブロッキング
  でなければ、`SO_RCVTIMEO` まで待ちます（`EAGAIN`）。受け付けたソケットは、待ち
  受けているソケットのオプションを引き継ぎます。
- **`TCP_DEFER_ACCEPT`**：`connect` はすぐに戻りますが、待ち受けているソケットが
  接続を受け取るのは、接続がデータか終わりを送ってからです。秒数は、それだけかかる
  SYN-ACK のタイムアウトの回数として保ち、その回数の長さとして読めます。1 から 7 回なら
  1、3、7、15、31、63、127 秒で、7 回より多ければ 1 回ごとに 120 秒長く、多くて 255 回です。
  それが過ぎると SYN-ACK をもう一度送り、クライアントの返事で接続を受け付けられるように
  なります。データを待つ接続が `backlog` より多くなると、次の接続には、Linux が既定の
  `tcp_syncookies` でするのと同じくクッキーで答え、何も待ちません。受け付けたソケットでは
  0 と読めます。
- **`SO_REUSEPORT`**：これでポートを共有する、同じファミリーで同じアドレスの待ち受けは、
  Linux の `reuseport_select_sock` と同じく接続を分け合います。両端のアドレスとポートの
  ハッシュで、各接続が届く待ち受けを選びます。ただしハッシュは Linux のもの（その秘密の
  値は起動のたびに変わります）とは違います。待ち受けをやめたり閉じたりしたものには、
  それ以上届きません。ポートを共有する UDP のソケットも、同じようにデータグラムを分け
  合います。
- **`TIME_WAIT`**：接続を先に閉じた側（クライアントでも、`accept` した接続でも）は、
  Linux と同じくポートを持ちます。送ったバイトがまだ届いていない間（`FIN_WAIT1`）、
  そのあと相手の終わりが来るまで、`close` から、またはバイトが届いたのがそれより
  あとならそこから、最大 60 秒（`FIN_WAIT2`、`tcp_fin_timeout`）、そして相手の終わりから
  60 秒（`TCP_TIMEWAIT_LEN`）です。相手の終わりを待つ秒数は `TCP_LINGER2` で変えられ、
  長くて 120 秒です。負の値なら待たず、待っている間に閉じると接続をリセットします。そこへの `bind` は `EADDRINUSE` で、
  `SO_REUSEADDR` を付けても、閉じたソケットにも付いていなければ同じです（`accept`
  した接続は待ち受けのものを引き継ぎます）。あとから閉じた側は何も持たず、リセット
  （次の項目）は、閉じた側への送信に答えるものも含めて、この保持を終わらせます。
  `shutdown` で先に終えて開いたままのソケットは、自分で取ったポートを、Linux の
  `tcp_done` と同じく相手の終わりから 60 秒で返し、ゲストが `bind` したポート
  （`SOCK_BINDPORT_LOCK`。`accept` した接続は待ち受けのものを引き継ぎます）は
  閉じるまで持ちます。
- **リセット**は Linux と同じです。読んでいない入力のあるソケットや `SO_LINGER` の
  時間が 0 のソケットを閉じたとき、`AF_UNSPEC` で切断したとき、まだ渡していない
  接続のある待ち受けを閉じたときは、相手をリセットします（相手は持っている分を
  読んだあと `ECONNRESET`）。切断したソケット自身にも、両側が閉じていたのでなければ
  `ECONNRESET` が保留中のエラーとして残ります。つなごうとしている間に切断するか
  `shutdown` したソケットも同じです。閉じた相手に送ったバイトにはリセットが返り、次の送信は
  `EPIPE` です。
- **`SO_LINGER` の待ち**は Linux の `tcp_close` と同じです。`SO_LINGER` の時間が 0 で
  ないソケットの最後のディスクリプタを閉じると（`close`、`close_range`、その上への
  `dup2`、`FD_CLOEXEC` を付けたときの `execve`。`execve` では新しいプログラムが始まる前）、送ったバイトが相手の空きを待っている間、すべて届くか、時間が来るか、
  シグナルが来るまで待ちます。ノンブロッキングでも同じです。それでも閉じるのは成功し、
  バイトはそのあとも届きます。読んでいない入力のあるソケットは待たずにリセットし、
  終了するプロセスは待ちません。
- **バッファ**：送り手が設定した `SO_SNDBUF` と、受け手が設定した `SO_RCVBUF`
  （`accept` した接続は待ち受けのものを引き継ぎます）は、Linux と同じく、おおまかに接続を
  制限します。送るのを待つ分は 2 倍にした `SO_SNDBUF` まで、届いた分は 2 倍にした
  `SO_RCVBUF` の半分までで、小さくすると送り手は早く待つか `EAGAIN` になります。
  設定しない側は 256 KiB です。`SIOCOUTQ` は送るのを待つ分と確認応答を待つ分を、
  `FIONREAD` は届いた分を数えます。
- **緊急データ**は Linux の TCP と同じです。`MSG_OOB` を付けた送信の最後のバイトが
  緊急のバイトで、その前のバイトといっしょに相手に届きます。読み込みはその印の手前で
  止まり、印は `SIOCATMARK` でわかります。`FIONREAD` は印までを数え、`MSG_WAITALL`
  もそこで止まります。バイトが待っている間は、`poll`、`select` の例外の集合、`epoll` に
  `POLLPRI` が出ます。印にいる読み手が読めるのは、印の先にもバイトがあるときだけです。
  `MSG_OOB` を付けた `recv` は、そのバイトを 1 回だけ取ります（待っているものがなければ
  `EINVAL`、受け取る場所がなければ `MSG_TRUNC`、待ち受けでは `ENOTCONN`）。印から
  始まる読み込みはそのバイトを飛ばし、`MSG_OOB` がまだ取っていなければバイトはなくなり
  ます。あとの緊急のバイトは、前のものをふつうのデータにします。`SO_OOBINLINE` なら
  バイトはデータとして読まれ、読み込みはやはりその手前で止まり、`MSG_OOB` は `EINVAL`
  です。緊急のバイトはそれぞれ、受け取るソケットの持ち主に `SIGURG` を送ります。UDP は
  受信の `MSG_OOB` を無視し、それを付けた送信は、IPv4 では `EOPNOTSUPP`、IPv6 では
  ふつうの送信と同じです。
- **UDP** の `bind` は TCP と同じですが、ポートは UDP 自身のもので、両方が
  `SO_REUSEADDR` を付けていればポートを共有できます。ループバックのアドレスへの
  データグラムは、そこに `bind` したゲストのソケットに、Linux の `compute_score` と
  同じ選び方で届きます。接続したソケットは相手からだけ受け取り、そのアドレスに
  `bind` したもの、接続したもの、IPv4 のものが先で、同じなら最後に `bind` したものです。
  `SO_REUSEPORT` でポートを共有するものの間では、接続したものを飛ばして、同じハッシュで
  選んだものに届きます。別のアドレスから接続したものは、その共有から抜けます。
  `bind` せずに送るソケットは、送信がそのあと失敗するときでも、すべてのアドレスで一時的な
  ポートを取ります（`inet_send_prepare`）。接続する
  ソケットは、接続がそのあと失敗するとき（`IPV6_V6ONLY` のソケットから IPv4 の相手へは
  `ENETUNREACH`、ホストに経路がなければホストのエラー）でも先にポートを取ります。
  ポートは相手への経路の送り元のアドレスに移ります。相手がループバックならループバックの
  アドレス、ほかなら、ポリシーが許す相手ではホストの経路が選ぶホストのアドレスで（何も
  送らずに調べます。許さない相手ではすべてのアドレスのままです）、
  相手からだけ受け取ります。
  `AF_UNSPEC` で切断すると、ゲストが自分で `bind` したポートとアドレスだけが残り、デバイスは
  残りません（`__udp_disconnect`）。IPv6 のソケットには相手のアドレスも残り（`sk_v6_daddr`）、
  `sock_diag` はそれをポート 0 で伝えます。次に接続するまで、IPv6 のデータグラムはその
  アドレスからだけ（グループ宛てのものも。`__udp_v6_is_mcast_sock`）、IPv4 のものはどこからでも受け取ります。
  送信で渡したアドレスは、ソケットのファミリーごとの決まりで確かめます。ポート 0 は
  `EINVAL` です。IPv4 のソケットは `AF_UNSPEC` を `AF_INET` として扱い、ほかの
  ファミリーは `EAFNOSUPPORT` です。IPv6 のソケットは `AF_INET` のアドレスにも送信と
  接続ができ、名前には IPv4-mapped で出ます（`IPV6_V6ONLY` なら、送信は `ENETUNREACH`、
  接続は `EAFNOSUPPORT`）。送信の `AF_UNSPEC` はアドレスなしと同じで、ほかのファミリーは
  `EINVAL` です。IPv4-mapped のアドレスに `bind` したものは、IPv6 のアドレスには送信も接続も
  できず（`EAFNOSUPPORT`）、`::` は `::ffff:127.0.0.1` になります。TCP の送信はアドレスを見ません。
  データグラムは IPv4 で 65507 バイト、IPv6 で 65527 バイトまでで（超えると
  `EMSGSIZE`）、空でもよく、読み手のバッファに切り詰められます（`MSG_TRUNC`）。
  `FIONREAD` は最初のものの長さです。`MSG_MORE` 付きの送信と、`UDP_CORK` を設定している間の
  送信は、送信と同じく確かめてコピーしたうえで、データグラムを留めておきます。あとの送信は
  アドレスを見ずにそれに足し、どちらもない最初の送信が、`UDP_CORK` を外すのと同じく、それを
  送ります。行き先は、最初の送信の宛先か、その後の IPv4 の接続の宛先です。データグラムの
  最大を超えさせる送信は `EMSGSIZE` で、留めていたものを捨てます。ソケットを閉じても
  捨てます。IPv6 のソケットの IPv4 のアドレスへの送信は、IPv6 のものには足しません
  （`EINVAL`）。送信で足した分は最後のパケットの空きに、スレッドの page fragment を使って
  入り、データグラムは読まれるまでそのページを保持します。それぞれは、x86-64 の Linux 7.0 が `sk_buff` の
  `truesize` として数える分を受信バッファから取り、ほかのものか積まれたエラーが取っている間に
  `SO_RCVBUF` を超えさせるものは、`__udp_enqueue_schedule_skb` と同じく捨てられます。
  空のバッファは、どの大きさのものでも 1 つ取ります。読んだデータグラムが取っていた分は、
  Linux の `udp_rmem_release` と同じく返します。返さずにおいた分の合計が `SO_RCVBUF` の
  4 分の 1 未満で、読み手のキューにほかのデータグラムが待っている間は返さずにおき、その分も
  バッファを埋めたままです。読み手のキューは、読み出し、`FIONREAD`、ブロックするソケットの
  poll が空のキューを見たときに、来ていたものをすべて受け取ります。`sock_diag` と
  `/proc/net/udp` は、返さずにおいた分を除いたキューを伝えます。受け取るソケットがないときは、そこに接続した
  ソケットにループバックの ICMP の答えが届き、次の送信か受信が 1 回だけ
  `ECONNREFUSED` になります（`SO_ERROR` と `POLLERR` にも出ます）。53 番ポートへの
  データグラムで、受け取るゲストのソケットがないものは、これまでどおり DNS の代わりに
  届きます。
- **経路 MTU**：veth の端から出るものは、経路の MTU（`RTAX_MTU`）で分けます。なければ
  デバイスの MTU です。`IP_PMTUDISC_PROBE`、`INTERFACE`、`OMIT` のソケットは経路の MTU を
  見ません。接続のセグメントの長さは、接続したときの両側の MTU の小さいほうで決まります。
  `IP_MTU_DISCOVER` と `IPV6_MTU_DISCOVER` は `IP_PMTUDISC_DONT` から
  `IP_PMTUDISC_OMIT` までを取ります。`DO`、`PROBE`、`INTERFACE` では、デバイスの MTU の
  パケット 1 つに収まらないデータグラムは `EMSGSIZE` です。ソケットか `sendmsg` の制御メッセージに
  `IPV6_DONTFRAG` がある IPv6 のデータグラムも同じです。ほかの値ではフラグメントに分けて送ります。
  ソケットのフィルターや
  送信のタイムスタンプが見せる IPv4 のパケットの DF ビットは Linux と同じです。データグラムでは
  `DO` と `PROBE` のとき、また `WANT` で 1 つのパケットに収まるとき、TCP のセグメントでは `DO` と
  `WANT` のとき立ちます。SYN-ACK と、閉じた側が自分の終わりが相手に届いた後に送るものでは、
  いつも立ちます。DF の立つセグメントと、分割できないデータグラムの ID は、
  Linux master と同じく 0 です（`ip_select_ident_segs`）。`IP_MTU`、`IPV6_MTU`、`IPV6_PATHMTU` は、
  ループバックと veth の端を通る経路について、接続したソケットが持つ経路の MTU を答えます。経路の
  `RTAX_MTU` か、なければデバイスのその時点の MTU で、IPv4 の経路では 65535 までです。経路を持たない
  ソケットでは `ENOTCONN` です。接続していないもの、リスナー、最後の送信で経路が見つからなかったもの、
  IPv4 のアドレスへの `connect` に失敗したものがそうです。経路の変更は、ソケットが次に送ったあとに現れます。
- **UDP のセグメント**：ソケットの `UDP_SEGMENT` か、`sendmsg` の制御メッセージのもの
  （`u16` で、ソケットのものより優先します）は、それより長いデータグラムをその大きさの
  セグメントに分けます。最後のものは短くなります。データグラムは 1 つのパケットとして、
  バイトをすべてスレッドの page fragment に入れて送り、ループバックと veth のペアは
  分けずに運びます。留めておいたものは、最初の送信の大きさを使います。送るときに、
  ヘッダーと合わせて経路の MTU より長いセグメントは `EMSGSIZE`、128 を超えるセグメントは
  `EINVAL` で断ります。`UDP_GRO` のないソケットは、セグメントをそれぞれ 1 つの
  データグラムとして読みます。あるソケットはデータグラムを分けずに読み、`SOL_UDP` の
  `UDP_GRO` の制御メッセージがセグメントの大きさを伝えます。セグメントの大きさを付けて
  送ったデータグラムは、まとめて読むものも分けた各セグメントも、Linux master が page fragment を
  数えるのと同じく、小さなヘッドとそのバイトの分を受信バッファから取ります。DNS の代わりは、セグメントを
  それぞれ 1 つの問い合わせとして受け取ります。
- **受け取る分だけのメモリ**：inet、netlink、MCTP のソケットの `recv`、`recvfrom`、`recvmsg` は、
  Linux が積まれたものからコピーするのと同じく、バッファの長さではなく、受け取るもの
  （データグラムかメッセージ、またはストリームに積まれたバイト）の分だけ、バッファの長さまでの
  メモリを使います。
- **UDP の `shutdown`** は、接続していてもいなくてもソケットに印を付けます（接続して
  いなければ、Linux の `inet_shutdown` と同じく、それでも `ENOTCONN` を返します）。
  読む側を閉じると、待つはずの受信はすぐに 0 で終わります。ただしデータグラムは
  それまでどおり届き、先に読めます。ノンブロッキングの受信は `EAGAIN` です。送る側を
  閉じると、送信は `EPIPE` で、`SIGPIPE` は来ません。`poll` はそのあと `POLLIN` と
  `POLLRDHUP` を、両方を閉じると `POLLHUP` も示します。

## スレッドとプロセス

- `clone` で作ったゲストのスレッドは、ネイティブではホストのスレッドに、WebAssembly では
  Worker に割り当てます。
- `fork`／`vfork` 相当の `clone` と `execve` で、仮想ファイルシステムの中の別の
  プログラムを起動し、`wait4` で終了を受け取れます。Rust の `std::process::Command` も
  動きます。`posix_spawn` を使わずに fork するとき（たとえば `pre_exec` を使うとき）も
  同じです。
- `CLONE_THREAD` なしで `CLONE_VM | CLONE_SIGHAND` を付けた `clone` で作ったプロセスは、
  シグナルの処理の設定を親と共有します。片方の `sigaction` が、もう片方にも見えます。
  `execve` すると、Linux と同じく、そのプロセスは自分だけの設定に戻ります。
- `execve` は、それを呼んだスレッドとプロセスに保留中のシグナルと、ブロックするシグナルを
  残します。ほかのスレッドは、それぞれに保留中のものとともに終わります（`de_thread`）。
  シグナルの処理の設定は、Linux の `flush_signal_handlers` と同じく戻します。ハンドラを
  設定したシグナルは既定に戻り、無視するシグナルは無視したままで、フラグとマスクはなくなります。
  `CLONE_CLEAR_SIGHAND` も、子の設定を同じように戻します。
- 最初のプログラムは、エミュレーターが起動したときに無視していたシグナルを、無視したまま始めます。
  Linux でそのプログラムを起動した `execve` が残すのと同じです。たとえば、シェルが `&` で
  バックグラウンドに起動したジョブは、`SIGINT` と `SIGQUIT` を無視しています。`SIGPIPE` も同じです。
  エミュレーター自体では Rust のランタイムが `main` の前にこれを無視しますが、エミュレーターは
  起動したときに、そのランタイムより先に読み取ります。WebAssembly と Windows のホストでは、
  無視した状態で始めるシグナルはありません。
- プロセスのスレッドは、Linux の `sighand_struct` と同じく、シグナルの処理の設定を共有します。
  ほかのスレッドが `sigaction` を呼んだときにすでに待っていた（`epoll_wait`、`poll`、`futex` の
  待ちなど）スレッドも、プロセスあてのシグナルを新しいハンドラで受け取ります。そのため、補助の
  スレッドが待ち始めた後に設定した SIGCHLD のハンドラも動きます。Node.js の子プロセスにはこれが
  必要です。
- `ptrace` は Linux の `kernel/ptrace.c` と同じく、ほかのタスクをトレースします。
  `PTRACE_TRACEME` では、呼び出したタスクを fork したスレッドがトレーサーになります。
  `PTRACE_ATTACH` はカーネルからそのタスクに `SIGSTOP` を送り、`PTRACE_SEIZE` は
  `PTRACE_INTERRUPT` のときだけ止めます。`PTRACE_ATTACH` と `PTRACE_SEIZE` はどちらも、呼び出したプロセス自身のタスク、すでに
  トレースされているか終了したタスク、アタッチしてはいけないタスク（実 ID での
  `ptrace_may_access` と、Yama の `ptrace_scope`）を `EPERM` で断ります。`execve` の実行中で、
  それを妨げるトレースがなかったためにユーザー ID、グループ ID、ケーパビリティのどれかを得る
  タスクも断ります。ただし、呼び出し側のトレースがあっても妨げなかった場合（タスクのユーザー
  名前空間で `CAP_SYS_PTRACE` を持つ場合）は断りません。つまり、トレースが妨げるはずのものを
  プログラムが持つのは、トレースされていないか、どのタスクもトレースできる者にトレースされて
  いるときだけです。要求を出せるのは
  トレーサーのスレッドだけで、相手が ptrace 停止にあるときだけです（`PTRACE_KILL` と
  `PTRACE_INTERRUPT` を除き、`ESRCH`）。アタッチまたは SEIZE の時点ですでにグループ停止にある
  タスクには、その停止を新しいトレーサーへ報告させ、報告し終えてから呼び出しが返ります。
- トレースされたスレッドは、`SIGKILL` 以外の受け取るシグナルごと（無視するものも含む）と、
  グループ停止でトレーサーのために止まります。グループ停止は、SEIZE したタスクなら siginfo
  付きの `PTRACE_EVENT_STOP`、それ以外なら停止シグナルだけとして報告します。`PTRACE_CONT` は、
  止まったシグナル、シグナルなし、別のシグナル（トレーサーからの `SI_USER` になります）、または
  `PTRACE_SETSIGINFO` が残した siginfo で再開させます。ブロックしているシグナルは待ちます。
  グループ停止から再開したトレース対象は、グループが止まったままでも動きます。
  `PTRACE_DETACH` はシグナルを渡して手放し、`PTRACE_KILL` はそのプロセスに `SIGKILL` を
  送ります。止まったときのシグナルの代わりに渡したシグナルの送り手（`si_pid` と `si_uid`）は
  トレーサーで、`PTRACE_DETACH` ならそのプロセスを作った親のスレッドです。トレース中の
  スレッドは、自分に、または自分を通してプロセスに送られた `SIGKILL` 以外の致命的なシグナルを、
  送られた時点では受けず、まずトレーサーがそれを見ます。
- `SIGKILL` は、スレッドがどの停止にあっても、トレースされたプロセスを終わらせます。スレッドが
  止まり直すことはなく、自分宛てのシグナルが待っていても同じです。それまでに報告していない
  停止は、wait も報告しません。終わりかけているスレッドに送っても、プロセスは終わります。
  終了したスレッドに送ったものは何もせず、先に送られた致命的なシグナルがあれば、
  プロセスを終わらせたのはそちらのままです。すでに終わりかけている
  プロセスだけは、もう受け取りません。プロセスとともに終わるときの `PTRACE_EVENT_EXIT` で
  止まっているスレッドは、トレーサーが再開させるまで止まったままです。
  終了したトレース対象のスレッドへの `wait4` と `waitid` は、プロセスの終了が
  始まっていれば、その終わり方を返します。
- `wait4` と `waitid` は、オプションが何を求めていても、トレース対象の ptrace 停止を
  トレーサーに報告します（`CLD_TRAPPED`、状態ではシグナルの上にイベント）。トレースされた
  スレッドは `__WALL` なしでも報告し、`__WNOTHREAD` では呼び出したスレッドがトレースする
  ものだけです。子をトレースする親は、子のグループ停止の代わりに ptrace 停止を見ます。終了した
  トレース対象のスレッドはトレーサーの wait を待ち、親以外にトレースされたプロセスの終了は、
  まずトレーサーに、次に親に伝わります。
- トレース対象が止まっている間、トレーサーは `PTRACE_PEEKTEXT`／`PTRACE_PEEKDATA` と
  `PTRACE_POKETEXT`／`PTRACE_POKEDATA` で、`FOLL_FORCE` と同じくそのメモリを読み書きします。
  マップされたページはどれも読め、書き込めない private のページには自分の写しができ、書き込めない
  共有のページは断ります（`EIO`）。レジスタは `PTRACE_PEEKUSER`／`PTRACE_POKEUSER`
  （`struct user`）、`PTRACE_GETREGS`／`PTRACE_SETREGS`、`PTRACE_GETFPREGS`／
  `PTRACE_SETFPREGS`、`NT_PRSTATUS` と `NT_PRFPREG` の `PTRACE_GETREGSET`／
  `PTRACE_SETREGSET` で読み書きし、Linux の `putreg` と同じ値を受け付けます（トレーサーが
  変えてよいフラグだけ、セグメントのベースは `TASK_SIZE_MAX` 未満、セグメントセレクタは null か
  ユーザーのもので、`cs` と `ss` は null 以外、それ以外は `EIO`。セレクタは書いたとおりに残り、
  `fs` と `gs` の新しいセレクタは FSGSBASE と同じくベースを変えません。exec で初めの値に
  戻ります）。停止の
  siginfo は `PTRACE_GETSIGINFO`／`PTRACE_SETSIGINFO` で扱います（siginfo のない停止では
  `EINVAL`）。`orig_rax` は止まる直前のシステムコール、それ以外の後では -1 です。停止が
  割り込んだシステムコールは `rax` に再実行のコード（`-ERESTARTSYS`、`-ERESTARTNOINTR`、
  `-ERESTARTNOHAND`、`-ERESTART_RESTARTBLOCK`）を見せます。Linux と同じく、トレーサーが
  そこに残したコードで再実行が決まり（別の再実行のコードならそのとおりに、
  `-ERESTART_RESTARTBLOCK` は `restart_syscall` として）、ほかの値や、`orig_rax` を -1 に
  したときは再実行せず、コードがそのまま戻り値になります。`orig_rax` を変えると、そのシステム
  コールが実行されます。停止中にトレース対象へ送られたシグナルは、Linux の `get_signal` が停止の後も
  続けるのと同じく、停止が終わるときに再実行より先に受け取り、トレース対象は `rax` に再実行の
  コードを残したままそのシグナルで止まります。グループが停止中に解放されたトレース対象は停止したままで、
  グループが再開してからシグナルを受け取ります。`PTRACE_O_SUSPEND_SECCOMP` は、トレース対象のシステムコールを
  seccomp のフィルターと strict モードに通さず、checkpoint／restore のある Linux と同じく、
  設定には `CAP_SYS_ADMIN` と、seccomp のないトレーサーが要ります（`EPERM`）。
- `PTRACE_SYSCALL` で再開したトレース対象は、システムコールの入口と出口ごとに止まります
  （`SIGTRAP`、`PTRACE_O_TRACESYSGOOD` があれば `SIGTRAP | 0x80`）。`PTRACE_SYSEMU` では入口だけで
  止まり、システムコールは実行されません。入口では `rax` が `-ENOSYS`、`orig_rax` がシステム
  コールで、トレーサーはシステムコールと引数を変えられ、`orig_rax` を -1 にすると、`rax` を
  残したい値にしたまま実行を飛ばします。出口では `rax` が戻り値で、トレーサーはそれを変え
  られます。システムコール停止をシグナル付きで再開すると、そのシグナルはカーネルから
  （`SI_KERNEL`）そのスレッドに送られます。`PTRACE_GET_SYSCALL_INFO` は Linux の `struct ptrace_syscall_info` と
  同じく停止を示します。入口ではシステムコールと引数、出口では戻り値とエラーかどうか、
  ほかの停止や `PTRACE_O_TRACESYSGOOD` なしでは命令ポインタとスタックポインタだけです。
  `PTRACE_SET_SYSCALL_INFO` はシステムコール、引数、戻り値を変えます。種類の違う停止、
  フラグ、足りないバッファは `EINVAL`、`int` に収まらない番号は `ERANGE` です。
- `PTRACE_O_TRACEFORK`、`PTRACE_O_TRACEVFORK`、`PTRACE_O_TRACECLONE`、`PTRACE_O_TRACEEXEC`、
  `PTRACE_O_TRACEVFORKDONE`、`PTRACE_O_TRACEEXIT` のイベントでは、トレース対象はステータスの
  `SIGTRAP` の上にイベントを載せて止まり、`rax` は `-ENOSYS` です。`PTRACE_GETEVENTMSG` は
  新しいタスク、`execve` 前のスレッド ID、終了ステータスを返します。トレーサーがイベントを
  求めている間に `clone`、`fork`、`vfork` が作ったタスク、または `CLONE_PTRACE` 付きで作った
  タスク（`CLONE_UNTRACED` 付きは除く）は、同じトレーサーに同じオプションでトレースされ、
  SEIZE なら `PTRACE_EVENT_STOP` で、それ以外は保留中の `SIGSTOP` を持って始まります。
  システムコール停止は持たずに始まります。`vfork` の親は、子が終了するか別のプログラムを
  実行した後に `PTRACE_EVENT_VFORK_DONE` を報告します。プロセスを終わらせたスレッドは
  `PTRACE_EVENT_EXIT` を報告し（致命的なシグナルがコアをダンプするときは、ステータスに
  0x80 が付きます）、それとともに終わるスレッドも、それぞれ 0x80 なしで報告します。
- トレーサーは `PTRACE_POKEUSER` でデバッグレジスタにハードウェアブレークポイントを設定でき、
  Linux の `ptrace_set_debugreg` と同じ値を受け付けます。DR0〜DR3 はアドレスで、ユーザー空間に
  あってブレークポイントの長さにそろっていなければなりません（`EINVAL`）。DR7 はそれらを有効にし、
  種類（命令（1 バイト）、書き込み、読み書き）と長さ（1、2、4、8）を与えます。I/O の
  ブレークポイントや長い命令のブレークポイントは `EINVAL` で、DR7 は元のままです。DR4 と DR5 は
  ありません（`EIO`）。命令のブレークポイントはその命令の前でトレース対象を止め、再開したときに
  一度は実行されるよう RF を立てます。データのブレークポイントは範囲にアクセスした命令の後で
  止めます。`rep` 付きの文字列命令ではその回の後で、繰り返しの途中なら `rip` はその命令のままです。どちらも `TRAP_HWBKPT` の `SIGTRAP` で、アドレスは `rip` です。DR6 には
  ブレークポイントのビットが、シングルステップの後は `DR_STEP` が立ちます。新しいタスクは
  ブレークポイントを持たず、exec で消えます。ひとつもなければゲストはこれまでと同じ速さで、
  あれば 1 命令ずつ動きます。
- `PTRACE_SINGLESTEP` はトラップフラグを立ててトレース対象を再開します。トレース対象が
  自分で立てたのでなければ、トレーサーにはレジスタで見えず（`TIF_FORCED_TF`）、ほかの再開で
  消えます。トレース対象は 1 命令の後に `SIGTRAP` で止まり、`syscall` の後はその出口で
  `TRAP_BRKPT` で止まります。シングルステップ中のトレース対象は、シグナルハンドラーに入る前に
  `SIGTRAP` で止まり、そこでステップは終わります。ハンドラーのフレームには、トレーサーが
  立てたトラップフラグは残りません。`PTRACE_SYSEMU_SINGLESTEP` も同じくステップし、さらに
  `PTRACE_SYSEMU` と同じく、各システムコールの入口で止まって実行しません。
- `PTRACE_PEEKSIGINFO` は、止まっているトレース対象に、`PTRACE_PEEKSIGINFO_SHARED` 付きでは
  そのプロセスに保留中のシグナルの siginfo を、来た順に読みます。`PTRACE_GETSIGMASK` は
  ブロックしているシグナル（`sigsuspend` や `ppoll` の待ちの間は、戻すマスク）を示し、
  `PTRACE_SETSIGMASK` は再開後のそれを設定します（SIGKILL と SIGSTOP は含めません）。
  `PTRACE_LISTEN` は、グループ停止中の SEIZE されたトレース対象を、wait やほかの要求から
  停止に見えないまま待たせます。グループ停止が終わるか始まり直すか、`PTRACE_INTERRUPT` が
  来ると、もう一度 `PTRACE_EVENT_STOP` を報告します。`PTRACE_ARCH_PRCTL` は `arch_prctl` と
  同じく `fs` と `gs` のベースを読み書きし、`PTRACE_GET_RSEQ_CONFIGURATION` はトレース対象の
  `rseq` の登録を示します。`PTRACE_SECCOMP_GET_FILTER` は、アドレスが古い方から数えて示す
  トレース対象のフィルタの命令を、与えられたときのまま返します（バッファが null なら命令数だけ）。
  `PTRACE_SECCOMP_GET_METADATA` はその番号と、`SECCOMP_FILTER_FLAG_LOG` 付きで設定されたかを
  返します。どちらも、`CAP_SYS_ADMIN` を持ち自身は seccomp のモードにないトレーサ（`EACCES`）、
  フィルタモードのトレース対象（`EINVAL`）、その対象が持つフィルタ（`ENOENT`）が必要です。
- `PTRACE_SEIZE` でも `PTRACE_O_TRACEEXEC` でもなくトレースされたタスクは、`execve` の後に
  自分から `SIGTRAP` を受けます。リーダー以外のスレッドが `execve` すると、そのスレッド自身が
  トレースされていれば、その後はリーダーの番号でトレースされます。リーダーのトレースはリーダーと
  ともに終わり、そのトレーサーは、プロセスの親であるか、そのスレッドもトレースしているのでなければ、
  もうプログラムを待ちません。トレーサーのスレッドが終了するとトレース対象は手放され、
  `PTRACE_O_EXITKILL` を設定したものは殺されます。`/proc/<pid>/status` は `TracerPid` を示し、
  ptrace 停止中のトレース対象は `t (tracing stop)` です。

## シグナル

- 登録、マスク、配送（Linux の x86-64 のシグナルフレームと `rt_sigreturn`）、
  `sigaltstack`、リアルタイムシグナルのキュー、`SIGSTOP` による停止と再開を扱います。
  停止で中断されたブロッキングの呼び出しは、ハンドラが動かないときの Linux と同じく、
  再開の後にやり直します。対象は `read`、`write`、`readv`、`writev`、`pread64`、`pwrite64`、`preadv`、`pwritev`、`preadv2`、`pwritev2`、`wait4`、`waitid`、`pause`、`rt_sigsuspend`、`flock`、
  `fcntl` の `F_SETLKW` と `F_OFD_SETLKW`、FIFO を開く `open`・`openat`・`openat2`、`accept`、`accept4`、`sendto`、`recvfrom`、`sendmsg`、`recvmsg`、`sendmmsg`、`recvmmsg`、`msgsnd`、`msgrcv`、`mq_timedsend`、`mq_timedreceive`、`sendfile`、`splice`、`tee`、`vmsplice`、`ppoll`、`select`、`pselect6`、時間制限なしの `poll`、時間制限なしの `futex` の待ち、時間制限の有無にかかわらず `futex_waitv` と futex2 の `futex_wait` です。
  `nanosleep`、相対時間の `clock_nanosleep`、時間制限つきの `poll`、時間制限つきの `futex` の待ちは、
  `restart_syscall` で元の締め切りのまま待ちを続け（`futex` は先に値をもう一度確かめ、変わっていれば
  `EAGAIN` を返します）、絶対時刻の `clock_nanosleep` はもう一度実行します。ハンドラが
  動いたときはやり直さず、`EINTR` を返します。
  `SA_RESTART` を付けたハンドラが動いたときは、Linux と同じく、ハンドラから戻った後に、停止の後にやり直す呼び出し（`read` から時間制限なしの `futex` の待ちまで）をやり直します。
  ただし `pause`、`rt_sigsuspend`、`msgsnd`、`msgrcv`、`poll`、`ppoll`、`select`、`pselect6` と、`SO_RCVTIMEO` や `SO_SNDTIMEO`
  で待ちに時間制限のあるソケットの呼び出しと、そうしたソケットへの `sendfile` は、`EINTR` を返します。
  停止が終わるときに保留中の、ハンドラのあるシグナル（`SIGCONT` の前に送られたものなど）は、
  Linux の `get_signal` が停止の後も続けるのと同じく、そのときに受け取ります。呼び出しはそのハンドラに
  従って終わり、`pause` は `EINTR` を返します。`SIGCONT` のすぐ後に送られたものは、Linux と同じく、
  シグナルが見つからなかった後に届くことがあります。そのときは呼び出しがもう巻き戻されていて、
  ハンドラはそこへ戻ります。
  `epoll_wait`、`epoll_pwait`、`epoll_pwait2`、`rt_sigtimedwait` は、Linux と同じく `EINTR` を返します。
  `rt_sigsuspend` は、シグナルのマスクを渡されたマスクに置き換えてハンドラが動くまで待ちます。
  ハンドラはそのマスクで動き、終わると元のマスクに戻ります。Linux と同じく、そのマスクは停止の間も
  残るので、停止中に送られた、そのマスクだけが通すシグナルは、停止が終わるときに受け取ります。
- ハンドラーのフレームの `trapno`、`err`、`cr2` は、扱うシグナルが何であっても、スレッド自身の
  コードの例外のうち、シグナルになった最後のものの値です。Linux と同じくタスクごとに保ち、
  新しいスレッドとプロセスは作った側の値で始まり、`exec` でも残ります。
- スレッドはユーザー空間に戻るとき、Linux の `exit_to_user_mode_loop` と同じく、受け取れる
  シグナルをすべて取り出します。まず自分に保留中のものを番号順に、次にプロセスのものを番号順に
  取り出し（`dequeue_signal`）、同期的なもの（`SIGSEGV`、`SIGBUS`、`SIGILL`、`SIGTRAP`、
  `SIGFPE`、`SIGSYS`）を先にします。キューに入ったリアルタイムシグナルは来た順です。ハンドラの
  フレームは前のフレームの上に、そのハンドラが動くときのマスクで積むので、最後のフレームの
  ハンドラが最初に動き、そのマスクがブロックするシグナルは、その `rt_sigreturn` まで待ちます。
  スレッドが中にいたシステムコールを再開できるのは、最初のものだけです。
- 代替シグナルスタックの規則は Linux と同じで、`sigaltstack` でも `rt_sigreturn` のフレームでも
  変わりません。システムコールなら断るもの、あるいはスレッドが今その上で動いているものを
  フレームが示しても、スタックはそのままで、フレームは戻します。スタックの上端はその上に含み、
  最も低いアドレスは含みません。`SS_AUTODISARM` 付きのスタックの上にいることにはならず、
  それはどのハンドラーが始まっても外れます。フレームが代替スタックからはみ出すシグナルは
  配送せず、スレッドは `SIGSEGV` を受けます。
- フレームを戻せない `rt_sigreturn` は、Linux と同じく、読めたフレームのマスクを先に入れ、
  それからカーネルからの `SIGSEGV`（`SI_KERNEL`）を強制します。これは待っているシグナルより
  先に取られ、スレッドがブロックまたは無視していればプロセスを終わらせます。そうでなければ
  そのハンドラのフレームが作られ、マスクが通すほかのシグナルがその後に取られます。呼び出しは
  0 を返します。フレームの浮動小数点の状態が読めない場合は、どんな値でもフレームの
  レジスターが戻されるので、ハンドラのフレームはそこへ戻ります。スレッドの浮動小数点の
  状態は、新しいスレッドのものになります。読めるフレームがなければ、マスクも
  レジスターもそのままです。フレームを戻せないときにスレッド宛ての `SIGSEGV` がすでに
  待っている場合は、プロセスはすぐに終わります。これは Linux と違います
  （[制限事項](./limitations)）。
- 命令ポインターがカーネル側の半分のアドレスにあるか、正規のアドレスでない
  `rt_sigreturn` のフレームは、戻せないフレームではありません。Linux と同じく戻し、待っている
  シグナルを（`SIGSEGV` もその順番で）取った後、戻ること自体が、そのアドレスでのフェッチの
  ページフォールトになります。正規のアドレスでなければ、#GP の `SIGSEGV`（`SI_KERNEL`、トラップ 13）です。
  `vsyscall` のページなら、そこの入口を呼んだときと同じく、その入口が動きます。
  トレーサーがそのような命令ポインターを入れたときも同じです。
  `cs` か、厳密に戻すとフレームが言う `ss`（`UC_STRICT_RESTORE_SS`）が読み込めないフレームも、
  戻せないフレームではありません。スレッドはその 2 つも含めてフレームのレジスターを持ち、
  ユーザー空間へ戻ること自体が、待っているシグナルの後に、セレクターをエラーコードとする
  フォールトになります。トレーサーがそのような `cs` や `ss` を入れたトレース対象も同じです。スタックポインターがユーザー空間より上にあるフレームも、
  戻せないフレームではありません。スレッドはそのスタックポインターで続き、それを使う命令が
  そこでフォールトします。
- そのようなスタックなどで、ハンドラのフレームを書けないシグナルは、Linux の `force_sigsegv` と
  同じく、カーネルからの `SIGSEGV` になります。代替スタックのある `SIGSEGV` のハンドラは、
  スレッドが持っていたレジスターとマスクでそれを受け取ります。そのハンドラがないとき、
  `SIGSEGV` がブロックか無視されているとき、`SIGSEGV` 自身のハンドラのフレームを書けないときは、
  プロセスが終わります。
- `SA_RESETHAND` は、ハンドラが始まるときに動作を既定へ戻し、フラグとマスクは残します。
- `rt_sigtimedwait` と signalfd は、シグナルを届けるときと同じく、`SIGSEGV`、`SIGBUS`、`SIGILL`、`SIGTRAP`、
  `SIGFPE`、`SIGSYS` を、それより小さい番号のものより先に取ります（`next_signal` の `SYNCHRONOUS_MASK`）。
- `sigaction` は Linux が知っているフラグ（`UAPI_SA_FLAGS`: `SA_NOCLDSTOP`、`SA_NOCLDWAIT`、
  `SA_SIGINFO`、`SA_ONSTACK`、`SA_RESTART`、`SA_NODEFER`、`SA_RESETHAND`、
  `SA_EXPOSE_TAGBITS`、`SA_RESTORER`）だけを残して見せるので、プログラムは
  `SA_UNSUPPORTED` がないとわかります。Linux の `rt_sigaction` と同じく、読めない新しい
  アクションはシグナルを確かめる前に `EFAULT`、書けない古いアクションは変更の後に
  `EFAULT` です。
- シグナルを無視にする `sigaction`（`SIG_IGN` か、既定で無視される `SIGCHLD`、`SIGCONT`、
  `SIGURG`、`SIGWINCH` への `SIG_DFL`）は、Linux の `do_sigaction` と同じく、プロセスと
  すべてのスレッドで保留中のそのシグナルを捨てます。その後に送られたブロック中の
  シグナルは、保留のまま残ります。ブロックされていない無視されるシグナル（終わった子の
  `SIGCHLD` など）は、どのスレッドの待ちも終わらせません。Linux が送る時点で捨てる
  （`sig_ignored`）のと同じく、ブロック中の `read` はそのまま待ち続け、`nanosleep` は
  眠り続けます。後からハンドラを設定しても、そのシグナルでは動きません。送る相手のスレッド
  （プロセスへならリーダー）がブロックしているか、トレースされていれば残り、そのときは
  ほかの保留中のシグナルと同じく待ちを終わらせます。待ちのマスクが通すもの（`ppoll`、
  `pselect6`、`epoll_pwait`、`epoll_pwait2`、`io_pgetevents`、`io_uring_enter`、
  `rt_sigsuspend`）と、トレースされたスレッドのどの待ちでもです（そこでトレーサのために
  止まります）。取り出すときに捨てられ、ハンドラが動かないときにやり直す呼び出しはやり直します
  （`ppoll`、`pselect6`、`io_pgetevents` は待ち続けます）。`epoll_pwait`、`epoll_pwait2`、
  `io_uring_enter` は `EINTR` を返します。待ちのマスクがスレッド自身のマスクの代わりに
  なっている間に送られたものは、その待ちのマスクで判断されます。自身のマスクはブロックし、
  待ちのマスクは通すものは捨てられ、待ちはタイムアウトまで続きます。`rt_sigtimedwait` は
  この判断に自身のマスクを使います。待っているシグナルは、自身のマスクがブロックしていれば
  残って返され、そうでなければ捨てられて、待ちはタイムアウトまで続きます。待っていないもので
  自身のマスクがブロックするものは保留のまま残ります。`SIGCONT` は
  保留中の停止シグナルを、停止シグナルは保留中の `SIGCONT` を、自身が捨てられるときでも取り除きます。
  POSIX タイマーが送るものも同じです。タイマーの `SIGCONT` と、子の終了シグナルとしての
  `SIGCONT` は、ほかのプロセスからのものと同じく、止まったプロセスを再開させます。プロセスが
  それを無視、ブロック、処理のどれにしていても同じで、親の `wait4` と `waitid` に再開が伝わります。
  スレッドが `SIGSTOP` を取り出してから止まるまでに来た `SIGCONT` も、その `SIGSTOP` を
  取り除き、プロセスは止まりません。Linux は、プロセスのロックを持ったまま `SIGSTOP` を取り出して
  停止を始めるからです。そのときに取り出したのが `SIGTSTP`、`SIGTTIN`、`SIGTTOU` でも
  同じです。Linux は、これらを取り出してから止まるまでの間にロックを離しますが、その間に来た
  `SIGCONT` が停止を取り消すからです。タイマーの `SIGCONT` では、早すぎてこうならないことが
  あります（[制限](limitations.md)）。
  トレーサーが返した `SIGSTOP` は、トレース対象が再開するときに取り出したものとして扱うので、
  トレーサーのために止まっている間に送られた `SIGCONT` があっても、プロセスは止まります。
- プロセスに送られたシグナルは、Linux の `complete_signal` が選ぶスレッドに届きます。送る相手の
  スレッドか、それが受け取れなければ、前に選んだスレッドから順に見て最初に受け取れるものです。
  送る相手は、`kill`（名指した ID のスレッドがあればそれ）、シグナル駆動 I/O、`ITIMER_REAL` では
  リーダー、`SIGCHLD` では子を作ったスレッド、CPU 時間のタイマーでは動いているスレッドです。
  CPU 時間のタイマーでは、Linux のティックが動いているスレッドで走るので、動いて時間を使い
  切ったスレッドで、スレッドの CPU 時計のタイマーならそのスレッドです。実時間の時計の POSIX
  タイマーでは、切れたときに動いているスレッド、なければリーダーです
  （`posixtimer_get_target`）。無視されている間取っておいた周期のあるタイマーのシグナルは、
  `sigaction` で無視をやめたスレッドへ送ります。
  スレッドは、ブロックしていないシグナルを受け取れますが、グループ停止や ptrace の停止の間、
  終わりかけているとき、別のシグナルを保留して眠っているときは受け取れません。ほかのスレッドは
  眠り続けます。シグナルを受け取るスレッドは、プロセスのシグナルのうちブロックしていないものを
  すべて受け取ります。その後ブロックしたものや、終わるときに残したものは別のスレッドに渡り
  （`retarget_shared_pending`）、どのスレッドも受け取れないものは、どれかがブロックをやめるまで
  待ちます。`rt_sigtimedwait` は、待つシグナルのブロックをやめたものとして数えます。
  コアを作らずにプロセスを終わらせるシグナルは、選ばれたスレッドがブロックしていなければ、
  送られた時点でプロセスを終わらせ、あとから送られた `SIGKILL` より先に効きます。選ばれた
  スレッドが `rt_sigtimedwait` で待っていればそれが受け取り、ブロックしていないスレッドが
  ほかにあっても、プロセスは続きます。

## ファイルシステム

- 既定では、実行ごとに、ほかと切り離されたメモリ上のファイルシステムを作ります。
  `/tmp` もあります。
- 作成、読み書き、ハードリンク、シンボリックリンク、`flock`、`rename`、ディレクトリの
  一覧、`stat` 系に対応しています。開いているファイルは `unlink` の後も使えます。
- `renameat2` は、名前を置き換えずに断る `RENAME_NOREPLACE`（`EEXIST`）と、
  二つの名前を入れ替える `RENAME_EXCHANGE`（片方がなければ `ENOENT`）に対応して
  います。メモリ上でも、Linux か macOS でマウントしたホストのディレクトリでも使えます。
  `RENAME_WHITEOUT` には `CAP_MKNOD` が要り（なければ `EPERM`）、あっても
  ホワイトアウトのない Linux のファイルシステムと同じく `EINVAL` を返します。
- `unlink`、`rmdir`、`rename`（`*at` の形と、io_uring を通したものも）は、Linux の
  `fs/namei.c` と同じく、末尾にスラッシュがあっても最後の名前のリンクをたどりません。
  スラッシュがあると、`unlink` は、名前が見つかったあと、そのディレクトリに書く許可より
  先に、ディレクトリなら `EISDIR`、それ以外ならディレクトリへのリンクでも `ENOTDIR` を
  返します。`rmdir` は、先にリンクのあるディレクトリに書く許可を確かめます。`rename` は、
  古い名前までの道、新しい名前までの道の順にたどり（`ENOENT`、`ENOTDIR`）、
  二つのマウントの間では `EXDEV` を返し、次に両方の名前を探し（`ENOENT`、`EEXIST`）、
  もう一方の名前を中に持つディレクトリ（`EINVAL`、`ENOTEMPTY`）と、ディレクトリでない
  ものの名前のあとのスラッシュ（`ENOTDIR`）を断ります。どれも、ディレクトリに書く許可
  より先です。
- `/dev` と `/proc` の外にあって、その中を指すシンボリックリンク
  （`ln -s /dev/null f` が作るものや、途中にある `/dev` へのリンク）は、カーネルが
  そこに作るファイルにつながります。`stat`、`statx`、`access`、`open` と、パスを
  たどるほかの呼び出しは、リンク先のパスと同じようにそこで続きます。`execve` と、それを
  通して名前を作ったり消したりする呼び出し（`mkdir`、`mknod`、`symlink`、`link`、
  `unlink`、`rmdir`、`rename`）も同じです（`readlink` は
  `/dev/fd` のようなそこのリンクを読み、`xattr` の呼び出し、`statfs`、`link`、
  `name_to_handle_at` は、その `*at` の形も、生成されるファイルを扱います）。それを
  通して開いたディスクリプタは、`/proc/self/fd` でそのファイルを指します。
- カーネルが `/dev` と `/proc` に生成するファイルは、そのパスでもそうしたリンクを
  通しても、ファイルを変えるパスの呼び出しを、Linux の `notify_change` と同じように
  受けます。`chmod`、`chown`、`utimensat` とほかの時刻の呼び出しは、ほかのファイルと
  同じく所有者とモードを確かめます。procfs は、プロセスのファイルの新しいモード
  （`proc_setattr`）と、sysctl のファイルの新しいモードや所有者（`proc_sys_setattr`）を
  `EPERM` で断ります。`/proc` のシステム全体のファイルとディレクトリは、
  新しいモードと所有者をマシン全体で保ち、`/proc` 自身とそのリンクは、そのある proc の
  ファイルシステムで、`/proc/net` のファイルは、その
  ネットワーク名前空間で保ちます。どれも、次に開くときと、そこを
  通るパスの検索の権限に効きます。`/dev/pts` の疑似端末のスレーブは、所有者から新しいモード、
  所有者、更新時刻を受けます。`/dev` とそのデバイスやリンク（devtmpfs のもの）、`/dev/pts`、`/dev/pts/ptmx` は、新しいモード、
  所有者、更新時刻をマシン全体で受け、その `stat`、開いたファイルの `fstat`、次に開くときの
  権限の確認がそれを見ます（開いたデバイス、`/dev`、`/dev/pts` への `fchmod`、`fchown`、`futimens` も
  それを変えます）。`/dev` や `/dev/pts` 自身の新しいモードは、そこのどの名前へのパスでも検索の許可として確かめ、
  それを開くときにも確かめます。開いたディレクトリの `fstat` は、そのときのモードを返します。そこの通常のファイルへの `truncate` は、書き込めるなら成功して
  何も変えず、ディレクトリなら `EISDIR`、デバイスなら `EINVAL` です。`chdir` と
  `fchdir` はそこのディレクトリを作業ディレクトリにし、`getcwd` はそれを返し、相対
  パスはそこから始まります。root は devtmpfs と同じく `/dev` に自分の名前を作り（`mkdir`、
  FIFO、ソケット、通常のファイルの `mknod`、`symlink`、`O_CREAT` 付きの `open`）、消し、
  リンクし、名前を変えられます。それらはマシン全体で残り、カーネル自身の名前の後の番号を
  持ち、`/dev` の一覧ではカーネルの名前の後に並びます。ほかのユーザーは `/dev` のモードにより
  `EACCES` です。`/dev`（や `/proc`）のバインドマウントの中で作る、消す、名前を変える名前は、
  そのディレクトリ自身の名前なので、同じ決まりがそこでも当てはまります。
- `linkat` は `AT_SYMLINK_FOLLOW` と `AT_EMPTY_PATH` に対応しています。
  `AT_SYMLINK_FOLLOW` は古いパスの最後のシンボリックリンク（リンク先がなければ
  `ENOENT`）と、`/proc/self/fd` のリンクをディスクリプタのファイルまでたどります。
  `AT_EMPTY_PATH` は古いパスが空のとき、ディスクリプタ（`O_PATH` のものも）が持つ
  ファイルをリンクします（ディレクトリは `EPERM`）。削除したファイルはもうリンク
  できません（`ENOENT`）。通常のファイルと FIFO では、Linux と同じく、これは最後に答えます。先に来るのは、
  `/proc` と `/dev` の外の新しい名前だけで分かる誤り（そこまでの道、長すぎる名前、すでにある名前、読み取り専用のマウント）、
  別のマウント（`EXDEV`）、`fs.protected_hardlinks` がそのファイルを断ること（`EPERM`）、スレッドが
  書けないディレクトリ（`EACCES`）です。memfd、パイプ、ソケット、`/proc` のファイルは別のファイル
  システムにあります（`EXDEV`）。Linux 6.10 以降は、呼び出し元と違う資格情報で
  開いたファイルへの `AT_EMPTY_PATH` を、`CAP_DAC_READ_SEARCH` がなければ断ります
  （`ENOENT`）。
- Landlock は、スレッドがアクセスできるファイルの階層と TCP と UDP のポート、ドメインの外で
  届くものを、ABI バージョン 12 と errata 1〜5 の範囲で制限します。
  `landlock_create_ruleset`（バージョンと errata の問い合わせを含む）、
  `LANDLOCK_RULE_PATH_BENEATH` と `LANDLOCK_RULE_NET_PORT` の `landlock_add_rule`、
  `landlock_restrict_self`（`no_new_privs` か `CAP_SYS_ADMIN` が要ります。どちらもなければ、
  成功したときに `no_new_privs` を付ける `LANDLOCK_RESTRICT_SELF_NO_NEW_PRIVS` を使います）に対応し、
  層は 16 までです。各層は、扱う権利を、ルールが指すファイルやディレクトリの下でだけ
  許します。ルールはデバイスと
  inode で指すので、名前を変えたディレクトリにもついていきます。ファイルを開くと
  `LANDLOCK_ACCESS_FS_READ_FILE`、`WRITE_FILE`、`READ_DIR` を、`execve` とその
  インタープリタでは `EXECUTE` を確かめます。`execve` で確かめるのは、パスがたどり着く
  プログラムです（`/proc/self/exe` のような `/proc` のリンクを通っても同じです）。
  `/proc/<pid>/fd` や `map_files` のリンク、`cwd`・`root`・`exe` のリンクで開くときは、リンクが指す
  ファイルやディレクトリへの権利が要り、リンクへの権利は要りません。
  ルールが効くのは、そのファイル、それを開いたマウントの上でその上にあるディレクトリ、
  そのマウントより上にあるディレクトリです。マウントが今どこにあっても、何が覆っていても
  同じです。`/` でない作業ディレクトリやルートを別のディレクトリが覆っているときは、開くのは覆っている
  ディレクトリなので、確かめるのもそちらです（[制限](limitations.md)）。パイプ、ソケット、memfd、名前空間はどの階層にもないので、
  そのようなリンクでは、ルールがなくても開けます。
  `TIOCGPTPEER` は、マスターを開いた devpts で端末を名前で開くときと同じく確かめ、
  断ったときは記述子も制御端末も残しません。名前を作るときはディレクトリについて
  種類ごとの `MAKE_*` を、消すときは `REMOVE_FILE` か `REMOVE_DIR` を、切り詰めるときは
  `TRUNCATE` を確かめます。`TRUNCATE` は、開いたときの結果を開いたファイルの記述が
  持ち続けます。キャラクタデバイスとブロックデバイスへの `ioctl` には `IOCTL_DEV` が要り、
  これも開いたときの結果を持ち続けます。ただし、どのファイルでも答えるコマンド
  （`FIOCLEX`、`FIONBIO`、`FIGETBSZ` など）は除きます。別のディレクトリへのリンクや
  名前の変更には `REFER` が要り、ファイルの権利が増えてはいけません（`EXDEV`）。
  ファイルの権利を扱わない層は、`REFER` を求めません。名前の変更では、名前そのものの
  確認（`ENOENT`、`EEXIST`）の後、ディレクトリへの許可の確認の前に、これらを確かめます。
  Linux の `security_path_rename` が `vfs_rename` の確認より前にあるのと同じです。
  TCP のソケットの `bind` にはそのポートの `LANDLOCK_ACCESS_NET_BIND_TCP` が、`connect`
  には `CONNECT_TCP` が要ります。その前に、Linux と同じくアドレスを確かめます。
  `AF_UNSPEC` への `connect` は確かめません。UDP のソケットの `bind` には
  `LANDLOCK_ACCESS_NET_BIND_UDP` が、`connect` とアドレスを指定した送信には
  `LANDLOCK_ACCESS_NET_CONNECT_SEND_UDP` が要ります。まだポートのないソケットは、接続や
  送信（アドレスの有無によらず）のときにポートを受け取るので、ポート 0 の `BIND_UDP` も
  要ります。`AF_UNSPEC` のアドレスへのデータグラムは、IPv4 のソケットからは IPv4 の
  アドレスへのものとして扱い、IPv6 のソケットからは断ります（`EACCES`）。ルールセットの
  `quiet_*` のマスクと `LANDLOCK_ADD_RULE_QUIET` のルールは、引数を確かめるだけです。拒否を
  記録しないので、ほかには何も変わりません。`LANDLOCK_PERMISSION_CAPABILITY_USE` を扱う
  ルールセットは、`LANDLOCK_RULE_CAPABILITY` のルールが許すケーパビリティだけを使えるように
  します。ほかのケーパビリティは、自分のユーザー名前空間でも、自分が所有するユーザー名前空間でも、
  持っていないときと同じように使えません。`/proc/<pid>/status` と `capget` には、持っているままに
  見えます。`LANDLOCK_PERMISSION_NAMESPACE_USE` を扱うルールセットは、
  `LANDLOCK_RULE_NAMESPACE` のルールが許す種類の名前空間だけを使えるようにします。ほかの種類は、
  `clone`、`clone3`、`unshare` で作ることも、`setns` で入ることもできません（`EPERM`）。
  `open_tree` の複製と `fsmount` もマウント名前空間を作るので、`CLONE_NEWNS` が要ります。
  `CAP_SYS_ADMIN` も要る種類には、両方の許可が要ります。unix ソケットのファイルを指定した
  接続と送信には、そのファイルについての `LANDLOCK_ACCESS_FS_RESOLVE_UNIX` が要ります
  （`EACCES`）。同じドメインか、その内側のドメインのスレッドが作ったソケットには要りません。ホワイトアウト（`mknod` が
  キャラクタデバイス 0 として作り、`RENAME_WHITEOUT` が残すもの）には `MAKE_REG` が
  要ります。ルールセットのスコープは、ドメインの外のスレッドが作ったものや、そのスレッド
  そのものからスレッドを遠ざけます。`LANDLOCK_SCOPE_SIGNAL` はそのスレッドへのシグナルを、
  `LANDLOCK_SCOPE_ABSTRACT_UNIX_SOCKET` はそのスレッドが作った抽象名前空間の unix
  ソケットへの接続と送信を断ります（`EPERM`）。同じプロセスのスレッドどうしは、いつでも
  シグナルを送れます。`ptrace` と同じく、ドメインの中のスレッドは、外のタスクの
  `/proc/<pid>/environ` などを読めません。`landlock_restrict_self` は記録のフラグと
  `LANDLOCK_RESTRICT_SELF_TSYNC` を受け付け、TSYNC はプロセスのすべてのスレッドに、
  それまでのドメインの代わりに新しいドメインを与えます。記述子が -1 のときは
  `LANDLOCK_RESTRICT_SELF_LOG_SUBDOMAINS_OFF` だけか、それと TSYNC を受け付け、TSYNC は
  ほかのスレッドに呼び出し元のドメインを与えます。-1 にほかのフラグを付けると `EBADF` です。
  スレッド、プロセス、`execve` はドメインを引き継ぎます。`O_PATH`、`stat`、制限の前に
  開いた記述子は確かめません。
- seccomp は、Linux の `kernel/seccomp.c` と同じように、スレッドが使えるシステム
  コールを制限します。strict モード（`SECCOMP_SET_MODE_STRICT`、または
  `PR_SET_SECCOMP` の 1）で許されるのは `read`、`write`、`exit`、`rt_sigreturn`
  だけです。ほかの呼び出しは、`exit_group` も含めて、スレッドを `SIGKILL` で
  終わらせます。`PR_SET_TSC` と同じく、スレッドのタイムスタンプカウンタも止めます。フィルターモード（`SECCOMP_SET_MODE_FILTER`。`no_new_privs` か
  `CAP_SYS_ADMIN` が要ります）は、クラシック BPF のプログラムを足します。
  プログラムは Linux と同じように、まずソケットのクラシックフィルターと同じく
  （`bpf_check_classic`）、次に seccomp が受け付ける命令か（`seccomp_check_filter`）を
  確かめます。命令は 4096 個までで、`struct seccomp_data` からの 32 ビットの読み込みだけを
  使い、`mod` は使えません。ジャンプは前向きでプログラムの中に収まり、スクラッチの語は
  どの道筋でも読む前に書かれ、最後の命令は戻る命令でなければなりません。そうでなければ
  `EINVAL` です。スレッドのフィルターは合わせて 32768 命令まで（それぞれ 4 命令多く
  数えます）で、超えると `ENOMEM` です。呼び出しの前に、すべてのフィルターが、
  呼び出しの番号、`AUDIT_ARCH_X86_64`、`syscall` 命令の次のアドレス、6 つの引数の
  レジスタ全体を見て、いちばん低いアクションが決めます。
  `SECCOMP_RET_KILL_PROCESS` はプロセスを `SIGSYS` で終わらせます。
  `SECCOMP_RET_KILL_THREAD` はスレッドを、最後のスレッドならプロセスを終わらせます
  （X が 0 の割り算は 0 を返すので、このアクションになります）。プロセスを終わらせる
  ときは、`force_sig_seccomp` が強制するのと同じく、`SIGSYS` のアクションを既定にして
  `SA_IMMUTABLE` にします。アクションを共有するプロセス（`CLONE_SIGHAND`）では、その後
  `SIGSYS` への `sigaction` が `EINVAL` になり、そのプロセスが fork したプロセスもそれを
  写し、トレーサーにはその配送での停止が見えず、`execve` で消えます。
  `SECCOMP_RET_TRAP` は `SIGSYS` を強制し、`SYS_SECCOMP`、`si_errno` のデータ、
  呼び出しのアドレス、番号、アーキテクチャを渡し、`rax` には呼び出しの番号を戻します。
  `SECCOMP_RET_ERRNO` はデータ（4095 まで）をエラーとして返します。
  `SECCOMP_RET_TRACE` は、トレーサーが `PTRACE_O_TRACESECCOMP` で求めていれば、データを
  イベントのメッセージにして `PTRACE_EVENT_SECCOMP` でスレッドを止めます。トレーサーは呼び出しを
  変えるか、`orig_rax` を 0 未満にして飛ばせ、呼び出しはもう一度フィルターを通ります。そういう
  トレーサーがなければ `ENOSYS` です。
  `SECCOMP_RET_USER_NOTIF` はフィルターのリスナー（下に書きます）の答えを待ち、
  フィルターにリスナーがなければ `ENOSYS` です。`SECCOMP_RET_LOG` と
  `SECCOMP_RET_ALLOW` は呼び出しをそのまま行います。`SECCOMP_FILTER_FLAG_TSYNC` は新しいフィルターを
  すべてのスレッドに与えます。ただし、strict モードのスレッドや、呼び出し側の
  フィルターの元にならないフィルターを持つスレッドがあれば、そのスレッドの ID を
  返します（`SECCOMP_FILTER_FLAG_TSYNC_ESRCH` があれば `ESRCH`）。
  `SECCOMP_GET_ACTION_AVAIL` と `SECCOMP_GET_NOTIF_SIZES` は Linux と同じに
  答えます。新しいスレッドとプロセスはモードとフィルターを受け継ぎ、`execve` でも
  残ります。`/proc/<pid>/status` の `Seccomp` と `Seccomp_filters` に表れます。
  `SECCOMP_FILTER_FLAG_NEW_LISTENER` は、新しいフィルターのリスナーを close-on-exec
  で返します（`anon_inode:seccomp notify`。スレッドのフィルターにリスナーは 1 つ
  だけで、2 つ目は `EBUSY` です）。フィルターがそこへ送った呼び出しは、
  `SECCOMP_IOCTL_NOTIF_RECV` が受け取り（まだ受け取られていない中でいちばん古い
  もので、乱数から始まる ID、スレッドの ID、`seccomp_data` が渡ります）、
  `SECCOMP_IOCTL_NOTIF_SEND` が値、エラー、または呼び出しをそのまま行わせる
  `SECCOMP_USER_NOTIF_FLAG_CONTINUE` で答えるまで待ちます。その間に
  `SECCOMP_IOCTL_NOTIF_ADDFD` は、リスナー側のファイル（Linux の master と同じく `O_PATH` のものも）を、待っているスレッドの
  空いているいちばん小さいディスクリプターか指定のディスクリプターに入れさせます。
  `SECCOMP_ADDFD_FLAG_SEND` なら、呼び出しはそのディスクリプターを返します。
  `SECCOMP_IOCTL_NOTIF_ID_VALID` と `SECCOMP_IOCTL_NOTIF_SET_FLAGS` は Linux と
  同じに答えます。リスナーは、受け取られるのを待つ呼び出しがあれば読み込み可能、
  受け取られて答えを待つ呼び出しがあれば書き込み可能、フィルターを使うスレッドが
  いなくなればハングアップとして poll に表れます。待っている呼び出しはシグナルで
  `EINTR` として戻ります。`SA_RESTART` のハンドラーか停止の後は、新しい呼び出しと
  してもう一度行われます（Linux master の
  `SECCOMP_FILTER_FLAG_RESTART_BEFORE_RECV` では、まだ受け取られていない呼び出し
  なら、どのハンドラーの後でも行われます）。そのとき、その呼び出しの分の受け取りは、
  Linux と同じく何も見つけません（`ENOENT`）。
  `SECCOMP_FILTER_FLAG_WAIT_KILLABLE_RECV` では、受け取られた呼び出しは、致命的な
  シグナル以外では戻らずに待ち続けます。リスナーを閉じると、待っている呼び出しには
  すべて `ENOSYS` が返り、その後の呼び出しも `ENOSYS` です。
- 起動の前にファイルを置けます。
- 指定したときだけ、ホストのディレクトリをマウントできます（コマンドの `--mount`、
  Rust の `Config::mounts`）。操作はすべてそのディレクトリの中に閉じ込められ、
  `..` やシンボリックリンクで外には出られません。その中でも `getdents64` は `.` と `..` を
  返し、inode は `stat` の値と同じです。残りはホストの一覧と同じ順序で返します。

## 確かめたプログラム {#programs-verified}

- C と Rust の hello world と、命令ごとの小さなテストのプログラム。
- **probe**：スレッドとファイルシステムの機能を 8 項目で確かめる Rust のプログラム
  （tokio のタイマー、UNIX のソケットの組、rayon の並列処理、Mutex と Condvar、
  ファイル操作、ハードリンク、シンボリックリンク、`flock`）。
- **aube**：Rust で書かれた Node.js のパッケージマネージャ（v2.14.0）。`--version`、
  `install`、`install --frozen-lockfile`、`list` の 4 つの操作が、本物の Linux と
  同じ出力と終了コードになります。
- **ripgrep**：Rust で書かれたテキストの検索のツール（16.0.0）。検索を複数のスレッドで
  動かします。正規表現での置き換え、並列の検索、ファイルをメモリへマップした検索、2 つの
  エラーを含む 9 つの検索が、本物の Linux と同じ出力と終了コードになります。
  `--version` は比べていません。`CPUID` が見せる SIMD の機能を表示するためで、
  paludarium はそれをわざと絞っています。
- **coreutils**：uutils の coreutils（0.13.0）。GNU のユーティリティを Rust で書き直した
  もので、1 つのマルチコールのバイナリとしてビルドします。47 のユーティリティの 68 のケースが、
  本物の Linux と同じ出力と終了コードになり、ファイルを変える 15 のケースでは、
  できたファイルも同じになります。テキストを読む・並べる・切り出す・数える、ハッシュと
  エンコード、ファイルの一覧と `stat`、2 つのタイムゾーンでの日時の表示、ファイルの
  コピー・移動・リンク・分割・削除を、ファイルがない、ディレクトリが空でないといった
  エラーも含めて比べます。`id`、`uname`、`pwd`、`env` は比べていません。ホストの
  ユーザー、パス、環境を表示するためです。
- **brush**：bash に合わせて Rust で書かれたシェル（brush-shell-v0.5.0）。24 のスクリプトが、
  本物の Linux と同じ出力と終了コードになります。変数と計算、ループ、関数、`case` と
  グロブ、コマンド置換、パイプライン、サブシェル、配列、`trap`、バックグラウンドのジョブと
  `wait`、`set -e`、`pipefail` を使います。動かすのは brush 自身の組み込みコマンドだけで、
  brush を起動したパスで名乗るメッセージは比べていません。

brush のほかはすべて、Linux・macOS・Windows と、Node.js・Chromium・Firefox・Safari
のすべてで、本物の x86-64 Linux と同じ結果になることを確かめています。brush を比べているのは、
いまは Linux だけです。
