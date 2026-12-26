# events 有限比較ケース

## Catalog

raw Linux ABI guestは0〜108の109件、Rust target guest timer/unixの2件、計111件を固定する。元69件のgreen source aeb7d59c8c611bc3120380ea60707e0369dfa683と品質証拠は歴史として保持する。追加67〜81はET未読追加writeとpwait一時mask境界のnative先行観測待ちであり、製品修正前にfixture-only CIで期待を取得する。保存期待fixtureは作らない。

| ID | ケース | 比較 |
| --- | --- | --- |
| 0 | event_initial | raw4個の64bit観測値 |
| 1 | event_add | raw4個の64bit観測値 |
| 2 | event_semaphore | raw4個の64bit観測値 |
| 3 | event_empty | raw4個の64bit観測値 |
| 4 | event_zero_write | raw4個の64bit観測値 |
| 5 | event_max_write | raw4個の64bit観測値 |
| 6 | event_overflow | raw4個の64bit観測値 |
| 7 | event_short_read | raw4個の64bit観測値 |
| 8 | event_short_write | raw4個の64bit観測値 |
| 9 | event_fault_read | raw4個の64bit観測値 |
| 10 | event_fault_write | raw4個の64bit観測値 |
| 11 | event_invalid_flags | raw4個の64bit観測値 |
| 12 | event_dup_lifetime | raw4個の64bit観測値 |
| 13 | event_shared_flags | raw4個の64bit観測値 |
| 14 | event_cloexec | raw4個の64bit観測値 |
| 15 | event_poll | raw4個の64bit観測値 |
| 16 | epoll_invalid_flags | raw4個の64bit観測値 |
| 17 | epoll_legacy_size | raw4個の64bit観測値 |
| 18 | epoll_data | raw4個の64bit観測値 |
| 19 | epoll_lt | raw4個の64bit観測値 |
| 20 | epoll_et | raw4個の64bit観測値 |
| 21 | epoll_oneshot | raw4個の64bit観測値 |
| 22 | epoll_duplicate_add | raw4個の64bit観測値 |
| 23 | epoll_missing_mod | raw4個の64bit観測値 |
| 24 | epoll_missing_del | raw4個の64bit観測値 |
| 25 | epoll_del_null | raw4個の64bit観測値 |
| 26 | epoll_self | raw4個の64bit観測値 |
| 27 | epoll_bad_fd | raw4個の64bit観測値 |
| 28 | epoll_maxevents | raw4個の64bit観測値 |
| 29 | epoll_not_epoll | raw4個の64bit観測値 |
| 30 | epoll_fault_out | raw4個の64bit観測値 |
| 31 | epoll_dup_close | raw4個の64bit観測値 |
| 32 | epoll_duplicate_ofd | raw4個の64bit観測値 |
| 33 | epoll_fd_reuse | raw4個の64bit観測値 |
| 34 | epoll_fairness | raw4個の64bit観測値 |
| 35 | epoll_timeout | raw4個の64bit観測値 |
| 36 | socket_transfer | raw4個の64bit観測値 |
| 37 | socket_bidirectional | raw4個の64bit観測値 |
| 38 | socket_empty | raw4個の64bit観測値 |
| 39 | socket_partial | raw4個の64bit観測値 |
| 40 | socket_eof | raw4個の64bit観測値 |
| 41 | socket_epipe | raw4個の64bit観測値 |
| 42 | socket_shutdown | raw4個の64bit観測値 |
| 43 | socket_flags | raw4個の64bit観測値 |
| 44 | socket_send_recv | raw4個の64bit観測値 |
| 45 | socket_hangup | raw4個の64bit観測値 |
| 46 | socket_et | raw4個の64bit観測値 |
| 47 | socket_bad_pointer | raw4個の64bit観測値 |
| 48 | epoll_signal | raw4個の64bit観測値 |
| 49 | epoll_masked_signal | raw4個の64bit観測値 |
| 50 | epoll_ignored_signal | raw4個の64bit観測値 |
| 51 | epoll_pwait | raw4個の64bit観測値 |
| 52 | network_inet | 承認済みnetwork policy例外 |
| 53 | network_inet6 | 承認済みnetwork policy例外 |
| 54 | socketpair_wrong_domain | 承認済みnetwork policy例外 |
| 55 | socketpair_bad_output | raw4個の64bit観測値 |
| 56 | socketpair_bad_flags | raw4個の64bit観測値 |
| 57 | epoll_invalid_op | raw4個の64bit観測値 |
| 58 | epoll_mod_ready | raw4個の64bit観測値 |
| 59 | event_blocking_signal | raw4個の64bit観測値 |
| 60 | group_kill | SIGKILL exit mapping |
| 61 | timer_metadata_before_epoll | raw4個の64bit観測値 |
| 62 | epoll_nested | raw4個の64bit観測値 |
| 63 | socket_nosignal | raw4個の64bit観測値 |
| 64 | socket_backpressure_readiness | fill末尾errno、初回OUT、飽和時OUT消失、peer全drain後OUT再通知 |
| 65 | socket_short_write_saturation | fill末尾errno、途中short write有無、queued正値、有限fill内飽和 |
| 66 | socket_blocking_write_peer_drains | fill末尾errno、blocking32KiB完了、child peer read進捗、writer NONBLOCK解除 |
| 67 | event_et_unread_write | 最初/未読追加write後の通知、counter合計 |
| 68 | event_et_drain_rewrite | 最初/追加write通知、drain後空、rewrite通知 |
| 69 | event_et_oneshot_unread | 初回通知、disabled時追加write、MOD rearm通知、再disabled |
| 70 | socket_et_unread_write | socketpair結果、最初/未読追加write通知、read3bytes |
| 71 | socket_et_drain_rewrite | 最初/追加write通知、drain後空、rewrite通知 |
| 72 | socket_et_oneshot_unread | 初回通知、disabled時追加write、MOD rearm通知、再disabled |
| 73 | pwait_temporary_unblock_handler | 元SIGALRM blocked→一時unblock、errno、handler回数、return後元mask |
| 74 | pwait_normal_signal | 元unblockedの通常signal、errno、handler回数、return後mask |
| 75 | pwait_masked_signal | 元/一時maskともblocked、有限timeout、handlerなし、元mask |
| 76 | pwait_ignored_signal | 元blocked→一時unblock+SIG_IGN、有限timeout、元mask |
| 77 | pwait_ready_restores_mask | ready即時return、handlerなし、元blocked mask復帰 |
| 78 | pwait_invalid_restores_mask | invalid maxeventsのerrno、handlerなし、元blocked mask復帰 |
| 79 | event_et_output_read | まだwritableなsemaphore read後OUT再通知、反復通知なし |
| 80 | socket_et_output_partial_drain | OUT初回、write後、partial-read、write全量drain後 |
| 81 | socket_et_output_write_boundaries | 複数write後、第一write全量read、第二write部分/全量readのOUT |
| 82 | stdout_epipe_blocked | 読み手のいないstdoutへのwrite/writev（EPIPE）、SIGPIPEをblockしてpending、空write。観測値はstderrへ |
| 83 | stdout_sigpipe | 読み手のいないstdoutへのwriteでSIGPIPEにより終了 |
| 84 | pipe_epipe_after_part_blocked | 128KiBのpipe writeの途中（64KiB充填後）に唯一の読み手の子が終了。書いた64KiBを返しSIGPIPEはblockしてそのwrite直後にpending、次のwriteはEPIPE |
| 85 | pipe_sigpipe_after_part | 84と同じwriteの途中で読み手が終了し、次のwriteを待たずSIGPIPEにより終了 |
| 86 | pipe_nosignal_after_part | 84と同じ128KiBをpwritev2のRWF_NOSIGNALで書く。64KiBを返し、次の1バイトはEPIPE、どちらもSIGPIPEを出さない（両方の後にpendingなし） |
| 87 | sendfile_pipe_takes_what_fits | 60KiB（15ページ）入ったblocking pipeへmemfdから8KiBをsendfile。入る1ページ4096を返し、それ以上を待たない（splice_file_to_pipe）。待てばalarmで終了 |
| 88 | pipe_restart_sigpipe_after_part | SIGPIPEをSA_RESTARTのhandlerで捕える。64KiBで読み手が去る128KiBのwriteは64KiBを返し（再開しない）、handlerは1回。次の1バイトはEPIPEで2回目 |
| 89 | pipe_restart_alarm_after_part | 64KiB後に待つ128KiBのwriteを100msのSIGALRM（SA_RESTART）が中断。64KiBを返し再開しない。読み手は300ms後に全部読む |
| 90 | pipe_restart_alarm_nothing_written | 満杯のpipeへの4KiBのwriteを同じSIGALRMが何も書く前に中断。SA_RESTARTで再開し、読み手が読んだ後に4096を返す |
| 91 | epoll_et_unix_listener | AF_UNIX listenerのET待ち。最初の接続、accept後の接続、もう1つの接続でそれぞれ1回通知し、acceptだけでは通知しない |
| 92 | epoll_room_without_a_read | 満杯のpipeをF_SETPIPE_SZで、満杯のAF_UNIX streamをSO_SNDBUFで広げる。どちらも前は通知なし、後はEPOLLOUT |
| 93 | epoll_order_eventfd | eventfd二つのET待ちが返す順。通知後に読んで空にしたもの、起きた後にMODしたもの、同じく読んで空にして書き直した後にMODしたもの、出力待ちで書いてから読んだもの |
| 94 | epoll_order_unix_peer | 出力だけを待つAF_UNIX socketを、相手のshutdownとcloseが準備リストに入れる順。streamとseqpacket |
| 95 | epoll_order_ends_and_errors | 同じく、pipeの読み手のclose、書き手のclose、受け付け前の接続を持つlistenerのclose、datagram socketのエラー |
| 96 | epoll_order_tty_signalfd | 同じく、疑似端末のslaveの最後のclose、ICANONの変更、シグナル、signalfdのmaskの変更 |
| 97 | epoll_order_own_and_tcp_shutdown | 同じく、自分のshutdown（AF_UNIX、TCP）、TCPの相手のshutdownとclose |
| 98 | epoll_order_half_close_then_read | 相手がshutdownした後に送ったものを読む。EPOLLRDHUPを待つ場合と待たない場合、streamとseqpacket |
| 99 | epoll_order_datagram_shutdown_and_broken_pipe | UDPとAF_UNIX datagramを出力だけのETで足した直後のイベントの数と自分のshutdown、読み手のないpipeの書き手のpollとepollのPOLLERR |
| 100 | epoll_inet_errors_and_read_shutdown | UDPの送信時刻の記録と閉じたポートへの送信のエラーがET待ちに並ぶ位置、読み切ったTCPとUDPのSHUT_RDのイベント。97、99、100はエミュレータに127.0.0.1を許す |
| 101 | epoll_table_of_wake_ups | ファイルの種類（eventfd、pipeの両端、AF_UNIXのstream、seqpacket、datagram、timerfd）×待つイベント7通り×LT、ET、ONESHOT×maxevents 1と4×起き方5通り。各wait 2バイトでイベント数、順、内容（イベントごとに1ビット）。パイプとソケットのEPOLLRDNORMとEPOLLWRNORMは除く（limitations.md） |
| 102 | epoll_table_of_wake_ups_outside | 同じ表をUDP、TCP、疑似端末のslaveとパケットモードのmasterで。ソケットのEPOLLRDNORMとEPOLLWRNORMは除く（limitations.md） |
| 103 | epoll_wakes_whatever_it_waits_for | 未接続のUDP、listener、AF_UNIXの相手と自分のshutdown、termiosの変更、パケットモードの制御（EPOLLPRI待ちを含む）、TCXONCの停止、待つ前に二度満了したtimerfdで、入力待ちと出力待ちのETに出るイベント。102と103もエミュレータに127.0.0.1を許す |
| 104 | epoll_wakes_of_terminal_calls | 疑似端末のどちらかの側で呼ぶTCFLSH、TIOCPKT、TIOCSWINSZ、TCSETSW、TCSETSF、TCXONC、write、readが、masterとslaveの入力待ち、出力待ち、EPOLLWRNORM待ちのETのどれを起こすか。パケットモードの有無×残りのバイトの有無。TIOCSTIはrootでだけ動くため除く |
| 105 | epoll_ends_of_pipes_and_connections | 最後の読み手が閉じたpipeの書き手（空、一部、満杯）と、終わったTCP接続（接続の拒否、相手のclose、リセット）のイベント。待つイベントごとに、LTとETで。続けて、足す前に満了したtimerfdが並ぶ位置 |
| 106 | epoll_wakes_of_a_sent_datagram | UDPで送る方法と送れない場合ごとに、出力をETで待つ送り手に出るイベントと送れたバイト数。送り手の出力と受け手の入力を待つ二つ目のepollで、その順 |
| 107 | tcp_shutdown_with_no_connection | 接続のないTCP socketのshutdown（未接続、接続の拒否、両端を閉じた後、listener、拒否の後の切断）で見えるイベント、readとwriteの結果、その後の接続。105〜107もエミュレータに127.0.0.1を許す |
| 108 | epoll_signal_files_and_their_masks | signalfd二つを一つのepollに入れてシグナルを送り、片方のmaskを変えた後の2回のwait。LTとET、変える前のwaitの有無 |
| timer | tokio1.54.1 multi-thread runtimeの2timer完了 | stdout/stderr/exit/timeout |
| unix | std UnixStream::pair双方向write/read | stdout/stderr/exit/timeout |

## Rules

通常rawケースはlittle-endian64bit×4のstdoutをそのまま比較する。戻り値、counter、関係bool、固定data tokenと必要なreadiness bitsだけを出力し、生fd/TID/時刻/アドレスを出力しない。case32の複数ready dataは和、case34は2回の選択が異なるboolを使い順不同event順序を要求しない。case35だけ20ms期限を15ms以上1秒未満の区間boolで記録する。signal/timerはkernel setitimerとmask/ignoreの実測、handler回数を記録する。case60はnative signal exit -9を製品CLI128+9へ、case83と85は-13を128+13へ正規化するがraw exitは保持する。82と83はstdoutを読み手を閉じたパイプにして（nativeもemulatorも）走らせ、82は観測値をstderrに書く。

52/53/54はAF_INET/AF_INET6socket/socketpair禁止方針の専用ケース。native成功/errnoを原本へ保存し、emulatorは承認済みEAFNOSUPPORT(-97)とzero remainderをassertする。nativeとの一致ケースと分けpolicy_exceptionをmanifestへ記録する。未知flags/対応外型も観測前のerrno推定で固定しない。

全process30秒watchdog/kill/reap、raw stdout/stderr/exit/timeoutとbinaryshaを保存。通常native exit0/stderr空、case60native-9/stderr空を検査する。Rustguestのassert失敗はguest成功と扱わない。CI straceはRust targetの実使用syscallを別原本として保存する。timerfdはKernelに実装済みで、processesの差分テスト（timerfd）で比べる。

## Boundaries

初回64 Cケース成功後のRust adapter、getrandomとmusl clone flagの接続を経て、Tokio timer/UnixStreamと追加backpressure3件を含むLinux69件が成功した。backpressure製品動作は追加64〜66のnative先行取得と親goの後に実装した。fillは64KiB単位1024回、drainは2048回で有限。OSのsend-buffer設定に依存するqueue容量やshort writeの具体バイト数は比較せず、飽和errno、部分成功、OUTの遷移、drainによる進捗という関係を比較する。これはゲストへの資源上限追加ではなくfixture自身の有限境界である。

case66はclone共有Threadがrelease atomicを受けてpeerをdrainし、親のblocking writeを進め、clear-child-TID futexで終了を回収する。releaseはsyscall開始前なので実Host waitへの到達をこのguestだけで保証しない。実待機開始後の解除は内部Host同期テストで別に確かめた。登録/通知競合とtimer metadataの内部同期テストは製品実装後の単体テストで検証した。

新しいobservable syscall動作が必要になれば追加guestをnative先行で取得し、この固定111ケースを削らず追加する。これらのケースはx86-64 Linuxでだけ動く。Wasmの検査（`scripts/wasm-native-guests.py`と`packages/paludarium-wasm/tests/checks.mjs`）はencodingsと基本のguestだけを動かし、このカタログのケースは一つも動かさない。DGRAM/SEQPACKETとネットワーク通信は承認済み対応範囲と区別する。固定ゲストプログラムのprobe全量、wasm guest Worker達成を有限結果から推測しない。
