//! TCP sockets against native Linux. The test serves the guest on
//! 127.0.0.1 itself (see `tests/guests/network/network.c`), and the
//! emulator connects through the native host's network, allowed only to
//! that port. The `listen` modes serve on the guest's own loopback, which
//! the emulator keeps in the kernel.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
mod linux {
    use paludarium::{Config, NetworkPolicy, Session, testing::RecordingHost};
    use paludarium_harness::{Outcome, TIMEOUT, compare, run_native_within, workspace_root};
    use std::io::{Read, Write};
    use std::net::{TcpListener, TcpStream};
    use std::path::PathBuf;
    use std::sync::{Arc, Mutex, OnceLock};
    use std::time::{Duration, Instant};

    /// Serves one connection as its first byte says.
    fn serve(mut peer: TcpStream) {
        let mut command = [0];
        if peer.read(&mut command).unwrap_or(0) == 0 {
            return;
        }
        match command[0] {
            b'e' => {
                let mut buf = [0; 65536];
                while let Ok(n) = peer.read(&mut buf) {
                    if n == 0 || peer.write_all(&buf[..n]).is_err() {
                        break;
                    }
                }
            }
            b'b' => {
                let data: Vec<u8> = (0..1 << 20).map(|i: u32| (i * 7 + 3) as u8).collect();
                let _ = peer.write_all(&data);
            }
            b'w' => {
                let mut rest = Vec::new();
                let _ = peer.read_to_end(&mut rest);
                let _ = peer.write_all(b"bye");
            }
            _ => {}
        }
    }

    /// The server's port, and a port nothing listens on.
    fn ports() -> (u16, u16) {
        static PORTS: OnceLock<(u16, u16)> = OnceLock::new();
        *PORTS.get_or_init(|| {
            let listener = TcpListener::bind("127.0.0.1:0").unwrap();
            let open = listener.local_addr().unwrap().port();
            std::thread::spawn(move || {
                for peer in listener.incoming().flatten() {
                    std::thread::spawn(move || serve(peer));
                }
            });
            let closed = TcpListener::bind("127.0.0.1:0")
                .unwrap()
                .local_addr()
                .unwrap()
                .port();
            (open, closed)
        })
    }

    fn guest() -> PathBuf {
        let dir = workspace_root().join("target/guests/network");
        static BUILT: OnceLock<()> = OnceLock::new();
        BUILT.get_or_init(|| {
            assert!(
                std::process::Command::new("bash")
                    .arg(workspace_root().join("tests/guests/network/build.sh"))
                    .arg(&dir)
                    .status()
                    .unwrap()
                    .success()
            );
        });
        dir.join("network")
    }

    fn emulated(mode: &str, policy: NetworkPolicy) -> Outcome {
        let (open, closed) = ports();
        let bytes = std::fs::read(guest()).unwrap();
        let args = [
            "network",
            mode,
            &open.to_string(),
            &closed.to_string(),
            "/network",
        ];
        let config = Config::new(
            "/network",
            args.iter().map(|a| a.as_bytes().to_vec()).collect(),
        )
        .with_file("/network", bytes)
        .with_network(policy);
        let host = Arc::new(RecordingHost::new());
        host.enable_network();
        let session =
            paludarium_harness::with_test_jit(Session::new(config, host.clone()).unwrap(), &host)
                .unwrap();
        let start = Instant::now();
        let status = session.run().unwrap();
        Outcome {
            stdout: host.stdout(),
            stderr: host.stderr(),
            status,
            elapsed: start.elapsed(),
        }
    }

    fn case(mode: &str) {
        case_within(mode, TIMEOUT);
    }
    /// [`case`] with a native time limit of `limit`.
    fn case_within(mode: &str, limit: Duration) {
        // One case at a time: each uses the same server.
        static ONE: Mutex<()> = Mutex::new(());
        let _one = ONE
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let (open, closed) = ports();
        let args = [
            mode.to_owned(),
            open.to_string(),
            closed.to_string(),
            guest().display().to_string(),
        ];
        let native = run_native_within(&guest(), "network", &args, limit).unwrap();
        // The server's port, and the one nothing listens on, which the
        // refused cases need to try.
        let policy = NetworkPolicy::new()
            .allow(&format!("127.0.0.1:{open}"))
            .and_then(|policy| policy.allow(&format!("127.0.0.1:{closed}")))
            // The peer off the loopback a connected UDP socket takes its
            // route's source address for (udp-elsewhere).
            .and_then(|policy| policy.allow("192.0.2.1:9"))
            .unwrap();
        let emulated = emulated(mode, policy);
        println!(
            "{mode}: native {:?}\n{}\nemulated {:?}\n{}",
            native.status,
            String::from_utf8_lossy(&native.stdout),
            emulated.status,
            String::from_utf8_lossy(&emulated.stdout)
        );
        compare(&native, &emulated).unwrap();
    }

    #[test]
    fn network_unconnected() {
        case("unconnected");
    }
    #[test]
    fn network_stream() {
        case("stream");
    }
    #[test]
    fn network_nonblocking() {
        case("nonblocking");
    }
    #[test]
    fn network_landlock() {
        case("landlock");
    }
    #[test]
    fn network_refused() {
        case("refused");
    }
    #[test]
    fn network_bulk() {
        case("bulk");
    }
    #[test]
    fn network_half() {
        case("half");
    }
    #[test]
    fn network_mapped() {
        case("mapped");
    }
    #[test]
    fn network_async() {
        case("async");
    }
    #[test]
    fn network_listen() {
        case("listen");
    }
    #[test]
    fn network_tcp_info() {
        case("tcp-info");
    }
    #[test]
    fn network_tcp_segments() {
        case("tcp-segments");
    }
    #[test]
    fn network_tcp_held() {
        case("tcp-held");
    }
    #[test]
    fn network_listen_io_uring() {
        case("listen-io-uring");
    }
    #[test]
    fn network_tcp_cork() {
        case("tcp-cork");
    }
    #[test]
    fn network_tcp_loss() {
        case("tcp-loss");
    }
    #[test]
    fn network_tcp_handshake() {
        case("tcp-handshake");
    }
    #[test]
    fn network_tcp_metrics() {
        case("tcp-metrics");
    }
    #[test]
    fn network_listen_errors() {
        case("listen-errors");
    }
    #[test]
    fn network_listen_reset() {
        case("listen-reset");
    }
    #[test]
    fn network_listen_buffers() {
        case("listen-buffers");
    }
    #[test]
    fn network_listen_linger() {
        case("listen-linger");
    }
    #[test]
    fn network_listen_full() {
        case("listen-full");
    }
    #[test]
    fn network_listen_time_wait() {
        case("listen-time-wait");
    }
    #[test]
    fn network_listen_reuseport() {
        case("listen-reuseport");
    }
    #[test]
    fn network_listen_fin_wait() {
        // Linux's FIN_WAIT2 and TIME_WAIT run 60 seconds each.
        case_within("listen-fin-wait", Duration::from_secs(150));
    }
    #[test]
    fn network_listen_urgent() {
        case("listen-urgent");
    }
    #[test]
    fn network_udp_rcvbuf() {
        case("udp-rcvbuf");
    }
    #[test]
    fn network_udp_rmem_hold() {
        case("udp-rmem-hold");
    }
    #[test]
    fn network_listen_fork() {
        case("listen-fork");
    }
    #[test]
    fn network_listen_v6() {
        case("listen-v6");
    }
    #[test]
    fn network_udp() {
        case("udp");
    }
    #[test]
    fn network_tcp_timestamp() {
        case("tcp-timestamp");
    }
    #[test]
    fn network_udp_timestamp() {
        case("udp-timestamp");
    }
    #[test]
    fn network_scm_options() {
        case("scm-options");
    }
    #[test]
    fn network_udp_shutdown() {
        case("udp-shutdown");
    }
    #[test]
    fn network_udp_elsewhere() {
        case("udp-elsewhere");
    }

    /// Name resolution has no native counterpart here: the guest's resolver
    /// would read the runner's own files and servers. Under the emulator,
    /// with only `localhost` on the server's port allowed, the stub answers
    /// it from the host and refuses another name, and another loopback port,
    /// where no guest socket listens, is refused.
    #[test]
    fn network_resolve_under_the_emulator() {
        let (open, _) = ports();
        let policy = NetworkPolicy::new()
            .allow(&format!("localhost:{open}"))
            .unwrap();
        let outcome = emulated("resolve", policy);
        let stdout = String::from_utf8_lossy(&outcome.stdout);
        assert_eq!(
            stdout,
            "  localhost=0\n  addr=0x7f000001 port-ok=1\n  connect=0 errno=0\n  echo=2 \"ok\"\n  blocked=1\n  connect-other-port=-1 errno=111\n",
            "{outcome:?}"
        );
    }

    /// DNS over TCP to port 53 reaches the stub too, under the emulator
    /// only (natively it would reach the runner's own resolver, if any).
    #[test]
    fn network_dns_over_tcp_under_the_emulator() {
        let (open, _) = ports();
        let policy = NetworkPolicy::new()
            .allow(&format!("localhost:{open}"))
            .unwrap();
        let outcome = emulated("dns-tcp", policy);
        assert_eq!(
            String::from_utf8_lossy(&outcome.stdout),
            "  connect=0 errno=0\n  send=29 errno=0\n  answer=1 whole=1 id=1 rcode=0 answers=1 last=127.0.0.1\n  shutdown=0 errno=0\n  end=0 errno=0\n",
            "{outcome:?}"
        );
    }

    /// Without a policy the guest has no network, as before.
    #[test]
    fn network_off_without_a_policy() {
        let (open, closed) = ports();
        let bytes = std::fs::read(guest()).unwrap();
        let args = ["network", "stream", &open.to_string(), &closed.to_string()];
        let config = Config::new(
            "/network",
            args.iter().map(|a| a.as_bytes().to_vec()).collect(),
        )
        .with_file("/network", bytes);
        let host = Arc::new(RecordingHost::new());
        host.enable_network();
        let session =
            paludarium_harness::with_test_jit(Session::new(config, host.clone()).unwrap(), &host)
                .unwrap();
        session.run().unwrap();
        assert_eq!(host.stdout(), b"socket failed errno=97\n");
    }
}
