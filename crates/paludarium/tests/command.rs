//! End-to-end tests of the `paludarium` binary with a guest built in
//! code. They run on Linux, macOS and Windows: the guest is emulated.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::path::PathBuf;
use std::process::Command;

use paludarium::testing::tiny_exec;

fn binary() -> Command {
    Command::new(env!("CARGO_BIN_EXE_paludarium"))
}

fn write_guest(name: &str, code: &[u8], data: &[u8]) -> PathBuf {
    let dir = std::env::temp_dir().join(format!("paludarium-command-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let path = dir.join(name);
    std::fs::write(&path, tiny_exec(code, data)).unwrap();
    path
}

/// write(1, DATA, 3); write(2, DATA+3, 2); exit_group(5)
const GUEST: [u8; 56] = [
    0xb8, 1, 0, 0, 0, 0xbf, 1, 0, 0, 0, 0xbe, 0x00, 0x20, 0x40, 0x00, 0xba, 3, 0, 0, 0, 0x0f, 0x05,
    0xb8, 1, 0, 0, 0, 0xbf, 2, 0, 0, 0, 0xbe, 0x03, 0x20, 0x40, 0x00, 0xba, 2, 0, 0, 0, 0x0f, 0x05,
    0xb8, 231, 0, 0, 0, 0xbf, 5, 0, 0, 0, 0x0f, 0x05,
];

#[test]
fn runs_guest_and_forwards_streams_and_exit_code() {
    let path = write_guest("streams", &GUEST, b"out\nE!");
    let out = binary()
        .arg("--no-jit")
        .arg(&path)
        .arg("extra")
        .output()
        .unwrap();
    assert_eq!(out.stdout, b"out");
    assert_eq!(out.stderr, b"\nE");
    assert_eq!(out.status.code(), Some(5));
}

#[test]
fn guest_signal_becomes_128_plus_signal() {
    let path = write_guest("ud2", &[0x0f, 0x0b], b"");
    let out = binary().arg(&path).output().unwrap();
    assert_eq!(out.status.code(), Some(128 + 4));
    let path = write_guest("segv", &[0x48, 0x8b, 0x04, 0x25, 0, 0, 0, 0], b"");
    assert_eq!(
        binary().arg(&path).output().unwrap().status.code(),
        Some(128 + 11)
    );
}

/// The native JIT is on by default where the host has it: a loop run often
/// enough gets compiled, which `PALUDARIUM_JIT_STATS` reports. `--jit` is
/// still accepted, and `--no-jit` turns the JIT off. Elsewhere the
/// interpreter runs the guest, and only an explicit `--jit` is an error.
#[test]
fn the_native_jit_is_on_unless_no_jit_turns_it_off() {
    // mov ecx, 10000000; dec ecx; jnz -4; mov eax, 231; xor edi, edi; syscall
    let path = write_guest(
        "loop",
        &[
            0xb9, 0x80, 0x96, 0x98, 0x00, 0xff, 0xc9, 0x75, 0xfc, 0xb8, 231, 0, 0, 0, 0x31, 0xff,
            0x0f, 0x05,
        ],
        b"",
    );
    let jit = cfg!(all(target_arch = "x86_64", target_os = "linux"));
    for (flags, compiled, code) in [
        (&[][..], jit, 0),
        (&["--jit"][..], jit, if jit { 0 } else { 70 }),
        (&["--no-jit"][..], false, 0),
        (&["--jit", "--no-jit"][..], false, 0),
    ] {
        let out = binary()
            .env("PALUDARIUM_JIT_STATS", "1")
            .args(flags)
            .arg(&path)
            .output()
            .unwrap();
        let stderr = String::from_utf8_lossy(&out.stderr);
        assert_eq!(out.status.code(), Some(code), "{flags:?}: {stderr}");
        assert_eq!(
            stderr.contains("paludarium: jit: "),
            compiled,
            "{flags:?}: {stderr}"
        );
    }
}

#[test]
fn usage_errors_exit_with_two() {
    assert_eq!(binary().output().unwrap().status.code(), Some(2));
    let out = binary()
        .args(["--mount", "a:relative", "prog"])
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(2));
    assert!(String::from_utf8_lossy(&out.stderr).contains("--mount"));
    assert_eq!(
        binary()
            .args(["--what", "prog"])
            .output()
            .unwrap()
            .status
            .code(),
        Some(2)
    );
}

#[test]
fn emulator_errors_exit_with_seventy() {
    let dir = std::env::temp_dir().join(format!("paludarium-command-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let path = dir.join("script");
    std::fs::write(&path, b"echo hi\n").unwrap();
    let out = binary().arg(&path).output().unwrap();
    assert_eq!(out.status.code(), Some(70));
    assert_eq!(
        out.stderr,
        b"paludarium: invalid-program: not an ELF file\n"
    );
    // A script outside every mount runs its interpreter, which the guest
    // does not have without one.
    std::fs::write(&path, b"#!/bin/sh\necho hi\n").unwrap();
    let out = binary().arg(&path).output().unwrap();
    assert_eq!(out.status.code(), Some(70));
    assert_eq!(
        out.stderr,
        b"paludarium: invalid-program: the script's interpreter was not found\n"
    );
}

#[test]
fn cli_root_mount_keeps_private_program() {
    let path = write_guest("files-root", &GUEST, b"out\nE!");
    let root =
        std::env::temp_dir().join(format!("paludarium-files-cli-root-{}", std::process::id()));
    std::fs::create_dir(&root).unwrap();
    std::fs::write(root.join("sentinel"), b"unchanged").unwrap();
    let option = format!("{}:/", root.display());
    let out = binary()
        .args(["--mount", &option])
        .arg(&path)
        .output()
        .unwrap();
    assert_eq!(out.stdout, b"out");
    assert_eq!(out.stderr, b"\nE");
    assert_eq!(out.status.code(), Some(5));
    assert_eq!(std::fs::read(root.join("sentinel")).unwrap(), b"unchanged");
    assert!(!root.join("files-root").exists());
    std::fs::remove_dir_all(root).unwrap();
}

#[test]
fn cli_mount_missing_root_is_emulator_error() {
    let path = write_guest("files-missing-root", &GUEST, b"out\nE!");
    let root = std::env::temp_dir().join(format!(
        "paludarium-files-cli-missing-{}",
        std::process::id()
    ));
    assert!(!root.exists());
    let out = binary()
        .args(["--mount", &format!("{}:/data", root.display())])
        .arg(&path)
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(70));
    assert!(out.stdout.is_empty());
    assert!(!out.stderr.is_empty());
}

#[test]
fn cli_forward_stdout_stderr() {
    let path = write_guest("terminal-streams", &GUEST, b"outERR");
    let out = binary().arg(&path).output().unwrap();
    assert_eq!(out.stdout, b"out");
    assert_eq!(out.stderr, b"ER");
    assert_eq!(out.status.code(), Some(5));
    std::fs::remove_file(path).unwrap();
}
#[test]
fn cli_empty_argument_is_preserved() {
    let code = vec![
        0x48, 0x8b, 0x74, 0x24, 0x10, 0xb8, 1, 0, 0, 0, 0xbf, 1, 0, 0, 0, 0xba, 1, 0, 0, 0, 0x0f,
        0x05, 0xb8, 60, 0, 0, 0, 0xbf, 0, 0, 0, 0, 0x0f, 0x05,
    ];
    let path = write_guest("terminal-empty", &code, b"");
    let out = binary()
        .arg(&path)
        .arg("")
        .arg("two words")
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(0));
    assert_eq!(out.stdout, [0]);
    assert!(out.stderr.is_empty());
    std::fs::remove_file(path).unwrap();
}

/// Writes `length` bytes from `argv[1]` on, then where `/proc/self/exe` leads.
fn interpreter(length: u8) -> Vec<u8> {
    #[rustfmt::skip]
    let code = [
        0x48, 0x8b, 0x74, 0x24, 0x10, // mov rsi, [rsp + 16]
        0xb8, 1, 0, 0, 0, 0xbf, 1, 0, 0, 0, 0xba, length, 0, 0, 0, 0x0f, 0x05, // write
        0xb8, 89, 0, 0, 0, 0xbf, 0x00, 0x20, 0x40, 0x00, // readlink(data,
        0xbe, 0x20, 0x20, 0x40, 0x00, 0xba, 64, 0, 0, 0, 0x0f, 0x05, // data + 32, 64)
        0x89, 0xc2, 0xb8, 1, 0, 0, 0, 0xbf, 1, 0, 0, 0, 0x0f, 0x05, // write
        0xb8, 231, 0, 0, 0, 0x31, 0xff, 0x0f, 0x05, // exit_group(0)
    ];
    let mut data = b"/proc/self/exe".to_vec();
    data.resize(32 + 64, 0);
    tiny_exec(&code, &data)
}

fn executable(path: &std::path::Path, content: &[u8]) {
    std::fs::write(path, content).unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o755)).unwrap();
    }
}

#[test]
fn cli_program_in_a_mount_runs_at_its_guest_path() {
    let root = std::env::temp_dir().join(format!("paludarium-cli-mounted-{}", std::process::id()));
    std::fs::create_dir_all(root.join("bin")).unwrap();
    executable(&root.join("bin/interp"), &interpreter(0));
    executable(&root.join("run.sh"), b"#!/bin/interp -x\n");
    let option = format!("{}:/", root.display());
    let run = |program: &str, args: &[&str]| {
        let out = binary()
            .args(["--mount", &option])
            .arg(root.join(program))
            .args(args)
            .output()
            .unwrap();
        assert_eq!(out.status.code(), Some(0), "{out:?}");
        out.stdout
    };
    // /proc/self/exe names the program where the guest finds it.
    assert_eq!(run("bin/interp", &[]), b"/bin/interp");
    assert_eq!(run("bin/./interp", &[]), b"/bin/interp");
    // A script runs its interpreter with its guest path, as exec does.
    executable(&root.join("bin/interp"), &interpreter(16));
    #[cfg(unix)]
    assert_eq!(run("run.sh", &["extra"]), b"-x\0/run.sh\0extra/bin/interp");
    // A Windows host's files have no execute bits (0644), so an interpreter
    // in a mount there may not be run.
    #[cfg(windows)]
    {
        let out = binary()
            .args(["--mount", &option])
            .arg(root.join("run.sh"))
            .output()
            .unwrap();
        assert_eq!(out.status.code(), Some(70));
        assert_eq!(
            out.stderr,
            b"paludarium: invalid-program: the script's interpreter may not be run\n"
        );
    }
    #[cfg(unix)]
    {
        // /proc/self/exe resolves the links on the way, as on Linux.
        std::os::unix::fs::symlink("interp", root.join("bin/link")).unwrap();
        executable(&root.join("bin/interp"), &interpreter(0));
        assert_eq!(run("bin/link", &[]), b"/bin/interp");
        // An absolute link names a guest path, which the host need not have.
        std::os::unix::fs::symlink("/bin/interp", root.join("bin/absolute")).unwrap();
        assert_eq!(run("bin/absolute", &[]), b"/bin/interp");
    }
    // Under a deeper mount the program has that mount's path.
    std::fs::create_dir_all(root.join("opt/tools")).unwrap();
    let deeper = format!("{}:/opt/tools", root.join("bin").display());
    let out = binary()
        .args(["--mount", &option, "--mount", &deeper])
        .arg(root.join("bin/interp"))
        .output()
        .unwrap();
    assert_eq!(out.stdout, b"/opt/tools/interp");
    std::fs::remove_dir_all(root).unwrap();
}

#[test]
fn cli_missing_program_in_a_mount_is_a_usage_error() {
    let root = std::env::temp_dir().join(format!("paludarium-cli-missing-{}", std::process::id()));
    std::fs::create_dir_all(&root).unwrap();
    let out = binary()
        .args(["--mount", &format!("{}:/", root.display())])
        .arg(root.join("missing"))
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(2));
    assert!(String::from_utf8_lossy(&out.stderr).contains("cannot read the program file"));
    std::fs::remove_dir_all(root).unwrap();
}

/// write(1, DATA, 6); exit_group(0)
#[cfg(unix)]
const ONE_WRITE: [u8; 34] = [
    0xb8, 1, 0, 0, 0, 0xbf, 1, 0, 0, 0, 0xbe, 0x00, 0x20, 0x40, 0x00, 0xba, 6, 0, 0, 0, 0x0f, 0x05,
    0xb8, 231, 0, 0, 0, 0xbf, 0, 0, 0, 0, 0x0f, 0x05,
];

#[cfg(unix)]
#[test]
fn a_guest_write_to_stdout_is_one_host_write() {
    use std::os::unix::net::UnixDatagram;
    // A datagram socket keeps each write apart: a write split at its
    // newline would come as two.
    let path = write_guest("one-write", &ONE_WRITE, b"out\nE!");
    let (theirs, ours) = UnixDatagram::pair().unwrap();
    let status = binary()
        .arg("--no-jit")
        .arg(&path)
        .stdout(std::os::fd::OwnedFd::from(theirs))
        .status()
        .unwrap();
    assert!(status.success());
    ours.set_nonblocking(true).unwrap();
    let mut writes = Vec::new();
    let mut buf = [0; 64];
    while let Ok(count) = ours.recv(&mut buf) {
        writes.push(buf[..count].to_vec());
    }
    assert_eq!(writes, [b"out\nE!".to_vec()]);
}

/// rt_sigaction(SIGPIPE, NULL, DATA, 8); exit_group(the old handler's low
/// 32 bits): 0 for `SIG_DFL`, 1 for `SIG_IGN`, 0x77 if nothing was written.
#[cfg(any(target_os = "linux", target_os = "macos"))]
const SIGPIPE_ACTION: [u8; 45] = [
    0xb8, 13, 0, 0, 0, 0xbf, 13, 0, 0, 0, 0x31, 0xf6, 0xba, 0x00, 0x20, 0x40, 0x00, 0x41, 0xba, 8,
    0, 0, 0, 0x0f, 0x05, 0x8b, 0x3c, 0x25, 0x00, 0x20, 0x40, 0x00, 0xb8, 231, 0, 0, 0, 0x0f, 0x05,
    0x0f, 0x0b, 0x0f, 0x0b, 0x0f, 0x0b,
];

/// The guest's first program starts with `SIGPIPE` ignored when the command
/// did, as Linux's `execve` keeps `SIG_IGN`, though Rust's runtime ignores
/// it in the command itself before `main`; and at its default otherwise.
/// Through the binary, so that the initialiser that reads it is in it.
#[cfg(any(target_os = "linux", target_os = "macos"))]
#[test]
fn the_guest_starts_with_sigpipe_as_the_command_did() {
    let path = write_guest("sigpipe-action", &SIGPIPE_ACTION, &[0x77; 32]);
    for (trap, wanted) in [("trap - PIPE", 0), ("trap '' PIPE", 1)] {
        let status = Command::new("/bin/sh")
            .arg("-c")
            .arg(format!("{trap}; exec \"$0\" --no-jit \"$1\""))
            .arg(env!("CARGO_BIN_EXE_paludarium"))
            .arg(&path)
            .status()
            .unwrap();
        assert_eq!(status.code(), Some(wanted), "{trap}");
    }
}

/// `syscall` with `eax`, `edi`, `esi` and `edx` set.
#[cfg(unix)]
fn call(code: &mut Vec<u8>, number: u32, args: [u32; 3]) {
    for (opcode, value) in [0xb8, 0xbf, 0xbe, 0xba]
        .into_iter()
        .zip([number, args[0], args[1], args[2]])
    {
        code.push(opcode);
        code.extend_from_slice(&value.to_le_bytes());
    }
    code.extend_from_slice(&[0x0f, 0x05]);
}

/// Standard input and output redirected to regular files are those files,
/// as on Linux, where the guest's descriptors are what the shell opened:
/// `lseek` moves the position their reads and writes use, and `fstat`'s
/// type is a regular file's (the exit status, `st_mode >> 12`, is 8). On
/// x86-64 Linux the same program runs natively too, and both agree.
#[cfg(unix)]
#[test]
fn redirected_standard_streams_are_regular_files() {
    const DATA: u32 = 0x40_2000;
    let mut code = Vec::new();
    call(&mut code, 8, [0, 2, 0]); // lseek(0, 2, SEEK_SET)
    call(&mut code, 0, [0, DATA, 3]); // read(0, DATA, 3)
    call(&mut code, 1, [1, DATA, 3]); // write(1, DATA, 3)
    call(&mut code, 8, [1, 0, 0]); // lseek(1, 0, SEEK_SET)
    call(&mut code, 1, [1, DATA + 1, 1]); // write(1, DATA + 1, 1)
    call(&mut code, 5, [0, DATA + 16, 0]); // fstat(0, DATA + 16)
    // mov edi, [DATA + 16 + 24]; shr edi, 12; exit_group
    code.extend_from_slice(&[0x8b, 0x3c, 0x25]);
    code.extend_from_slice(&(DATA + 40).to_le_bytes());
    code.extend_from_slice(&[0xc1, 0xef, 0x0c, 0xb8, 231, 0, 0, 0, 0x0f, 0x05]);
    let path = write_guest("redirected", &code, &[0; 256]);
    let dir = path.parent().unwrap().to_path_buf();
    let run = |mut command: Command, name: &str| {
        let input = dir.join(format!("{name}-in"));
        let output = dir.join(format!("{name}-out"));
        std::fs::write(&input, b"abcdefg").unwrap();
        let status = command
            .stdin(std::fs::File::open(&input).unwrap())
            .stdout(std::fs::File::create(&output).unwrap())
            .status()
            .unwrap();
        (status.code(), std::fs::read(&output).unwrap())
    };
    let mut emulated = binary();
    emulated.arg("--no-jit").arg(&path);
    let emulated = run(emulated, "emulated");
    assert_eq!(emulated, (Some(8), b"dde".to_vec()));
    #[cfg(all(target_os = "linux", target_arch = "x86_64"))]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o755)).unwrap();
        assert_eq!(run(Command::new(&path), "native"), emulated);
    }
}
