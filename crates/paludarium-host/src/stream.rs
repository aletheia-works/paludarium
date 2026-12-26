//! The native host's standard streams as files: what is behind each of
//! its descriptors 0, 1 and 2, and the position a regular file there has.
//! A shell's redirect opens that file, and on Linux the guest's descriptor
//! is that file itself, so its `fstat`, `lseek`, `pread64` and `pwrite64`
//! answer for it.
use std::io;

use paludarium_types::Errno;

use crate::{FileStat, StreamId};

/// A second handle on the host's descriptor of `stream`, sharing its
/// open file description (and so its position).
fn handle(stream: StreamId) -> Option<std::fs::File> {
    #[cfg(unix)]
    use std::os::fd::AsFd as AsHost;
    #[cfg(windows)]
    use std::os::windows::io::AsHandle as AsHost;
    #[cfg(unix)]
    fn own(stream: &dyn AsHost) -> io::Result<std::os::fd::OwnedFd> {
        stream.as_fd().try_clone_to_owned()
    }
    #[cfg(windows)]
    fn own(stream: &dyn AsHost) -> io::Result<std::os::windows::io::OwnedHandle> {
        stream.as_handle().try_clone_to_owned()
    }
    let owned = match stream {
        StreamId::Stdin => own(&io::stdin()),
        StreamId::Stdout => own(&io::stdout()),
        StreamId::Stderr => own(&io::stderr()),
    };
    owned.ok().map(std::fs::File::from)
}

/// Calls `call` with the host's descriptor of `stream` itself.
#[cfg(unix)]
fn borrowed<T>(
    stream: StreamId,
    call: impl FnOnce(std::os::fd::BorrowedFd<'_>) -> Result<T, rustix::io::Errno>,
) -> Result<T, Errno> {
    use std::os::fd::AsFd as _;
    let result = match stream {
        StreamId::Stdin => call(io::stdin().as_fd()),
        StreamId::Stdout => call(io::stdout().as_fd()),
        StreamId::Stderr => call(io::stderr().as_fd()),
    };
    result.map_err(|e| crate::errno_from_io(&io::Error::from(e)))
}

/// What `fstat` of the host's descriptor finds: on a Unix host the whole
/// `stat` (a device's number in the host's encoding, which none is passed
/// on, as for a mounted host directory); on Windows only whether it is a
/// regular file or a directory, with nothing else, and none for anything
/// else.
pub(crate) fn stat(stream: StreamId) -> Option<FileStat> {
    let metadata = handle(stream)?.metadata().ok()?;
    #[cfg(unix)]
    {
        crate::native_fs::stat(metadata).ok()
    }
    #[cfg(windows)]
    {
        let mode = if metadata.is_file() {
            0o100_644
        } else if metadata.is_dir() {
            0o040_755
        } else {
            return None;
        };
        Some(FileStat {
            inode: 0,
            size: 0,
            mode,
            uid: 0,
            gid: 0,
            links: 1,
            mtime_ns: 0,
            rdev: 0,
            blocks: None,
            attributes: 0,
        })
    }
}

/// Whether the host's descriptor is its `/dev/null` and can be sought in:
/// the character device of its number, whatever name it was opened by, but not
/// with Linux's `O_PATH`. macOS moves the position of its own, where Linux's
/// stays at 0.
pub(crate) fn is_null(stream: StreamId) -> bool {
    #[cfg(any(target_os = "linux", target_os = "macos"))]
    {
        borrowed(stream, null).unwrap_or(false)
    }
    #[cfg(not(any(target_os = "linux", target_os = "macos")))]
    {
        let _ = stream;
        false
    }
}
#[cfg(any(target_os = "linux", target_os = "macos"))]
fn null(file: std::os::fd::BorrowedFd<'_>) -> rustix::io::Result<bool> {
    #[cfg(target_os = "linux")]
    if rustix::fs::fcntl_getfl(file)?.contains(rustix::fs::OFlags::PATH) {
        return Ok(false);
    }
    Ok(null_device(&rustix::fs::fstat(file)?))
}
#[cfg(any(target_os = "linux", target_os = "macos"))]
fn null_device(stat: &rustix::fs::Stat) -> bool {
    use rustix::fs::{FileType, major, minor};
    const NUMBER: (u32, u32) = if cfg!(target_os = "macos") {
        (3, 2)
    } else {
        (1, 3)
    };
    FileType::from_raw_mode(stat.st_mode).is_char_device()
        && (major(stat.st_rdev), minor(stat.st_rdev)) == NUMBER
}

/// `lseek` of the host's descriptor; Linux's `whence` values, which a Unix
/// host shares but for `SEEK_DATA` (3) and `SEEK_HOLE` (4), passed on as
/// themselves. A Windows host has none here (`ESPIPE`).
pub(crate) fn seek(stream: StreamId, offset: i64, whence: u32) -> Result<u64, Errno> {
    #[cfg(unix)]
    {
        use rustix::fs::SeekFrom;
        let from = match whence {
            0 => SeekFrom::Start(u64::try_from(offset).map_err(|_| Errno::EINVAL)?),
            1 => SeekFrom::Current(offset),
            2 => SeekFrom::End(offset),
            // A negative offset is past every file's end, as Linux's
            // unsigned comparison takes it (`ENXIO`).
            3 => SeekFrom::Data(u64::try_from(offset).map_err(|_| Errno(6))?),
            4 => SeekFrom::Hole(u64::try_from(offset).map_err(|_| Errno(6))?),
            _ => return Err(Errno::EINVAL),
        };
        borrowed(stream, |file| rustix::fs::seek(file, from))
    }
    #[cfg(windows)]
    {
        let _ = (stream, offset, whence);
        Err(Errno::ESPIPE)
    }
}

/// `pread64` of the host's standard input; none on a Windows host
/// (`ESPIPE`).
pub(crate) fn read_at(offset: u64, buf: &mut [u8]) -> Result<usize, Errno> {
    #[cfg(unix)]
    {
        borrowed(StreamId::Stdin, |file| rustix::io::pread(file, buf, offset))
    }
    #[cfg(windows)]
    {
        let _ = (offset, buf);
        Err(Errno::ESPIPE)
    }
}

/// `pwrite64` of the host's standard output (`channel` 1) or standard
/// error (2); none on a Windows host (`ESPIPE`). What the emulator itself
/// printed to standard output goes out first, as [`crate::NativeHost`]'s
/// writes do.
pub(crate) fn write_at(channel: u32, offset: u64, buf: &[u8]) -> Result<usize, Errno> {
    #[cfg(unix)]
    {
        use std::io::Write as _;
        let stream = match channel {
            1 => StreamId::Stdout,
            2 => StreamId::Stderr,
            _ => return Err(Errno::EBADF),
        };
        let mut out = io::stdout().lock();
        out.flush().map_err(|e| crate::errno_from_io(&e))?;
        borrowed(stream, |file| rustix::io::pwrite(file, buf, offset))
    }
    #[cfg(windows)]
    {
        let _ = (channel, offset, buf);
        Err(Errno::ESPIPE)
    }
}

#[cfg(all(test, any(target_os = "linux", target_os = "macos")))]
mod tests {
    /// Only the device itself is `/dev/null`, by any name.
    #[test]
    fn the_null_device_is_told_by_its_number() {
        let null = |path: &str| super::null_device(&rustix::fs::stat(path).unwrap());
        assert!(null("/dev/null"));
        assert!(!null("/dev/zero"));
        assert!(!null("/dev/tty"));
        assert!(!null("/dev"));
        assert!(!null("/bin/sh"));
        let link = std::env::temp_dir().join(format!("null-by-a-link-{}", std::process::id()));
        std::os::unix::fs::symlink("/dev/null", &link).unwrap();
        let by_link = null(link.to_str().unwrap());
        std::fs::remove_file(&link).unwrap();
        assert!(by_link);
    }
    /// One opened with `O_PATH` cannot be sought in, so it is not told as one.
    #[cfg(target_os = "linux")]
    #[test]
    fn a_path_only_null_device_is_left_to_the_host() {
        use rustix::fs::{CWD, Mode, OFlags};
        use std::os::fd::AsFd as _;
        for (flags, null) in [
            (OFlags::RDONLY, true),
            (OFlags::WRONLY, true),
            (OFlags::PATH, false),
        ] {
            let file = rustix::fs::openat(CWD, "/dev/null", flags, Mode::empty()).unwrap();
            assert_eq!(super::null(file.as_fd()).unwrap(), null, "{flags:?}");
            let sought = rustix::fs::seek(&file, rustix::fs::SeekFrom::Current(0));
            assert_eq!(sought.is_ok(), null, "{flags:?}");
        }
    }
}
