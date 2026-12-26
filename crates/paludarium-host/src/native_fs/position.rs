//! A host's open file, with its position as the host last told it.
use std::fs::File;
use std::io::{self, Read as _, Seek as _, SeekFrom, Write as _};

/// An open file that only the emulator has, so that its position moves by the
/// calls below alone. Each forgets the position before it asks the host to
/// move it, and only the host's own answer is remembered, so a call that
/// fails or stops midway leaves nothing false behind.
pub(super) struct Positioned {
    file: File,
    at: Option<u64>,
}
impl Positioned {
    pub(super) fn new(file: File) -> Self {
        Self { file, at: None }
    }
    /// The file, for calls that leave the position where it is.
    pub(super) fn still(&self) -> &File {
        &self.file
    }
    /// Where the file is; the host is asked only if it moved since it told.
    pub(super) fn position(&mut self) -> io::Result<u64> {
        match self.at {
            Some(at) => Ok(at),
            None => self.seek(SeekFrom::Current(0)),
        }
    }
    pub(super) fn seek(&mut self, to: SeekFrom) -> io::Result<u64> {
        self.sought(|mut file| file.seek(to))
    }
    /// A seek of the host's own, whose answer is where the file is then.
    pub(super) fn sought<E>(
        &mut self,
        seek: impl FnOnce(&File) -> Result<u64, E>,
    ) -> Result<u64, E> {
        self.at = None;
        let at = seek(&self.file)?;
        self.at = Some(at);
        Ok(at)
    }
    pub(super) fn read(&mut self, bytes: &mut [u8]) -> io::Result<usize> {
        self.at = None;
        self.file.read(bytes)
    }
    pub(super) fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        self.at = None;
        self.file.write(bytes)
    }
    pub(super) fn write_all(&mut self, bytes: &[u8]) -> io::Result<()> {
        self.at = None;
        self.file.write_all(bytes)
    }
    /// What is remembered, and what the host says.
    #[cfg(test)]
    pub(super) fn both(&self) -> (Option<u64>, u64) {
        let mut file = &self.file;
        (self.at, file.stream_position().unwrap())
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]
    use super::*;
    /// A call that is stopped after it moved the file leaves nothing false.
    #[test]
    fn a_call_stopped_midway_leaves_the_position_to_the_host() {
        let mut file = Positioned::new(File::open(std::env::current_exe().unwrap()).unwrap());
        assert_eq!(file.seek(SeekFrom::Start(3)).unwrap(), 3);
        assert_eq!(file.both(), (Some(3), 3));
        let stopped = file.sought(|mut file| {
            file.seek(SeekFrom::Start(9)).unwrap();
            Err(())
        });
        assert_eq!(stopped, Err(()));
        assert_eq!(file.both(), (None, 9));
        assert_eq!(file.position().unwrap(), 9);
        assert_eq!(file.both(), (Some(9), 9));
    }
}
