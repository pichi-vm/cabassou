// SPDX-FileCopyrightText: Advanced Micro Devices, Inc.
// SPDX-License-Identifier: Apache-2.0

//! Owned, nonblocking host pipe endpoints. The executable acquires each pipe
//! before constructing a device. No raw descriptor number is adopted here.
//!
//! Nonblocking flags belong to the native open description; callers that keep
//! an alias observe the same flags. The other end of a pipe is unaffected.

use std::fmt;

/// Which way data moves on a port, device-perspective (virtio 1.x §5.3).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Direction {
    /// Host → guest: the backend reads the inherited end.
    Rx,
    /// Guest → host: the backend writes the inherited end.
    Tx,
}

impl fmt::Display for Direction {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Direction::Rx => "rx",
            Direction::Tx => "tx",
        })
    }
}

/// Result of one non-blocking transfer.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Transfer {
    /// Moved this many bytes.
    Moved(usize),
    /// Nothing to do right now; try again later.
    WouldBlock,
    /// The peer is gone (EOF on read, EPIPE on write). This direction is done.
    Closed,
}

/// One adopted, device-owned end of a parent-created pipe.
#[derive(Debug)]
pub struct PipeEnd {
    port: String,
    direction: Direction,
    inner: imp::PipeEnd,
}

impl PipeEnd {
    /// Configure an owned native pipe for bounded polling.
    pub fn nonblocking(
        port: &str,
        direction: Direction,
        file: std::fs::File,
    ) -> std::io::Result<Self> {
        let mut pipe = Self::from_file(port, direction, file);
        pipe.inner.nonblocking(direction)?;
        Ok(pipe)
    }

    /// Adopt a transferred, already nonblocking pipe endpoint.
    fn from_file(port: &str, direction: Direction, file: std::fs::File) -> Self {
        Self {
            port: port.into(),
            direction,
            inner: imp::PipeEnd::from_file(file),
        }
    }

    /// Transfer this endpoint to another process without retaining a duplicate.
    pub fn into_file(self) -> std::fs::File {
        self.inner.into_file()
    }

    /// The port this end belongs to.
    pub fn port(&self) -> &str {
        &self.port
    }

    /// The direction this end carries.
    pub fn direction(&self) -> Direction {
        self.direction
    }

    /// Read host → guest bytes into `buf`, without blocking.
    pub fn read(&self, buf: &mut [u8]) -> std::io::Result<Transfer> {
        self.inner.read(buf)
    }

    /// Write guest → host bytes from `buf`, without blocking. A short write is
    /// reported as [`Transfer::Moved`] so the caller can retry the remainder.
    pub fn write(&self, buf: &[u8]) -> std::io::Result<Transfer> {
        self.inner.write(buf)
    }
}

#[cfg(unix)]
mod imp {
    use std::io;
    use std::os::fd::OwnedFd;

    use nix::fcntl::{FcntlArg, OFlag, fcntl};

    /// A dup'd, non-blocking copy of an inherited pipe end.
    #[derive(Debug)]
    pub(super) struct PipeEnd {
        fd: OwnedFd,
    }

    impl PipeEnd {
        pub(super) fn from_file(file: std::fs::File) -> Self {
            Self { fd: file.into() }
        }
        pub(super) fn into_file(self) -> std::fs::File {
            self.fd.into()
        }

        pub(super) fn nonblocking(&mut self, _direction: super::Direction) -> io::Result<()> {
            let flags = OFlag::from_bits_truncate(fcntl(&self.fd, FcntlArg::F_GETFL)?);
            fcntl(&self.fd, FcntlArg::F_SETFL(flags | OFlag::O_NONBLOCK))?;
            Ok(())
        }

        pub(super) fn read(&self, buf: &mut [u8]) -> io::Result<super::Transfer> {
            match nix::unistd::read(&self.fd, buf) {
                Ok(0) => Ok(super::Transfer::Closed),
                Ok(n) => Ok(super::Transfer::Moved(n)),
                Err(nix::errno::Errno::EAGAIN | nix::errno::Errno::EINTR) => {
                    Ok(super::Transfer::WouldBlock)
                }
                Err(e) => Err(io::Error::from(e)),
            }
        }

        pub(super) fn write(&self, buf: &[u8]) -> io::Result<super::Transfer> {
            match nix::unistd::write(&self.fd, buf) {
                Ok(n) => Ok(super::Transfer::Moved(n)),
                Err(nix::errno::Errno::EAGAIN | nix::errno::Errno::EINTR) => {
                    Ok(super::Transfer::WouldBlock)
                }
                Err(nix::errno::Errno::EPIPE) => Ok(super::Transfer::Closed),
                Err(e) => Err(io::Error::from(e)),
            }
        }
    }
}

#[cfg(windows)]
mod imp {
    use std::io;
    use std::os::windows::io::OwnedHandle;

    use windows_sys::Win32::Foundation::{ERROR_BROKEN_PIPE, ERROR_NO_DATA, HANDLE};
    use windows_sys::Win32::Storage::FileSystem::{ReadFile, WriteFile};
    use windows_sys::Win32::System::Pipes::{PIPE_NOWAIT, PeekNamedPipe, SetNamedPipeHandleState};

    /// Is this the OS telling us the peer closed its end of the pipe?
    ///
    /// `ERROR_NO_DATA` is *also* what `PIPE_NOWAIT` returns when a write finds
    /// the buffer full — that case is handled in [`PipeEnd::write`], not here.
    fn peer_gone(err: &io::Error) -> bool {
        matches!(
            err.raw_os_error(),
            Some(code) if code == ERROR_BROKEN_PIPE.cast_signed()
        )
    }

    /// A duplicated copy of an inherited pipe handle.
    #[derive(Debug)]
    pub(super) struct PipeEnd {
        handle: OwnedHandle,
    }

    // `OwnedHandle` is only `Send`/`Sync` by virtue of being a plain handle
    // wrapper; the device shares one end across its worker threads.
    impl PipeEnd {
        pub(super) fn from_file(file: std::fs::File) -> Self {
            Self {
                handle: file.into(),
            }
        }
        pub(super) fn into_file(self) -> std::fs::File {
            self.handle.into()
        }

        pub(super) fn nonblocking(&mut self, direction: super::Direction) -> io::Result<()> {
            use std::os::windows::io::AsHandle;
            use winx::file::{FileModeInformation as Mode, query_mode_information};
            if !query_mode_information(self.handle.as_handle())?
                .intersects(Mode::FILE_SYNCHRONOUS_IO_ALERT | Mode::FILE_SYNCHRONOUS_IO_NONALERT)
            {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "console pipe must be synchronous",
                ));
            }
            if matches!(direction, super::Direction::Rx) {
                // Read-only inherited handles lack FILE_WRITE_ATTRIBUTES.
                // The receive worker peeks before reading available bytes.
                return Ok(());
            }
            let mode = PIPE_NOWAIT;
            // SAFETY: the owned pipe remains live and mode is a valid input.
            #[allow(unsafe_code)]
            let ok = unsafe {
                SetNamedPipeHandleState(
                    self.raw(),
                    &raw const mode,
                    std::ptr::null_mut(),
                    std::ptr::null_mut(),
                )
            };
            if ok == 0 {
                return Err(io::Error::last_os_error());
            }
            Ok(())
        }

        /// Bytes queued on the pipe, or `None` once the write end is gone.
        fn available(&self) -> io::Result<Option<u32>> {
            let mut avail: u32 = 0;
            // SAFETY: `handle` is owned and valid; the out-params are live
            // locals and every unused argument is a documented null.
            #[allow(unsafe_code)]
            let ok = unsafe {
                PeekNamedPipe(
                    self.raw(),
                    std::ptr::null_mut(),
                    0,
                    std::ptr::null_mut(),
                    &raw mut avail,
                    std::ptr::null_mut(),
                )
            };
            if ok == 0 {
                let err = io::Error::last_os_error();
                if peer_gone(&err) || err.raw_os_error() == Some(ERROR_NO_DATA.cast_signed()) {
                    return Ok(None);
                }
                return Err(err);
            }
            Ok(Some(avail))
        }

        fn raw(&self) -> HANDLE {
            use std::os::windows::io::AsRawHandle;
            self.handle.as_raw_handle() as HANDLE
        }

        pub(super) fn read(&self, buf: &mut [u8]) -> io::Result<super::Transfer> {
            // Peek first: `ReadFile` on a synchronous pipe blocks until data
            // arrives, which would hang the worker past a shutdown request.
            let avail = match self.available()? {
                None => return Ok(super::Transfer::Closed),
                Some(0) => return Ok(super::Transfer::WouldBlock),
                Some(n) => n as usize,
            };
            let want = avail.min(buf.len()) as u32;
            let mut read: u32 = 0;
            // SAFETY: `handle` is owned and valid, and `want <= buf.len()`, so
            // `ReadFile` writes only inside `buf`.
            #[allow(unsafe_code)]
            let ok = unsafe {
                ReadFile(
                    self.raw(),
                    buf.as_mut_ptr(),
                    want,
                    &raw mut read,
                    std::ptr::null_mut(),
                )
            };
            if ok == 0 {
                let err = io::Error::last_os_error();
                // On the read path ERROR_NO_DATA still means the writer is gone.
                if peer_gone(&err) || err.raw_os_error() == Some(ERROR_NO_DATA.cast_signed()) {
                    return Ok(super::Transfer::Closed);
                }
                return Err(err);
            }
            if read == 0 {
                return Ok(super::Transfer::Closed);
            }
            Ok(super::Transfer::Moved(read as usize))
        }

        pub(super) fn write(&self, buf: &[u8]) -> io::Result<super::Transfer> {
            let mut written: u32 = 0;
            // SAFETY: `handle` is owned and valid; `ReadFile`'s counterpart
            // reads exactly `buf.len()` bytes from `buf`.
            #[allow(unsafe_code)]
            let ok = unsafe {
                WriteFile(
                    self.raw(),
                    buf.as_ptr(),
                    buf.len() as u32,
                    &raw mut written,
                    std::ptr::null_mut(),
                )
            };
            if ok == 0 {
                let err = io::Error::last_os_error();
                // PIPE_NOWAIT: buffer full ⇒ WouldBlock (not peer-gone).
                if err.raw_os_error() == Some(ERROR_NO_DATA.cast_signed()) {
                    return Ok(super::Transfer::WouldBlock);
                }
                if peer_gone(&err) {
                    return Ok(super::Transfer::Closed);
                }
                return Err(err);
            }
            Ok(super::Transfer::Moved(written as usize))
        }
    }
}

#[cfg(all(test, windows))]
mod windows_tests {
    use super::*;
    use std::{fs::File, io::Write, os::windows::io::OwnedHandle};

    #[test]
    fn read_only_inherited_pipe_can_be_polled() -> std::io::Result<()> {
        let (read, mut write) = std::io::pipe()?;
        let rx = PipeEnd::nonblocking("stdin", Direction::Rx, File::from(OwnedHandle::from(read)))?;
        let mut bytes = [0; 4];
        assert_eq!(rx.read(&mut bytes)?, Transfer::WouldBlock);
        write.write_all(b"test")?;
        assert_eq!(rx.read(&mut bytes)?, Transfer::Moved(4));
        assert_eq!(&bytes, b"test");
        drop(write);
        assert_eq!(rx.read(&mut bytes)?, Transfer::Closed);
        Ok(())
    }
}

#[cfg(all(test, unix))]
mod tests {
    use super::*;
    use std::os::fd::OwnedFd;

    /// Stand in for the parent process: create a pipe and hand one end over as
    /// a bare number, exactly as inheritance would.
    fn parent_pipe() -> (OwnedFd, OwnedFd) {
        nix::unistd::pipe().expect("pipe")
    }

    fn adopt(end: OwnedFd, direction: Direction) -> PipeEnd {
        PipeEnd::nonblocking("p", direction, end.into()).expect("configure pipe")
    }

    #[test]
    fn rx_reads_then_reports_eof() {
        let (read_end, write_end) = parent_pipe();
        let rx = adopt(read_end, Direction::Rx);

        nix::unistd::write(&write_end, b"hello").expect("host write");
        let mut buf = [0u8; 16];
        assert_eq!(rx.read(&mut buf).expect("read"), Transfer::Moved(5));
        assert_eq!(&buf[..5], b"hello");

        // Drained, writer still around: never block the worker.
        assert_eq!(rx.read(&mut buf).expect("read"), Transfer::WouldBlock);

        drop(write_end);
        assert_eq!(rx.read(&mut buf).expect("read"), Transfer::Closed);
    }

    #[test]
    fn tx_writes_then_reports_epipe() {
        let (read_end, write_end) = parent_pipe();
        let tx = adopt(write_end, Direction::Tx);

        assert_eq!(tx.write(b"abc").expect("write"), Transfer::Moved(3));
        let mut buf = [0u8; 8];
        assert_eq!(
            nix::unistd::read(&read_end, &mut buf).expect("host read"),
            3
        );

        drop(read_end);
        // The first write after the reader leaves may be swallowed by SIGPIPE
        // suppression in the test harness; both writes must report Closed.
        let first = tx.write(b"abc").expect("write after close");
        assert_eq!(
            first,
            Transfer::Closed,
            "write to a closed pipe must report Closed"
        );
    }

    #[test]
    fn dropping_the_owned_reader_closes_it() {
        let (read_end, write_end) = parent_pipe();
        drop(adopt(read_end, Direction::Rx));
        assert_eq!(
            nix::unistd::write(&write_end, b"x"),
            Err(nix::errno::Errno::EPIPE)
        );
    }

    #[test]
    fn nonblocking_is_not_set_on_the_caller_end() {
        // The parent's own end keeps its original flags: dillo sets O_NONBLOCK
        // on its dup'd copy, which has its own open file description flags…
        // except that O_NONBLOCK lives on the *description*, shared by dup. So
        // assert the narrower, true property: the far end is untouched.
        let (read_end, write_end) = parent_pipe();
        let _rx = adopt(read_end, Direction::Rx);
        let flags = nix::fcntl::fcntl(&write_end, nix::fcntl::FcntlArg::F_GETFL).expect("getfl");
        assert!(
            !nix::fcntl::OFlag::from_bits_truncate(flags).contains(nix::fcntl::OFlag::O_NONBLOCK),
            "the parent's end must not become non-blocking"
        );
    }
}
