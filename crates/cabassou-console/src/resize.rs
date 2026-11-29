// SPDX-FileCopyrightText: Advanced Micro Devices, Inc.
// SPDX-License-Identifier: Apache-2.0

//! Private native endpoint, polled by the existing virtio control worker.

use crate::ConsoleSize;
use interprocess::local_socket::Listener;
#[cfg(unix)]
use interprocess::local_socket::{Stream, prelude::*};
use std::{
    io::{self, Read},
    sync::{
        Arc,
        atomic::{AtomicU32, Ordering},
    },
    time::{Duration, Instant},
};

use crate::pipe::{PipeEnd, Transfer};

/// A granted pipe carries the same four-byte sizes as the public endpoint.
#[derive(Debug)]
pub(crate) enum Input {
    Local(Receiver),
    Pipe {
        pipe: PipeEnd,
        bytes: [u8; 4],
        read: usize,
        current: Arc<AtomicU32>,
    },
}

impl Input {
    pub(crate) fn pipe(pipe: PipeEnd, current: Arc<AtomicU32>) -> Self {
        Self::Pipe {
            pipe,
            bytes: [0; 4],
            read: 0,
            current,
        }
    }

    pub(crate) fn poll(&mut self) -> io::Result<Option<ConsoleSize>> {
        let (pipe, bytes, read, current) = match self {
            Self::Local(receiver) => return receiver.poll(),
            Self::Pipe {
                pipe,
                bytes,
                read,
                current,
            } => (pipe, bytes, read, current),
        };
        match pipe.read(&mut bytes[*read..])? {
            Transfer::Moved(count) => *read += count,
            Transfer::WouldBlock => return Ok(None),
            Transfer::Closed => return Err(io::ErrorKind::BrokenPipe.into()),
        }
        if *read != bytes.len() {
            return Ok(None);
        }
        *read = 0;
        let Ok(size) = ConsoleSize::try_from(*bytes) else {
            return Ok(None);
        };
        let packed = u32::from_le_bytes(*bytes);
        Ok((current.swap(packed, Ordering::AcqRel) != packed).then_some(size))
    }
}

#[cfg(unix)]
type Endpoint = Listener;
#[cfg(unix)]
type Incoming = Stream;
#[cfg(windows)]
use native::{Endpoint, Incoming};
#[cfg(windows)]
#[path = "resize/windows.rs"]
mod native;

#[derive(Debug)]
pub struct Receiver {
    listener: Endpoint,
    pending: Option<Pending>,
    current: Arc<AtomicU32>,
}

#[derive(Debug)]
struct Pending {
    stream: Incoming,
    bytes: [u8; 4],
    read: usize,
    deadline: Instant,
}

impl Receiver {
    /// Use an endpoint acquired by the executable, before confinement.
    pub fn new(listener: Listener) -> Self {
        Self {
            listener: listener.into(),
            pending: None,
            current: Arc::new(AtomicU32::new(0)),
        }
    }

    /// Adopt an acquired local listener without reopening its namespace.
    /// On Unix the caller retains responsibility for removing the socket name.
    /// On Windows one synchronous pipe instance is reused for each connection;
    /// reconnecting does not acquire another named-pipe instance after sandboxing.
    pub fn from_file(file: std::fs::File) -> io::Result<Self> {
        #[cfg(unix)]
        let listener = {
            use interprocess::{local_socket::ListenerNonblockingMode, os::unix::uds_local_socket};
            let listener = Listener::from(uds_local_socket::Listener::from(
                std::os::fd::OwnedFd::from(file),
            ));
            listener.set_nonblocking(ListenerNonblockingMode::Both)?;
            listener
        };
        #[cfg(windows)]
        let listener = native::Endpoint::from_file(file)?;
        Ok(Self {
            listener,
            pending: None,
            current: Arc::new(AtomicU32::new(0)),
        })
    }

    pub(crate) fn current(&self) -> Arc<AtomicU32> {
        Arc::clone(&self.current)
    }

    /// At most one accept and one nonblocking read per control-worker turn.
    /// A partial or idle client owns four bytes and one connection for ≤1 s.
    pub fn poll(&mut self) -> io::Result<Option<ConsoleSize>> {
        if self.pending.is_none() {
            match self.listener.accept() {
                Ok(stream) => {
                    #[cfg(unix)]
                    if stream.peer_creds().ok().and_then(|peer| peer.euid())
                        != Some(nix::unistd::geteuid().as_raw())
                    {
                        return Ok(None);
                    }
                    self.pending = Some(Pending {
                        stream,
                        bytes: [0; 4],
                        read: 0,
                        deadline: Instant::now() + Duration::from_secs(1),
                    });
                }
                Err(error) if error.kind() == io::ErrorKind::WouldBlock => return Ok(None),
                Err(error) => return Err(error),
            }
        }
        let Some(pending) = self.pending.as_mut() else {
            return Ok(None);
        };
        match pending.stream.read(&mut pending.bytes[pending.read..]) {
            // Windows PIPE_NOWAIT can return zero for a live empty pipe.
            // Only a complete update counts; the deadline bounds either case.
            Ok(count) => pending.read += count,
            Err(error)
                if matches!(
                    error.kind(),
                    io::ErrorKind::WouldBlock | io::ErrorKind::Interrupted
                ) => {}
            Err(_) => {
                self.pending = None;
                return Ok(None);
            }
        }
        if pending.read == 4 {
            let bytes = pending.bytes;
            self.pending = None;
            if let Ok(size) = ConsoleSize::try_from(bytes) {
                let packed = u32::from_le_bytes(bytes);
                if self.current.swap(packed, Ordering::AcqRel) != packed {
                    return Ok(Some(size));
                }
            }
        } else if Instant::now() >= pending.deadline {
            self.pending = None;
        }
        Ok(None)
    }
}

#[cfg(test)]
#[cfg(windows)]
#[path = "executable/resize.rs"]
mod acquired;

#[cfg(test)]
mod tests {
    use super::*;
    #[cfg(unix)]
    use interprocess::local_socket::{GenericFilePath, ListenerNonblockingMode, ListenerOptions};
    use std::io::Write;

    fn connect(path: &std::path::Path) -> io::Result<impl Write> {
        #[cfg(unix)]
        return Stream::connect(path.to_fs_name::<GenericFilePath>()?);
        // Open directly so a busy pipe returns instead of waiting while this
        // same test thread is responsible for polling the server.
        #[cfg(windows)]
        std::fs::File::options().read(true).write(true).open(path)
    }

    #[test]
    fn fragmented_updates_and_stalled_clients_remain_bounded() -> io::Result<()> {
        let root = tempfile::tempdir()?;
        #[cfg(unix)]
        let endpoint = root.path().join("resize.sock");
        #[cfg(windows)]
        let endpoint = std::path::PathBuf::from(format!(
            r"\\.\pipe\cabassou-resize-{}-{}",
            std::process::id(),
            root.path()
                .file_name()
                .ok_or_else(|| io::Error::other("temporary name"))?
                .to_string_lossy()
        ));
        #[cfg(unix)]
        let listener = ListenerOptions::new()
            .name(endpoint.as_path().to_fs_name::<GenericFilePath>()?)
            .nonblocking(ListenerNonblockingMode::Both)
            .create_sync()?;
        #[cfg(unix)]
        let mut receiver = Receiver::new(listener);
        #[cfg(windows)]
        let mut receiver = Receiver::from_file(acquired::acquire(&endpoint)?)?;
        let current = receiver.current();
        let mut receive = move || receiver.poll();
        assert_eq!(receive()?, None); // Arm the acquired Windows pipe instance.
        let mut first = connect(&endpoint)?;
        first.write_all(&[44, 1])?; // 300 columns; rows have not arrived yet.
        assert_eq!(receive()?, None);
        assert_eq!(receive()?, None); // An empty read must preserve the fragment.
        first.write_all(&[77, 0])?;
        let deadline = Instant::now() + Duration::from_secs(3);
        let size = loop {
            if let Some(size) = receive()? {
                break size;
            }
            assert!(Instant::now() < deadline, "fragmented resize deadline");
            std::thread::sleep(Duration::from_millis(5));
        };
        assert_eq!((size.cols.get(), size.rows.get()), (300, 77));
        drop(first);
        assert_eq!(receive()?, None); // Rearm after the completed connection.

        // An abandoned partial message cannot hold the next caller forever.
        let mut stalled = connect(&endpoint)?;
        stalled.write_all(&[1])?;
        assert_eq!(receive()?, None);
        let deadline = Instant::now() + Duration::from_secs(3);
        let mut next = loop {
            match connect(&endpoint) {
                Ok(stream) => break stream,
                Err(_) if Instant::now() < deadline => {
                    assert_eq!(receive()?, None);
                    std::thread::sleep(Duration::from_millis(5));
                }
                Err(error) => return Err(error),
            }
        };
        next.write_all(&[120, 0, 41, 0])?;
        let size = loop {
            if let Some(size) = receive()? {
                break size;
            }
            assert!(
                Instant::now() < deadline,
                "stalled resize client blocked reconnect"
            );
            std::thread::sleep(Duration::from_millis(5));
        };
        assert_eq!((size.cols.get(), size.rows.get()), (120, 41));
        assert_eq!(
            current.load(Ordering::Acquire).to_le_bytes(),
            [120, 0, 41, 0]
        );
        drop((stalled, next, receive));
        #[cfg(unix)]
        assert!(!endpoint.exists(), "resize endpoint survived teardown");
        Ok(())
    }
}
