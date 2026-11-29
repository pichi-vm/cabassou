// SPDX-License-Identifier: Apache-2.0

//! Irreversible process restrictions. Device binaries select policy; device
//! libraries never depend on this crate. Dropping a restriction cannot undo it.

use std::{fs::File, io, path::PathBuf};

#[derive(Clone, Copy, Debug, Default)]
pub enum Network {
    #[default]
    None,
    Unix,
    /// IP networking, including connections to the host's loopback endpoints.
    Ip,
}

#[derive(Debug)]
struct Directory {
    file: File,
    #[cfg(not(target_os = "linux"))]
    path: PathBuf,
    writable: bool,
}

/// Resources and authority chosen by the executable before serving a guest.
#[derive(Debug, Default)]
pub struct Policy {
    directories: Vec<Directory>,
    network: Network,
}

/// Evidence that the requested native restriction was installed.
#[derive(Debug)]
pub struct Restricted(());

impl Policy {
    pub fn new() -> Self {
        Self::default()
    }

    #[must_use]
    pub fn network(mut self, network: Network) -> Self {
        self.network = network;
        self
    }

    pub fn directory(mut self, path: impl Into<PathBuf>, writable: bool) -> io::Result<Self> {
        let path = path.into().canonicalize()?;
        let mut options = std::fs::OpenOptions::new();
        options.read(true);
        #[cfg(windows)]
        {
            use std::os::windows::fs::OpenOptionsExt;
            options
                .custom_flags(windows_sys::Win32::Storage::FileSystem::FILE_FLAG_BACKUP_SEMANTICS);
        }
        let file = options.open(&path)?;
        if !file.metadata()?.is_dir() {
            return Err(io::ErrorKind::NotADirectory.into());
        }
        self.directories.push(Directory {
            file,
            #[cfg(not(target_os = "linux"))]
            path,
            writable,
        });
        Ok(self)
    }

    /// Install the selected restrictions before starting device threads.
    ///
    /// # Safety
    /// Call from a dedicated process before starting untrusted work. On Linux
    /// the process must be single-threaded: existing threads can retain
    /// authority outside the thread-inherited Landlock policy. On macOS,
    /// Seatbelt applies to the process, including native callback threads.
    #[allow(unsafe_code)]
    pub unsafe fn restrict(self) -> io::Result<Restricted> {
        #[cfg(target_os = "linux")]
        linux::restrict(self)?;
        #[cfg(target_os = "macos")]
        macos::restrict(self)?;
        #[cfg(windows)]
        return Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "standalone Windows confinement is not installed",
        ));
        #[cfg(not(windows))]
        Ok(Restricted(()))
    }
}

#[cfg(target_os = "linux")]
mod linux;
#[cfg(target_os = "macos")]
mod macos;
#[cfg(windows)]
pub mod windows;
