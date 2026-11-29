// SPDX-License-Identifier: Apache-2.0
//! Acquisition and polling of this executable's console streams.
use std::{fs::File, io, path::Path};

#[cfg(unix)]
use std::os::fd::AsFd;
#[cfg(windows)]
use std::os::windows::io::AsHandle;

pub(super) fn input(path: &Path) -> io::Result<File> {
    if path != Path::new("-") {
        return File::open(path);
    }
    #[cfg(unix)]
    let file = File::from(io::stdin().as_fd().try_clone_to_owned()?);
    #[cfg(windows)]
    let file = File::from(io::stdin().as_handle().try_clone_to_owned()?);
    Ok(file)
}

pub(super) fn output(path: &Path) -> io::Result<File> {
    if path != Path::new("-") {
        return File::create(path);
    }
    #[cfg(unix)]
    let file = File::from(io::stdout().as_fd().try_clone_to_owned()?);
    #[cfg(windows)]
    let file = File::from(io::stdout().as_handle().try_clone_to_owned()?);
    Ok(file)
}

pub(super) enum Input {
    File(File),
    #[cfg(windows)]
    Pipe(cabassou_console::pipe::PipeEnd),
}
impl Input {
    pub(super) fn new(file: File) -> io::Result<Self> {
        #[cfg(unix)]
        {
            use nix::fcntl::{FcntlArg, OFlag, fcntl};
            let flags = OFlag::from_bits_truncate(fcntl(&file, FcntlArg::F_GETFL)?);
            fcntl(&file, FcntlArg::F_SETFL(flags | OFlag::O_NONBLOCK))?;
        }
        #[cfg(windows)]
        {
            use std::os::windows::io::AsRawHandle;
            use windows_sys::Win32::Storage::FileSystem::{FILE_TYPE_PIPE, GetFileType};
            // SAFETY: the file handle is retained while its native type is queried.
            #[allow(unsafe_code)]
            let kind = unsafe { GetFileType(file.as_raw_handle()) };
            if kind == FILE_TYPE_PIPE {
                use cabassou_console::pipe::{Direction, PipeEnd};
                return PipeEnd::nonblocking("console", Direction::Rx, file).map(Self::Pipe);
            }
            if std::io::IsTerminal::is_terminal(&file) {
                return Err(io::Error::new(
                    io::ErrorKind::Unsupported,
                    "interactive Windows console input requires a host terminal adapter",
                ));
            }
        }
        Ok(Self::File(file))
    }
}
impl io::Read for Input {
    fn read(&mut self, bytes: &mut [u8]) -> io::Result<usize> {
        match self {
            Self::File(file) => io::Read::read(file, bytes),
            #[cfg(windows)]
            Self::Pipe(pipe) => {
                use cabassou_console::pipe::Transfer;
                match pipe.read(bytes)? {
                    Transfer::Moved(count) => Ok(count),
                    Transfer::Closed => Ok(0),
                    Transfer::WouldBlock => Err(io::ErrorKind::WouldBlock.into()),
                }
            }
        }
    }
}
