// SPDX-FileCopyrightText: Advanced Micro Devices, Inc.
// SPDX-License-Identifier: Apache-2.0

//! Reuse an already acquired pipe instance across bounded resize connections.
use interprocess::local_socket::{Listener, Stream, prelude::*};
use std::{
    fs::File,
    io::{self, Read},
    os::windows::io::{AsHandle, AsRawHandle},
    sync::Arc,
};
use windows_sys::Win32::{
    Foundation::{ERROR_NO_DATA, ERROR_PIPE_CONNECTED, ERROR_PIPE_LISTENING},
    System::Pipes::{ConnectNamedPipe, DisconnectNamedPipe, PIPE_NOWAIT, SetNamedPipeHandleState},
};

#[derive(Debug)]
pub(super) enum Endpoint {
    Local(Listener),
    Acquired(Arc<File>),
}
impl From<Listener> for Endpoint {
    fn from(listener: Listener) -> Self {
        Self::Local(listener)
    }
}
impl Endpoint {
    pub(super) fn from_file(file: File) -> io::Result<Self> {
        use winx::file::{FileModeInformation as Mode, query_mode_information};
        if !query_mode_information(file.as_handle())?
            .intersects(Mode::FILE_SYNCHRONOUS_IO_ALERT | Mode::FILE_SYNCHRONOUS_IO_NONALERT)
        {
            return Err(io::Error::other("resize pipe must be synchronous"));
        }
        // SAFETY: the owned synchronous pipe and input mode remain live.
        #[allow(unsafe_code)]
        if unsafe {
            SetNamedPipeHandleState(
                file.as_raw_handle(),
                &PIPE_NOWAIT,
                std::ptr::null_mut(),
                std::ptr::null_mut(),
            )
        } == 0
        {
            return Err(io::Error::last_os_error());
        }
        Ok(Self::Acquired(Arc::new(file)))
    }
    pub(super) fn accept(&self) -> io::Result<Incoming> {
        let file = match self {
            Self::Local(listener) => return listener.accept().map(Incoming::Local),
            Self::Acquired(file) => file,
        };
        // SAFETY: this is the retained synchronous PIPE_NOWAIT server handle.
        // Receiver calls accept only after the previous Incoming is dropped.
        #[allow(unsafe_code)]
        let connected = unsafe { ConnectNamedPipe(file.as_raw_handle(), std::ptr::null_mut()) };
        if connected != 0 {
            // PIPE_NOWAIT success arms a disconnected instance for a new client;
            // only ERROR_PIPE_CONNECTED below establishes a connection.
            return Err(io::ErrorKind::WouldBlock.into());
        }
        let error = io::Error::last_os_error();
        match error.raw_os_error().map(|code| code as u32) {
            Some(ERROR_PIPE_CONNECTED) => {}
            Some(ERROR_NO_DATA) => {
                disconnect(file);
                return Err(io::ErrorKind::WouldBlock.into());
            }
            Some(ERROR_PIPE_LISTENING) => return Err(io::ErrorKind::WouldBlock.into()),
            _ => return Err(error),
        }
        Ok(Incoming::Acquired(Connection(Arc::clone(file))))
    }
}

#[derive(Debug)]
pub(super) enum Incoming {
    Local(Stream),
    Acquired(Connection),
}
impl Read for Incoming {
    fn read(&mut self, bytes: &mut [u8]) -> io::Result<usize> {
        match self {
            Self::Local(stream) => stream.read(bytes),
            Self::Acquired(stream) => match (&*stream.0).read(bytes) {
                Err(error) if error.raw_os_error() == Some(ERROR_NO_DATA as i32) => {
                    Err(io::ErrorKind::WouldBlock.into())
                }
                result => result,
            },
        }
    }
}
#[derive(Debug)]
pub(super) struct Connection(Arc<File>);
impl Drop for Connection {
    fn drop(&mut self) {
        disconnect(&self.0);
    }
}
fn disconnect(file: &File) {
    // SAFETY: this retained server handle has no pending overlapped operations.
    #[allow(unsafe_code)]
    unsafe {
        DisconnectNamedPipe(file.as_raw_handle());
    }
}
