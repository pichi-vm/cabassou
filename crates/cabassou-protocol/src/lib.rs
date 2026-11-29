// SPDX-License-Identifier: Apache-2.0

//! Vhost-user device servers. Unix and ALPC are explicit transport choices;
//! both carry the same vhost-user messages and ordered native resources.

use std::io;

#[cfg(windows)]
pub mod alpc;
mod backend;
mod native;
#[cfg(feature = "standalone")]
pub mod program;
mod queue;
mod ring;
mod slot;
pub mod status;
#[cfg(unix)]
pub mod unix;
pub mod wire;

#[cfg(unix)]
pub use std::os::fd::{BorrowedFd as BorrowedResource, OwnedFd as Resource};
#[cfg(windows)]
pub use std::os::windows::io::{BorrowedHandle as BorrowedResource, OwnedHandle as Resource};

pub const MAX_MESSAGE: usize = 60 * 1024;
pub const MAX_RESOURCES: usize = 240;

#[derive(Debug)]
pub struct Message {
    pub bytes: Vec<u8>,
    pub resources: Vec<Resource>,
}

/// Framed messages and their native resources, without process-launch policy.
pub trait Channel: Send + std::fmt::Debug {
    fn send(&mut self, bytes: &[u8], resources: &[BorrowedResource<'_>]) -> io::Result<()>;
    /// `BrokenPipe` means the peer closed between complete messages. A
    /// truncated stream message returns `UnexpectedEof` instead.
    fn receive(&mut self) -> io::Result<Message>;
    fn try_clone(&self) -> io::Result<Box<dyn Channel>>;
    /// Wake blocked receivers and refuse further traffic on this connection.
    fn shutdown(&self) -> io::Result<()>;
}

#[derive(Debug, serde::Serialize)]
pub struct DeviceDescriptor {
    device_id: u32,
    queue_max_sizes: Vec<u16>,
    config_len: usize,
}

/// A device backend ready to negotiate with a vhost-user frontend.
#[derive(Debug)]
pub struct Server<B: cabassou_virtio::lifecycle::Backend> {
    backend: B,
}

impl<B: cabassou_virtio::lifecycle::Backend> Server<B> {
    pub fn new(backend: B) -> Self {
        Self { backend }
    }

    pub fn descriptor(&self) -> DeviceDescriptor {
        DeviceDescriptor {
            device_id: B::DEVICE_ID,
            queue_max_sizes: self.backend.queue_max_sizes().to_vec(),
            config_len: B::CONFIG_SIZE,
        }
    }

    /// Serve one connection, retaining workers and mappings until retirement.
    ///
    /// # Safety
    /// The frontend must keep transferred RAM backing committed and stable
    /// while mapped. Conflicting host accesses through aliases must be
    /// synchronized, or use atomic accesses covering exactly the same bytes.
    /// Shared-ISR aliases must use aligned atomic u32 accesses exclusively.
    #[allow(unsafe_code)]
    pub unsafe fn serve(self, channel: impl Channel + 'static) -> io::Result<()> {
        backend::serve(self.backend, Box::new(channel))
    }
}
