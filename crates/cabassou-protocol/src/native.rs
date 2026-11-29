// SPDX-FileCopyrightText: Advanced Micro Devices, Inc.
// SPDX-License-Identifier: Apache-2.0

use crate::{Resource, status::NotificationState};
use cabassou_virtio::shared::WriteNotification;
use std::{io, sync::Arc};

#[derive(Clone, Copy, Debug)]
pub(crate) struct RamView {
    pub gpa: u64,
    pub len: u64,
    pub offset: u64,
    pub resource: u32,
}

pub(crate) struct MemoryExport {
    pub views: Vec<RamView>,
    pub resources: Vec<Resource>,
}

#[derive(Clone, Copy, Debug)]
pub(crate) enum NotificationRole {
    Wait,
    Signal,
}

/// Caller supplies the backing and aliasing guarantees of `Server::serve`.
#[allow(unsafe_code)]
pub(crate) unsafe fn map_memory(export: MemoryExport) -> io::Result<vm_memory::GuestMemoryMmap> {
    #[cfg(unix)]
    // SAFETY: the caller supplies the memory-admission contract.
    unsafe {
        crate::unix::memory::map_memory(export)
    }
    #[cfg(windows)]
    {
        use std::os::windows::io::AsHandle;
        use vm_memory::{GuestAddress, GuestMemoryMmap, GuestRegionMmap, MmapRegion};
        let mut regions = Vec::with_capacity(export.views.len());
        for view in &export.views {
            let section = export
                .resources
                .get(view.resource as usize)
                .ok_or(io::ErrorKind::InvalidInput)?;
            let len = usize::try_from(view.len).map_err(|_| io::ErrorKind::InvalidInput)?;
            // SAFETY: stable committed backing and synchronized host aliases
            // are established by the caller. The returned view owns its mapping.
            let map =
                unsafe { MmapRegion::from_mapping_handle(section.as_handle(), view.offset, len) }
                    .map_err(io::Error::other)?;
            regions.push(
                GuestRegionMmap::new(map, GuestAddress(view.gpa))
                    .ok_or(io::ErrorKind::InvalidInput)?,
            );
        }
        GuestMemoryMmap::from_regions(regions).map_err(io::Error::other)
    }
}

pub(crate) fn notification_endpoint(
    resource: Resource,
    role: NotificationRole,
) -> io::Result<Arc<dyn WriteNotification>> {
    #[cfg(target_os = "linux")]
    {
        let _ = role;
        Ok(Arc::new(Counter(std::fs::File::from(resource))))
    }
    #[cfg(target_os = "macos")]
    {
        crate::unix::notification::adopt(resource, role)
    }
    #[cfg(windows)]
    {
        let _ = role;
        Ok(Arc::new(Event(resource)))
    }
}

/// Caller guarantees exclusive aligned atomic access to the shared word.
#[allow(unsafe_code)]
pub(crate) unsafe fn adopt_notification_state(
    resource: Resource,
) -> io::Result<Arc<NotificationState>> {
    #[cfg(target_os = "linux")]
    {
        use nix::fcntl::{FcntlArg, SealFlag, fcntl};
        let seals = SealFlag::from_bits_retain(fcntl(&resource, FcntlArg::F_GET_SEALS)?);
        let file = std::fs::File::from(resource);
        if !seals.contains(SealFlag::F_SEAL_SHRINK | SealFlag::F_SEAL_GROW)
            || file.metadata()?.len() != 4096
        {
            return Err(io::ErrorKind::InvalidData.into());
        }
        // SAFETY: sealed extent and the caller's atomic-aliasing contract.
        unsafe { NotificationState::from_file(file).map(Arc::new) }
    }
    #[cfg(windows)]
    // SAFETY: the caller guarantees committed cacheable backing and atomic aliases.
    unsafe {
        NotificationState::from_section(resource).map(Arc::new)
    }
    #[cfg(target_os = "macos")]
    {
        let _ = resource;
        Err(io::ErrorKind::Unsupported.into())
    }
}

#[cfg(target_os = "linux")]
#[derive(Debug)]
struct Counter(std::fs::File);

#[cfg(target_os = "linux")]
impl WriteNotification for Counter {
    fn read(&self) -> io::Result<u64> {
        use io::Read;
        use nix::poll::{PollFd, PollFlags, PollTimeout, poll};
        use std::os::fd::AsFd;
        let mut bytes = [0; 8];
        loop {
            match (&self.0).read_exact(&mut bytes) {
                Ok(()) => return Ok(u64::from_ne_bytes(bytes)),
                Err(error) if error.kind() == io::ErrorKind::WouldBlock => {
                    let mut events = [PollFd::new(self.0.as_fd(), PollFlags::POLLIN)];
                    match poll(&mut events, PollTimeout::NONE) {
                        Err(nix::errno::Errno::EINTR) => continue,
                        result => {
                            result?;
                        }
                    }
                }
                Err(error) => return Err(error),
            }
        }
    }
    fn write(&self, count: u64) -> io::Result<()> {
        use io::Write;
        match (&self.0).write_all(&count.to_ne_bytes()) {
            // A saturated counter already contains a wake. Queue state, not
            // the eventfd count, determines the amount of work.
            Err(error) if error.kind() == io::ErrorKind::WouldBlock => Ok(()),
            result => result,
        }
    }
}

#[cfg(windows)]
#[derive(Debug)]
struct Event(Resource);

#[cfg(windows)]
#[allow(unsafe_code)]
impl WriteNotification for Event {
    fn read(&self) -> io::Result<u64> {
        use std::os::windows::io::AsRawHandle;
        use windows_sys::Win32::{
            Foundation::{WAIT_FAILED, WAIT_OBJECT_0},
            System::Threading::{INFINITE, WaitForSingleObject},
        };
        // SAFETY: the event handle remains owned throughout the wait.
        match unsafe { WaitForSingleObject(self.0.as_raw_handle(), INFINITE) } {
            WAIT_OBJECT_0 => Ok(1),
            WAIT_FAILED => Err(io::Error::last_os_error()),
            _ => Err(io::Error::other("unexpected notification wait result")),
        }
    }
    fn write(&self, _: u64) -> io::Result<()> {
        use std::os::windows::io::AsRawHandle;
        // SAFETY: the retained event was transferred with signal rights.
        if unsafe { windows_sys::Win32::System::Threading::SetEvent(self.0.as_raw_handle()) } == 0 {
            Err(io::Error::last_os_error())
        } else {
            Ok(())
        }
    }
}
