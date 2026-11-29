// SPDX-License-Identifier: Apache-2.0

use std::fs::File;
use std::io;
use std::sync::Arc;

use crate::native::MemoryExport;
use vm_memory::mmap::MmapRegionBuilder;
use vm_memory::{FileOffset, GuestAddress, GuestMemoryMmap, GuestRegionMmap};

/// Map the parent's raw backing descriptions into this process.
///
/// # Safety
/// Backing extents must remain committed and stable until the server retires all
/// views. Host aliases must synchronize conflicting accesses; guest CPU accesses
/// follow the virtio shared-memory contract.
#[allow(unsafe_code)]
pub unsafe fn map_memory(export: MemoryExport) -> io::Result<GuestMemoryMmap> {
    let files = export
        .resources
        .into_iter()
        .map(|fd| Arc::new(File::from(fd)))
        .collect::<Vec<_>>();
    let mut regions = Vec::with_capacity(export.views.len());
    for view in export.views {
        let file = files
            .get(view.resource as usize)
            .ok_or(io::ErrorKind::InvalidInput)?;
        let len = usize::try_from(view.len).map_err(|_| io::ErrorKind::InvalidInput)?;
        let file_len = file
            .metadata()
            .map_err(|e| io::Error::new(e.kind(), format!("RAM metadata: {e}")))?
            .len();
        if len == 0
            || view
                .offset
                .checked_add(view.len)
                .is_none_or(|end| end > file_len)
        {
            return Err(io::ErrorKind::InvalidInput.into());
        }
        let map = MmapRegionBuilder::new(len)
            .with_file_offset(FileOffset::from_arc(Arc::clone(file), view.offset))
            .with_mmap_prot(libc::PROT_READ | libc::PROT_WRITE)
            .with_mmap_flags(libc::MAP_SHARED)
            .build()
            .map_err(|e| io::Error::other(format!("map shared RAM: {e}")))?;
        regions.push(
            GuestRegionMmap::new(map, GuestAddress(view.gpa)).ok_or(io::ErrorKind::InvalidInput)?,
        );
    }
    GuestMemoryMmap::from_regions(regions).map_err(io::Error::other)
}
