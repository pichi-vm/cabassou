// SPDX-FileCopyrightText: Advanced Micro Devices, Inc.
// SPDX-License-Identifier: Apache-2.0

use cabassou_virtio::queue::{Queue, QueueConfig};
use vm_memory::{GuestAddress, GuestMemoryBackend, GuestMemoryMmap};

#[derive(Clone, Debug, Default)]
pub(crate) struct Geometry {
    pub(crate) size: u16,
    pub(crate) desc: u64,
    pub(crate) avail: u64,
    pub(crate) used: u64,
}

pub(crate) fn admit(
    geometry: Geometry,
    max: u16,
    memory: &GuestMemoryMmap,
) -> std::io::Result<QueueConfig> {
    let config = QueueConfig {
        size: geometry.size,
        desc_table: GuestAddress(geometry.desc),
        avail_ring: GuestAddress(geometry.avail),
        used_ring: GuestAddress(geometry.used),
        ..Default::default()
    };
    if Queue::from_config(max, config).is_err()
        || ![
            (geometry.desc, 16 * usize::from(geometry.size)),
            (geometry.avail, 6 + 2 * usize::from(geometry.size)),
            (geometry.used, 6 + 8 * usize::from(geometry.size)),
        ]
        .into_iter()
        .all(|(gpa, len)| memory.check_range(GuestAddress(gpa), len))
    {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            "queue lies outside exported RAM",
        ));
    }
    Ok(config)
}
