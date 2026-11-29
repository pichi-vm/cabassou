// SPDX-FileCopyrightText: Advanced Micro Devices, Inc.
// SPDX-License-Identifier: Apache-2.0

//! Reusable virtio device logic, independent of a VMM or process transport.
//!
//! [`lifecycle::Device`] owns execution through consuming state transitions.
//! [`ring::Ring`] separately tracks queue lifecycle and enablement. Device
//! backends receive an activation capability that retains every spawned worker,
//! including when a later startup step fails.

pub mod device;
pub mod features;
pub mod kick;
pub mod lifecycle;
pub mod memory;
mod pause;
pub mod queue;
pub mod ring;
pub mod shared;

pub use device::{
    ActivateError, DeviceJoinError, VirtioActivate, VirtioDeviceHandle, VirtioDeviceHost,
    VirtioRunToken,
};
pub use features::{VIRTIO_F_RING_EVENT_IDX, VIRTIO_F_VERSION_1};
pub use kick::Kick;
pub use memory::{SharedVirtioMemory, VirtioMemory, VirtioMemoryError};
pub use queue::{
    DescriptorChain, Queue, QueueMemory, SharedQueueMemory, VIRTQ_DESC_F_NEXT, VIRTQ_DESC_F_WRITE,
};
