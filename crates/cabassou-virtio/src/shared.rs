// SPDX-FileCopyrightText: Advanced Micro Devices, Inc.
// SPDX-License-Identifier: Apache-2.0

//! Bounded guest-memory capabilities and device notifications.

use std::sync::{Arc, Mutex, RwLock, atomic::Ordering};
use vm_memory::{
    Address, Bytes, GuestAddress, GuestMemoryBackend, GuestMemoryMmap, GuestMemoryRegion,
};

/// A guest-physical address range.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AddressRange {
    pub base: u64,
    pub size: u64,
}

impl AddressRange {
    pub fn contains(&self, base: u64, size: u64) -> bool {
        let Some(container_end) = self.base.checked_add(self.size) else {
            return false;
        };
        let Some(end) = base.checked_add(size) else {
            return false;
        };
        base >= self.base && end <= container_end
    }

    fn end(&self) -> Option<u64> {
        self.base.checked_add(self.size)
    }

    fn subtract(&self, removed: AddressRange) -> Vec<AddressRange> {
        let Some(end) = self.end() else {
            return vec![*self];
        };
        let Some(removed_end) = removed.end() else {
            return vec![*self];
        };
        if removed_end <= self.base || removed.base >= end {
            return vec![*self];
        }

        let mut remaining = Vec::with_capacity(2);
        if removed.base > self.base {
            remaining.push(AddressRange {
                base: self.base,
                size: removed.base - self.base,
            });
        }
        if removed_end < end {
            remaining.push(AddressRange {
                base: removed_end,
                size: end - removed_end,
            });
        }
        remaining
    }
}

/// Access allowed through a shared-memory capability.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SharedAccess {
    ReadOnly,

    WriteOnly,

    ReadWrite,
}

impl SharedAccess {
    fn permits_read(self) -> bool {
        matches!(self, Self::ReadOnly | Self::ReadWrite)
    }

    fn permits_write(self) -> bool {
        matches!(self, Self::WriteOnly | Self::ReadWrite)
    }

    fn includes(self, requested: Self) -> bool {
        match requested {
            Self::ReadOnly => self.permits_read(),
            Self::WriteOnly => self.permits_write(),
            Self::ReadWrite => self.permits_read() && self.permits_write(),
        }
    }
}

/// Fixed shared-memory requirement declared by a device.
///
/// This is for device-owned shared ranges whose bounds are known at attach
/// time. Runtime virtio descriptor-buffer DMA is instead requested through
/// [`SharedMemory::region`] using guest-supplied GPAs.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SharedMemoryRequirement {
    pub range: AddressRange,
    pub access: SharedAccess,
}

/// Runtime shared range requested by a device protocol.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SharedRange {
    pub gpa: u64,
    pub size: u64,
    pub access: SharedAccess,
}

/// Error from attachment-scoped shared-memory access.
#[derive(Debug, thiserror::Error)]
pub enum SharedMemoryError {
    #[error("shared-memory range is outside the capability limits")]
    OutOfLimits,

    #[error("shared-memory range is not currently shared")]
    NotShared,

    #[error("shared-memory access is not permitted by the capability")]
    AccessDenied,

    #[error("shared-memory region access is outside the claimed range")]
    OutOfRange,

    #[error("shared-memory backing access failed: {0}")]
    Backing(String),

    #[error("shared-memory access is unsupported")]
    Unsupported,
}

/// Backend implementation for one claimed shared-memory region.
pub trait SharedRegionAccess: Send + Sync + std::fmt::Debug {
    fn read(&self, offset: u64, data: &mut [u8]) -> Result<(), SharedMemoryError>;

    fn write(&self, offset: u64, data: &[u8]) -> Result<(), SharedMemoryError>;
    fn load_u16(&self, _offset: u64) -> Result<u16, SharedMemoryError> {
        Err(SharedMemoryError::Unsupported)
    }

    fn load_u32(&self, _offset: u64) -> Result<u32, SharedMemoryError> {
        Err(SharedMemoryError::Unsupported)
    }

    fn load_u64(&self, _offset: u64) -> Result<u64, SharedMemoryError> {
        Err(SharedMemoryError::Unsupported)
    }

    fn store_u16(&self, _offset: u64, _value: u16) -> Result<(), SharedMemoryError> {
        Err(SharedMemoryError::Unsupported)
    }

    fn store_u32(&self, _offset: u64, _value: u32) -> Result<(), SharedMemoryError> {
        Err(SharedMemoryError::Unsupported)
    }
}

/// Opaque shared-memory region handle.
#[derive(Clone, Debug)]
pub struct SharedRegion {
    access: RegionAccess,
}

#[derive(Clone, Debug)]
enum RegionAccess {
    Mapped(MappedSharedRegion),
    Custom(Arc<dyn SharedRegionAccess>),
}

impl SharedRegion {
    pub fn new(access: Arc<dyn SharedRegionAccess>) -> Self {
        Self {
            access: RegionAccess::Custom(access),
        }
    }

    pub fn read(&self, offset: u64, data: &mut [u8]) -> Result<(), SharedMemoryError> {
        match &self.access {
            RegionAccess::Mapped(region) => region.read(offset, data),
            RegionAccess::Custom(region) => region.read(offset, data),
        }
    }

    pub fn write(&self, offset: u64, data: &[u8]) -> Result<(), SharedMemoryError> {
        match &self.access {
            RegionAccess::Mapped(region) => region.write(offset, data),
            RegionAccess::Custom(region) => region.write(offset, data),
        }
    }
    pub fn load_u16(&self, offset: u64) -> Result<u16, SharedMemoryError> {
        match &self.access {
            RegionAccess::Mapped(region) => region.load_u16(offset),
            RegionAccess::Custom(region) => region.load_u16(offset),
        }
    }
    pub fn load_u32(&self, offset: u64) -> Result<u32, SharedMemoryError> {
        match &self.access {
            RegionAccess::Mapped(region) => region.load_u32(offset),
            RegionAccess::Custom(region) => region.load_u32(offset),
        }
    }
    pub fn load_u64(&self, offset: u64) -> Result<u64, SharedMemoryError> {
        match &self.access {
            RegionAccess::Mapped(region) => region.load_u64(offset),
            RegionAccess::Custom(region) => region.load_u64(offset),
        }
    }
    pub fn store_u16(&self, offset: u64, value: u16) -> Result<(), SharedMemoryError> {
        match &self.access {
            RegionAccess::Mapped(region) => region.store_u16(offset, value),
            RegionAccess::Custom(region) => region.store_u16(offset, value),
        }
    }
    pub fn store_u32(&self, offset: u64, value: u32) -> Result<(), SharedMemoryError> {
        match &self.access {
            RegionAccess::Mapped(region) => region.store_u32(offset, value),
            RegionAccess::Custom(region) => region.store_u32(offset, value),
        }
    }
}

#[derive(Clone, Debug)]
struct MappedSharedRegion {
    memory: GuestMemoryMmap,
    access_lock: Arc<Mutex<()>>,
    gpa: u64,
    size: u64,
    access: SharedAccess,
}

impl SharedRegionAccess for MappedSharedRegion {
    fn read(&self, offset: u64, data: &mut [u8]) -> Result<(), SharedMemoryError> {
        if !self.access.permits_read() {
            return Err(SharedMemoryError::AccessDenied);
        }
        let addr = self.checked_access(offset, data.len())?;
        let _guard = self
            .access_lock
            .lock()
            .map_err(|_| SharedMemoryError::Backing("host memory access poisoned".into()))?;
        if let Ok(slice) = self.memory.get_slice(GuestAddress(addr), data.len()) {
            return slice
                .read_slice(data, 0)
                .map_err(|e| SharedMemoryError::Backing(e.to_string()));
        }
        self.memory
            .read(data, GuestAddress(addr))
            .map_err(|e| SharedMemoryError::Backing(e.to_string()))
            .map(|_| ())
    }

    fn write(&self, offset: u64, data: &[u8]) -> Result<(), SharedMemoryError> {
        if !self.access.permits_write() {
            return Err(SharedMemoryError::AccessDenied);
        }
        let addr = self.checked_access(offset, data.len())?;
        let _guard = self
            .access_lock
            .lock()
            .map_err(|_| SharedMemoryError::Backing("host memory access poisoned".into()))?;
        if let Ok(slice) = self.memory.get_slice(GuestAddress(addr), data.len()) {
            return slice
                .write_slice(data, 0)
                .map_err(|e| SharedMemoryError::Backing(e.to_string()));
        }
        self.memory
            .write(data, GuestAddress(addr))
            .map_err(|e| SharedMemoryError::Backing(e.to_string()))
            .map(|_| ())
    }
    fn load_u16(&self, offset: u64) -> Result<u16, SharedMemoryError> {
        if !self.access.permits_read() {
            return Err(SharedMemoryError::AccessDenied);
        }
        let addr = self.checked_access(offset, size_of::<u16>())?;
        let _guard = self
            .access_lock
            .lock()
            .map_err(|_| SharedMemoryError::Backing("host memory access poisoned".into()))?;
        self.memory
            .load::<u16>(GuestAddress(addr), Ordering::Relaxed)
            .map(u16::from_le)
            .map_err(|e| SharedMemoryError::Backing(e.to_string()))
    }

    fn load_u32(&self, offset: u64) -> Result<u32, SharedMemoryError> {
        if !self.access.permits_read() {
            return Err(SharedMemoryError::AccessDenied);
        }
        let addr = self.checked_access(offset, size_of::<u32>())?;
        let _guard = self
            .access_lock
            .lock()
            .map_err(|_| SharedMemoryError::Backing("host memory access poisoned".into()))?;
        self.memory
            .load::<u32>(GuestAddress(addr), Ordering::Relaxed)
            .map(u32::from_le)
            .map_err(|e| SharedMemoryError::Backing(e.to_string()))
    }

    fn load_u64(&self, offset: u64) -> Result<u64, SharedMemoryError> {
        if !self.access.permits_read() {
            return Err(SharedMemoryError::AccessDenied);
        }
        let addr = self.checked_access(offset, size_of::<u64>())?;
        let _guard = self
            .access_lock
            .lock()
            .map_err(|_| SharedMemoryError::Backing("host memory access poisoned".into()))?;
        self.memory
            .load::<u64>(GuestAddress(addr), Ordering::Relaxed)
            .map(u64::from_le)
            .map_err(|e| SharedMemoryError::Backing(e.to_string()))
    }

    fn store_u16(&self, offset: u64, value: u16) -> Result<(), SharedMemoryError> {
        if !self.access.permits_write() {
            return Err(SharedMemoryError::AccessDenied);
        }
        let addr = self.checked_access(offset, size_of::<u16>())?;
        let _guard = self
            .access_lock
            .lock()
            .map_err(|_| SharedMemoryError::Backing("host memory access poisoned".into()))?;
        self.memory
            .store(value.to_le(), GuestAddress(addr), Ordering::Relaxed)
            .map_err(|e| SharedMemoryError::Backing(e.to_string()))
    }

    fn store_u32(&self, offset: u64, value: u32) -> Result<(), SharedMemoryError> {
        if !self.access.permits_write() {
            return Err(SharedMemoryError::AccessDenied);
        }
        let addr = self.checked_access(offset, size_of::<u32>())?;
        let _guard = self
            .access_lock
            .lock()
            .map_err(|_| SharedMemoryError::Backing("host memory access poisoned".into()))?;
        self.memory
            .store(value.to_le(), GuestAddress(addr), Ordering::Relaxed)
            .map_err(|e| SharedMemoryError::Backing(e.to_string()))
    }
}

impl MappedSharedRegion {
    fn checked_access(&self, offset: u64, len: usize) -> Result<u64, SharedMemoryError> {
        let len = u64::try_from(len).map_err(|_| SharedMemoryError::OutOfRange)?;
        let end = offset
            .checked_add(len)
            .ok_or(SharedMemoryError::OutOfRange)?;
        if end > self.size {
            return Err(SharedMemoryError::OutOfRange);
        }
        self.gpa
            .checked_add(offset)
            .ok_or(SharedMemoryError::OutOfRange)
    }
}

/// Attachment-scoped shared-memory capability.
pub trait SharedMemory: Send + Sync {
    fn region(&self, range: SharedRange) -> Result<SharedRegion, SharedMemoryError>;
}

/// Backend-owned shared/private page state for one memory capability.
#[derive(Debug, Clone, Default)]
pub struct SharedMemoryState {
    shared: Arc<RwLock<Vec<AddressRange>>>,
}

impl SharedMemoryState {
    pub fn new(shared: Vec<AddressRange>) -> Self {
        Self {
            shared: Arc::new(RwLock::new(shared)),
        }
    }

    pub fn set_shared_ranges(&self, shared: Vec<AddressRange>) {
        *self.shared.write().expect("shared-memory state poisoned") = shared;
    }

    pub fn mark_shared(&self, range: AddressRange) {
        self.shared
            .write()
            .expect("shared-memory state poisoned")
            .push(range);
    }

    pub fn mark_private(&self, range: AddressRange) {
        let mut shared = self.shared.write().expect("shared-memory state poisoned");
        *shared = shared
            .iter()
            .flat_map(|existing| existing.subtract(range))
            .collect();
    }

    fn contains(&self, base: u64, size: u64) -> bool {
        self.shared
            .read()
            .expect("shared-memory state poisoned")
            .iter()
            .any(|shared| shared.contains(base, size))
    }
}

/// Standard-VM shared-memory capability over mapped guest RAM.
///
/// Confidential backends may use a different implementation that updates
/// `shared` when guest shared/private conversion exits are handled internally.
#[derive(Debug, Clone)]
pub struct MappedSharedMemory {
    memory: GuestMemoryMmap,
    access_lock: Arc<Mutex<()>>,
    limits: Vec<AddressRange>,
    access: SharedAccess,
    shared: SharedMemoryState,
}

impl MappedSharedMemory {
    pub fn new(memory: GuestMemoryMmap, requirement: SharedMemoryRequirement) -> Self {
        Self {
            memory,
            access_lock: Arc::default(),
            limits: vec![requirement.range],
            access: requirement.access,
            shared: SharedMemoryState::new(vec![requirement.range]),
        }
    }

    pub fn for_guest_memory(memory: GuestMemoryMmap, access: SharedAccess) -> Self {
        let limits = Self::guest_memory_ranges(&memory);
        Self {
            memory,
            access_lock: Arc::default(),
            access,
            shared: SharedMemoryState::new(limits.clone()),
            limits,
        }
    }

    pub fn with_shared_ranges(
        memory: GuestMemoryMmap,
        requirement: SharedMemoryRequirement,
        shared: Vec<AddressRange>,
    ) -> Self {
        Self {
            memory,
            access_lock: Arc::default(),
            limits: vec![requirement.range],
            access: requirement.access,
            shared: SharedMemoryState::new(shared),
        }
    }

    pub fn with_shared_state(
        memory: GuestMemoryMmap,
        requirement: SharedMemoryRequirement,
        shared: SharedMemoryState,
    ) -> Self {
        Self {
            memory,
            access_lock: Arc::default(),
            limits: vec![requirement.range],
            access: requirement.access,
            shared,
        }
    }

    fn guest_memory_ranges(memory: &GuestMemoryMmap) -> Vec<AddressRange> {
        memory
            .iter()
            .filter_map(|region| {
                let size = region.len();
                (size > 0).then(|| AddressRange {
                    base: region.start_addr().raw_value(),
                    size,
                })
            })
            .collect()
    }
}

impl SharedMemory for MappedSharedMemory {
    fn region(&self, range: SharedRange) -> Result<SharedRegion, SharedMemoryError> {
        if !self.access.includes(range.access) {
            return Err(SharedMemoryError::AccessDenied);
        }
        if !self
            .limits
            .iter()
            .any(|limit| limit.contains(range.gpa, range.size))
        {
            return Err(SharedMemoryError::OutOfLimits);
        }
        if !self.shared.contains(range.gpa, range.size) {
            return Err(SharedMemoryError::NotShared);
        }
        let size = usize::try_from(range.size).map_err(|_| SharedMemoryError::OutOfRange)?;
        if !self.memory.check_range(GuestAddress(range.gpa), size) {
            return Err(SharedMemoryError::OutOfRange);
        }
        Ok(SharedRegion {
            access: RegionAccess::Mapped(MappedSharedRegion {
                memory: self.memory.clone(),
                access_lock: Arc::clone(&self.access_lock),
                gpa: range.gpa,
                size: range.size,
                access: range.access,
            }),
        })
    }
}

/// A completion signal. Its owner decides how to notify the guest.
#[derive(Clone)]
pub struct Interrupt(Arc<dyn Fn() + Send + Sync>);
impl std::fmt::Debug for Interrupt {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_tuple("Interrupt").finish_non_exhaustive()
    }
}
impl Interrupt {
    pub fn from_fn(signal: impl Fn() + Send + Sync + 'static) -> Self {
        Self(Arc::new(signal))
    }
    pub fn signal(&self) {
        (self.0)();
    }
}

/// A queue wake counter, with no native registration authority.
pub trait WriteNotification: Send + Sync + std::fmt::Debug {
    fn read(&self) -> std::io::Result<u64>;
    fn write(&self, count: u64) -> std::io::Result<()>;
}
