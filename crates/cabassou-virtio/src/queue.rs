// SPDX-FileCopyrightText: Advanced Micro Devices, Inc.
// SPDX-License-Identifier: Apache-2.0

//! Split virtqueue implementation for virtio devices.
//!
//! Provides the [`Queue`] struct for descriptor chain walking, available ring
//! consumption, and used ring production against guest memory.

use std::num::Wrapping;
use std::sync::atomic::{AtomicBool, AtomicU16, Ordering, fence};
use std::sync::{Arc, Mutex};

use crate::shared::{SharedAccess, SharedMemory, SharedMemoryError, SharedRange};
use vm_memory::{Address, GuestAddress};

/// Descriptor flag: buffer continues via `next` field.
pub const VIRTQ_DESC_F_NEXT: u16 = 1;

/// Descriptor flag: buffer is device-writable (otherwise device-readable).
pub const VIRTQ_DESC_F_WRITE: u16 = 2;

/// A single descriptor chain entry popped from the available ring.
#[derive(Debug, Clone)]
pub struct DescriptorChain {
    /// Index of this descriptor in the descriptor table (head index for `add_used`).
    pub index: u16,
    /// Guest physical address of the buffer.
    pub addr: GuestAddress,
    /// Length of the buffer in bytes.
    pub len: u32,
    /// Descriptor flags (`VIRTQ_DESC_F_NEXT`, `VIRTQ_DESC_F_WRITE`).
    pub flags: u16,
    /// Index of the next descriptor if `VIRTQ_DESC_F_NEXT` is set.
    pub next: u16,
    /// Base GPA of the descriptor table (for following chains).
    pub desc_table: GuestAddress,
}

impl DescriptorChain {
    /// Follow the chain to the next descriptor, if `VIRTQ_DESC_F_NEXT` is set.
    pub fn next_desc<M: QueueMemory>(&self, mem: &M) -> Option<DescriptorChain> {
        if self.flags & VIRTQ_DESC_F_NEXT == 0 {
            return None;
        }
        let desc_offset = (self.next as u64) * 16;
        let desc_addr = self.desc_table.unchecked_add(desc_offset);
        let addr = mem.read_u64(desc_addr)?;
        let len = mem.read_u32(desc_addr.unchecked_add(8))?;
        let flags = mem.read_u16(desc_addr.unchecked_add(12))?;
        let next = mem.read_u16(desc_addr.unchecked_add(14))?;
        Some(DescriptorChain {
            index: self.next,
            addr: GuestAddress(addr),
            len,
            flags,
            next,
            desc_table: self.desc_table,
        })
    }
}

/// Memory access needed by split virtqueue metadata.
pub trait QueueMemory: Send + Sync {
    fn read_u16(&self, addr: GuestAddress) -> Option<u16>;

    fn read_u32(&self, addr: GuestAddress) -> Option<u32>;

    fn read_u64(&self, addr: GuestAddress) -> Option<u64>;

    fn write_u16(&self, addr: GuestAddress, value: u16) -> Option<()>;

    fn write_u32(&self, addr: GuestAddress, value: u32) -> Option<()>;
}

/// Fail-closed virtqueue metadata memory used when no backend capability exists.
#[derive(Debug, Clone, Copy)]
pub struct NullQueueMemory;

impl QueueMemory for NullQueueMemory {
    fn read_u16(&self, _addr: GuestAddress) -> Option<u16> {
        None
    }

    fn read_u32(&self, _addr: GuestAddress) -> Option<u32> {
        None
    }

    fn read_u64(&self, _addr: GuestAddress) -> Option<u64> {
        None
    }

    fn write_u16(&self, _addr: GuestAddress, _value: u16) -> Option<()> {
        None
    }

    fn write_u32(&self, _addr: GuestAddress, _value: u32) -> Option<()> {
        None
    }
}

impl<T: QueueMemory + ?Sized> QueueMemory for Arc<T> {
    fn read_u16(&self, addr: GuestAddress) -> Option<u16> {
        (**self).read_u16(addr)
    }

    fn read_u32(&self, addr: GuestAddress) -> Option<u32> {
        (**self).read_u32(addr)
    }

    fn read_u64(&self, addr: GuestAddress) -> Option<u64> {
        (**self).read_u64(addr)
    }

    fn write_u16(&self, addr: GuestAddress, value: u16) -> Option<()> {
        (**self).write_u16(addr, value)
    }

    fn write_u32(&self, addr: GuestAddress, value: u32) -> Option<()> {
        (**self).write_u32(addr, value)
    }
}

/// Virtqueue metadata access backed by attachment-scoped shared memory.
#[derive(Clone)]
pub struct SharedQueueMemory {
    capabilities: Vec<Arc<dyn SharedMemory>>,
}

impl std::fmt::Debug for SharedQueueMemory {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SharedQueueMemory")
            .field("capability_count", &self.capabilities.len())
            .finish()
    }
}

impl SharedQueueMemory {
    pub fn new(capabilities: Vec<Arc<dyn SharedMemory>>) -> Self {
        Self { capabilities }
    }

    fn region(
        &self,
        addr: GuestAddress,
        size: usize,
        access: SharedAccess,
    ) -> Result<crate::shared::SharedRegion, SharedMemoryError> {
        let mut error = SharedMemoryError::Unsupported;
        for capability in &self.capabilities {
            match capability.region(SharedRange {
                gpa: addr.raw_value(),
                size: size as u64,
                access,
            }) {
                Ok(region) => return Ok(region),
                Err(last) => error = last,
            }
        }
        Err(error)
    }
}
impl QueueMemory for SharedQueueMemory {
    fn read_u16(&self, addr: GuestAddress) -> Option<u16> {
        self.region(addr, size_of::<u16>(), SharedAccess::ReadOnly)
            .ok()?
            .load_u16(0)
            .ok()
    }
    fn read_u32(&self, addr: GuestAddress) -> Option<u32> {
        self.region(addr, size_of::<u32>(), SharedAccess::ReadOnly)
            .ok()?
            .load_u32(0)
            .ok()
    }
    fn read_u64(&self, addr: GuestAddress) -> Option<u64> {
        self.region(addr, size_of::<u64>(), SharedAccess::ReadOnly)
            .ok()?
            .load_u64(0)
            .ok()
    }
    fn write_u16(&self, addr: GuestAddress, value: u16) -> Option<()> {
        self.region(addr, size_of::<u16>(), SharedAccess::WriteOnly)
            .ok()?
            .store_u16(0, value)
            .ok()
    }
    fn write_u32(&self, addr: GuestAddress, value: u32) -> Option<()> {
        self.region(addr, size_of::<u32>(), SharedAccess::WriteOnly)
            .ok()?
            .store_u32(0, value)
            .ok()
    }
}

/// Control-plane state for one ring. Configuration changes and stopping must
/// follow the host's drain barrier; stopping alone does not drain admitted I/O.
/// The fast path reads atomics, locking only when adopting new configuration.
#[derive(Debug, Default)]
pub(crate) struct QueueControl {
    pub(crate) started: AtomicBool,
    pub(crate) enabled: AtomicBool,
    pub(crate) domain: Mutex<Option<std::sync::Weak<crate::pause::Barrier>>>,
    progress: AtomicU16,
    pending: Mutex<Option<Queue>>,
    updated: AtomicBool,
}

impl QueueControl {
    pub(crate) fn started(&self) -> bool {
        self.started.load(Ordering::Acquire)
    }

    /// Sample only after draining the queue's admitted work.
    pub(crate) fn base(&self) -> u16 {
        self.progress.load(Ordering::Acquire)
    }

    /// Replace a stopped ring's configuration without resetting device state.
    pub(crate) fn configure(&self, mut queue: Queue) {
        queue.control = None;
        queue.pause = None;
        self.progress.store(queue.next_avail.0, Ordering::Release);
        *self.pending.lock().unwrap() = Some(queue);
        self.updated.store(true, Ordering::Release);
    }
}

/// Geometry and cursors supplied before a queue becomes a worker endpoint.
/// This value carries no live queue or lifecycle authority.
#[derive(Clone, Copy, Debug, Default)]
pub struct QueueConfig {
    pub size: u16,
    pub desc_table: GuestAddress,
    pub avail_ring: GuestAddress,
    pub used_ring: GuestAddress,
    pub next_avail: u16,
    pub next_used: u16,
}

/// Unique worker endpoint.
///
/// ```compile_fail
/// fn duplicate(queue: cabassou_virtio::Queue) { let _ = queue.clone(); }
/// ```
/// ```compile_fail
/// fn edit(queue: &mut cabassou_virtio::Queue) { queue.size = 16; }
/// ```
///
/// Geometry cannot be edited and cursors cannot be
/// cloned while a worker owns the queue. A stopped `Ring` installs changes.
#[derive(Debug)]
pub struct Queue {
    pub(crate) max_size: u16,
    pub(crate) size: u16,
    pub(crate) desc_table: GuestAddress,
    pub(crate) avail_ring: GuestAddress,
    pub(crate) used_ring: GuestAddress,
    pub(crate) next_avail: Wrapping<u16>,
    pub(crate) next_used: Wrapping<u16>,
    control: Option<Arc<QueueControl>>,
    pause: Option<Arc<AtomicBool>>,
}

impl Queue {
    /// Construct an independent endpoint with validated split-ring geometry.
    /// Memory admission remains the caller's responsibility; accesses use the
    /// supplied `QueueMemory` capability and can fail when backing is absent.
    pub fn from_config(max: u16, config: QueueConfig) -> Result<Self, crate::ActivateError> {
        let queue = Self {
            max_size: max,
            size: config.size,
            desc_table: config.desc_table,
            avail_ring: config.avail_ring,
            used_ring: config.used_ring,
            next_avail: Wrapping(config.next_avail),
            next_used: Wrapping(config.next_used),
            control: None,
            pause: None,
        };
        if !queue.is_valid(u64::MAX) {
            return Err(crate::ActivateError::InvalidConfig(
                "invalid queue geometry".into(),
            ));
        }
        Ok(queue)
    }
    pub fn size(&self) -> u16 {
        self.size
    }
    pub fn desc_table(&self) -> GuestAddress {
        self.desc_table
    }
    pub fn avail_ring(&self) -> GuestAddress {
        self.avail_ring
    }
    pub fn used_ring(&self) -> GuestAddress {
        self.used_ring
    }

    /// Stop new admissions while the host drains already consumed requests.
    pub(crate) fn pause_with(
        &mut self,
        barrier: &Arc<crate::pause::Barrier>,
    ) -> Result<(), crate::ActivateError> {
        if let Some(control) = &self.control {
            let mut domain = control.domain.lock().unwrap();
            if domain.as_ref().and_then(std::sync::Weak::upgrade).is_some() {
                return Err(crate::ActivateError::InvalidConfig(
                    "ring already belongs to an execution domain".into(),
                ));
            }
            *domain = Some(Arc::downgrade(barrier));
        }
        self.pause = Some(Arc::clone(&barrier.requested));
        Ok(())
    }

    /// Bind a queue to an independently controlled ring. Configuration is
    /// adopted at the next admission, after the host has drained old work.
    pub(crate) fn control_with(&mut self, control: Arc<QueueControl>) {
        self.control = Some(control);
    }

    /// Disabled TX queues complete requests without executing them; disabled
    /// RX queues retain their buffers. The device applies that distinction.
    pub fn enabled(&self) -> bool {
        self.control
            .as_ref()
            .is_none_or(|control| control.enabled.load(Ordering::Acquire))
    }

    /// Create a new queue with the given maximum size.
    pub(crate) fn new(max_size: u16) -> Self {
        Self {
            max_size,
            size: max_size,
            desc_table: GuestAddress(0),
            avail_ring: GuestAddress(0),
            used_ring: GuestAddress(0),
            next_avail: Wrapping(0),
            control: None,
            pause: None,
            next_used: Wrapping(0),
        }
    }

    /// Validate that the queue configuration is usable.
    ///
    /// Checks: size is non-zero and power of 2, size <= max_size, ring GPAs
    /// are properly aligned, and all ring regions fit within `mem_size`.
    pub fn is_valid(&self, mem_size: u64) -> bool {
        let size = self.size as u64;

        // Size must be non-zero, power of 2, and within max.
        if self.size == 0 || (self.size & (self.size - 1)) != 0 || self.size > self.max_size {
            return false;
        }

        let desc = self.desc_table.raw_value();
        let avail = self.avail_ring.raw_value();
        let used = self.used_ring.raw_value();

        // Alignment: desc 16-byte, avail 2-byte, used 4-byte.
        if !desc.is_multiple_of(16) || !avail.is_multiple_of(2) || !used.is_multiple_of(4) {
            return false;
        }

        // Ring regions must fit within guest memory.
        // Descriptor table: 16 bytes per entry.
        [
            (desc, size * 16),
            (avail, 6 + 2 * size),
            (used, 6 + 8 * size),
        ]
        .into_iter()
        .all(|(base, len)| base.checked_add(len).is_some_and(|end| end <= mem_size))
    }

    /// Pop the next available descriptor chain, if any.
    ///
    /// Returns `None` if the available ring is empty (next_avail == avail_idx).
    pub fn pop<M: QueueMemory>(&mut self, mem: &M) -> Option<DescriptorChain> {
        if self
            .pause
            .as_ref()
            .is_some_and(|pause| pause.load(Ordering::Acquire))
        {
            return None;
        }
        if let Some(control) = &self.control {
            if !control.started() {
                return None;
            }
            if control.updated.swap(false, Ordering::Acquire) {
                let mut next = control.pending.lock().unwrap().take()?;
                next.control = self.control.take();
                next.pause = self.pause.take();
                *self = next;
            }
        }
        // Read avail_idx from avail ring (offset 2).
        let avail_idx = mem.read_u16(self.avail_ring.unchecked_add(2))?;

        // Nothing available.
        if self.next_avail == Wrapping(avail_idx) {
            return None;
        }

        // Observe the driver's descriptor and buffer writes before consuming them.
        fence(Ordering::Acquire);

        // Read descriptor index from the available ring.
        // ring[] starts at offset 4, each entry is u16.
        let ring_offset = 4 + 2 * (self.next_avail.0 % self.size) as u64;
        let desc_idx = mem.read_u16(self.avail_ring.unchecked_add(ring_offset))?;

        // Read the descriptor from the descriptor table.
        // Each descriptor is 16 bytes: addr(8) + len(4) + flags(2) + next(2).
        let desc_offset = (desc_idx as u64) * 16;
        let desc_addr = self.desc_table.unchecked_add(desc_offset);

        let addr = mem.read_u64(desc_addr)?;
        let len = mem.read_u32(desc_addr.unchecked_add(8))?;
        let flags = mem.read_u16(desc_addr.unchecked_add(12))?;
        let next = mem.read_u16(desc_addr.unchecked_add(14))?;

        self.next_avail += Wrapping(1);
        if let Some(control) = &self.control {
            control.progress.store(self.next_avail.0, Ordering::Release);
        }

        Some(DescriptorChain {
            index: desc_idx,
            addr: GuestAddress(addr),
            len,
            flags,
            next,
            desc_table: self.desc_table,
        })
    }

    /// Write a completed descriptor back to the used ring.
    pub fn add_used<M: QueueMemory>(&mut self, mem: &M, desc_index: u16, len: u32) {
        // Used ring layout: flags(2) + idx(2) + ring[size](id(4)+len(4)) + avail_event(2).
        // Each used element is 8 bytes: id (u32) + len (u32).
        let ring_offset = 4 + 8 * (self.next_used.0 % self.size) as u64;
        let elem_addr = self.used_ring.unchecked_add(ring_offset);

        // Write used element: id then len.
        let _ = mem.write_u32(elem_addr, desc_index as u32);
        let _ = mem.write_u32(elem_addr.unchecked_add(4), len);

        self.next_used += Wrapping(1);

        // Publish buffer and used-entry writes before the driver observes used_idx.
        fence(Ordering::Release);
        let _ = mem.write_u16(self.used_ring.unchecked_add(2), self.next_used.0);

        // Update avail_event: tell the driver to notify us when it adds more
        // descriptors past what we've already seen. Without this, drivers using
        // VIRTIO_F_RING_EVENT_IDX suppress kicks after the first descriptor.
        let avail_event_offset = 4 + 8 * self.size as u64;
        let _ = mem.write_u16(
            self.used_ring.unchecked_add(avail_event_offset),
            self.next_avail.0,
        );

        // Order avail_event before the next avail_idx read to avoid a lost kick.
        fence(Ordering::SeqCst);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::shared::{AddressRange, MappedSharedMemory, SharedAccess, SharedMemoryRequirement};
    use vm_memory::{Address, Bytes, GuestMemoryMmap};

    const QUEUE_SIZE: u16 = 16;

    /// Build guest memory and return (mem, desc_table_gpa, avail_ring_gpa, used_ring_gpa).
    fn setup_queue_memory(
        _queue_size: u16,
    ) -> (GuestMemoryMmap, GuestAddress, GuestAddress, GuestAddress) {
        // Layout: desc_table at 0x100 (16-byte aligned), avail at 0x1000, used at 0x2000
        let mem_size: u64 = 0x10000;
        let mem = GuestMemoryMmap::from_ranges(&[(GuestAddress(0), mem_size as usize)]).unwrap();
        let desc = GuestAddress(0x100);
        let avail = GuestAddress(0x1000);
        let used = GuestAddress(0x2000);
        (mem, desc, avail, used)
    }

    fn make_valid_queue(queue_size: u16) -> Queue {
        let mut q = Queue::new(queue_size);
        q.size = queue_size;

        // Non-zero, properly aligned GPAs that fit within 0x10000
        q.desc_table = GuestAddress(0x100); // 16-byte aligned
        q.avail_ring = GuestAddress(0x1000); // 2-byte aligned
        q.used_ring = GuestAddress(0x2000); // 4-byte aligned
        q
    }

    fn shared_queue_memory(mem: &GuestMemoryMmap, base: u64, size: u64) -> SharedQueueMemory {
        SharedQueueMemory::new(vec![Arc::new(MappedSharedMemory::new(
            mem.clone(),
            SharedMemoryRequirement {
                range: AddressRange { base, size },
                access: SharedAccess::ReadWrite,
            },
        ))])
    }

    // --- Queue::new tests ---

    #[test]
    fn test_new_defaults() {
        let q = Queue::new(256);
        assert_eq!(q.max_size, 256);
        assert_eq!(q.size, 256);

        assert_eq!(q.desc_table, GuestAddress(0));
        assert_eq!(q.avail_ring, GuestAddress(0));
        assert_eq!(q.used_ring, GuestAddress(0));
        assert_eq!(q.next_avail, Wrapping(0));
        assert_eq!(q.next_used, Wrapping(0));
    }

    // --- Queue::is_valid tests ---

    #[test]
    fn test_valid_queue() {
        let q = make_valid_queue(QUEUE_SIZE);
        // mem_size = 0x10000, all addresses fit
        assert!(q.is_valid(0x10000));
    }

    #[test]
    fn test_invalid_zero_size() {
        let mut q = make_valid_queue(QUEUE_SIZE);
        q.size = 0;
        assert!(!q.is_valid(0x10000));
    }

    #[test]
    fn test_invalid_non_power_of_2() {
        let mut q = make_valid_queue(QUEUE_SIZE);
        q.size = 3; // not a power of 2
        assert!(!q.is_valid(0x10000));
    }

    #[test]
    fn test_invalid_size_exceeds_max() {
        let mut q = make_valid_queue(QUEUE_SIZE);
        q.size = QUEUE_SIZE + 1; // > max_size (also not power of 2, but tests max check)
        assert!(!q.is_valid(0x10000));
    }

    #[test]
    fn test_valid_zero_desc_gpa() {
        let mut q = make_valid_queue(QUEUE_SIZE);
        q.desc_table = GuestAddress(0);
        assert!(q.is_valid(0x10000));
    }

    #[test]
    fn test_invalid_desc_alignment() {
        let mut q = make_valid_queue(QUEUE_SIZE);
        q.desc_table = GuestAddress(0x1001); // not 16-byte aligned
        assert!(!q.is_valid(0x10000));
    }

    #[test]
    fn test_invalid_avail_alignment() {
        let mut q = make_valid_queue(QUEUE_SIZE);
        q.avail_ring = GuestAddress(0x1001); // not 2-byte aligned
        assert!(!q.is_valid(0x10000));
    }

    #[test]
    fn test_invalid_used_alignment() {
        let mut q = make_valid_queue(QUEUE_SIZE);
        q.used_ring = GuestAddress(0x2001); // not 4-byte aligned
        assert!(!q.is_valid(0x10000));
    }

    #[test]
    fn test_invalid_gpa_exceeds_mem() {
        let mut q = make_valid_queue(QUEUE_SIZE);
        q.desc_table = GuestAddress(0x10000); // at the edge, ring extends past
        assert!(!q.is_valid(0x10000));
    }

    // --- Queue::pop tests ---

    #[test]
    fn test_pop_empty() {
        let (mem, desc, avail, used) = setup_queue_memory(QUEUE_SIZE);
        let mut q = make_valid_queue(QUEUE_SIZE);
        q.desc_table = desc;
        q.avail_ring = avail;
        q.used_ring = used;

        // avail_idx is 0, next_avail is 0 -> empty
        // Write avail_idx = 0 at avail_ring + 2
        mem.write_obj::<u16>(0, avail.unchecked_add(2)).unwrap();

        let shared = shared_queue_memory(&mem, 0, 0x4000);
        assert!(q.pop(&shared).is_none());
    }

    #[test]
    fn test_pop_returns_descriptor() {
        let (mem, desc, avail, used) = setup_queue_memory(QUEUE_SIZE);
        let mut q = make_valid_queue(QUEUE_SIZE);
        q.desc_table = desc;
        q.avail_ring = avail;
        q.used_ring = used;

        // Write a descriptor at index 0: addr=0x5000, len=128, flags=WRITE, next=0
        let desc_addr: u64 = 0x5000;
        let desc_len: u32 = 128;
        let desc_flags: u16 = VIRTQ_DESC_F_WRITE;
        let desc_next: u16 = 0;

        mem.write_obj(desc_addr, desc.unchecked_add(0)).unwrap(); // addr
        mem.write_obj(desc_len, desc.unchecked_add(8)).unwrap(); // len
        mem.write_obj(desc_flags, desc.unchecked_add(12)).unwrap(); // flags
        mem.write_obj(desc_next, desc.unchecked_add(14)).unwrap(); // next

        // Write avail ring: ring[0] = 0 (descriptor index), idx = 1
        mem.write_obj::<u16>(0, avail.unchecked_add(4)).unwrap(); // ring[0] = desc idx 0
        mem.write_obj::<u16>(1, avail.unchecked_add(2)).unwrap(); // avail_idx = 1

        let shared = shared_queue_memory(&mem, 0, 0x4000);
        let chain = q.pop(&shared).expect("should return a descriptor");
        assert_eq!(chain.addr, GuestAddress(0x5000));
        assert_eq!(chain.len, 128);
        assert_eq!(chain.flags, VIRTQ_DESC_F_WRITE);
        assert_eq!(q.next_avail, Wrapping(1));
    }

    #[test]
    fn test_pop_returns_descriptor_through_shared_memory() {
        let (mem, desc, avail, used) = setup_queue_memory(QUEUE_SIZE);
        let shared = SharedQueueMemory::new(vec![Arc::new(MappedSharedMemory::new(
            mem.clone(),
            SharedMemoryRequirement {
                range: AddressRange {
                    base: 0,
                    size: 0x4000,
                },
                access: SharedAccess::ReadWrite,
            },
        ))]);
        let mut q = make_valid_queue(QUEUE_SIZE);
        q.desc_table = desc;
        q.avail_ring = avail;
        q.used_ring = used;

        mem.write_obj::<u64>(0x5000, desc).unwrap();
        mem.write_obj::<u32>(128, desc.unchecked_add(8)).unwrap();
        mem.write_obj::<u16>(VIRTQ_DESC_F_WRITE, desc.unchecked_add(12))
            .unwrap();
        mem.write_obj::<u16>(0, desc.unchecked_add(14)).unwrap();
        mem.write_obj::<u16>(0, avail.unchecked_add(4)).unwrap();
        mem.write_obj::<u16>(1, avail.unchecked_add(2)).unwrap();

        let chain = q.pop(&shared).expect("shared queue memory should pop");
        assert_eq!(chain.addr, GuestAddress(0x5000));
        assert_eq!(chain.len, 128);
        assert_eq!(chain.flags, VIRTQ_DESC_F_WRITE);
        assert_eq!(q.next_avail, Wrapping(1));
    }

    #[test]
    fn test_pop_rejects_metadata_outside_shared_memory() {
        let (mem, desc, avail, used) = setup_queue_memory(QUEUE_SIZE);
        let shared = SharedQueueMemory::new(vec![Arc::new(MappedSharedMemory::new(
            mem.clone(),
            SharedMemoryRequirement {
                range: AddressRange {
                    base: 0x1000,
                    size: 0x1000,
                },
                access: SharedAccess::ReadWrite,
            },
        ))]);
        let mut q = make_valid_queue(QUEUE_SIZE);
        q.desc_table = desc;
        q.avail_ring = avail;
        q.used_ring = used;

        mem.write_obj::<u16>(0, avail.unchecked_add(4)).unwrap();
        mem.write_obj::<u16>(1, avail.unchecked_add(2)).unwrap();

        assert!(q.pop(&shared).is_none());
        assert_eq!(q.next_avail, Wrapping(0));
    }

    // --- Queue::add_used tests ---

    #[test]
    fn test_add_used() {
        let (mem, desc, avail, used) = setup_queue_memory(QUEUE_SIZE);
        let mut q = make_valid_queue(QUEUE_SIZE);
        q.desc_table = desc;
        q.avail_ring = avail;
        q.used_ring = used;

        let shared = shared_queue_memory(&mem, 0x2000, 0x1000);
        q.add_used(&shared, 0, 64);

        // used ring layout: flags(2) + idx(2) + ring[](id(4)+len(4))
        // After add_used: used_idx should be 1
        let used_idx: u16 = mem.read_obj(used.unchecked_add(2)).unwrap();
        assert_eq!(used_idx, 1);

        // Check ring[0]: id = 0, len = 64
        let ring_id: u32 = mem.read_obj(used.unchecked_add(4)).unwrap();
        let ring_len: u32 = mem.read_obj(used.unchecked_add(8)).unwrap();
        assert_eq!(ring_id, 0);
        assert_eq!(ring_len, 64);

        assert_eq!(q.next_used, Wrapping(1));
    }

    #[test]
    fn test_add_used_writes_through_shared_memory() {
        let (mem, desc, avail, used) = setup_queue_memory(QUEUE_SIZE);
        let shared = SharedQueueMemory::new(vec![Arc::new(MappedSharedMemory::new(
            mem.clone(),
            SharedMemoryRequirement {
                range: AddressRange {
                    base: 0x2000,
                    size: 0x1000,
                },
                access: SharedAccess::ReadWrite,
            },
        ))]);
        let mut q = make_valid_queue(QUEUE_SIZE);
        q.desc_table = desc;
        q.avail_ring = avail;
        q.used_ring = used;

        q.add_used(&shared, 0, 64);

        let used_idx: u16 = mem.read_obj(used.unchecked_add(2)).unwrap();
        let ring_id: u32 = mem.read_obj(used.unchecked_add(4)).unwrap();
        let ring_len: u32 = mem.read_obj(used.unchecked_add(8)).unwrap();
        assert_eq!(used_idx, 1);
        assert_eq!(ring_id, 0);
        assert_eq!(ring_len, 64);
        assert_eq!(q.next_used, Wrapping(1));
    }

    // --- Feature constants tests ---

    #[test]
    fn test_feature_constants() {
        use crate::features::*;
        assert_eq!(VIRTIO_F_VERSION_1, 1u64 << 32);
        assert_eq!(VIRTIO_F_RING_EVENT_IDX, 1u64 << 29);
        assert_eq!(TYPE_NET, 1);
        assert_eq!(TYPE_BLOCK, 2);
        assert_eq!(TYPE_CONSOLE, 3);
    }
}
