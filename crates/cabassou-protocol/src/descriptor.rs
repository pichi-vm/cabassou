// SPDX-License-Identifier: Apache-2.0

use crate::{DeviceDescriptor, wire};
use std::io;

impl DeviceDescriptor {
    pub fn device_id(&self) -> u32 {
        self.device_id
    }

    pub fn queue_max_sizes(&self) -> &[u16] {
        &self.queue_max_sizes
    }

    pub fn config_len(&self) -> usize {
        self.config_len
    }

    pub(crate) fn encode(&self) -> io::Result<Vec<u8>> {
        self.validate()?;
        let mut bytes = wire::state(self.device_id, self.config_len as u32);
        bytes.extend(
            self.queue_max_sizes
                .iter()
                .flat_map(|size| size.to_ne_bytes()),
        );
        Ok(bytes)
    }

    fn validate(&self) -> io::Result<()> {
        if self.device_id == 0
            || !(1..=256).contains(&self.queue_max_sizes.len())
            || self
                .queue_max_sizes
                .iter()
                .any(|size| !size.is_power_of_two())
            || self.config_len > 256
        {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "invalid device descriptor",
            ));
        }
        Ok(())
    }
}

impl TryFrom<&[u8]> for DeviceDescriptor {
    type Error = io::Error;

    fn try_from(mut bytes: &[u8]) -> io::Result<Self> {
        // Two u32 fields followed by one u16 per queue. Bound allocation before
        // parsing; vhost-user kick/call requests have an eight-bit queue index.
        if !(10..=520).contains(&bytes.len()) || !bytes.len().is_multiple_of(2) {
            return Err(io::ErrorKind::InvalidData.into());
        }
        let descriptor = Self {
            device_id: wire::take_u32(&mut bytes)?,
            config_len: wire::take_u32(&mut bytes)? as usize,
            queue_max_sizes: bytes
                .as_chunks::<2>()
                .0
                .iter()
                .map(|size| u16::from_ne_bytes(*size))
                .collect(),
        };
        descriptor.validate()?;
        Ok(descriptor)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn descriptor_wire_layout() {
        let mut bytes = wire::state(3, 12);
        bytes.extend([64u16, 256].into_iter().flat_map(u16::to_ne_bytes));
        let descriptor = DeviceDescriptor::try_from(bytes.as_slice()).unwrap();
        assert_eq!(descriptor.device_id(), 3);
        assert_eq!(descriptor.config_len(), 12);
        assert_eq!(descriptor.queue_max_sizes(), [64, 256]);
        assert_eq!(descriptor.encode().unwrap(), bytes);
    }

    #[test]
    fn reject_invalid_descriptors() {
        for (id, config_len, queues) in [
            (0, 12, vec![64]),
            (3, 257, vec![64]),
            (3, 12, vec![]),
            (3, 12, vec![0]),
            (3, 12, vec![63]),
            (3, 12, vec![64; 257]),
        ] {
            let mut bytes = wire::state(id, config_len);
            bytes.extend(queues.into_iter().flat_map(u16::to_ne_bytes));
            assert!(DeviceDescriptor::try_from(bytes.as_slice()).is_err());
        }
        for len in [0, 7, 9, 11, 521] {
            assert!(DeviceDescriptor::try_from(vec![0; len].as_slice()).is_err());
        }
        let mut bytes = wire::state(1, 256);
        bytes.extend([32768u16; 256].into_iter().flat_map(u16::to_ne_bytes));
        assert!(DeviceDescriptor::try_from(bytes.as_slice()).is_ok());
    }
}
