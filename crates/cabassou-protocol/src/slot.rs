// SPDX-License-Identifier: Apache-2.0
//! Runtime wire requests select consuming transitions on typed device owners.
use cabassou_virtio::lifecycle::{
    Backend, Device, Drained, Failed, Quiesced, Quiescing, Running, Stopping, Unconfigured,
};
use cabassou_virtio::{ActivateError, VirtioActivate};
use std::time::Duration;
fn invalid(message: &str) -> ActivateError {
    ActivateError::InvalidConfig(message.into())
}

/// The dynamic boundary needed by transports and the wire decoder. Each
/// variant owns a complete typed device; there is no independent active flag.
#[derive(Debug)]
pub(crate) enum Slot<B: Backend> {
    Unconfigured(Device<B, Unconfigured>),
    Running(Device<B, Running>),
    Quiescing(Device<B, Quiescing>),
    Quiesced(Device<B, Quiesced>),
    Stopping(Device<B, Stopping>),
    Failed(Device<B, Failed>),
    Vacant,
}
impl<B: Backend> Slot<B> {
    pub(crate) fn new(backend: B) -> Self {
        Self::Unconfigured(Device::new(backend))
    }
    fn take(&mut self) -> Self {
        std::mem::replace(self, Self::Vacant)
    }
    pub(crate) fn features(&self) -> u64 {
        match self {
            Self::Unconfigured(d) => d.features(),
            Self::Running(d) => d.features(),
            Self::Quiescing(d) => d.features(),
            Self::Quiesced(d) => d.features(),
            Self::Stopping(d) => d.features(),
            Self::Failed(d) => d.features(),
            Self::Vacant => unreachable!("device transition interrupted"),
        }
    }
    pub(crate) fn queue_max_sizes(&self) -> &[u16] {
        match self {
            Self::Unconfigured(d) => d.queue_max_sizes(),
            Self::Running(d) => d.queue_max_sizes(),
            Self::Quiescing(d) => d.queue_max_sizes(),
            Self::Quiesced(d) => d.queue_max_sizes(),
            Self::Stopping(d) => d.queue_max_sizes(),
            Self::Failed(d) => d.queue_max_sizes(),
            Self::Vacant => unreachable!("device transition interrupted"),
        }
    }
    pub(crate) fn read_config(&self, o: u64, data: &mut [u8]) {
        match self {
            Self::Unconfigured(d) => d.read_config(o, data),
            Self::Running(d) => d.read_config(o, data),
            Self::Quiescing(d) => d.read_config(o, data),
            Self::Quiesced(d) => d.read_config(o, data),
            Self::Stopping(d) => d.read_config(o, data),
            Self::Failed(d) => d.read_config(o, data),
            Self::Vacant => unreachable!("device transition interrupted"),
        }
    }
    pub(crate) fn write_config(&mut self, o: u64, data: &[u8]) {
        match self {
            Self::Unconfigured(d) => d.write_config(o, data),
            Self::Running(d) => d.write_config(o, data),
            Self::Quiescing(d) => d.write_config(o, data),
            Self::Quiesced(d) => d.write_config(o, data),
            Self::Stopping(d) => d.write_config(o, data),
            Self::Failed(d) => d.write_config(o, data),
            Self::Vacant => (),
        }
    }
    pub(crate) fn drained(&mut self) -> Result<Drained<'_>, ActivateError> {
        match self {
            Self::Quiesced(device) => Ok(device.drained()),
            Self::Unconfigured(d) => Ok(d.drained()),
            _ => Err(invalid("device has not drained")),
        }
    }
    pub(crate) fn active(&self) -> bool {
        !matches!(self, Self::Unconfigured(_))
    }
    pub(crate) fn start(&mut self, activation: VirtioActivate) -> Result<(), ActivateError> {
        let features = activation.negotiated_features();
        let device = match self.take() {
            Self::Unconfigured(d) => d,
            other => {
                *self = other;
                return Err(invalid("device already started"));
            }
        };
        let device = match device.configure(features) {
            Ok(d) => d,
            Err((d, e)) => {
                *self = Self::Unconfigured(d);
                return Err(e);
            }
        };
        match device.start(activation) {
            Ok(d) => {
                *self = Self::Running(d);
                Ok(())
            }
            Err((d, e)) => {
                *self = Self::Failed(d);
                Err(e)
            }
        }
    }
    pub(crate) fn quiesce(&mut self) -> Result<(), ActivateError> {
        let d = match self.take() {
            Self::Running(d) => d.request_quiesce(),
            Self::Quiescing(d) => d,
            other @ (Self::Quiesced(_) | Self::Unconfigured(_)) => {
                *self = other;
                return Ok(());
            }
            other => {
                *self = other;
                return Err(invalid("device cannot drain"));
            }
        };
        match d.finish(Duration::from_secs(5)) {
            Ok(d) => {
                *self = Self::Quiesced(d);
                Ok(())
            }
            Err((d, e)) => {
                *self = Self::Quiescing(d);
                Err(e)
            }
        }
    }
    pub(crate) fn resume(&mut self) -> Result<(), ActivateError> {
        match self.take() {
            Self::Quiesced(d) => match d.resume() {
                Ok(d) => {
                    *self = Self::Running(d);
                    Ok(())
                }
                Err((d, e)) => {
                    *self = Self::Quiescing(d);
                    Err(e)
                }
            },
            other @ (Self::Running(_) | Self::Unconfigured(_)) => {
                *self = other;
                Ok(())
            }
            other => {
                *self = other;
                Err(invalid("device cannot resume before drain"))
            }
        }
    }
    pub(crate) fn request_stop(&mut self) {
        *self = match self.take() {
            Self::Running(d) => Self::Stopping(d.request_stop()),
            Self::Quiescing(d) => Self::Stopping(d.request_stop()),
            Self::Quiesced(d) => Self::Stopping(d.request_stop()),
            other => other,
        };
    }
    pub(crate) fn reset(&mut self) -> Result<(), ActivateError> {
        self.request_stop();
        match self.take() {
            Self::Stopping(d) => match d.join() {
                Ok(d) => {
                    *self = Self::Unconfigured(d);
                    Ok(())
                }
                Err((d, e)) => {
                    *self = Self::Failed(d);
                    Err(e)
                }
            },
            Self::Unconfigured(d) => match d.reset() {
                Ok(d) => {
                    *self = Self::Unconfigured(d);
                    Ok(())
                }
                Err((d, error)) => {
                    *self = Self::Unconfigured(d);
                    Err(error)
                }
            },
            other => {
                *self = other;
                Err(invalid(
                    "device cannot reset after failed activation or retirement",
                ))
            }
        }
    }
}
