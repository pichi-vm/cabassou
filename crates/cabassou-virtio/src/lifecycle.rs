// SPDX-FileCopyrightText: Advanced Micro Devices, Inc.
//! Device execution ownership. Wire adapters erase states only at their boundary.
//!
//! ```compile_fail
//! use cabassou_virtio::lifecycle::{Backend, Device, Running};
//! fn reset<B: Backend>(device: Device<B, Running>) { device.reset(); }
//! ```
//! ```compile_fail
//! use cabassou_virtio::lifecycle::{Backend, Device, Quiescing};
//! fn resume<B: Backend>(device: Device<B, Quiescing>) { device.resume(); }
//! ```
//! ```compile_fail
//! use cabassou_virtio::lifecycle::{Backend, Device, Quiesced};
//! fn resume_with_live_borrow<B: Backend>(mut device: Device<B, Quiesced>) {
//!     let proof = device.drained();
//!     device.resume();
//!     drop(proof);
//! }
//! ```
//! ```compile_fail
//! use cabassou_virtio::lifecycle::Activation;
//! fn retain_startup(activation: Activation<'_>) -> impl Send + 'static {
//!     activation
//! }
//! ```

use crate::pause::Barrier;
use crate::{
    ActivateError, DeviceJoinError, Kick, VirtioActivate, VirtioDeviceHandle, VirtioDeviceHost,
    VirtioRunToken,
};
use std::{
    io,
    sync::{Arc, atomic::Ordering},
    time::Duration,
};

/// Device logic; execution state lives in `Device`, not in each backend.
/// Workers must checkpoint between admitted requests, after publication and
/// releasing locks. `Activation` retains each spawned worker even on failure.
pub trait Backend: Send + 'static {
    const DEVICE_ID: u32;
    /// Size of the guest-visible device configuration in bytes.
    const CONFIG_SIZE: usize;
    fn queue_max_sizes(&self) -> &[u16];
    fn num_queues(&self) -> usize {
        self.queue_max_sizes().len()
    }
    fn features(&self) -> u64;
    fn activate(&mut self, activation: Activation<'_>) -> Result<(), ActivateError>;
    fn read_config(&self, offset: u64, data: &mut [u8]);
    fn write_config(&mut self, offset: u64, data: &[u8]);
    fn reset(&mut self) -> Result<(), ActivateError>;
}

/// Startup capability, constructed only by a configured device. It borrows
/// the execution owner's worker list, so a backend cannot retain it in a
/// worker or spawn through it after activation returns.
#[derive(Debug)]
pub struct Activation<'a> {
    inputs: VirtioActivate,
    workers: &'a mut Vec<VirtioDeviceHandle>,
}
impl Activation<'_> {
    pub fn negotiated_features(&self) -> u64 {
        self.inputs.negotiated_features()
    }
    pub fn queue_memory(&self) -> Arc<dyn crate::QueueMemory> {
        self.inputs.queue_memory()
    }
    pub fn buffer_memory(&self) -> Arc<dyn crate::VirtioMemory> {
        self.inputs.buffer_memory()
    }
    pub fn queue_interrupt(&self, i: usize) -> Option<crate::shared::Interrupt> {
        self.inputs.queue_interrupt(i)
    }
    pub fn take_queues(&mut self) -> Vec<crate::Queue> {
        self.inputs.take_queues()
    }
    pub fn take_queue_evts(&mut self) -> Vec<Kick> {
        self.inputs.take_queue_evts()
    }
    pub fn worker_count(&self) -> usize {
        self.workers.len()
    }
    pub fn spawn(
        &mut self,
        wake: Option<Kick>,
        run: Box<dyn FnOnce(VirtioRunToken) -> Result<(), DeviceJoinError> + Send>,
    ) -> Result<(), ActivateError> {
        let handle = self.inputs.host()?.spawn(run)?;
        let handle = if let Some(wake) = wake {
            handle.with_shutdown_wake(wake)
        } else {
            handle
        };
        self.workers.push(handle);
        Ok(())
    }
}

mod private {
    pub trait Sealed {}
}
pub trait State: private::Sealed {}
#[derive(Debug)]
pub struct Unconfigured;
#[derive(Debug)]
pub struct Configured {
    features: u64,
}
#[derive(Debug)]
pub struct Running(Execution);
#[derive(Debug)]
pub struct Quiescing(Execution);
#[derive(Debug)]
pub struct Quiesced(Execution);
#[derive(Debug)]
pub struct Stopping(Execution);
// A failed start or join never confers permission to resume or reset.
#[derive(Debug)]
pub struct Failed {
    _execution: Execution,
}
macro_rules! states {
    ($($s:ty),*) => { $(impl private::Sealed for $s {} impl State for $s {})* };
}
states!(
    Unconfigured,
    Configured,
    Running,
    Quiescing,
    Quiesced,
    Stopping,
    Failed
);

#[derive(Debug)]
pub struct Device<B: Backend, S: State> {
    // Retire workers before dropping their backend's resources.
    state: S,
    backend: B,
}
impl<B: Backend, S: State> Device<B, S> {
    fn transition<T: State>(self, state: T) -> Device<B, T> {
        Device {
            backend: self.backend,
            state,
        }
    }
    pub fn features(&self) -> u64 {
        self.backend.features()
    }
    pub fn queue_max_sizes(&self) -> &[u16] {
        self.backend.queue_max_sizes()
    }
    pub fn read_config(&self, offset: u64, data: &mut [u8]) {
        self.backend.read_config(offset, data);
    }
    pub fn write_config(&mut self, offset: u64, data: &[u8]) {
        self.backend.write_config(offset, data);
    }
}
impl<B: Backend> Device<B, Unconfigured> {
    pub fn new(backend: B) -> Self {
        Self {
            backend,
            state: Unconfigured,
        }
    }
    pub fn drained(&mut self) -> Drained<'_> {
        Drained { barrier: None }
    }
    pub fn reset(mut self) -> Result<Self, (Self, ActivateError)> {
        match self.backend.reset() {
            Ok(()) => Ok(self),
            Err(error) => Err((self, error)),
        }
    }
    pub fn configure(self, features: u64) -> Result<Device<B, Configured>, (Self, ActivateError)> {
        if features & !self.backend.features() != 0 {
            return Err((self, invalid("unsupported device features")));
        }
        Ok(self.transition(Configured { features }))
    }
}
impl<B: Backend> Device<B, Configured> {
    pub fn drained(&mut self) -> Drained<'_> {
        Drained { barrier: None }
    }

    pub fn start(
        mut self,
        mut activation: VirtioActivate,
    ) -> Result<Device<B, Running>, (Device<B, Failed>, ActivateError)> {
        let mut execution = Execution::default();
        activation = activation.with_negotiated_features(self.state.features);
        let result = activation.managed(&execution.barrier).and_then(|wakes| {
            execution.wakes = wakes;
            self.backend.activate(Activation {
                inputs: activation,
                workers: &mut execution.workers,
            })
        });
        match result {
            Ok(()) => Ok(self.transition(Running(execution))),
            Err(error) => {
                execution.stop();
                Err((
                    self.transition(Failed {
                        _execution: execution,
                    }),
                    error,
                ))
            }
        }
    }
}
impl<B: Backend> Device<B, Running> {
    pub fn request_quiesce(self) -> Device<B, Quiescing> {
        let Device {
            backend,
            state: Running(mut execution),
        } = self;
        execution.barrier.requested.store(true, Ordering::Release);
        execution.wake_error = execution.wake().err();
        Device {
            backend,
            state: Quiescing(execution),
        }
    }
    pub fn request_stop(self) -> Device<B, Stopping> {
        let Device {
            backend,
            state: Running(mut execution),
        } = self;
        execution.stop();
        Device {
            backend,
            state: Stopping(execution),
        }
    }
}
impl<B: Backend> Device<B, Quiescing> {
    pub fn finish(
        mut self,
        timeout: Duration,
    ) -> Result<Device<B, Quiesced>, (Self, ActivateError)> {
        if let Some(error) = self.state.0.wake_error.take() {
            return Err((self, error.into()));
        }
        if !self.state.0.barrier.wait(timeout) {
            return Err((self, io::Error::from(io::ErrorKind::TimedOut).into()));
        }
        let Device {
            backend,
            state: Quiescing(execution),
        } = self;
        Ok(Device {
            backend,
            state: Quiesced(execution),
        })
    }
    pub fn request_stop(self) -> Device<B, Stopping> {
        let Device {
            backend,
            state: Quiescing(mut execution),
        } = self;
        execution.stop();
        Device {
            backend,
            state: Stopping(execution),
        }
    }
}
impl<B: Backend> Device<B, Quiesced> {
    pub fn reset(self) -> Result<Device<B, Unconfigured>, (Device<B, Failed>, ActivateError)> {
        self.request_stop().join()
    }
    pub fn resume(self) -> Result<Device<B, Running>, (Device<B, Quiescing>, ActivateError)> {
        let Device {
            backend,
            state: Quiesced(execution),
        } = self;
        // Wake before releasing the barrier. A failed wake leaves it held.
        if let Err(error) = execution.wake() {
            return Err((
                Device {
                    backend,
                    state: Quiescing(execution),
                },
                error.into(),
            ));
        }
        execution.barrier.resume();
        Ok(Device {
            backend,
            state: Running(execution),
        })
    }
    pub fn request_stop(self) -> Device<B, Stopping> {
        let Device {
            backend,
            state: Quiesced(mut execution),
        } = self;
        execution.stop();
        Device {
            backend,
            state: Stopping(execution),
        }
    }
}
impl<B: Backend> Device<B, Stopping> {
    pub fn join(self) -> Result<Device<B, Unconfigured>, (Device<B, Failed>, ActivateError)> {
        let Device {
            mut backend,
            state: Stopping(mut execution),
        } = self;
        let result = execution
            .join()
            .map_err(|e| invalid(&e.to_string()))
            .and_then(|()| backend.reset());
        match result {
            Ok(()) => Ok(Device::new(backend)),
            Err(error) => Err((
                Device {
                    backend,
                    state: Failed {
                        _execution: execution,
                    },
                },
                error,
            )),
        }
    }
}

#[derive(Debug, Default)]
struct Execution {
    workers: Vec<VirtioDeviceHandle>,
    barrier: Arc<Barrier>,
    wakes: Vec<Kick>,
    wake_error: Option<io::Error>,
}
impl Execution {
    fn wake(&self) -> io::Result<()> {
        let mut first = None;
        for kick in &self.wakes {
            if let Err(error) = kick.write(1) {
                first.get_or_insert(error);
            }
        }
        first.map_or(Ok(()), Err)
    }
    fn stop(&mut self) {
        for handle in &mut self.workers {
            handle.shutdown();
        }
        self.barrier.resume();
    }
    fn join(&mut self) -> Result<(), DeviceJoinError> {
        self.stop();
        let mut first = None;
        for handle in self.workers.drain(..) {
            if let Err(error) = handle.join() {
                first.get_or_insert(error);
            }
        }
        first.map_or(Ok(()), Err)
    }
}
impl Drop for Execution {
    fn drop(&mut self) {
        if let Err(error) = self.join() {
            log::warn!("device retirement: {error}");
        }
    }
}

pub(crate) struct Host {
    pub(crate) inner: Arc<dyn VirtioDeviceHost>,
    pub(crate) barrier: Arc<Barrier>,
}
impl std::fmt::Debug for Host {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("LifecycleHost").finish_non_exhaustive()
    }
}
impl VirtioDeviceHost for Host {
    fn notification(&self) -> io::Result<Kick> {
        self.inner.notification()
    }
    fn shared_memory(&self) -> Vec<Arc<dyn crate::shared::SharedMemory>> {
        self.inner.shared_memory()
    }
    fn spawn(
        &self,
        run: Box<dyn FnOnce(VirtioRunToken) -> Result<(), DeviceJoinError> + Send>,
    ) -> Result<VirtioDeviceHandle, ActivateError> {
        let participant = self.barrier.register();
        self.inner.spawn(Box::new(move |token| {
            let checkpoint = token.clone();
            run(token.with_checkpoint(move || {
                checkpoint.checkpoint();
                participant.checkpoint(&checkpoint);
            }))
        }))
    }
}

/// Borrowed proof that the corresponding execution domain has drained. The
/// borrow prevents resume while an adapter changes its rings or memory map.
#[derive(Debug)]
pub struct Drained<'a> {
    barrier: Option<&'a Arc<Barrier>>,
}
impl Drained<'_> {
    pub(crate) fn check(&self, control: &crate::queue::QueueControl) -> Result<(), ActivateError> {
        let domain = control.domain.lock().unwrap();
        match (
            domain.as_ref().and_then(std::sync::Weak::upgrade),
            self.barrier,
        ) {
            (None, None) => Ok(()),
            (Some(domain), Some(barrier)) if Arc::ptr_eq(&domain, barrier) => Ok(()),
            _ => Err(invalid("ring belongs to a different execution domain")),
        }
    }
}
impl<B: Backend> Device<B, Quiesced> {
    pub fn drained(&mut self) -> Drained<'_> {
        Drained {
            barrier: Some(&self.state.0.barrier),
        }
    }
}

fn invalid(message: &str) -> ActivateError {
    ActivateError::InvalidConfig(message.into())
}

#[cfg(test)]
#[path = "lifecycle/tests.rs"]
mod tests;
