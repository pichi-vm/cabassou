// SPDX-FileCopyrightText: Advanced Micro Devices, Inc.
//! A unique control owner for a ring; lifecycle and enablement are independent.
//!
//! ```compile_fail
//! use cabassou_virtio::ring::{Ring, Started, Enabled};
//! fn configure(ring: Ring<Started, Enabled>, queue: cabassou_virtio::queue::QueueConfig) {
//!     ring.configure(queue);
//! }
//! ```
//! ```compile_fail
//! use cabassou_virtio::ring::{Ring, Unconfigured, Disabled};
//! fn start(ring: Ring<Unconfigured, Disabled>) { ring.start(); }
//! ```
use crate::{ActivateError, Queue, lifecycle::Drained, queue::QueueConfig, queue::QueueControl};
use std::{
    marker::PhantomData,
    sync::{Arc, atomic::Ordering},
};

mod private {
    pub trait Sealed {}
}
pub trait Life: private::Sealed {}
pub trait Enablement: private::Sealed {}
#[derive(Debug)]
pub struct Unconfigured;
#[derive(Debug)]
pub struct Stopped;
#[derive(Debug)]
pub struct Started;
#[derive(Debug)]
pub struct Enabled;
#[derive(Debug)]
pub struct Disabled;
impl private::Sealed for Unconfigured {}
impl Life for Unconfigured {}
impl private::Sealed for Stopped {}
impl Life for Stopped {}
impl private::Sealed for Started {}
impl Life for Started {}
impl private::Sealed for Enabled {}
impl Enablement for Enabled {}
impl private::Sealed for Disabled {}
impl Enablement for Disabled {}

#[derive(Debug)]
pub struct Ring<L: Life, E: Enablement> {
    control: Arc<QueueControl>,
    max: u16,
    state: PhantomData<(L, E)>,
}
impl Ring<Unconfigured, Disabled> {
    /// Create one control owner and exactly one worker endpoint.
    pub fn new(max: u16) -> (Self, Queue) {
        let control = Arc::default();
        let mut queue = Queue::new(max);
        queue.control_with(Arc::clone(&control));
        (
            Self {
                control,
                max,
                state: PhantomData,
            },
            queue,
        )
    }
}
impl<L: Life, E: Enablement> Ring<L, E> {
    fn transition<N: Life, F: Enablement>(self) -> Ring<N, F> {
        Ring {
            control: self.control,
            max: self.max,
            state: PhantomData,
        }
    }
    pub fn enable(self, drained: &Drained<'_>) -> Result<Ring<L, Enabled>, (Self, ActivateError)> {
        if let Err(error) = drained.check(&self.control) {
            return Err((self, error));
        }
        self.control.enabled.store(true, Ordering::Release);
        Ok(self.transition())
    }
    pub fn disable(
        self,
        drained: &Drained<'_>,
    ) -> Result<Ring<L, Disabled>, (Self, ActivateError)> {
        if let Err(error) = drained.check(&self.control) {
            return Err((self, error));
        }
        self.control.enabled.store(false, Ordering::Release);
        Ok(self.transition())
    }
    fn install(self, config: QueueConfig) -> Result<Ring<Stopped, E>, (Self, ActivateError)> {
        let queue = match Queue::from_config(self.max, config) {
            Ok(queue) => queue,
            Err(error) => return Err((self, error)),
        };
        self.control.configure(queue);
        Ok(self.transition())
    }
}
impl<E: Enablement> Ring<Unconfigured, E> {
    pub fn configure(self, queue: QueueConfig) -> Result<Ring<Stopped, E>, (Self, ActivateError)> {
        self.install(queue)
    }
}
impl<E: Enablement> Ring<Stopped, E> {
    pub fn configure(self, queue: QueueConfig) -> Result<Self, (Self, ActivateError)> {
        self.install(queue)
    }
    pub fn start(self) -> Ring<Started, E> {
        self.control.started.store(true, Ordering::Release);
        self.transition()
    }
    pub fn base(&self) -> u16 {
        self.control.base()
    }
}
impl<E: Enablement> Ring<Started, E> {
    pub fn stop(self, drained: &Drained<'_>) -> Result<Ring<Stopped, E>, (Self, ActivateError)> {
        if let Err(error) = drained.check(&self.control) {
            return Err((self, error));
        }
        self.control.started.store(false, Ordering::Release);
        Ok(self.transition())
    }
}
