// SPDX-License-Identifier: Apache-2.0
use cabassou_virtio::{
    ActivateError, DeviceJoinError, VirtioActivate, VirtioDeviceHandle, VirtioDeviceHost,
    VirtioRunToken, lifecycle::Device,
};
use std::{
    io,
    sync::{
        Arc,
        atomic::{AtomicBool, AtomicUsize, Ordering},
    },
    time::Duration,
};
#[derive(Debug, Default)]
struct Host {
    workers: Arc<AtomicUsize>,
    attempts: AtomicUsize,
    fail_after: Option<usize>,
}
impl VirtioDeviceHost for Host {
    fn spawn(
        &self,
        run: Box<dyn FnOnce(VirtioRunToken) -> Result<(), DeviceJoinError> + Send>,
    ) -> Result<VirtioDeviceHandle, ActivateError> {
        if self.fail_after == Some(self.attempts.fetch_add(1, Ordering::Relaxed)) {
            return Err(io::Error::other("injected spawn refusal").into());
        }
        self.workers.fetch_add(1, Ordering::AcqRel);
        let workers = Arc::clone(&self.workers);
        let stop = Arc::new(AtomicBool::new(false));
        let token = Arc::clone(&stop);
        let join = std::thread::spawn(move || {
            let result = run(VirtioRunToken::from_fn(move || {
                token.load(Ordering::Acquire)
            }));
            workers.fetch_sub(1, Ordering::AcqRel);
            result
        });
        Ok(VirtioDeviceHandle::new(
            move || stop.store(true, Ordering::Release),
            move || join.join().unwrap_or(Err(DeviceJoinError::Panicked)),
        ))
    }
}

#[test]
fn partial_console_start_retires_every_spawned_worker() {
    // Failure on each spawn boundary, including the shared control worker.
    for fail_after in 0..3 {
        let host = Arc::new(Host {
            fail_after: Some(fail_after),
            ..Host::default()
        });
        let backend = crate::VirtioConsole::with_ports(
            crate::ConsoleIo::closed(),
            vec![crate::NamedPort::new("control-only".into(), None, None)],
        );
        let queues = (0..6)
            .map(|_| cabassou_virtio::ring::Ring::new(64).1)
            .collect();
        let kicks = (0..6)
            .map(|_| cabassou_virtio::Kick::new().unwrap())
            .collect();
        let device = Device::new(backend).configure(0).unwrap();
        let (failed, _) = device
            .start(VirtioActivate::with_host(queues, kicks, host.clone()))
            .unwrap_err();
        drop(failed);
        assert_eq!(host.workers.load(Ordering::Acquire), 0);
    }
}

#[test]
fn console_drains_resumes_and_retires_before_reset() {
    let host = Arc::new(Host::default());
    let mut device = Device::new(crate::VirtioConsole::with_ports(
        crate::ConsoleIo::closed(),
        vec![crate::NamedPort::new("control-only".into(), None, None)],
    ));
    for _ in 0..2 {
        let activation = VirtioActivate::with_host(
            (0..6)
                .map(|_| cabassou_virtio::ring::Ring::new(64).1)
                .collect(),
            (0..6)
                .map(|_| cabassou_virtio::Kick::new().unwrap())
                .collect(),
            host.clone(),
        );
        let running = device.configure(0).unwrap().start(activation).unwrap();
        let drained = running
            .request_quiesce()
            .finish(Duration::from_secs(2))
            .unwrap();
        assert!((2..=3).contains(&host.workers.load(Ordering::Acquire)));
        let running = drained.resume().unwrap();
        device = running.request_stop().join().unwrap();
        assert_eq!(host.workers.load(Ordering::Acquire), 0);
    }
}

#[test]
fn a_drain_from_another_device_cannot_stop_a_ring() {
    use cabassou_virtio::{queue::QueueConfig, ring::Ring};

    let host = Arc::new(Host::default());
    let (ring, worker) = Ring::new(64);
    let ring = ring
        .configure(QueueConfig {
            size: 64,
            ..QueueConfig::default()
        })
        .unwrap()
        .start();
    let make = || {
        Device::new(crate::VirtioConsole::with_ports(
            crate::ConsoleIo::closed(),
            vec![],
        ))
    };
    let owner = make()
        .configure(0)
        .unwrap()
        .start(VirtioActivate::with_host(
            vec![worker, Ring::new(64).1],
            (0..2)
                .map(|_| cabassou_virtio::Kick::new().unwrap())
                .collect(),
            host,
        ))
        .unwrap();
    let mut unrelated = make();
    let (ring, _) = ring.stop(&unrelated.drained()).unwrap_err();
    let mut owner = owner
        .request_quiesce()
        .finish(Duration::from_secs(2))
        .unwrap();
    let stopped = ring.stop(&owner.drained()).unwrap();
    assert_eq!(stopped.base(), 0);
    owner.request_stop().join().unwrap();
}
