// SPDX-License-Identifier: Apache-2.0
use super::*;
use crate::{BorrowedResource, Message, Server};
use std::collections::VecDeque;

struct Device;
impl DeviceBackend for Device {
    const DEVICE_ID: u32 = 3;
    const CONFIG_SIZE: usize = 12;
    fn queue_max_sizes(&self) -> &[u16] {
        &[64, 256]
    }
    fn features(&self) -> u64 {
        1 << 32
    }
    fn activate(
        &mut self,
        _: cabassou_virtio::lifecycle::Activation<'_>,
    ) -> Result<(), ActivateError> {
        panic!("discovery must not activate the device")
    }
    fn read_config(&self, _: u64, _: &mut [u8]) {}
    fn write_config(&mut self, _: u64, _: &[u8]) {}
    fn reset(&mut self) -> Result<(), ActivateError> {
        Ok(())
    }
}

#[derive(Clone, Debug, Default)]
struct Script {
    requests: Arc<Mutex<VecDeque<Frame>>>,
    replies: Arc<Mutex<Vec<Frame>>>,
}
impl Channel for Script {
    fn send(&mut self, bytes: &[u8], resources: &[BorrowedResource<'_>]) -> io::Result<()> {
        assert!(resources.is_empty());
        self.replies.lock().unwrap().push(Frame::decode(bytes)?);
        Ok(())
    }
    fn receive(&mut self) -> io::Result<Message> {
        let frame = self
            .requests
            .lock()
            .unwrap()
            .pop_front()
            .ok_or(io::ErrorKind::BrokenPipe)?;
        Ok(Message {
            bytes: frame.encode()?,
            resources: vec![],
        })
    }
    fn try_clone(&self) -> io::Result<Box<dyn Channel>> {
        Ok(Box::new(self.clone()))
    }
    fn shutdown(&self) -> io::Result<()> {
        Ok(())
    }
}

#[test]
fn discovery_is_optional_and_negotiated() {
    for discovery in [false, true] {
        let script = Script::default();
        let mut requests = script.requests.lock().unwrap();
        requests.push_back(Frame::request(GET_PROTOCOL_FEATURES, vec![]));
        requests.push_back(Frame::request(
            SET_PROTOCOL_FEATURES,
            (wire::MQ
                | if discovery {
                    wire::EXPERIMENT_DEVICE_INFO
                } else {
                    0
                })
            .to_ne_bytes()
            .to_vec(),
        ));
        requests.push_back(Frame::request(GET_QUEUE_NUM, vec![]));
        if discovery {
            requests.push_back(Frame::request(wire::EXPERIMENT_GET_DEVICE_INFO, vec![]));
        }
        drop(requests);
        serve(Server::new(Device), Box::new(script.clone())).unwrap();
        let replies = script.replies.lock().unwrap();
        assert_ne!(
            wire::scalar(&replies[0].payload).unwrap() & wire::EXPERIMENT_DEVICE_INFO,
            0
        );
        assert_eq!(wire::scalar(&replies[1].payload).unwrap(), 2);
        assert_eq!(replies.len(), if discovery { 3 } else { 2 });
        if discovery {
            assert_eq!(replies[2].request, wire::EXPERIMENT_GET_DEVICE_INFO);
            let descriptor = DeviceDescriptor::try_from(replies[2].payload.as_slice()).unwrap();
            assert_eq!(descriptor.device_id(), 3);
            assert_eq!(descriptor.config_len(), 12);
            assert_eq!(descriptor.queue_max_sizes(), [64, 256]);
        }
    }
}

#[test]
fn reject_unnegotiated_or_nonempty_discovery() {
    for (negotiate, payload) in [(false, vec![]), (true, vec![0])] {
        let script = Script::default();
        if negotiate {
            script.requests.lock().unwrap().push_back(Frame::request(
                SET_PROTOCOL_FEATURES,
                wire::EXPERIMENT_DEVICE_INFO.to_ne_bytes().to_vec(),
            ));
        }
        script
            .requests
            .lock()
            .unwrap()
            .push_back(Frame::request(wire::EXPERIMENT_GET_DEVICE_INFO, payload));
        assert!(serve(Server::new(Device), Box::new(script.clone())).is_err());
        assert!(script.replies.lock().unwrap().is_empty());
    }
}
