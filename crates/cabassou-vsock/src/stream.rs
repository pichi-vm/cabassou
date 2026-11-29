// SPDX-FileCopyrightText: Advanced Micro Devices, Inc.
// SPDX-License-Identifier: Apache-2.0

// SPDX-License-Identifier: Apache-2.0

//! Byte-stream backend; the executable supplies the port connector.
use std::collections::HashMap;
use std::io::{Read, Write};

use crate::csm::VsockBackend;

/// Connected streams are retained until reset or connection closure.
pub(crate) struct Streams<S> {
    connect: Box<dyn FnMut(u32) -> std::io::Result<S> + Send>,
    streams: HashMap<(u32, u32), S>,
}

impl<S> Streams<S> {
    pub(crate) fn with_connector(
        connect: impl FnMut(u32) -> std::io::Result<S> + Send + 'static,
    ) -> Self {
        Self {
            connect: Box::new(connect),
            streams: HashMap::new(),
        }
    }
}

impl<S: Read + Write + Send> VsockBackend for Streams<S> {
    fn reset(&mut self) {
        self.streams.clear();
    }

    fn on_connection_request(&mut self, local_port: u32, peer_port: u32) -> bool {
        match (self.connect)(local_port) {
            Ok(stream) => {
                log::info!("vsock: connected port {local_port}:{peer_port}");
                self.streams.insert((local_port, peer_port), stream);
                true
            }
            Err(e) => {
                log::warn!("vsock: failed to connect port {local_port}:{peer_port}: {e}");
                false
            }
        }
    }

    fn on_data_received(&mut self, local_port: u32, peer_port: u32, data: &[u8]) {
        if let Some(stream) = self.streams.get_mut(&(local_port, peer_port))
            && let Err(e) = stream.write_all(data)
        {
            log::warn!("vsock: write failed for {local_port}:{peer_port}: {e}");
        }
    }

    fn on_connection_closed(&mut self, local_port: u32, peer_port: u32) {
        if self.streams.remove(&(local_port, peer_port)).is_some() {
            log::info!("vsock: closed connection {local_port}:{peer_port}");
        }
    }

    fn poll_data(&mut self) -> Option<(u32, u32, Vec<u8>)> {
        // Streams arrive with bounded read/write timeouts. The RX worker holds
        // the connection-manager lock here, so an idle peer must yield to TX.
        for (&(local_port, peer_port), stream) in &mut self.streams {
            let mut buf = [0u8; 4096];
            match stream.read(&mut buf) {
                Ok(0) => {
                    // EOF — peer closed.
                }
                Ok(n) => {
                    return Some((local_port, peer_port, buf[..n].to_vec()));
                }
                Err(ref e)
                    if e.kind() == std::io::ErrorKind::WouldBlock
                        || e.kind() == std::io::ErrorKind::TimedOut =>
                {
                    // No data within timeout — nothing to send to guest now.
                }
                Err(_) => {}
            }
        }
        None
    }

    fn has_data(&self) -> bool {
        // UDS backend can't cheaply peek; assume data may be available
        // if any streams are open.
        !self.streams.is_empty()
    }
}
