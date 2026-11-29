// SPDX-FileCopyrightText: Advanced Micro Devices, Inc.
// SPDX-License-Identifier: Apache-2.0

//! Host sockets are supplied independently of packet/connection processing.

use std::io;
use std::net::{IpAddr, SocketAddr, TcpListener, TcpStream, UdpSocket};

/// Native network resources. All returned sockets must be nonblocking and
/// unregistered: the stack owns their readiness registration and all data I/O.
/// DNS may block; it runs on the backend's bounded resolver-thread pool.
pub trait NetworkResources: Send + Sync {
    fn connect_tcp(&self, address: SocketAddr) -> io::Result<TcpStream>;
    fn connect_udp(&self, address: SocketAddr) -> io::Result<UdpSocket>;
    fn listen_tcp(&self, address: SocketAddr) -> io::Result<TcpListener>;
    fn bind_udp(&self, address: SocketAddr) -> io::Result<UdpSocket>;
    fn resolve(&self, name: &str) -> io::Result<Vec<IpAddr>>;
}

#[cfg(test)]
#[path = "../executable/host.rs"]
mod host;
#[cfg(test)]
pub(super) use host::HostNetwork;
