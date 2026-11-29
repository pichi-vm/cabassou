// SPDX-License-Identifier: Apache-2.0
//! Native networking granted by this executable's sandbox policy.
use crate::NetworkResources;
use std::{
    io,
    net::{IpAddr, SocketAddr, TcpListener, TcpStream, ToSocketAddrs, UdpSocket},
};

#[derive(Debug)]
pub struct HostNetwork;

impl NetworkResources for HostNetwork {
    fn connect_tcp(&self, address: SocketAddr) -> io::Result<TcpStream> {
        let stream = mio::net::TcpStream::connect(address)?;
        // Configure before granting the socket to a confined worker.
        let result = stream.set_nodelay(true);
        eprintln!("TCP_NODELAY {address}: {result:?}");
        result?;
        Ok(stream.into())
    }

    fn connect_udp(&self, address: SocketAddr) -> io::Result<UdpSocket> {
        let bind = if address.is_ipv4() {
            "0.0.0.0:0"
        } else {
            "[::]:0"
        };
        let socket = UdpSocket::bind(bind)?;
        socket.connect(address)?;
        socket.set_nonblocking(true)?;
        Ok(socket)
    }

    fn listen_tcp(&self, address: SocketAddr) -> io::Result<TcpListener> {
        mio::net::TcpListener::bind(address).map(Into::into)
    }

    fn bind_udp(&self, address: SocketAddr) -> io::Result<UdpSocket> {
        mio::net::UdpSocket::bind(address).map(Into::into)
    }

    fn resolve(&self, name: &str) -> io::Result<Vec<IpAddr>> {
        (name, 0)
            .to_socket_addrs()
            .map(|addresses| addresses.map(|a| a.ip()).collect())
    }
}
