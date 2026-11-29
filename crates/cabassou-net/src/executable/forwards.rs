// SPDX-License-Identifier: Apache-2.0
//! Fixed listener acquisition belongs to the executable, before confinement.
use super::host::HostNetwork;
use cabassou_net::{Forward, NetworkResources, Proto};
use std::{
    io,
    net::{IpAddr, SocketAddr, TcpListener, TcpStream, UdpSocket},
    sync::Mutex,
};

#[derive(Debug)]
enum Listener {
    Tcp(TcpListener),
    Udp(UdpSocket),
}
impl Listener {
    fn protocol(&self) -> Proto {
        match self {
            Self::Tcp(_) => Proto::Tcp,
            Self::Udp(_) => Proto::Udp,
        }
    }
}

#[derive(Debug)]
pub struct Acquired(Vec<(SocketAddr, Listener)>);
impl Acquired {
    pub fn bind(forwards: &[Forward]) -> io::Result<Self> {
        forwards
            .iter()
            .map(|rule| {
                let address = SocketAddr::new(rule.host_ip, rule.host_port);
                let socket = match rule.proto {
                    Proto::Tcp => Listener::Tcp(HostNetwork.listen_tcp(address)?),
                    Proto::Udp => Listener::Udp(HostNetwork.bind_udp(address)?),
                };
                Ok((address, socket))
            })
            .collect::<io::Result<Vec<_>>>()
            .map(Self)
    }
    pub fn into_network(self) -> Network {
        Network(Mutex::new(self.0))
    }

    #[cfg(windows)]
    pub fn transfer(
        self,
        child: &cabassou_sandbox::windows::Child<cabassou_sandbox::windows::Suspended>,
    ) -> io::Result<Vec<(SocketAddr, Proto, super::sockets::Transfer)>> {
        use std::os::windows::io::AsSocket;
        self.0
            .into_iter()
            .map(|(address, socket)| {
                let borrowed = match &socket {
                    Listener::Tcp(s) => s.as_socket(),
                    Listener::Udp(s) => s.as_socket(),
                };
                Ok((
                    address,
                    socket.protocol(),
                    super::sockets::Transfer::new(borrowed, child)?,
                ))
            })
            .collect()
    }

    /// # Safety
    /// Each record is supplied once by the supervisor for the current process.
    /// The main entry point retains Winsock initialization until serving ends.
    #[cfg(windows)]
    #[allow(unsafe_code)]
    pub unsafe fn import(
        records: Vec<(SocketAddr, Proto, super::sockets::Transfer)>,
    ) -> io::Result<Self> {
        records
            .into_iter()
            .map(|(address, proto, record)| {
                // SAFETY: forwarded exclusive startup-record contract.
                let socket = unsafe { record.import()? };
                let listener = match proto {
                    Proto::Tcp => {
                        let socket = TcpListener::from(socket);
                        socket.set_nonblocking(true)?;
                        Listener::Tcp(socket)
                    }
                    Proto::Udp => {
                        let socket = UdpSocket::from(socket);
                        socket.set_nonblocking(true)?;
                        Listener::Udp(socket)
                    }
                };
                Ok((address, listener))
            })
            .collect::<io::Result<Vec<_>>>()
            .map(Self)
    }
}

/// Listeners are one-time grants; outbound connections remain native operations
/// subject to the executable's network policy.
#[derive(Debug)]
pub struct Network(Mutex<Vec<(SocketAddr, Listener)>>);
impl Network {
    fn take(&self, address: SocketAddr, proto: Proto) -> io::Result<Listener> {
        let mut listeners = self
            .0
            .lock()
            .map_err(|_| io::Error::other("listener grants poisoned"))?;
        let index = listeners
            .iter()
            .position(|(key, socket)| *key == address && socket.protocol() == proto)
            .ok_or_else(|| io::Error::new(io::ErrorKind::NotFound, "listener was not acquired"))?;
        Ok(listeners.swap_remove(index).1)
    }
}
impl NetworkResources for Network {
    fn connect_tcp(&self, address: SocketAddr) -> io::Result<TcpStream> {
        HostNetwork.connect_tcp(address)
    }
    fn connect_udp(&self, address: SocketAddr) -> io::Result<UdpSocket> {
        HostNetwork.connect_udp(address)
    }
    fn resolve(&self, name: &str) -> io::Result<Vec<IpAddr>> {
        HostNetwork.resolve(name)
    }
    fn listen_tcp(&self, address: SocketAddr) -> io::Result<TcpListener> {
        match self.take(address, Proto::Tcp)? {
            Listener::Tcp(socket) => Ok(socket),
            _ => unreachable!(),
        }
    }
    fn bind_udp(&self, address: SocketAddr) -> io::Result<UdpSocket> {
        match self.take(address, Proto::Udp)? {
            Listener::Udp(socket) => Ok(socket),
            _ => unreachable!(),
        }
    }
}
