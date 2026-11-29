// SPDX-License-Identifier: Apache-2.0
//! Startup-only Winsock transfer to a retained, suspended child.
#![allow(unsafe_code)]
use cabassou_sandbox::windows::{Child, Suspended};
use std::{
    io,
    mem::size_of,
    os::windows::io::{AsRawSocket, BorrowedSocket, FromRawSocket, OwnedSocket},
};
use windows_sys::Win32::Networking::WinSock::*;

/// Kept by main until every imported socket and device worker has retired.
#[derive(Debug)]
pub struct Startup;
impl Startup {
    pub fn new() -> io::Result<Self> {
        let mut data = WSADATA::default();
        // SAFETY: valid output; a successful startup is paired with cleanup.
        let error = unsafe { WSAStartup(0x0202, &mut data) };
        if error != 0 {
            return Err(io::Error::from_raw_os_error(error));
        }
        Ok(Self)
    }
}
impl Drop for Startup {
    fn drop(&mut self) {
        // SAFETY: this owner represents one successful WSAStartup call.
        unsafe {
            WSACleanup();
        }
    }
}

#[derive(Debug, serde::Serialize, serde::Deserialize)]
pub struct Transfer(Vec<u32>);
impl Transfer {
    const WORDS: usize = size_of::<WSAPROTOCOL_INFOW>() / size_of::<u32>();

    pub fn new(socket: BorrowedSocket<'_>, child: &Child<Suspended>) -> io::Result<Self> {
        let mut info = vec![0u32; Self::WORDS];
        // SAFETY: initialized, correctly aligned storage for the complete native
        // structure. The source socket and target process are both retained.
        let result = unsafe {
            WSADuplicateSocketW(
                socket.as_raw_socket() as _,
                child.id()?,
                info.as_mut_ptr().cast(),
            )
        };
        if result != 0 {
            return Err(io::Error::from_raw_os_error(unsafe { WSAGetLastError() }));
        }
        Ok(Self(info))
    }

    /// # Safety
    /// The supervisor produced this record for this process, and this is its
    /// only import. A Startup owner must outlive the returned socket.
    pub unsafe fn import(self) -> io::Result<OwnedSocket> {
        if self.0.len() != Self::WORDS {
            return Err(io::ErrorKind::InvalidData.into());
        }
        // SAFETY: validated native buffer and the caller's startup contract.
        let socket = unsafe {
            WSASocketW(
                FROM_PROTOCOL_INFO,
                FROM_PROTOCOL_INFO,
                FROM_PROTOCOL_INFO,
                self.0.as_ptr().cast(),
                0,
                WSA_FLAG_OVERLAPPED | WSA_FLAG_NO_HANDLE_INHERIT,
            )
        };
        if socket == INVALID_SOCKET {
            return Err(io::Error::from_raw_os_error(unsafe { WSAGetLastError() }));
        }
        // SAFETY: the new socket is independently owned and closed by Winsock.
        Ok(unsafe { OwnedSocket::from_raw_socket(socket as _) })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use cabassou_sandbox::windows::{AppContainer, inherited_resources};
    use std::{
        io::{Read, Write},
        net::{TcpListener, TcpStream},
        os::windows::io::{AsHandle, AsSocket},
        time::{Duration, Instant},
    };

    #[test]
    fn imported_listener_child() {
        // SAFETY: this is the dedicated child entry, before any handle adoption.
        let Some(resources) = (unsafe { inherited_resources() }).unwrap() else {
            return;
        };
        assert!(resources.is_empty());
        let _startup = Startup::new().unwrap();
        let transfer: Transfer = serde_json::from_reader(std::io::stdin()).unwrap();
        // SAFETY: the parent created this one record for this child. Startup
        // remains alive until the listener and accepted stream are released.
        let listener = TcpListener::from(unsafe { transfer.import() }.unwrap());
        let deadline = Instant::now() + Duration::from_secs(5);
        loop {
            match listener.accept() {
                Ok((mut stream, _)) => {
                    stream.set_nonblocking(false).unwrap();
                    stream
                        .set_write_timeout(Some(Duration::from_secs(2)))
                        .unwrap();
                    stream.write_all(b"accepted").unwrap();
                    break;
                }
                Err(error) if error.kind() == io::ErrorKind::WouldBlock => {
                    assert!(Instant::now() < deadline, "imported listener deadline");
                    std::thread::sleep(Duration::from_millis(5));
                }
                Err(error) => panic!("imported listener accept: {error}"),
            }
        }
    }

    #[test]
    fn acquired_listener_receives_connections_inside_appcontainer() {
        let _startup = Startup::new().unwrap();
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        listener.set_nonblocking(true).unwrap();
        let address = listener.local_addr().unwrap();
        let (read, mut write) = std::io::pipe().unwrap();
        let stderr = std::io::stderr();
        let child = AppContainer::new(&std::env::current_exe().unwrap())
            .unwrap()
            .spawn_suspended(
                &[
                    "sockets::tests::imported_listener_child".into(),
                    "--exact".into(),
                    "--nocapture".into(),
                ],
                [read.as_handle(), stderr.as_handle(), stderr.as_handle()],
                &[],
                cabassou_sandbox::Network::Ip,
            )
            .unwrap();
        drop(read);
        let transfer = Transfer::new(listener.as_socket(), &child).unwrap();
        serde_json::to_writer(&mut write, &transfer).unwrap();
        drop((listener, write));
        let child = child.resume().unwrap();
        let mut stream = TcpStream::connect_timeout(&address, Duration::from_secs(2)).unwrap();
        stream
            .set_read_timeout(Some(Duration::from_secs(5)))
            .unwrap();
        let mut bytes = [0; 8];
        stream.read_exact(&mut bytes).unwrap();
        assert_eq!(&bytes, b"accepted");
        assert!(child.wait(Duration::from_secs(2)).unwrap().success());
    }
}
