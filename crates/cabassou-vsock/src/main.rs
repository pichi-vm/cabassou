// SPDX-License-Identifier: Apache-2.0
use argh::FromArgs;
use cabassou_protocol::Server;
use cabassou_sandbox::Policy;
use std::{io, path::PathBuf};

#[derive(FromArgs)]
/// Standalone virtio-vsock vhost-user backend.
struct Args {
    /// unix socket accepting one frontend
    #[argh(option)]
    socket: PathBuf,
    /// guest context ID (at least three)
    #[argh(option)]
    cid: u64,
    /// directory containing host port sockets
    #[argh(option)]
    directory: PathBuf,
}
fn main() -> Result<(), Box<dyn std::error::Error>> {
    env_logger::init();
    let args: Args = argh::from_env();
    if args.cid < 3 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "guest CID must be at least three",
        )
        .into());
    }
    let directory = args.directory.canonicalize()?;
    let policy = Policy::new()
        .directory(&directory, false)?
        .network(cabassou_sandbox::Network::Unix);
    let device = cabassou_vsock::VirtioVsock::new(args.cid, move |port| {
        let address = socket2::SockAddr::unix(directory.join(format!("{port}.sock")))?;
        let socket = socket2::Socket::new(socket2::Domain::UNIX, socket2::Type::STREAM, None)?;
        socket.connect_timeout(&address, std::time::Duration::from_secs(5))?;
        socket.set_read_timeout(Some(std::time::Duration::from_millis(25)))?;
        socket.set_write_timeout(Some(std::time::Duration::from_secs(5)))?;
        Ok(socket)
    });
    #[cfg(unix)]
    let channel = cabassou_protocol::unix::listen_once(&args.socket)?;
    #[cfg(windows)]
    return Err(std::io::Error::new(
        std::io::ErrorKind::Unsupported,
        "use an ALPC endpoint on Windows",
    )
    .into());
    #[cfg(unix)]
    {
        // SAFETY: this dedicated executable has not started worker threads.
        #[allow(unsafe_code)]
        let _restricted = unsafe { policy.restrict()? };

        // SAFETY: the local frontend owns stable shared RAM for the session;
        // the binary accepts the vhost-user backing and aliasing contract.
        #[allow(unsafe_code)]
        unsafe {
            Server::new(device).serve(channel)?;
        }
        Ok(())
    }
}
