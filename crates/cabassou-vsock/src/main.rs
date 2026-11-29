// SPDX-License-Identifier: Apache-2.0
use argh::FromArgs;
use cabassou_protocol::program::{self, Prepared};
use cabassou_sandbox::Policy;
use std::{io, path::PathBuf};

#[derive(FromArgs)]
/// Standalone virtio-vsock vhost-user backend.
struct Args {
    /// endpoint: Unix socket or Windows ALPC rendezvous file
    #[argh(option)]
    socket: PathBuf,
    /// guest context ID (at least three)
    #[argh(option)]
    cid: u64,
    /// directory containing host port sockets
    #[argh(option)]
    directory: PathBuf,
}
fn main() -> io::Result<()> {
    env_logger::init();
    let args: Args = argh::from_env();
    let endpoint = args.socket.clone();
    // SAFETY: dedicated entry point; the frontend owns stable shared RAM
    // and accepts the vhost-user aliasing contract.
    #[allow(unsafe_code)]
    unsafe {
        program::run(
            &endpoint,
            || {
                if args.cid < 3 {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidInput,
                        "guest CID must be at least three",
                    ));
                }
                let directory = args.directory.canonicalize()?;
                let policy = Policy::new()
                    // Windows AF_UNIX connect requires write access to the
                    // socket file. Keep this grant within the selected directory.
                    .directory(&directory, cfg!(windows))?
                    .network(cabassou_sandbox::Network::Unix);
                Ok(Prepared {
                    resources: ((args.cid, directory), Vec::<std::fs::File>::new()),
                    policy,
                })
            },
            |((cid, directory), files)| {
                if !files.is_empty() {
                    return Err(io::ErrorKind::InvalidInput.into());
                }
                Ok(cabassou_vsock::VirtioVsock::new(cid, move |port| {
                    let address = socket2::SockAddr::unix(directory.join(format!("{port}.sock")))?;
                    let socket =
                        socket2::Socket::new(socket2::Domain::UNIX, socket2::Type::STREAM, None)?;
                    socket.connect_timeout(&address, std::time::Duration::from_secs(5))?;
                    socket.set_read_timeout(Some(std::time::Duration::from_millis(25)))?;
                    socket.set_write_timeout(Some(std::time::Duration::from_secs(5)))?;
                    Ok(socket)
                }))
            },
        )
    }
}
