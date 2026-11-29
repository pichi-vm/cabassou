// SPDX-License-Identifier: Apache-2.0
use argh::FromArgs;
use cabassou_protocol::Server;
use cabassou_sandbox::Policy;
use std::{path::PathBuf, sync::Arc};

#[derive(FromArgs)]
/// Standalone virtio-blk vhost-user backend.
struct Args {
    /// unix socket accepting one frontend
    #[argh(option)]
    socket: PathBuf,
    /// raw disk image
    #[argh(option)]
    image: PathBuf,
    /// refuse guest writes
    #[argh(switch)]
    read_only: bool,
}
fn main() -> Result<(), Box<dyn std::error::Error>> {
    env_logger::init();
    let args: Args = argh::from_env();
    let file = std::fs::OpenOptions::new()
        .read(true)
        .write(!args.read_only)
        .open(&args.image)?;
    let backing = cabassou_blk::RawImageBacking::new(file, args.read_only)?;
    let device = cabassou_blk::VirtioBlk::new(Arc::new(backing), args.read_only);
    let policy = Policy::new();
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
