// SPDX-License-Identifier: Apache-2.0
use argh::FromArgs;
use cabassou_protocol::Server;
use cabassou_sandbox::Policy;
use std::{path::PathBuf, sync::Arc};

#[derive(FromArgs)]
/// Standalone virtio-fs vhost-user backend.
struct Args {
    /// unix socket accepting one frontend
    #[argh(option)]
    socket: PathBuf,
    /// directory shared with the guest
    #[argh(option)]
    root: PathBuf,
    /// guest mount tag
    #[argh(option)]
    tag: String,
    /// refuse filesystem mutations
    #[argh(switch)]
    read_only: bool,
}
fn main() -> Result<(), Box<dyn std::error::Error>> {
    env_logger::init();
    let args: Args = argh::from_env();
    let policy = Policy::new().directory(&args.root, !args.read_only)?;
    let root = cap_std::fs::Dir::open_ambient_dir(&args.root, cap_std::ambient_authority())?;
    let backend = cabassou_fs::Passthrough::new(root);
    let device = cabassou_fs::VirtioFs::new(&args.tag, Arc::new(backend), args.read_only)?;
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
