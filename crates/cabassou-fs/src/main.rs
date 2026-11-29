// SPDX-License-Identifier: Apache-2.0
use argh::FromArgs;
use cabassou_protocol::program::{self, Prepared};
use cabassou_sandbox::Policy;
use std::{path::PathBuf, sync::Arc};

#[derive(FromArgs)]
/// Standalone virtio-fs vhost-user backend.
struct Args {
    /// endpoint: Unix socket or Windows ALPC rendezvous file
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
fn main() -> std::io::Result<()> {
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
                let policy = Policy::new().directory(&args.root, !args.read_only)?;
                let root =
                    cap_std::fs::Dir::open_ambient_dir(&args.root, cap_std::ambient_authority())?;
                Ok(Prepared {
                    config: (args.tag, args.read_only),
                    files: vec![root.into_std_file()],
                    policy,
                })
            },
            |(tag, read_only): (String, bool), files| {
                let [root]: [std::fs::File; 1] = files
                    .try_into()
                    .map_err(|_| std::io::ErrorKind::InvalidInput)?;
                let root = cap_std::fs::Dir::from_std_file(root);
                let backend = Arc::new(cabassou_fs::Passthrough::new(root));
                cabassou_fs::VirtioFs::new(&tag, backend, read_only).map_err(std::io::Error::other)
            },
        )
    }
}
