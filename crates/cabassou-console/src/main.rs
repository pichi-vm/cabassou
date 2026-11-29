// SPDX-License-Identifier: Apache-2.0
use argh::FromArgs;
use cabassou_protocol::Server;
use cabassou_sandbox::Policy;
use std::{io, path::PathBuf};

#[derive(FromArgs)]
/// Standalone virtio-console vhost-user backend.
struct Args {
    /// unix socket accepting one frontend
    #[argh(option)]
    socket: PathBuf,
    /// file supplying input (EOF when omitted)
    #[argh(option)]
    input: Option<PathBuf>,
    /// file receiving console output
    #[argh(option)]
    output: PathBuf,
}
fn main() -> Result<(), Box<dyn std::error::Error>> {
    env_logger::init();
    let args: Args = argh::from_env();
    let input: Box<dyn io::Read + Send> = match args.input {
        Some(path) => Box::new(std::fs::File::open(path)?),
        None => Box::new(io::empty()),
    };
    let output = std::fs::File::create(args.output)?;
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
        let console = cabassou_console::ConsoleIo::new(input, output)?;
        let device = cabassou_console::VirtioConsole::new(console);
        // SAFETY: the local frontend owns stable shared RAM for the session;
        // the binary accepts the vhost-user backing and aliasing contract.
        #[allow(unsafe_code)]
        unsafe {
            Server::new(device).serve(channel)?;
        }
        Ok(())
    }
}
