// SPDX-License-Identifier: Apache-2.0
use argh::FromArgs;
use cabassou_protocol::program::{self, Prepared};
use cabassou_sandbox::Policy;
use std::{io, path::PathBuf};

#[derive(FromArgs)]
/// Standalone virtio-console vhost-user backend.
struct Args {
    /// endpoint: Unix socket or Windows ALPC rendezvous file
    #[argh(option)]
    socket: PathBuf,
    /// file supplying input (EOF when omitted)
    #[argh(option)]
    input: Option<PathBuf>,
    /// file receiving console output
    #[argh(option)]
    output: PathBuf,
}
fn main() -> io::Result<()> {
    env_logger::init();
    let args: Args = argh::from_env();
    let endpoint = args.socket.clone();
    // SAFETY: this is the dedicated entry point. The local frontend owns
    // stable shared RAM and accepts the vhost-user aliasing contract.
    #[allow(unsafe_code)]
    unsafe {
        program::run(
            &endpoint,
            || {
                let mut files = Vec::new();
                if let Some(path) = &args.input {
                    files.push(std::fs::File::open(path)?);
                }
                files.push(std::fs::File::create(&args.output)?);
                Ok(Prepared {
                    config: args.input.is_some(),
                    files,
                    policy: Policy::new(),
                })
            },
            |has_input, files| {
                let mut files = files.into_iter();
                let input: Box<dyn io::Read + Send> = if has_input {
                    Box::new(files.next().ok_or(io::ErrorKind::InvalidInput)?)
                } else {
                    Box::new(io::empty())
                };
                let output = files.next().ok_or(io::ErrorKind::InvalidInput)?;
                if files.next().is_some() {
                    return Err(io::ErrorKind::InvalidInput.into());
                }
                Ok(cabassou_console::VirtioConsole::new(
                    cabassou_console::ConsoleIo::new(input, output)?,
                ))
            },
        )
    }
}
