// SPDX-License-Identifier: Apache-2.0
use argh::FromArgs;
use cabassou_protocol::program::{self, Prepared};
use cabassou_sandbox::Policy;
use std::{io, path::PathBuf};
#[path = "executable/io.rs"]
mod host_io;
#[path = "executable/ports.rs"]
mod ports;
#[path = "executable/resize.rs"]
mod resize;
#[cfg(unix)]
#[path = "executable/terminal_unix.rs"]
mod terminal;
#[cfg(windows)]
#[path = "executable/terminal_windows.rs"]
mod terminal;

#[derive(FromArgs)]
/// Standalone virtio-console vhost-user backend.
struct Args {
    /// endpoint: Unix socket or Windows ALPC rendezvous file
    #[argh(option)]
    socket: PathBuf,
    /// file supplying input ("-" for stdin; EOF when omitted)
    #[argh(option)]
    input: Option<PathBuf>,
    /// file receiving console output ("-" for stdout)
    #[argh(option)]
    output: PathBuf,
    /// JSON file describing named ports and their input/output pipe paths
    #[argh(option)]
    ports: Option<PathBuf>,
    /// resize endpoint: one columns/rows LE-u16 pair per connection;
    /// the caller removes the Unix socket pathname after the backend exits
    #[argh(option)]
    resize: Option<PathBuf>,
}
fn main() -> io::Result<()> {
    env_logger::init();
    let args: Args = argh::from_env();
    let endpoint = args.socket.clone();
    let mut terminal = None;
    // SAFETY: this is the dedicated entry point. The local frontend owns
    // stable shared RAM and accepts the vhost-user aliasing contract.
    #[allow(unsafe_code)]
    unsafe {
        program::run(
            &endpoint,
            || {
                let mut files = Vec::new();
                if let Some(path) = &args.input {
                    let file = host_io::input(path)?;
                    #[cfg(unix)]
                    {
                        terminal = terminal::Terminal::acquire(&file)?;
                    }
                    #[cfg(windows)]
                    let file = {
                        let (file, guard) = terminal::Terminal::acquire(file)?;
                        terminal = guard;
                        file
                    };
                    files.push(file);
                }
                files.push(host_io::output(&args.output)?);
                let ports = ports::acquire(args.ports.as_deref(), &mut files)?;
                if let Some(path) = &args.resize {
                    files.push(resize::acquire(path)?);
                }
                Ok(Prepared {
                    resources: ((args.input.is_some(), ports, args.resize.is_some()), files),
                    policy: Policy::new(),
                })
            },
            |((has_input, ports, has_resize), files)| {
                let mut files = files.into_iter();
                let input: Box<dyn io::Read + Send> = if has_input {
                    Box::new(host_io::Input::new(
                        files.next().ok_or(io::ErrorKind::InvalidInput)?,
                    )?)
                } else {
                    Box::new(io::empty())
                };
                let output = files.next().ok_or(io::ErrorKind::InvalidInput)?;
                let ports = ports::construct(ports, &mut files)?;
                let resize = if has_resize {
                    Some(cabassou_console::resize::Receiver::from_file(
                        files.next().ok_or(io::ErrorKind::InvalidInput)?,
                    )?)
                } else {
                    None
                };
                if files.next().is_some() {
                    return Err(io::ErrorKind::InvalidInput.into());
                }
                let device = cabassou_console::VirtioConsole::with_ports(
                    cabassou_console::ConsoleIo::new(input, output)?,
                    ports,
                );
                Ok(if let Some(resize) = resize {
                    device.with_resize(resize)
                } else {
                    device
                })
            },
        )
    }
}
