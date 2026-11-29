// SPDX-License-Identifier: Apache-2.0
use argh::FromArgs;
use cabassou_net::NetworkResources;
#[path = "executable/host.rs"]
mod host;
use cabassou_protocol::program::{self, Prepared};
use cabassou_sandbox::Policy;
use std::{io, path::PathBuf, sync::Arc};

#[derive(FromArgs)]
/// Standalone virtio-net vhost-user backend.
struct Args {
    /// endpoint: Unix socket or Windows ALPC rendezvous file
    #[argh(option)]
    socket: PathBuf,
    /// guest MAC address in colon-separated hex
    #[argh(option)]
    mac: String,
    /// JSON array of inbound host-to-guest port forwarding rules
    #[argh(option)]
    forwards: Option<PathBuf>,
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
                let bytes = args
                    .mac
                    .split(':')
                    .map(|part| u8::from_str_radix(part, 16))
                    .collect::<Result<Vec<_>, _>>()
                    .map_err(io::Error::other)?;
                let mac: [u8; 6] = bytes.try_into().map_err(|_| {
                    io::Error::new(io::ErrorKind::InvalidInput, "MAC needs six bytes")
                })?;
                let forwards: Vec<cabassou_net::Forward> = args
                    .forwards
                    .map(|path| {
                        serde_json::from_reader(std::fs::File::open(path)?)
                            .map_err(io::Error::other)
                    })
                    .transpose()?
                    .unwrap_or_default();
                Ok(Prepared {
                    config: (mac, forwards),
                    files: Vec::new(),
                    policy: Policy::new().network(cabassou_sandbox::Network::Ip),
                })
            },
            |(mac, forwards), files| {
                if !files.is_empty() {
                    return Err(io::ErrorKind::InvalidInput.into());
                }
                let backend =
                    cabassou_net::UserNetBackend::prepare(forwards, Arc::new(host::HostNetwork))?
                        .start()?;
                Ok(cabassou_net::VirtioNet::new(mac, Arc::new(backend)))
            },
        )
    }
}
