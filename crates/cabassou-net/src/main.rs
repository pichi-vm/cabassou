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
type Config = ([u8; 6], Vec<cabassou_net::Forward>);

#[path = "executable/forwards.rs"]
mod forwards;
#[cfg(windows)]
#[path = "executable/sockets.rs"]
mod sockets;

impl Args {
    fn prepare(self) -> io::Result<Prepared<(Config, forwards::Acquired)>> {
        let bytes = self
            .mac
            .split(':')
            .map(|part| u8::from_str_radix(part, 16))
            .collect::<Result<Vec<_>, _>>()
            .map_err(io::Error::other)?;
        let mac = bytes
            .try_into()
            .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "MAC needs six bytes"))?;
        let forwards: Vec<cabassou_net::Forward> = self
            .forwards
            .map(|path| {
                serde_json::from_reader(std::fs::File::open(path)?).map_err(io::Error::other)
            })
            .transpose()?
            .unwrap_or_default();
        let acquired = forwards::Acquired::bind(&forwards)?;
        Ok(Prepared {
            resources: ((mac, forwards), acquired),
            policy: Policy::new().network(cabassou_sandbox::Network::Ip),
        })
    }
}

fn construct(
    (mac, forwards): Config,
    acquired: forwards::Acquired,
) -> io::Result<cabassou_net::VirtioNet> {
    let network = Arc::new(acquired.into_network());
    let backend = cabassou_net::UserNetBackend::prepare(forwards, network)?.start()?;
    Ok(cabassou_net::VirtioNet::new(mac, Arc::new(backend)))
}

fn main() -> io::Result<()> {
    env_logger::init();
    let args: Args = argh::from_env();
    let endpoint = args.socket.clone();
    #[cfg(windows)]
    let _winsock = sockets::Startup::new()?;
    // SAFETY: dedicated entry point; the frontend owns stable shared RAM and
    // accepts the vhost-user aliasing contract. Only this binary's supervisor
    // writes bootstrap records; Winsock remains initialized through retirement.
    #[allow(unsafe_code)]
    unsafe {
        #[cfg(unix)]
        return program::run(
            &endpoint,
            || args.prepare(),
            |(config, acquired)| construct(config, acquired),
        );
        #[cfg(windows)]
        return program::run_with_transfer(
            &endpoint,
            || {
                let Prepared { resources, policy } = args.prepare()?;
                Ok(Prepared {
                    resources: (resources, Vec::new()),
                    policy,
                })
            },
            |(config, acquired), child| Ok((config, acquired.transfer(child)?)),
            |((config, records), files)| {
                if !files.is_empty() {
                    return Err(io::ErrorKind::InvalidInput.into());
                }
                construct(config, forwards::Acquired::import(records)?)
            },
        );
    }
}
