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
    /// host backend: user, bridge, or macvtap (Linux)
    #[argh(option, default = "String::from(\"user\")")]
    backend: String,
    /// bridge or macvtap interface name
    #[argh(option)]
    iface: Option<String>,
    /// JSON array of inbound host-to-guest port forwarding rules
    #[argh(option)]
    forwards: Option<PathBuf>,
}
type Config = ([u8; 6], Vec<cabassou_net::Forward>);

#[cfg(target_os = "linux")]
#[path = "executable/bridge_linux.rs"]
mod bridge;
#[path = "executable/forwards.rs"]
mod forwards;
#[cfg(target_os = "linux")]
#[path = "executable/macvtap.rs"]
mod macvtap;
#[cfg(windows)]
#[path = "executable/sockets.rs"]
mod sockets;
#[cfg(target_os = "macos")]
#[path = "executable/vmnet.rs"]
mod vmnet;

enum Resources {
    User(Config, forwards::Acquired),
    #[cfg(target_os = "linux")]
    Frame([u8; 6], cabassou_net::FrameFd),
    #[cfg(target_os = "macos")]
    Vmnet([u8; 6], vmnet::VmnetBackend),
}

impl Args {
    fn prepare(self) -> io::Result<Prepared<Resources>> {
        let bytes = self
            .mac
            .split(':')
            .map(|part| u8::from_str_radix(part, 16))
            .collect::<Result<Vec<_>, _>>()
            .map_err(io::Error::other)?;
        let mac = bytes
            .try_into()
            .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "MAC needs six bytes"))?;
        if self.backend != "user" {
            if self.forwards.is_some() {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "forwards require the user backend",
                ));
            }
            #[cfg(target_os = "macos")]
            if self.backend == "bridge" {
                let name = self.iface.ok_or_else(|| {
                    io::Error::new(io::ErrorKind::InvalidInput, "backend requires --iface")
                })?;
                return Ok(Prepared {
                    resources: Resources::Vmnet(mac, vmnet::VmnetBackend::open(&name)?),
                    policy: Policy::new(),
                });
            }
            #[cfg(target_os = "linux")]
            if matches!(self.backend.as_str(), "bridge" | "macvtap") {
                let name = self.iface.ok_or_else(|| {
                    io::Error::new(io::ErrorKind::InvalidInput, "backend requires --iface")
                })?;
                let frame = if self.backend == "bridge" {
                    bridge::open(&name)?
                } else {
                    macvtap::open(&name)?
                };
                return Ok(Prepared {
                    resources: Resources::Frame(mac, frame),
                    policy: Policy::new(),
                });
            }
            return Err(io::Error::new(
                io::ErrorKind::Unsupported,
                "unsupported host network backend",
            ));
        }
        if self.iface.is_some() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "user backend does not use --iface",
            ));
        }
        let forwards: Vec<cabassou_net::Forward> = self
            .forwards
            .map(|path| {
                serde_json::from_reader(std::fs::File::open(path)?).map_err(io::Error::other)
            })
            .transpose()?
            .unwrap_or_default();
        let acquired = forwards::Acquired::bind(&forwards)?;
        Ok(Prepared {
            resources: Resources::User((mac, forwards), acquired),
            policy: Policy::new().network(cabassou_sandbox::Network::Ip),
        })
    }
}

fn construct(resources: Resources) -> io::Result<cabassou_net::VirtioNet> {
    match resources {
        Resources::User((mac, forwards), acquired) => {
            let network = Arc::new(acquired.into_network());
            let backend = cabassou_net::UserNetBackend::prepare(forwards, network)?.start()?;
            Ok(cabassou_net::VirtioNet::new(mac, Arc::new(backend)))
        }
        #[cfg(target_os = "linux")]
        Resources::Frame(mac, frame) => Ok(cabassou_net::VirtioNet::new(mac, Arc::new(frame))),
        #[cfg(target_os = "macos")]
        Resources::Vmnet(mac, backend) => Ok(cabassou_net::VirtioNet::new(mac, Arc::new(backend))),
    }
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
        return program::run(&endpoint, || args.prepare(), construct);
        #[cfg(windows)]
        return program::run_with_transfer(
            &endpoint,
            || {
                let Prepared { resources, policy } = args.prepare()?;
                let Resources::User(config, acquired) = resources;
                Ok(Prepared {
                    resources: ((config, acquired), Vec::new()),
                    policy,
                })
            },
            |(config, acquired), child| Ok((config, acquired.transfer(child)?)),
            |((config, records), files)| {
                if !files.is_empty() {
                    return Err(io::ErrorKind::InvalidInput.into());
                }
                construct(Resources::User(
                    config,
                    forwards::Acquired::import(records)?,
                ))
            },
        );
    }
}
