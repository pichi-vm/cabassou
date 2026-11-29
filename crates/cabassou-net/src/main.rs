// SPDX-License-Identifier: Apache-2.0
use argh::FromArgs;
use cabassou_protocol::Server;
use cabassou_sandbox::Policy;
use std::{io, path::PathBuf, sync::Arc};

#[derive(FromArgs)]
/// Standalone virtio-net vhost-user backend.
struct Args {
    /// unix socket accepting one frontend
    #[argh(option)]
    socket: PathBuf,
    /// guest MAC address in colon-separated hex
    #[argh(option)]
    mac: String,
}
fn main() -> Result<(), Box<dyn std::error::Error>> {
    env_logger::init();
    let args: Args = argh::from_env();
    let bytes = args
        .mac
        .split(':')
        .map(|part| u8::from_str_radix(part, 16))
        .collect::<Result<Vec<_>, _>>()?;
    let mac: [u8; 6] = bytes
        .try_into()
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "MAC needs six bytes"))?;
    let prepared =
        cabassou_net::UserNetBackend::prepare(Vec::new(), Arc::new(cabassou_net::HostNetwork))?;
    let policy = Policy::new().network(cabassou_sandbox::Network::Ip);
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
        let backend = prepared.start()?;
        let device = cabassou_net::VirtioNet::new(mac, Arc::new(backend));
        // SAFETY: the local frontend owns stable shared RAM for the session;
        // the binary accepts the vhost-user backing and aliasing contract.
        #[allow(unsafe_code)]
        unsafe {
            Server::new(device).serve(channel)?;
        }
        Ok(())
    }
}
