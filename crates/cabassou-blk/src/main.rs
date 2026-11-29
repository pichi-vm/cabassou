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
    /// raw or qcow2 disk image
    #[argh(option)]
    image: Option<PathBuf>,
    /// JSON description of a read-only GPT assembled from partition files
    #[argh(option)]
    gpt: Option<PathBuf>,
    /// image format (raw or qcow2)
    #[argh(option)]
    format: Option<String>,
    /// refuse guest writes
    #[argh(switch)]
    read_only: bool,
}
fn main() -> Result<(), Box<dyn std::error::Error>> {
    env_logger::init();
    let args: Args = argh::from_env();
    let backing: Arc<dyn cabassou_blk::BlockBacking> = match (&args.image, &args.gpt) {
        (Some(image), None) => {
            let file = std::fs::OpenOptions::new()
                .read(true)
                .write(!args.read_only)
                .open(image)?;
            match args.format.as_deref().unwrap_or("raw") {
                "raw" => Arc::new(cabassou_blk::RawImageBacking::new(file, args.read_only)?),
                "qcow2" => {
                    let storage = imago::file::File::from_open_file(
                        file,
                        imago::StorageOpenOptions::new().write(!args.read_only),
                    )?;
                    Arc::new(cabassou_blk::backing::Qcow2Backing::open(
                        storage,
                        args.read_only,
                    )?)
                }
                _ => return Err("format must be raw or qcow2".into()),
            }
        }
        (None, Some(path)) if args.format.is_none() => Arc::new(open_gpt(path)?),
        _ => {
            return Err(
                "choose exactly one of --image or --gpt; --format applies to --image".into(),
            );
        }
    };
    let read_only = backing.is_read_only();
    let device = cabassou_blk::VirtioBlk::new(backing, read_only);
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

#[derive(serde::Deserialize)]
struct Gpt {
    device_id: String,
    disk_guid: uuid::Uuid,
    partitions: Vec<Partition>,
}
#[derive(serde::Deserialize)]
struct Partition {
    path: PathBuf,
    #[serde(flatten)]
    metadata: cabassou_blk::gpt::PartitionSpec,
}
fn open_gpt(path: &std::path::Path) -> anyhow::Result<cabassou_blk::gpt::VgptBacking> {
    let config: Gpt = serde_json::from_reader(std::fs::File::open(path)?)?;
    let id = config
        .device_id
        .as_bytes()
        .try_into()
        .map_err(|_| anyhow::anyhow!("device_id must encode exactly 20 bytes"))?;
    let parent = path.parent().unwrap_or_else(|| std::path::Path::new("."));
    let partitions = config
        .partitions
        .into_iter()
        .map(|part| Ok((std::fs::File::open(parent.join(part.path))?, part.metadata)))
        .collect::<std::io::Result<Vec<_>>>()?;
    cabassou_blk::gpt::assemble(id, config.disk_guid.into_bytes(), partitions)
}
