// SPDX-License-Identifier: Apache-2.0
use argh::FromArgs;
use cabassou_protocol::program::{self, Prepared};
use cabassou_sandbox::Policy;
use std::{fs::File, io, path::PathBuf, sync::Arc};

#[derive(FromArgs)]
/// Standalone virtio-blk vhost-user backend.
struct Args {
    /// endpoint: Unix socket or Windows ALPC rendezvous file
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
#[derive(serde::Serialize, serde::Deserialize)]
enum Backing {
    Image {
        format: Format,
        read_only: bool,
    },
    Gpt {
        device_id: [u8; 20],
        disk_guid: [u8; 16],
        partitions: Vec<cabassou_blk::gpt::PartitionSpec>,
    },
}

#[derive(serde::Serialize, serde::Deserialize)]
enum Format {
    Raw,
    Qcow2,
}

fn main() -> io::Result<()> {
    env_logger::init();
    let args: Args = argh::from_env();
    let endpoint = args.socket.clone();
    // SAFETY: dedicated entry point; the frontend owns stable shared RAM
    // and accepts the vhost-user aliasing contract.
    #[allow(unsafe_code)]
    unsafe {
        program::run(&endpoint, || prepare(args), construct)
    }
}

fn prepare(args: Args) -> io::Result<Prepared<(Backing, Vec<File>)>> {
    let (config, files) = match (&args.image, &args.gpt) {
        (Some(path), None) => {
            let file = std::fs::OpenOptions::new()
                .read(true)
                .write(!args.read_only)
                .open(path)?;
            let format = match args.format.as_deref().unwrap_or("raw") {
                "raw" => Format::Raw,
                "qcow2" => Format::Qcow2,
                _ => {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidInput,
                        "format must be raw or qcow2",
                    ));
                }
            };
            (
                Backing::Image {
                    format,
                    read_only: args.read_only,
                },
                vec![file],
            )
        }
        (None, Some(path)) if args.format.is_none() => {
            let spec: Gpt = serde_json::from_reader(File::open(path)?)?;
            let device_id = spec.device_id.as_bytes().try_into().map_err(|_| {
                io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "device_id must encode exactly 20 bytes",
                )
            })?;
            let parent = path.parent().unwrap_or_else(|| std::path::Path::new("."));
            let (files, partitions): (Vec<_>, Vec<_>) = spec
                .partitions
                .into_iter()
                .map(|part| Ok((File::open(parent.join(part.path))?, part.metadata)))
                .collect::<io::Result<Vec<_>>>()?
                .into_iter()
                .unzip();
            (
                Backing::Gpt {
                    device_id,
                    disk_guid: spec.disk_guid.into_bytes(),
                    partitions,
                },
                files,
            )
        }
        _ => {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "choose exactly one of --image or --gpt; --format applies to --image",
            ));
        }
    };
    Ok(Prepared {
        resources: (config, files),
        policy: Policy::new(),
    })
}

fn construct((config, files): (Backing, Vec<File>)) -> io::Result<cabassou_blk::VirtioBlk> {
    let backing: Arc<dyn cabassou_blk::BlockBacking> = match config {
        Backing::Gpt {
            device_id,
            disk_guid,
            partitions,
        } => {
            if partitions.len() != files.len() {
                return Err(io::ErrorKind::InvalidInput.into());
            }
            Arc::new(
                cabassou_blk::gpt::assemble(
                    device_id,
                    disk_guid,
                    files.into_iter().zip(partitions).collect(),
                )
                .map_err(io::Error::other)?,
            )
        }
        Backing::Image { format, read_only } => {
            let [file]: [File; 1] = files.try_into().map_err(|_| io::ErrorKind::InvalidInput)?;
            match format {
                Format::Raw => Arc::new(cabassou_blk::RawImageBacking::new(file, read_only)?),
                Format::Qcow2 => {
                    let storage = imago::file::File::from_open_file(
                        file,
                        imago::StorageOpenOptions::new().write(!read_only),
                    )?;
                    Arc::new(
                        cabassou_blk::backing::Qcow2Backing::open(storage, read_only)
                            .map_err(io::Error::other)?,
                    )
                }
            }
        }
    };
    let read_only = backing.is_read_only();
    Ok(cabassou_blk::VirtioBlk::new(backing, read_only))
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
