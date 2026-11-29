// SPDX-License-Identifier: Apache-2.0
//! Read-only GPT assembly over partition files acquired by the caller.
mod backing;
mod synthesis;
pub use backing::VgptBacking;
use std::fs::File;

/// Partition identity, stamped into the GPT without domain-specific inference.
#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
pub struct PartitionSpec {
    pub partuuid: uuid::Uuid,
    pub typeguid: uuid::Uuid,
    pub label: String,
    #[serde(default)]
    pub attrs: u64,
}

/// Consume one file and description per partition. GPT metadata is kept in
/// memory; partition contents are read directly from the retained files.
pub fn assemble(
    device_id: [u8; 20],
    disk_guid: [u8; 16],
    partitions: Vec<(File, PartitionSpec)>,
) -> anyhow::Result<VgptBacking> {
    let (files, specs): (Vec<_>, Vec<_>) = partitions.into_iter().unzip();
    let sizes = files
        .iter()
        .map(|file| file.metadata().map(|metadata| metadata.len()))
        .collect::<Result<Vec<_>, _>>()?;
    let layout = synthesis::build(&specs, &sizes, disk_guid)?;
    Ok(VgptBacking::new(files, layout, device_id))
}
