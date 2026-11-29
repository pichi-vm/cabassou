// SPDX-FileCopyrightText: Advanced Micro Devices, Inc.
// SPDX-License-Identifier: Apache-2.0

// SPDX-License-Identifier: Apache-2.0 OR BSD-3-Clause

//! Build the two GPT metadata windows without allocating partition data.

use std::collections::BTreeMap;
use std::io::{Read, Seek, SeekFrom, Write};

use anyhow::{Context as _, Result, anyhow, bail};

use super::PartitionSpec;

/// LBA / sector size used by all GPT math .
pub const SECTOR_SIZE: u64 = 512;

/// Number of LBAs reserved at the front of the disk before partition data
/// (LBA 0 protective MBR + LBA 1 primary header + LBA 2..33 primary entry
/// array — 32 sectors covering up to 128 entries).
pub const FRONT_RESERVED_LBAS: u64 = 34;

/// Number of LBAs reserved at the back of the disk (32 entry-array sectors
/// plus 1 backup-header sector; per UEFI spec the backup header occupies
/// the last LBA `N-1`).
pub const BACK_RESERVED_LBAS: u64 = 33;

/// Number of entries in this backing's fixed GPT metadata table.
pub const MAX_PARTITIONS: usize = 128;

/// Output of [`build`] — the synthesized GPT bytes plus the LBA / byte index
/// metadata needed by [`super::backing::VgptBacking`] to dispatch `read_at`.
#[derive(Debug)]
pub(super) struct SynthResult {
    /// Bytes covering LBA 0..=33 inclusive (protective MBR + primary header +
    /// primary entry array). Length = `34 * 512 = 17408` bytes.
    pub primary_gpt_bytes: Vec<u8>,
    /// Bytes covering LBA `(N-33)..=(N-1)` inclusive (backup entry array +
    /// backup header). Length = `33 * 512 = 16896` bytes.
    pub backup_gpt_bytes: Vec<u8>,
    /// Exclusive byte offset where the primary GPT region ends, before the
    /// first alignment gap. Equal to `FRONT_RESERVED_LBAS * 512`.
    pub primary_gpt_end_bytes: u64,
    /// Inclusive byte offset where the backup GPT region begins. Equal to
    /// `(total_sectors - BACK_RESERVED_LBAS) * 512`.
    pub backup_gpt_start_bytes: u64,
    /// First LBA of partition `i` (1-indexed in GPT, 0-indexed here).
    pub partition_lba_starts: Vec<u64>,
    /// Last LBA of partition `i` (inclusive).
    pub partition_lba_ends: Vec<u64>,
    /// Actual payload lengths before rounding to sectors.
    pub partition_sizes: Vec<u64>,
    /// Total disk size in bytes (`total_sectors * 512`).
    pub total_size_bytes: u64,
}

/// A disk-shaped `Read + Write + Seek` scratch device that materializes ONLY
/// the two GPT metadata windows while presenting the full `total_size_bytes`
/// length to the `gpt` crate.
///
/// GPT metadata is confined to a front window (LBA 0..`FRONT_RESERVED_LBAS`:
/// protective MBR + primary header + primary entry array) and a back window
/// (the last `BACK_RESERVED_LBAS` LBAs: backup entry array + backup header at
/// the final LBA). The `gpt` crate must be able to seek to the last LBA to
/// place the backup header, so the device reports the true length — but the
/// partition-data region between the windows is served at run time from the
/// per-partition backing files and is never touched here. Writes that land in
/// the middle are discarded and reads from it return zeros, so synthesis costs
/// ~34 KiB regardless of disk size.
// `Debug` is required by the gpt crate's `DiskDevice` bound.
#[derive(Debug)]
struct GptScratch {
    /// Virtual device length in bytes (the whole synthetic disk).
    len: u64,
    /// Current cursor position (may sit past `len`, mirroring `Cursor`).
    pos: u64,
    /// Bytes `[0, front.len())` — the front GPT window.
    front: Vec<u8>,
    /// Byte offset where the back GPT window begins.
    back_start: u64,
    /// Bytes `[back_start, len)` — the back GPT window.
    back: Vec<u8>,
}

impl GptScratch {
    fn new(len: u64, front_len: u64, back_start: u64) -> Self {
        debug_assert!(front_len <= back_start && back_start <= len);
        Self {
            len,
            pos: 0,
            front: vec![0u8; front_len as usize],
            back_start,
            back: vec![0u8; (len - back_start) as usize],
        }
    }
}

impl Seek for GptScratch {
    fn seek(&mut self, from: SeekFrom) -> std::io::Result<u64> {
        let target: i128 = match from {
            SeekFrom::Start(o) => o as i128,
            SeekFrom::End(o) => self.len as i128 + o as i128,
            SeekFrom::Current(o) => self.pos as i128 + o as i128,
        };
        if target < 0 {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                "invalid seek to a negative position",
            ));
        }
        self.pos = target as u64;
        Ok(self.pos)
    }
}

impl Write for GptScratch {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        let start = self.pos;
        let end = start.saturating_add(buf.len() as u64);
        let front_len = self.front.len() as u64;
        // Front-window overlap.
        if start < front_len {
            let fe = end.min(front_len);
            let cnt = (fe - start) as usize;
            self.front[start as usize..fe as usize].copy_from_slice(&buf[..cnt]);
        }
        // Back-window overlap.
        if end > self.back_start {
            let bs = start.max(self.back_start);
            let be = end.min(self.len);
            if bs < be {
                let src = (bs - start) as usize;
                let dst = (bs - self.back_start) as usize;
                let cnt = (be - bs) as usize;
                self.back[dst..dst + cnt].copy_from_slice(&buf[src..src + cnt]);
            }
        }
        // Middle (partition-data) and past-end writes are intentionally dropped.
        self.pos = end;
        Ok(buf.len())
    }

    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

impl Read for GptScratch {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        let start = self.pos;
        if start >= self.len {
            return Ok(0);
        }
        let end = start.saturating_add(buf.len() as u64).min(self.len);
        let n = (end - start) as usize;
        let out = &mut buf[..n];
        out.fill(0);
        let front_len = self.front.len() as u64;
        if start < front_len {
            let fe = end.min(front_len);
            let cnt = (fe - start) as usize;
            out[..cnt].copy_from_slice(&self.front[start as usize..fe as usize]);
        }
        if end > self.back_start {
            let bs = start.max(self.back_start);
            let dst = (bs - start) as usize;
            let cnt = (end - bs) as usize;
            let src = (bs - self.back_start) as usize;
            out[dst..dst + cnt].copy_from_slice(&self.back[src..src + cnt]);
        }
        self.pos = end;
        Ok(n)
    }
}

/// Build primary and backup GPT metadata for the caller's partition identities.
/// Partition contents are not copied. Invalid geometry and labels are rejected.
pub(super) fn build(
    partitions: &[PartitionSpec],
    sizes_bytes: &[u64],
    disk_guid: [u8; 16],
) -> Result<SynthResult> {
    // ---- 1. Validate inputs -------------------------------------------------
    if partitions.len() != sizes_bytes.len() {
        bail!(
            "partition count mismatch: {} specs vs {} sizes",
            partitions.len(),
            sizes_bytes.len()
        );
    }
    if partitions.is_empty() {
        bail!("at least one partition required");
    }
    if partitions.len() > MAX_PARTITIONS {
        bail!(
            "partition count {} exceeds GPT max of {}",
            partitions.len(),
            MAX_PARTITIONS
        );
    }
    for (i, &size) in sizes_bytes.iter().enumerate() {
        if size == 0 {
            bail!("partition {i} has zero byte size");
        }
    }
    // WR-03: UEFI GPT spec §5.3.3 — partition_name is 72 bytes = 36 UTF-16
    // code units. Enforce here (not in the CLI parser) so direct lib
    // consumers also get the bound; the gpt crate's behavior on over-length
    // names is unspecified.
    for (i, spec) in partitions.iter().enumerate() {
        let units = spec.label.encode_utf16().count();
        if units > 36 {
            bail!(
                "partition {i} label exceeds UEFI 36 UTF-16 code-unit bound \
                 (got {units}): {:?}",
                spec.label
            );
        }
    }

    // ---- 2. Compute LBA layout (checked arithmetic everywhere) --
    let mut partition_lba_starts: Vec<u64> = Vec::with_capacity(partitions.len());
    let mut partition_lba_ends: Vec<u64> = Vec::with_capacity(partitions.len());
    let mut next_first_lba: u64 = FRONT_RESERVED_LBAS;
    for (i, &size) in sizes_bytes.iter().enumerate() {
        // Match the backing's advertised 4096-byte physical block size.
        next_first_lba = next_first_lba
            .checked_next_multiple_of(4096 / SECTOR_SIZE)
            .ok_or_else(|| anyhow!("LBA alignment overflow at partition {i}"))?;
        let sectors = size.div_ceil(SECTOR_SIZE);
        let last_lba = next_first_lba
            .checked_add(sectors)
            .and_then(|v| v.checked_sub(1))
            .ok_or_else(|| anyhow!("LBA overflow at partition {i}"))?;
        partition_lba_starts.push(next_first_lba);
        partition_lba_ends.push(last_lba);
        next_first_lba = last_lba
            .checked_add(1)
            .ok_or_else(|| anyhow!("LBA overflow advancing past partition {i}"))?;
    }
    let total_sectors = next_first_lba
        .checked_add(BACK_RESERVED_LBAS)
        .ok_or_else(|| anyhow!("total sector overflow (back-reserved region)"))?;
    let total_size_bytes = total_sectors
        .checked_mul(SECTOR_SIZE)
        .ok_or_else(|| anyhow!("total byte count would exceed u64::MAX"))?;

    // ---- 3. Use the caller-supplied disk GUID verbatim -------
    let disk_guid_uuid = uuid::Uuid::from_bytes(disk_guid);

    // ---- 4. Synthesize the GPT into a SPARSE scratch device ----------------
    // GptScratch presents the full `total_size_bytes` length (so the gpt crate
    // can place the backup header at the last LBA) while allocating only the
    // two ~17 KiB GPT windows — no full-disk buffer. Cost is O(GPT), not
    // O(disk): a multi-hundred-MB carapace no longer inflates VM launch.
    let front_len = FRONT_RESERVED_LBAS
        .checked_mul(SECTOR_SIZE)
        .ok_or_else(|| anyhow!("front GPT region size overflow"))?;
    let backup_start_bytes = total_sectors
        .checked_sub(BACK_RESERVED_LBAS)
        .and_then(|s| s.checked_mul(SECTOR_SIZE))
        .ok_or_else(|| anyhow!("backup GPT region offset overflow"))?;
    let mut scratch = GptScratch::new(total_size_bytes, front_len, backup_start_bytes);

    // Protective MBR at LBA 0. `with_lb_size` is disk size in LBAs minus 1
    // (clamped to 0xFFFF_FFFF for disks >= 2TiB, per UEFI spec).
    let mbr_lb_size = u32::try_from(total_sectors - 1).unwrap_or(0xFFFF_FFFF);
    gpt::mbr::ProtectiveMBR::with_lb_size(mbr_lb_size)
        .overwrite_lba0(&mut scratch)
        .map_err(|e| anyhow!("failed to write protective MBR: {e}"))?;
    scratch
        .seek(SeekFrom::Start(0))
        .context("failed to rewind scratch before create_from_device")?;

    let mut gdisk = gpt::GptConfig::default()
        .writable(true)
        .logical_block_size(gpt::disk::LogicalBlockSize::Lb512)
        .create_from_device(scratch, Some(disk_guid_uuid))
        .map_err(|e| anyhow!("failed to create_from_device: {e}"))?;

    // ---- 5. Populate partition entries via update_partitions ---
    let mut entries: BTreeMap<u32, gpt::partition::Partition> = BTreeMap::new();
    for (i, spec) in partitions.iter().enumerate() {
        let part_index =
            u32::try_from(i + 1).map_err(|_| anyhow!("partition index {i} overflow u32"))?;
        let part = gpt::partition::Partition {
            // Stamp the caller's typeguid verbatim. We deliberately do NOT call
            // `Type::from_name` (which is the only `Type` constructor in
            // gpt 4.1.0) because that would lose the caller's exact 16-byte
            // value. Struct-literal init keeps us in the "dumb backend" lane.
            part_type_guid: gpt::partition_types::Type {
                guid: spec.typeguid,
                os: gpt::partition_types::OperatingSystem::None,
            },
            part_guid: spec.partuuid,
            first_lba: partition_lba_starts[i],
            last_lba: partition_lba_ends[i],
            // Stamp the caller's 64-bit attrs into the GPT entry's
            // `flags` field verbatim. This includes any custom bits the caller
            // wants the guest to observe (e.g., dm-verity metadata flags).
            flags: spec.attrs,
            name: spec.label.clone(),
        };
        entries.insert(part_index, part);
    }
    gdisk
        .update_partitions(entries)
        .map_err(|e| anyhow!("update_partitions failed: {e}"))?;

    let mut written = gdisk
        .write()
        .map_err(|e| anyhow!("gdisk.write failed: {e}"))?;

    // ---- 6. re-parse the synthesized GPT. The
    // parser reads only the GPT structures (headers, entry arrays, and the
    // backup header at the last LBA) — all served from the scratch windows, so
    // this stays O(GPT).
    written
        .seek(SeekFrom::Start(0))
        .context("failed to rewind scratch for re-parse")?;
    let parsed = gpt::GptConfig::default()
        .writable(false)
        .logical_block_size(gpt::disk::LogicalBlockSize::Lb512)
        .open_from_device(&mut written)
        .map_err(|e| anyhow!("GPT re-parse failed: {e}"))?;
    if parsed.partitions().len() != partitions.len() {
        bail!(
            "re-parse partition count mismatch (input={}, parsed={})",
            partitions.len(),
            parsed.partitions().len()
        );
    }

    // ---- 7. Hand out the two GPT windows directly — no full-disk read ------
    // The scratch device already holds exactly the primary/backup windows; move
    // them out instead of reading back a disk-sized buffer.
    let primary_gpt_bytes = std::mem::take(&mut written.front);
    let backup_gpt_bytes = std::mem::take(&mut written.back);

    Ok(SynthResult {
        primary_gpt_bytes,
        backup_gpt_bytes,
        primary_gpt_end_bytes: front_len,
        backup_gpt_start_bytes: backup_start_bytes,
        partition_lba_starts,
        partition_lba_ends,
        partition_sizes: sizes_bytes.to_vec(),
        total_size_bytes,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Cursor;

    fn spec(label: &str, partuuid: u128, typeguid: u128, attrs: u64) -> PartitionSpec {
        PartitionSpec {
            partuuid: uuid::Uuid::from_u128(partuuid),
            typeguid: uuid::Uuid::from_u128(typeguid),
            label: label.to_string(),
            attrs,
        }
    }

    fn make_specs() -> Vec<PartitionSpec> {
        vec![
            spec(
                "alpha",
                0x1111_1111_2222_2222_3333_3333_4444_4444,
                0x0FC6_3DAF_8483_4772_8E79_3D69_D843_30F1, // Linux filesystem
                0x0000_0000_0000_0001,
            ),
            spec(
                "beta",
                0x5555_5555_6666_6666_7777_7777_8888_8888,
                0xC12A_7328_F81F_11D2_BA4B_00A0_C93E_C93B, // EFI system
                0xC000_0000_0000_0000,
            ),
        ]
    }

    /// `[0xAA; 16]` — visually distinct from the 20-byte device-id literal so
    /// makes the caller-provided identity easy to recognize in the output.
    fn make_disk_guid() -> [u8; 16] {
        [0xAAu8; 16]
    }

    /// Test 1: 2-partition build, exact LBA layout, and re-parse round-trip
    /// preserves PARTUUID / typeguid / label / attrs verbatim.
    #[test]
    fn build_two_partitions_round_trips() {
        let specs = make_specs();
        let sizes = [4096u64, 8192u64];
        let dg = make_disk_guid();
        let synth = build(&specs, &sizes, dg).expect("build OK");

        // Layout: 34 GPT sectors, 6 padding sectors, then aligned partitions.
        assert_eq!(synth.partition_lba_starts, vec![40, 48]);
        assert_eq!(synth.partition_lba_ends, vec![47, 63]);
        assert_eq!(synth.primary_gpt_end_bytes, 34 * 512);
        // total_sectors = 40 + 8 + 16 + 33 = 97; backup starts at LBA 64.
        assert_eq!(synth.backup_gpt_start_bytes, 64 * 512);
        assert_eq!(synth.total_size_bytes, 97 * 512);

        // Re-parse round-trip via gpt::GptConfig::open_from_device on a
        // reconstructed full-disk Cursor (primary | partition data | backup).
        let mut full = vec![0u8; synth.total_size_bytes as usize];
        full[..synth.primary_gpt_bytes.len()].copy_from_slice(&synth.primary_gpt_bytes);
        full[synth.backup_gpt_start_bytes as usize..].copy_from_slice(&synth.backup_gpt_bytes);
        let mut cursor = Cursor::new(full);
        let parsed = gpt::GptConfig::default()
            .writable(false)
            .logical_block_size(gpt::disk::LogicalBlockSize::Lb512)
            .open_from_device(&mut cursor)
            .expect("re-parse OK");
        let parts = parsed.partitions();
        assert_eq!(parts.len(), 2, "two partitions must round-trip");

        // Order from BTreeMap<u32, _> is insertion-stable on u32 keys 1, 2.
        let p1 = parts.get(&1).expect("partition 1 present");
        let p2 = parts.get(&2).expect("partition 2 present");

        assert_eq!(p1.part_guid, specs[0].partuuid, "p1 partuuid verbatim");
        assert_eq!(
            p1.part_type_guid.guid, specs[0].typeguid,
            "p1 typeguid verbatim"
        );
        assert_eq!(p1.name, specs[0].label, "p1 label verbatim");
        assert_eq!(p1.flags, specs[0].attrs, "p1 attrs verbatim");
        assert_eq!(p1.first_lba, 40);
        assert_eq!(p1.last_lba, 47);

        assert_eq!(p2.part_guid, specs[1].partuuid, "p2 partuuid verbatim");
        assert_eq!(
            p2.part_type_guid.guid, specs[1].typeguid,
            "p2 typeguid verbatim"
        );
        assert_eq!(p2.name, specs[1].label, "p2 label verbatim");
        assert_eq!(p2.flags, specs[1].attrs, "p2 attrs verbatim");
        assert_eq!(p2.first_lba, 48);
        assert_eq!(p2.last_lba, 63);
    }

    /// Different `disk_guid` values ⇒ different primary GPT bytes (the GPT
    /// header embeds the caller-supplied 16-byte disk GUID).
    #[test]
    fn build_with_different_disk_guids_differs() {
        let specs = make_specs();
        let sizes = [4096u64, 8192u64];

        let dg_a: [u8; 16] = [0xAAu8; 16];
        let dg_b: [u8; 16] = [0xBBu8; 16];
        assert_ne!(dg_a, dg_b, "test setup: disk_guids must differ");

        let a = build(&specs, &sizes, dg_a).expect("build OK");
        let b = build(&specs, &sizes, dg_b).expect("build OK");
        assert_ne!(
            a.primary_gpt_bytes, b.primary_gpt_bytes,
            "different disk_guid → different primary GPT bytes"
        );

        // Both runs must round-trip through the layout identically (the GPT
        // header just embeds a different disk_guid; the layout shape is
        // independent of the disk_guid bytes).
        assert_eq!(a.partition_lba_starts, b.partition_lba_starts);
        assert_eq!(a.partition_lba_ends, b.partition_lba_ends);
        assert_eq!(a.total_size_bytes, b.total_size_bytes);
    }

    /// Test 4: 64-bit attrs round-trip verbatim through the GPT entry's
    /// `flags` field.
    #[test]
    fn build_attrs_stamped_verbatim() {
        let mut specs = make_specs();
        specs[0].attrs = 0xC000_0000_0000_0000;
        specs[1].attrs = 0x8000_0000_0000_0001;
        let sizes = [4096u64, 8192u64];
        let dg = make_disk_guid();
        let synth = build(&specs, &sizes, dg).expect("build OK");

        let mut full = vec![0u8; synth.total_size_bytes as usize];
        full[..synth.primary_gpt_bytes.len()].copy_from_slice(&synth.primary_gpt_bytes);
        full[synth.backup_gpt_start_bytes as usize..].copy_from_slice(&synth.backup_gpt_bytes);
        let mut cursor = Cursor::new(full);
        let parsed = gpt::GptConfig::default()
            .writable(false)
            .logical_block_size(gpt::disk::LogicalBlockSize::Lb512)
            .open_from_device(&mut cursor)
            .expect("re-parse OK");
        assert_eq!(
            parsed.partitions().get(&1).unwrap().flags,
            0xC000_0000_0000_0000
        );
        assert_eq!(
            parsed.partitions().get(&2).unwrap().flags,
            0x8000_0000_0000_0001
        );
    }

    /// A `u64::MAX` size triggers the checked
    /// arithmetic to bail.
    #[test]
    fn build_rejects_overflow() {
        let specs = vec![spec("huge", 1, 2, 0)];
        let sizes = [u64::MAX];
        let dg = make_disk_guid();
        let err = build(&specs, &sizes, dg).expect_err("must reject u64::MAX size");
        let msg = format!("{err}");
        assert!(
            msg.contains("overflow") || msg.contains("exceed"),
            "error must indicate overflow / {msg}"
        );
    }

    /// Test 7: 129-partition input rejected with "GPT max" diagnostic.
    #[test]
    fn build_partition_count_exceeds_max_caught() {
        let specs: Vec<PartitionSpec> = (0..129)
            .map(|i| spec(&format!("p{i}"), i as u128 + 1, i as u128 + 1000, 0))
            .collect();
        let sizes = vec![512u64; 129];
        let dg = make_disk_guid();
        let err = build(&specs, &sizes, dg).expect_err("129 partitions must be rejected");
        let msg = format!("{err}");
        assert!(
            msg.contains("GPT max") || msg.contains("128"),
            "error must mention GPT max / 128: {msg}"
        );
    }
}
