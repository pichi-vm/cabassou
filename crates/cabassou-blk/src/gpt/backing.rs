// SPDX-FileCopyrightText: Advanced Micro Devices, Inc.
// SPDX-License-Identifier: Apache-2.0

// SPDX-License-Identifier: Apache-2.0 OR BSD-3-Clause

//! Read-only disk assembled from metadata and owned partition files.

use std::fs::File;

use crate::BlockBacking;

/// Cross-platform positional read (`pread`/`seek_read`).
fn read_at(file: &File, buf: &mut [u8], offset: u64) -> std::io::Result<usize> {
    #[cfg(unix)]
    {
        std::os::unix::fs::FileExt::read_at(file, buf, offset)
    }
    #[cfg(windows)]
    {
        std::os::windows::fs::FileExt::seek_read(file, buf, offset)
    }
}

use super::synthesis::{SECTOR_SIZE, SynthResult};

/// Read-only virtual disk backed by GPT metadata and owned partition files.
#[derive(Debug)]
pub struct VgptBacking {
    /// One opened fd per partition; index `i` corresponds to
    /// `partition_lba_starts[i]` / `partition_lba_ends[i]`.
    fds: Vec<File>,
    /// Bytes of the primary-GPT region (LBA 0..=33 inclusive).
    primary_gpt_bytes: Vec<u8>,
    /// Bytes of the backup-GPT region (LBA `(N-33)..=(N-1)` inclusive).
    backup_gpt_bytes: Vec<u8>,
    /// Exclusive byte offset where the primary GPT region ends.
    primary_gpt_end_bytes: u64,
    /// Inclusive byte offset where the backup GPT region begins.
    backup_gpt_start_bytes: u64,
    /// First LBA of partition `i` (sorted ascending; binary-searched on each `read_at`).
    partition_lba_starts: Vec<u64>,
    /// Last LBA of partition `i` (inclusive).
    partition_lba_ends: Vec<u64>,
    partition_sizes: Vec<u64>,
    /// Total disk size in bytes.
    total_size_bytes: u64,
    /// 20-byte device ID returned to the guest by `T_GET_ID`.
    device_id: [u8; 20],
}

impl VgptBacking {
    /// Called with the files and layout produced together by `assemble`.
    pub(super) fn new(fds: Vec<File>, synth: SynthResult, device_id: [u8; 20]) -> Self {
        assert_eq!(
            fds.len(),
            synth.partition_lba_starts.len(),
            "VgptBacking::new: fds count must match synth partition count"
        );
        assert_eq!(
            synth.partition_lba_starts.len(),
            synth.partition_lba_ends.len(),
            "VgptBacking::new: synth lba_starts/lba_ends length mismatch"
        );
        Self {
            fds,
            primary_gpt_bytes: synth.primary_gpt_bytes,
            backup_gpt_bytes: synth.backup_gpt_bytes,
            primary_gpt_end_bytes: synth.primary_gpt_end_bytes,
            backup_gpt_start_bytes: synth.backup_gpt_start_bytes,
            partition_lba_starts: synth.partition_lba_starts,
            partition_lba_ends: synth.partition_lba_ends,
            partition_sizes: synth.partition_sizes,
            total_size_bytes: synth.total_size_bytes,
            device_id,
        }
    }
}

impl BlockBacking for VgptBacking {
    fn len_bytes(&self) -> u64 {
        self.total_size_bytes
    }

    fn get_id(&self) -> [u8; 20] {
        self.device_id
    }

    fn is_read_only(&self) -> bool {
        true
    }

    fn logical_block_size(&self) -> u32 {
        512
    }

    fn physical_block_size(&self) -> u32 {
        4096
    }

    fn max_segments(&self) -> Option<u32> {
        Some(254)
    }

    fn read_at(&self, offset: u64, buf: &mut [u8]) -> std::io::Result<usize> {
        // Past-EOF: virtio-blk dispatch will turn this into S_OK with 0 bytes
        // used; matches RawImageBacking's behavior on a short backing file.
        if offset >= self.total_size_bytes {
            return Ok(0);
        }

        // ---- Region 1: primary GPT (LBA 0..34) -----------------------------
        if offset < self.primary_gpt_end_bytes {
            let region_off = offset as usize;
            let avail = (self.primary_gpt_end_bytes - offset) as usize;
            let n = buf.len().min(avail);
            buf[..n].copy_from_slice(&self.primary_gpt_bytes[region_off..region_off + n]);
            return Ok(n);
        }

        // ---- Region 2: backup GPT (LBA N-33..N) ----------------------------
        if offset >= self.backup_gpt_start_bytes {
            let region_off = (offset - self.backup_gpt_start_bytes) as usize;
            let avail = self.backup_gpt_bytes.len().saturating_sub(region_off);
            let n = buf.len().min(avail);
            buf[..n].copy_from_slice(&self.backup_gpt_bytes[region_off..region_off + n]);
            return Ok(n);
        }

        // ---- Region 3: partition data ------
        // Find the next partition, then distinguish payload from alignment padding.
        let lba = offset / SECTOR_SIZE;
        let next = self
            .partition_lba_starts
            .partition_point(|&start| start <= lba);
        if next == 0 || lba > self.partition_lba_ends[next - 1] {
            let end = self
                .partition_lba_starts
                .get(next)
                .map_or(self.backup_gpt_start_bytes, |start| start * SECTOR_SIZE);
            let n = buf.len().min((end - offset) as usize);
            buf[..n].fill(0);
            return Ok(n);
        }

        let i = next - 1;
        let part_start_bytes = self.partition_lba_starts[i] * SECTOR_SIZE;
        let part_end_bytes_exclusive = (self.partition_lba_ends[i] + 1) * SECTOR_SIZE;

        let offset_within = offset - part_start_bytes;
        let avail = (part_end_bytes_exclusive - offset) as usize;
        let n = buf.len().min(avail);

        // Positional read against the per-partition backing file.
        let data = n.min(self.partition_sizes[i].saturating_sub(offset_within) as usize);
        if data != 0 {
            let read = read_at(&self.fds[i], &mut buf[..data], offset_within)?;
            if read < data {
                return Ok(read);
            }
        }
        // The final partial sector belongs to the virtual disk, not the file.
        buf[data..n].fill(0);
        Ok(n)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs::File;
    use std::io::Write;

    use crate::gpt::PartitionSpec;
    use crate::gpt::synthesis;

    /// Helper: build two backing files with distinct fill bytes so tests can
    /// assert which partition a read dispatched to.
    fn make_two_backing_files(
        size: usize,
        fill_a: u8,
        fill_b: u8,
    ) -> (tempfile::NamedTempFile, tempfile::NamedTempFile) {
        let mut a = tempfile::NamedTempFile::new().expect("tempfile A");
        a.write_all(&vec![fill_a; size]).expect("write A");
        a.flush().expect("flush A");
        let mut b = tempfile::NamedTempFile::new().expect("tempfile B");
        b.write_all(&vec![fill_b; size]).expect("write B");
        b.flush().expect("flush B");
        (a, b)
    }

    fn open_fds(a: &tempfile::NamedTempFile, b: &tempfile::NamedTempFile) -> Vec<File> {
        let fa = File::open(a.path()).expect("open A");
        let fb = File::open(b.path()).expect("open B");
        vec![fa, fb]
    }

    fn make_specs() -> Vec<PartitionSpec> {
        vec![
            PartitionSpec {
                partuuid: uuid::Uuid::from_u128(0x1111_1111_2222_2222_3333_3333_4444_4444),
                typeguid: uuid::Uuid::from_u128(0x0FC6_3DAF_8483_4772_8E79_3D69_D843_30F1),
                label: "alpha".into(),
                attrs: 0,
            },
            PartitionSpec {
                partuuid: uuid::Uuid::from_u128(0x5555_5555_6666_6666_7777_7777_8888_8888),
                typeguid: uuid::Uuid::from_u128(0xC12A_7328_F81F_11D2_BA4B_00A0_C93E_C93B),
                label: "beta".into(),
                attrs: 0,
            },
        ]
    }

    fn make_device_id() -> [u8; 20] {
        *b"vgpt-backing-test-id"
    }

    /// Assemble two distinct partition payloads and retain the fixture files.
    fn build_vgpt() -> (
        VgptBacking,
        tempfile::NamedTempFile,
        tempfile::NamedTempFile,
        SynthResult,
    ) {
        let (a, b) = make_two_backing_files(4096, 0xAA, 0xBB);
        let specs = make_specs();
        let sizes = [4096u64, 4096u64];
        let id = make_device_id();
        let dg: [u8; 16] = [0xCCu8; 16];
        let synth = synthesis::build(&specs, &sizes, dg).expect("build synth");
        // Re-build a second SynthResult so we keep one for the assertions
        // (SynthResult fields move into VgptBacking).
        let synth_for_asserts = synthesis::build(&specs, &sizes, dg).expect("build synth #2");
        let fds = open_fds(&a, &b);
        let backing = VgptBacking::new(fds, synth, id);
        (backing, a, b, synth_for_asserts)
    }

    /// RO advertisement.
    #[test]
    fn vgpt_backing_is_ro() {
        let (backing, _a, _b, _synth) = build_vgpt();
        assert!(backing.is_read_only(), "vgpt is RO-by-construction");
    }

    /// device-id echoed verbatim.
    #[test]
    fn get_id_returns_device_id_verbatim() {
        let (backing, _a, _b, _synth) = build_vgpt();
        assert_eq!(backing.get_id(), make_device_id());
    }

    /// Test 3: len_bytes matches the synth's total_size_bytes.
    #[test]
    fn len_bytes_matches_total_size() {
        let (backing, _a, _b, synth) = build_vgpt();
        assert_eq!(backing.len_bytes(), synth.total_size_bytes);
    }

    /// Test 4: primary GPT region read returns the synthesized bytes verbatim.
    #[test]
    fn read_at_primary_gpt_region() {
        let (backing, _a, _b, synth) = build_vgpt();
        let mut buf = [0u8; 512];
        let n = backing.read_at(0, &mut buf).expect("read OK");
        assert_eq!(n, 512, "should fill the buffer");
        assert_eq!(&buf[..], &synth.primary_gpt_bytes[..512]);
    }

    /// Test 5: backup GPT region read returns the synthesized bytes verbatim.
    #[test]
    fn read_at_backup_gpt_region() {
        let (backing, _a, _b, synth) = build_vgpt();
        let mut buf = [0u8; 512];
        let n = backing
            .read_at(synth.backup_gpt_start_bytes, &mut buf)
            .expect("read OK");
        assert_eq!(n, 512, "should fill the buffer");
        assert_eq!(&buf[..], &synth.backup_gpt_bytes[..512]);
    }

    /// Test 6: partition data dispatches to the correct fd.
    #[test]
    fn read_at_partition_data_dispatches_to_correct_fd() {
        let (backing, _a, _b, synth) = build_vgpt();
        // p0 starts at LBA 40; backed by file A (0xAA).
        let p0_off = synth.partition_lba_starts[0] * SECTOR_SIZE;
        let mut buf_a = [0u8; 512];
        let n_a = backing.read_at(p0_off, &mut buf_a).expect("read p0");
        assert_eq!(n_a, 512);
        assert!(buf_a.iter().all(|&b| b == 0xAA), "p0 must read 0xAA bytes");

        // p1 starts at LBA 48; backed by file B (0xBB).
        let p1_off = synth.partition_lba_starts[1] * SECTOR_SIZE;
        let mut buf_b = [0u8; 512];
        let n_b = backing.read_at(p1_off, &mut buf_b).expect("read p1");
        assert_eq!(n_b, 512);
        assert!(buf_b.iter().all(|&b| b == 0xBB), "p1 must read 0xBB bytes");
    }

    #[test]
    fn aligned_partitions_preserve_data_and_zero_gaps() {
        let (a, b) = make_two_backing_files(512, 0xAA, 0xBB);
        let synth = synthesis::build(&make_specs(), &[512, 512], [0xCC; 16]).expect("build synth");
        let start = synth.primary_gpt_end_bytes;
        let end = synth.backup_gpt_start_bytes;
        let starts = synth.partition_lba_starts.clone();
        let backing = VgptBacking::new(open_fds(&a, &b), synth, make_device_id());
        let mut actual = vec![0xCC; (end - start) as usize];
        let mut read = 0;
        while read < actual.len() {
            let n = backing
                .read_at(start + read as u64, &mut actual[read..])
                .expect("read across alignment gaps");
            assert_ne!(n, 0, "alignment padding must not report EOF");
            read += n;
        }

        let mut expected = vec![0; actual.len()];
        for (lba, byte) in starts.into_iter().zip([0xAA, 0xBB]) {
            let offset = lba * SECTOR_SIZE;
            assert_eq!(offset % u64::from(backing.physical_block_size()), 0);
            let within = (offset - start) as usize;
            expected[within..within + 512].fill(byte);
        }
        assert_eq!(actual, expected);
    }

    #[test]
    fn final_partial_sector_is_zero_padded() {
        let (a, b) = make_two_backing_files(513, 0xAA, 0xBB);
        let synth = synthesis::build(&make_specs(), &[513, 513], [0xCC; 16]).unwrap();
        let start = synth.partition_lba_starts[0] * SECTOR_SIZE;
        let backing = VgptBacking::new(open_fds(&a, &b), synth, make_device_id());
        let mut bytes = [0xFF; 512];
        assert_eq!(backing.read_at(start + 512, &mut bytes).unwrap(), 512);
        assert_eq!(bytes[0], 0xAA);
        assert!(bytes[1..].iter().all(|&byte| byte == 0));
        assert_eq!(backing.read_at(start + 513, &mut bytes).unwrap(), 511);
        assert!(bytes[..511].iter().all(|&byte| byte == 0));
    }

    /// random-access offsets across partition
    /// boundaries dispatch correctly without any internal memoization.
    #[test]
    fn vgpt_dispatch_random_access() {
        // Build a table of (offset, expected_first_byte_class) covering the
        // three regions in arbitrary non-sequential order. `expected_class`
        // is what the dispatch should produce:
        //   - "primary": memcpy from synth.primary_gpt_bytes
        //   - "backup": memcpy from synth.backup_gpt_bytes
        //   - 0xAA / 0xBB: pread from fds[0] / fds[1] respectively.
        enum Expected {
            Primary,
            Backup,
            Fill(u8),
        }
        let (backing, _a, _b, synth) = build_vgpt();
        let p0_start = synth.partition_lba_starts[0] * SECTOR_SIZE;
        let p1_start = synth.partition_lba_starts[1] * SECTOR_SIZE;
        let p0_mid = p0_start + 1024;
        let p1_mid = p1_start + 2048;
        let primary_off = 1024u64; // inside primary GPT
        let backup_off = synth.backup_gpt_start_bytes + 256; // inside backup GPT

        // Non-sequential cross-region order: each call must
        // rediscover the region from scratch.
        let plan = [
            (p1_start, Expected::Fill(0xBB)),
            (primary_off, Expected::Primary),
            (p0_start, Expected::Fill(0xAA)),
            (backup_off, Expected::Backup),
            (p1_mid, Expected::Fill(0xBB)),
            (p0_mid, Expected::Fill(0xAA)),
            (p1_start, Expected::Fill(0xBB)), // repeat to catch memo-cache bugs
            (primary_off, Expected::Primary),
        ];

        for (off, expected) in &plan {
            let mut buf = [0u8; 256];
            let n = backing
                .read_at(*off, &mut buf)
                .unwrap_or_else(|e| panic!("read_at({off}) failed: {e}"));
            assert!(n > 0, "read_at({off}) returned 0 bytes (unexpected EOF)");
            match expected {
                Expected::Primary => {
                    let region_off = *off as usize;
                    assert_eq!(
                        &buf[..n],
                        &synth.primary_gpt_bytes[region_off..region_off + n],
                        "primary-GPT mismatch at off={off}"
                    );
                }
                Expected::Backup => {
                    let region_off = (*off - synth.backup_gpt_start_bytes) as usize;
                    assert_eq!(
                        &buf[..n],
                        &synth.backup_gpt_bytes[region_off..region_off + n],
                        "backup-GPT mismatch at off={off}"
                    );
                }
                Expected::Fill(byte) => {
                    assert!(
                        buf[..n].iter().all(|&b| b == *byte),
                        "fill mismatch at off={off}: expected all {byte:#x}, got {:?}",
                        &buf[..n.min(8)]
                    );
                }
            }
        }
    }

    /// Test 8: past-EOF read returns Ok(0).
    #[test]
    fn read_at_past_eof_returns_zero() {
        let (backing, _a, _b, synth) = build_vgpt();
        let mut buf = [0u8; 16];
        let n = backing
            .read_at(synth.total_size_bytes, &mut buf)
            .expect("past-EOF should be Ok(0)");
        assert_eq!(n, 0);
        let n2 = backing
            .read_at(synth.total_size_bytes + 4096, &mut buf)
            .expect("way-past-EOF should be Ok(0)");
        assert_eq!(n2, 0);
    }

    /// Test 9: short read at a partition boundary returns only up to the end
    /// of the current partition (caller's loop-until-filled discipline picks
    /// up the next region on a subsequent read).
    #[test]
    fn read_at_short_read_at_partition_boundary() {
        let (backing, _a, _b, synth) = build_vgpt();
        // A read starting 504 bytes before p0 ends must stop at that boundary.
        let p0_end_exclusive = (synth.partition_lba_ends[0] + 1) * SECTOR_SIZE;
        assert_eq!(p0_end_exclusive, 48 * SECTOR_SIZE);
        let off = p0_end_exclusive - 504;
        let mut buf = [0u8; 512];
        let n = backing.read_at(off, &mut buf).expect("read OK");
        assert!(
            n <= 504,
            "short read at p0/p1 boundary must clip to p0 end: got n={n}"
        );
        // The bytes returned must be from p0 (0xAA), not p1 (0xBB).
        assert!(
            buf[..n].iter().all(|&b| b == 0xAA),
            "boundary read must come from p0 (0xAA), got {:?}",
            &buf[..n.min(8)]
        );
    }

    #[test]
    fn advertises_partition_geometry() {
        let (backing, _a, _b, _) = build_vgpt();
        assert_eq!(backing.logical_block_size(), 512);
        assert_eq!(backing.physical_block_size(), 4096);
        assert_eq!(backing.max_segments(), Some(254));
    }
}
