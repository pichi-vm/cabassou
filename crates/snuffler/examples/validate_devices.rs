// SPDX-License-Identifier: Apache-2.0
//! Validate a complete five-device QEMU guest report using the shared schema.
use snuffler::{Report, VIRTIOFS_CHECKS};

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let path = std::env::args().nth(1).ok_or("report path required")?;
    let report: Report = serde_json::from_reader(std::fs::File::open(path)?)?;
    assert!(
        report
            .consoles
            .iter()
            .any(|line| line.split_whitespace().next() == Some("hvc0"))
    );
    let disks: Vec<_> = report.block.iter().filter(|d| d.name == "vda").collect();
    assert_eq!(disks.len(), 1, "missing scratch block device");
    let disk = disks[0];
    assert_eq!(disk.size_bytes, 16 * 1024 * 1024);
    let bench = disk.bench.as_ref().expect("missing block operations");
    assert!(bench.error.is_none(), "{bench:?}");
    for op in [&bench.seq_read, &bench.rand_read] {
        assert!(op.bytes > 0 && op.ops > 0 && op.errors == 0, "{op:?}");
    }
    for op in [&bench.seq_write, &bench.rand_write] {
        let op = op.as_ref().expect("missing block write");
        assert!(op.bytes > 0 && op.errors == 0, "{op:?}");
        assert_eq!(op.verified, Some(true), "{op:?}");
    }
    let net = report.net_probe.as_ref().expect("missing net device");
    assert!(net.found, "{net:?}");
    let bench = report.net_bench.as_ref().expect("missing network I/O");
    assert!(bench.error.is_none(), "{bench:?}");
    assert_eq!(bench.tx.errors, 0, "{bench:?}");
    assert_eq!(bench.rx.errors, 0, "{bench:?}");
    assert_eq!(bench.rx.bytes, 256 * 1024);
    assert_eq!(bench.rx.verified, Some(true));
    assert_eq!(bench.udp_ok, Some(true));
    assert_eq!(bench.forward_ok, Some(true));
    let vsock = report.vsock.as_ref().expect("missing vsock probe");
    assert!(
        vsock.connected && vsock.echo_ok && vsock.error.is_none(),
        "{vsock:?}"
    );
    let fs = report.virtiofs.as_ref().expect("missing filesystem suite");
    let names: Vec<_> = fs.checks.iter().map(|c| c.name.as_str()).collect();
    assert_eq!(names, VIRTIOFS_CHECKS, "incomplete filesystem suite");
    let failed: Vec<_> = fs.checks.iter().filter(|c| c.error.is_some()).collect();
    assert!(failed.is_empty(), "filesystem failures: {failed:?}");
    println!(
        "PASS Linux drivers: console, block read/write, TCP/UDP, vsock, {} filesystem checks",
        fs.checks.len()
    );
    Ok(())
}
