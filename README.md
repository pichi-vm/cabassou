# Cabassou

Reusable virtio devices and standalone vhost-user backends for Linux, macOS,
and Windows. Each device is a library with typed configuration and a binary
that acquires resources, applies its sandbox policy, and serves the device.

The shared crates own device and queue lifecycles, the vhost-user protocol and
its Windows ALPC binding, and native sandbox mechanisms. Device libraries do
not depend on a VMM. Integration tests use QEMU.

This workspace is under development; published APIs are not yet stable.

Each binary describes its resources with `--help` and accepts `--socket` for
its vhost-user endpoint. `cabassou-net` defaults to user networking; Linux also
supports `--backend bridge --iface br0` and `--backend macvtap --iface macvtap0`.
On macOS, `--backend bridge --iface en0` uses vmnet and needs root or the vmnet
entitlement. Interface creation and fixed port-forward listeners are acquired
before confinement. User networking may open outbound sockets under its network
policy; bridge backends retain only their acquired endpoint.

`cabassou-console --input - --output -` owns interactive terminal mode for its
session. Windows adapts terminal input to a pipe before starting the contained
backend; the library only receives owned input/output streams.

`cabassou-vsock --directory` selects the host port-socket namespace. On Windows,
AF_UNIX connections require write permission on socket files, so the binary
grants its AppContainer read/write access to that directory. Use a dedicated
directory containing only the endpoints intended for the guest.

`snuffler` is the Linux guest probe and shared report schema. Its device and
benchmark probes are independent of the VMM. Existing `dillo.*` kernel command
line options and report delimiters retain their spelling for existing consumers.
Run it only with disposable guest disks: the block checks write test patterns.

The QEMU checks have two layers:

- `tests/qemu.py` uses qtest to drive registers, virtqueues, configuration and
  notifications directly, including named console ports and resize events.
- `tests/guest.py` boots a pinned Linux kernel with snuffler as PID 1. Linux
  drivers exercise all five devices, writable and read-only filesystem exports,
  TCP/UDP and vsock echo, and block write/readback. The host validates the report
  with snuffler's Rust schema, then checks guest and backend retirement.

CI runs both layers on Linux and macOS with upstream QEMU 10.2.2. Guest boots
cover x86 PCI, Arm PCI and Arm MMIO under TCG; their timings are not performance
measurements. Windows runs native library, transport and sandbox checks. Stock
QEMU has no ALPC binding, so these runs do not establish QEMU interoperability
on Windows.

Windows filesystem confinement currently uses a small `winx` patch: AppContainer
can resolve an open handle's native path but may refuse DOS volume-name lookup.
The patch preserves the handle-based lookup without widening export permissions.
It is pinned in this workspace's `Cargo.toml` until available upstream. Cargo only
applies patches from the root workspace, so consumers building the standalone
binaries as Git dependencies must include the same override:

```toml
[patch.crates-io]
winx = { git = "https://github.com/pichi-vm/winx", rev = "94b54bdfc22d55e07ce297a31b2f112c0bcd15f3" }
```

For a local guest run, build the backends and report validator, then cross-build
the static Linux probe using Rust's bundled linker:

```sh
cargo build --workspace --exclude snuffler --all-features
cargo build -p snuffler --example validate_devices
rustup target add x86_64-unknown-linux-musl
cargo build -p snuffler --bin snuffler --release --target x86_64-unknown-linux-musl
python3 tests/guest.py --arch x86_64 --transport pci --snuffler target/x86_64-unknown-linux-musl/release/snuffler
```

Install QEMU with its vhost-user frontends and `cpio` (GNU `gcpio` on macOS).
Use `aarch64-unknown-linux-musl` with `--arch aarch64` for Arm; either `pci` or
`mmio` selects the device transport. Kernels are checksum-verified release
artifacts from Cloud Hypervisor's Linux tree. Console, backend and QEMU logs and
the decoded report are retained under `target/qemu-guest` on success or failure.

The independent `fuzz/` workspace exercises network frame dispatch and the DNS,
DHCP and NDP parsers. With `cargo-fuzz` installed, run `cargo fuzz run net_demux`,
`dns_query`, `dhcp_parse`, or `ndp_parse` from that directory.
