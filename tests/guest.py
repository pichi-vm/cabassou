#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Boot Linux and run snuffler through QEMU's vhost-user frontends.

All device backends are the confined standalone binaries. No Dillo artifact,
PMI image, custom firmware, or private protocol extension participates.
"""
import argparse
import contextlib
import hashlib
import json
import os
from pathlib import Path
import shutil
import socket
import subprocess
import tempfile
import threading
import time
import urllib.request


KERNEL_RELEASE = "ch-release-v6.12.8-20250613"
KERNELS = {
    "x86_64": ("bzImage-x86_64", "d4af401aa859e4659d4b08a153ac608eb6a315c6918e567daa46981af5d2e5ef"),
    "aarch64": ("Image-arm64", "bec084018bfdea2ccf619166ea4af3fdfecb00a801ae578da14e6cbdba172109"),
}


def kernel(arch, cache):
    name, digest = KERNELS[arch]
    cache.mkdir(parents=True, exist_ok=True)
    path = cache / f"{KERNEL_RELEASE}-{name}"
    if not path.exists():
        url = f"https://github.com/cloud-hypervisor/linux/releases/download/{KERNEL_RELEASE}/{name}"
        with urllib.request.urlopen(url, timeout=120) as source, tempfile.NamedTemporaryFile(dir=cache) as output:
            shutil.copyfileobj(source, output)
            output.flush()
            assert hashlib.sha256(Path(output.name).read_bytes()).hexdigest() == digest, url
            shutil.copyfile(output.name, path)
    assert hashlib.sha256(path.read_bytes()).hexdigest() == digest, f"bad kernel checksum: {path}"
    return path.resolve()


@contextlib.contextmanager
def process(command, log):
    with log.open("wb") as output:
        child = subprocess.Popen(command, stdout=output, stderr=subprocess.STDOUT,
                                 env={**os.environ, "RUST_LOG": os.environ.get("RUST_LOG", "info")})
        try:
            yield child
        finally:
            if child.poll() is None:
                child.terminate()
                try:
                    child.wait(timeout=5)
                except subprocess.TimeoutExpired:
                    child.kill()
                    child.wait()


@contextlib.contextmanager
def echo_socket(family, kind, address):
    """Own a bounded echo thread and its socket for one guest run."""
    with socket.socket(family, kind) as listener:
        listener.bind(address)
        listener.settimeout(0.2)
        if kind == socket.SOCK_STREAM:
            listener.listen(1)
        stop = threading.Event()
        errors = []

        def echo():
            try:
                while not stop.is_set():
                    try:
                        if kind == socket.SOCK_DGRAM:
                            data, peer = listener.recvfrom(65536)
                            listener.sendto(data, peer)
                        else:
                            connection, _ = listener.accept()
                            with connection:
                                connection.settimeout(1)
                                while not stop.is_set():
                                    data = connection.recv(65536)
                                    if not data:
                                        break
                                    connection.sendall(data)
                    except socket.timeout:
                        continue
            except OSError as error:
                errors.append(error)

        thread = threading.Thread(target=echo)
        thread.start()
        try:
            yield listener.getsockname()
            assert not errors, errors
        finally:
            stop.set()
            thread.join(timeout=3)
            assert not thread.is_alive(), "echo thread did not retire"


def initramfs(snuffler, root):
    tree = root / "initramfs"
    tree.mkdir()
    shutil.copyfile(snuffler, tree / "init")
    (tree / "init").chmod(0o755)
    archive = root / "init.cpio"
    with archive.open("wb") as output:
        subprocess.run([shutil.which("gcpio") or "cpio", "-o", "-H", "newc"],
                       input=b"init\n", cwd=tree, stdout=output, check=True)
    return archive


@contextlib.contextmanager
def forwarded_echo(address):
    """Retry across guest boot, then require a complete host-to-guest echo."""
    stop = threading.Event()
    verified = []

    def connect():
        payload = b"cabassou-host-to-guest"
        while not stop.is_set():
            try:
                with socket.create_connection(address, timeout=1) as connection:
                    connection.sendall(payload)
                    response = b""
                    while len(response) < len(payload):
                        data = connection.recv(len(payload) - len(response))
                        if not data:
                            break
                        response += data
                    if response == payload:
                        verified.append(True)
                        return
            except OSError:
                pass
            stop.wait(0.1)

    thread = threading.Thread(target=connect)
    thread.start()
    try:
        yield
        assert verified, "host did not receive the forwarded guest echo"
    finally:
        stop.set()
        thread.join(timeout=3)
        assert not thread.is_alive(), "forward connector did not retire"


def run(args, arch, image, root):
    transport = args.transport
    binaries = args.binaries.resolve()
    archive = initramfs(args.snuffler, root)
    rw, ro, ports = [root / name for name in ["rw", "ro", "ports"]]
    for directory in [rw, ro, ports]:
        directory.mkdir()
    (rw / "hello.txt").write_bytes(b"virtiofs host fixture")
    (rw / "readme.md").write_bytes(b"# hi")
    large = bytes((i * 131 + 17) & 255 for i in range(2 * 1024 * 1024 + 137))
    (rw / "large-host.bin").write_bytes(large)
    (ro / "locked.txt").write_bytes(b"do not touch")
    (ro / "directory").mkdir()
    disk = root / "disk.raw"
    with disk.open("wb") as output:
        output.truncate(16 * 1024 * 1024)
    console = root / "console.log"
    with contextlib.ExitStack() as stack:
        tcp = stack.enter_context(echo_socket(socket.AF_INET, socket.SOCK_STREAM, ("127.0.0.1", 0)))
        udp = stack.enter_context(echo_socket(socket.AF_INET, socket.SOCK_DGRAM, ("127.0.0.1", 0)))
        stack.enter_context(echo_socket(socket.AF_UNIX, socket.SOCK_STREAM, str(ports / "1234.sock")))
        with socket.socket() as probe:
            probe.bind(("127.0.0.1", 0))
            forward_address = probe.getsockname()
        forwards = root / "forwards.json"
        forwards.write_text(json.dumps([{"proto": "Tcp", "host_ip": "127.0.0.1",
                                         "host_port": forward_address[1], "guest_port": 4545}]))
        stack.enter_context(forwarded_echo(forward_address))
        devices = []
        children = []

        def backend(kind, options, virtio_id, queues, config, suffix=""):
            name = kind + suffix
            endpoint = root / f"{name}.sock"
            child = stack.enter_context(process(
                [str(binaries / f"cabassou-{kind}"), "--socket", str(endpoint), *map(str, options)],
                root / f"{name}.backend.log"))
            children.append((name, child))
            deadline = time.monotonic() + 10
            while not endpoint.exists():
                assert child.poll() is None, f"{name} exited before listening"
                assert time.monotonic() < deadline, f"{name} did not listen"
                time.sleep(0.01)
            # This QEMU frontend exposes the backend's standard virtio feature,
            # queue and configuration data, including on hosts where QEMU's
            # specialized block/net wrappers are not compiled.
            frontend = "vhost-user-test-device-pci" if transport == "pci" else "vhost-user-test-device"
            devices.extend(["-chardev", f"socket,id={name},path={endpoint}", "-device",
                            f"{frontend},chardev={name},virtio-id={virtio_id},num_vqs={queues},config_size={config},vq_size=64"])

        backend("console", ["--output", console], 3, 2, 12)
        backend("blk", ["--image", disk], 2, 1, 48)
        backend("net", ["--mac", "02:00:00:00:00:01", "--forwards", forwards], 1, 2, 8)
        backend("vsock", ["--cid", "3", "--directory", ports], 19, 3, 8)
        backend("fs", ["--root", rw, "--tag", "ctx"], 26, 2, 40)
        backend("fs", ["--root", ro, "--tag", "roctx", "--read-only"], 26, 2, 40, "ro")
        machine = "q35" if arch == "x86_64" else "virt,gic-version=3"
        uart = "ttyS0" if arch == "x86_64" else "ttyAMA0"
        command = [f"qemu-system-{arch}", "-machine", f"{machine},accel=tcg,memory-backend=mem",
                   "-cpu", "max", "-m", "512M", "-smp", "2", "-nodefaults", "-display", "none",
                   "-no-reboot", "-monitor", "none", "-serial", f"file:{root / 'serial.log'}",
                   "-object", f"memory-backend-file,id=mem,size=512M,mem-path={root / 'ram'},share=on",
                   "-kernel", str(image), "-initrd", str(archive), *devices]
        if arch == "aarch64":
            command += ["-global", "virtio-mmio.force-legacy=false"]
        command += ["-append", f"console={uart} console=hvc0 rdinit=/init panic=-1 "
                    "dillo.panic_report dillo.net_config=eth0,10.0.2.15/24 "
                    "dillo.net_mac=02:00:00:00:00:01 dillo.net_listen=4545 "
                    f"dillo.net_echo=10.0.2.2:{tcp[1]} dillo.net_udp=10.0.2.2:{udp[1]} "
                    "dillo.vsock_port=1234 dillo.virtiofs_suite=ctx dillo.virtiofs_ro_tag=roctx"]
        qemu = stack.enter_context(process(command, root / "qemu.log"))
        assert qemu.wait(timeout=180) == 0, "QEMU failed"
        output = console.read_text(errors="replace")
        report = json.loads(output.split("<<<DILLO-E2E-REPORT>>>", 1)[1].split("<<<END>>>", 1)[0])
        path = root / "report.json"
        path.write_text(json.dumps(report, indent=2))
        assert report["arch"] == arch, report["arch"]
        if transport == "mmio":
            assert not any(d["vendor"] == 0x1af4 for d in report["pci"]), "guest unexpectedly used PCI virtio"
        subprocess.run([str(binaries / "examples" / "validate_devices"), str(path)], check=True)
        assert (rw / "dillo-probe.txt").read_bytes() == b"dillo-virtiofs-guest-write"
        assert (rw / "large-guest.bin").read_bytes() == large
        for name, child in children:
            assert child.wait(timeout=10) == 0, f"{name} did not retire cleanly"
        print(f"PASS {arch}/{transport}: QEMU Linux guest and all standalone backends retired", flush=True)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--arch", choices=KERNELS, required=True)
    parser.add_argument("--transport", choices=["pci", "mmio"], required=True)
    parser.add_argument("--snuffler", type=Path, required=True)
    parser.add_argument("--binaries", type=Path, default=Path("target/debug"))
    parser.add_argument("--cache", type=Path, default=Path.home() / ".cache/cabassou-kernels")
    parser.add_argument("--artifacts", type=Path, default=Path("target/qemu-guest"))
    args = parser.parse_args()
    if args.arch == "x86_64" and args.transport == "mmio":
        parser.error("the MMIO guest uses QEMU's Arm virt platform")
    image = kernel(args.arch, args.cache)
    artifacts = args.artifacts / f"{args.arch}-{args.transport}"
    artifacts.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(prefix="cb-guest-", dir="/tmp") as directory:
        root = Path(directory)
        try:
            run(args, args.arch, image, root)
        finally:
            for path in [*root.glob("*.log"), *root.glob("*.json")]:
                shutil.copyfile(path, artifacts / path.name)


if __name__ == "__main__":
    main()
