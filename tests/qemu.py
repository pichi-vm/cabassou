#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Exercise standalone backends through QEMU's real virtio PCI and MMIO frontends.

qtest drives guest registers and RAM; it does not speak vhost-user. QEMU owns
feature negotiation, memory export, queue configuration, kicks, and interrupts.
"""
import argparse
import contextlib
import json
import os
from pathlib import Path
import shutil
import socket
import struct
import sys
import subprocess
import tempfile
import threading
import time


def wait_for(predicate, message, timeout=10):
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        result = predicate()
        if result:
            return result
        time.sleep(0.01)
    raise AssertionError(message)


class Guest:
    def __init__(self, path, transport):
        self.transport = transport
        self.ram_base = 0x40000000 if transport == "mmio" else 0
        self.socket = socket.socket(socket.AF_UNIX)
        self.socket.settimeout(10)
        self.socket.connect(str(path))
        self.stream = self.socket.makefile("rwb", buffering=0)
        self.queues = {}

    def command(self, line):
        self.stream.write((line + "\n").encode())
        while True:
            reply = self.stream.readline().decode().strip()
            if reply.startswith("IRQ "):
                continue
            assert reply.startswith("OK"), (line, reply)
            return reply[2:].strip()

    def physical(self, address):
        return address + self.ram_base if address < 64 * 1024 * 1024 else address

    def read(self, address, size):
        address = self.physical(address)
        return bytes.fromhex(self.command(f"read {address:#x} {size:#x}").removeprefix("0x"))

    def write(self, address, data):
        address = self.physical(address)
        self.command(f"write {address:#x} {len(data):#x} 0x{data.hex()}")

    def load(self, address, size):
        return int.from_bytes(self.read(address, size), "little")

    def store(self, address, value, size):
        self.write(address, value.to_bytes(size, "little"))

    def config(self, offset, value=None):
        self.command(f"outl 0xcf8 {0x80002000 | offset:#x}")
        if value is None:
            return int(self.command("inl 0xcfc"), 16)
        self.command(f"outl 0xcfc {value:#x}")

    def start(self, queue_count):
        if self.transport == "mmio":
            return self.start_mmio(queue_count)
        assert self.config(0) & 0xffff == 0x1af4
        self.config(0x20, 0x10000000)  # modern, 64-bit BAR4
        self.config(0x24, 0)
        self.config(4, 6)  # memory decoding and bus mastering
        cap = self.config(0x34) & 0xff
        caps = {}
        while cap:
            header = self.config(cap)
            if header & 0xff == 9:
                kind = header >> 24
                bar = self.config(cap + 4) & 0xff
                offset = self.config(cap + 8)
                base = self.config(0x10 + 4 * bar) & ~0xf
                caps[kind] = base + offset
                if kind == 2:
                    self.multiplier = self.config(cap + 16)
            cap = (header >> 8) & 0xff
        self.common, self.notify = caps[1], caps[2]
        self.device_config = caps.get(4)
        self.store(self.common + 20, 0, 1)
        self.store(self.common + 20, 3, 1)
        features = []
        for page in range(2):
            self.store(self.common, page, 4)
            features.append(self.load(self.common + 4, 4))
        assert features[1] & 1, features
        # VERSION_1, plus device-specific features. No indirect/event-index
        # assumptions enter this small split-queue driver.
        for page, value in enumerate([features[0] & ((1 << 24) - 1), 1]):
            self.store(self.common + 8, page, 4)
            self.store(self.common + 12, value, 4)
        self.store(self.common + 20, 11, 1)
        assert self.load(self.common + 20, 1) == 11
        for index in range(queue_count):
            self.store(self.common + 22, index, 2)
            maximum = self.load(self.common + 24, 2)
            assert maximum >= 8, maximum
            base = 0x10000 * (index + 1)
            desc, avail, used = base, base + 0x1000, base + 0x2000
            self.write(desc, bytes(128))
            self.write(avail, bytes(32))
            self.write(used, bytes(80))
            self.store(self.common + 24, 8, 2)
            for offset, address in [(32, desc), (40, avail), (48, used)]:
                self.store(self.common + offset, address, 8)
            notify = self.notify + self.multiplier * self.load(self.common + 30, 2)
            self.queues[index] = [desc, avail, used, notify, 0]
            self.store(self.common + 28, 1, 2)
        self.store(self.common + 20, 15, 1)

    def start_mmio(self, queue_count):
        windows = range(0x0a000000, 0x0a004000, 0x200)
        populated = [base for base in windows
                     if self.load(base, 4) == 0x74726976 and self.load(base + 8, 4)]
        assert len(populated) == 1, populated
        base = populated[0]
        assert self.load(base + 4, 4) == 2
        self.device_config = base + 0x100
        self.store(base + 0x70, 0, 4)
        self.store(base + 0x70, 3, 4)
        features = []
        for page in range(2):
            self.store(base + 0x14, page, 4)
            features.append(self.load(base + 0x10, 4))
        assert features[1] & 1, features
        for page, value in enumerate([features[0] & ((1 << 24) - 1), 1]):
            self.store(base + 0x24, page, 4)
            self.store(base + 0x20, value, 4)
        self.store(base + 0x70, 11, 4)
        assert self.load(base + 0x70, 4) == 11
        for index in range(queue_count):
            self.store(base + 0x30, index, 4)
            assert self.load(base + 0x34, 4) >= 8
            desc = self.physical(0x10000 * (index + 1))
            avail, used = desc + 0x1000, desc + 0x2000
            self.write(desc, bytes(128))
            self.write(avail, bytes(32))
            self.write(used, bytes(80))
            self.store(base + 0x38, 8, 4)
            for offset, address in [(0x80, desc), (0x90, avail), (0xa0, used)]:
                self.store(base + offset, address & 0xffffffff, 4)
                self.store(base + offset + 4, address >> 32, 4)
            self.queues[index] = [desc, avail, used, base + 0x50, 0]
            self.store(base + 0x44, 1, 4)
        self.store(base + 0x70, 15, 4)

    def submit(self, index, buffers, wait=True):
        desc, avail, used, notify, sequence = self.queues[index]
        for number, (address, data, writable) in enumerate(buffers):
            self.write(address, data)
            flags = (2 if writable else 0) | (1 if number + 1 < len(buffers) else 0)
            self.write(desc + 16 * number, struct.pack("<QIHH", self.physical(address), len(data), flags, number + 1))
        self.store(avail + 4 + 2 * (sequence % 8), 0, 2)
        sequence += 1
        self.store(avail + 2, sequence, 2)
        self.store(notify, index, 4 if self.transport == "mmio" else 2)
        self.queues[index][4] = sequence
        return self.wait_used(index) if wait else None

    def wait_used(self, index):
        _, _, used, _, sequence = self.queues[index]
        wait_for(lambda: self.load(used + 2, 2) == sequence, f"queue {index} did not publish")
        return self.load(used + 8 + 8 * ((sequence - 1) % 8), 4)

    def reset(self):
        address, size = ((self.device_config - 0x100 + 0x70, 4) if self.transport == "mmio"
                         else (self.common + 20, 1))
        self.store(address, 0, size)
        assert self.load(address, size) == 0

    def close(self):
        self.stream.close()
        self.socket.close()


@contextlib.contextmanager
def session(binary_dir, transport, kind, arguments, qemu_device):
    with tempfile.TemporaryDirectory(prefix="cabassou-qemu-") as directory:
        root = Path(directory)
        backend_path, qtest_path = root / "vhost.sock", root / "qtest.sock"
        with open(root / "backend.log", "w+") as backend_log, open(root / "qemu.log", "w+") as qemu_log:
            def diagnostics():
                for label, log in [("backend", backend_log), ("qemu", qemu_log)]:
                    log.flush(); log.seek(0)
                    print(f"{label}:\n{log.read()}", flush=True)

            backend = subprocess.Popen([str(binary_dir / f"cabassou-{kind}"), "--socket", str(backend_path), *arguments],
                                       stdout=backend_log, stderr=backend_log, env={**os.environ, "RUST_LOG": os.environ.get("RUST_LOG", "debug")})
            qemu = None
            guest = None
            try:
                wait_for(backend_path.exists, "backend did not listen")
                memory = root / "ram"
                memory.touch()
                # Keep QEMU's VM running (vhost frontends start only then),
                # while the CPU idles without touching the qtest-owned RAM.
                firmware = bytearray(65536)
                firmware[-16:-12] = b"\xfa\xf4\xeb\xfd"  # cli; hlt; jmp hlt
                if transport == "mmio":
                    firmware = struct.pack("<II", 0xd503207f, 0x17ffffff)  # wfi; b wfi
                bios = root / "idle.bin"
                bios.write_bytes(firmware)
                address = ",addr=4" if transport == "pci" else ""
                if transport == "mmio":
                    qemu_device = qemu_device.replace("-pci", "-device").replace(",disable-legacy=on", "")
                    qemu_device = qemu_device.replace("vhost-user-blk-device", "vhost-user-blk").replace("vhost-user-test-device-device", "vhost-user-test-device")
                device_args = (["-netdev", "vhost-user,id=net,chardev=vu,vhostforce=on",
                                "-device", qemu_device + ",netdev=net" + address] if kind == "net" and "test-device" not in qemu_device
                               else ["-device", qemu_device + ",chardev=vu" + address])
                machine = ([shutil.which("qemu-system-x86_64"), "-machine", "q35,accel=tcg,memory-backend=mem"]
                           if transport == "pci" else
                           [shutil.which("qemu-system-aarch64"), "-machine", "virt,gic-version=3,accel=tcg,memory-backend=mem",
                            "-cpu", "cortex-a57", "-global", "virtio-mmio.force-legacy=false"])
                qemu = subprocess.Popen([*machine, "-m", "64M",
                    "-object", f"memory-backend-file,id=mem,size=64M,mem-path={memory},share=on",
                    "-nodefaults", "-display", "none", "-bios", str(bios),
                    "-qtest", f"unix:{qtest_path},server=on,wait=off", "-qtest-log", "/dev/null",
                    "-chardev", f"socket,id=vu,path={backend_path}", *device_args], stdout=qemu_log, stderr=qemu_log)
                wait_for(qtest_path.exists, "QEMU did not start")
                guest = Guest(qtest_path, transport)
                yield guest
                # Exercise orderly stop while QEMU still owns its notification
                # endpoints. Killing an active frontend can close a Darwin
                # kick pipe before the control socket and report lost I/O.
                guest.reset()
            except BaseException:
                diagnostics()
                raise
            finally:
                if guest:
                    guest.close()
                failed = sys.exc_info()[0] is not None
                if qemu and qemu.poll() is None:
                    qemu.terminate()
                    try:
                        qemu.wait(timeout=10)
                    except subprocess.TimeoutExpired:
                        qemu.kill(); qemu.wait()
                try:
                    status = backend.wait(timeout=10)
                    if not failed:
                        if status != 0:
                            diagnostics()
                        assert status == 0, f"backend did not retire cleanly: {status}"
                except subprocess.TimeoutExpired:
                    backend.kill(); backend.wait()
                    if not failed:
                        diagnostics()
                        raise AssertionError("backend did not retire after QEMU disconnected")


def block(binary_dir, transport):
    with tempfile.TemporaryDirectory() as directory:
        image = Path(directory) / "disk.raw"
        image.write_bytes(bytes(4096))
        # QEMU gates its specialized block frontend on Linux. Its generic
        # frontend still exercises the same vhost-user and virtio queue paths.
        device = ("vhost-user-test-device-pci,virtio-id=2,num_vqs=1,config_size=60"
                  if sys.platform == "darwin" else "vhost-user-blk-pci,disable-legacy=on")
        with session(binary_dir, transport, "blk", ["--image", str(image)], device) as guest:
            guest.start(1)
            pattern = bytes(range(256)) * 2
            guest.submit(0, [(0x4000, struct.pack("<IIQ", 1, 0, 0), False),
                             (0x5000, pattern, False), (0x6000, b"\xff", True)])
            assert guest.read(0x6000, 1) == b"\0"
            assert image.read_bytes()[:512] == pattern
            guest.submit(0, [(0x4000, struct.pack("<IIQ", 0, 0, 0), False),
                             (0x5000, bytes(512), True), (0x6000, b"\xff", True)])
            assert guest.read(0x6000, 1) == b"\0"
            assert guest.read(0x5000, 512) == pattern
        print("PASS block: QEMU negotiated, wrote and read the raw backing", flush=True)


def console(binary_dir, transport):
    with tempfile.TemporaryDirectory() as directory:
        output = Path(directory) / "console"
        device = "vhost-user-test-device-pci,virtio-id=3,num_vqs=2,config_size=12"
        with session(binary_dir, transport, "console", ["--output", str(output)], device) as guest:
            guest.start(2)
            payload = b"QEMU console\x00\xff\n"
            guest.submit(1, [(0x4000, payload, False)])
            wait_for(lambda: output.read_bytes() == payload, "console did not preserve output bytes")
        print("PASS console: QEMU generic frontend delivered binary console output", flush=True)
        incoming = Path(directory) / "input"
        incoming.write_bytes(b"host input\x00\xff")
        with session(binary_dir, transport, "console", ["--input", str(incoming), "--output", str(output)], device) as guest:
            guest.start(2)
            size = guest.submit(0, [(0x4000, bytes(128), True)])
            assert guest.read(0x4000, size) == incoming.read_bytes()
        print("PASS console: QEMU received binary host input", flush=True)
        with contextlib.ExitStack() as stack:
            rx, tx = Path(directory) / "rx", Path(directory) / "tx"
            for path in [rx, tx]:
                os.mkfifo(path)
            reader = os.open(tx, os.O_RDWR | os.O_NONBLOCK)
            writer = os.open(rx, os.O_RDWR | os.O_NONBLOCK)
            stack.callback(os.close, reader)
            stack.callback(os.close, writer)
            ports = Path(directory) / "ports.json"
            ports.write_text(json.dumps([{"name": "data", "rx": str(rx), "tx": str(tx)}]))
            device = "vhost-user-test-device-pci,virtio-id=3,num_vqs=6,config_size=12"
            with session(binary_dir, transport, "console", ["--output", str(output), "--ports", str(ports)], device) as guest:
                guest.start(6)
                for port, event in [(0, 0), (0, 3), (1, 3), (1, 6)]:
                    guest.submit(3, [(0x4000, struct.pack("<IHH", port, event, 1), False)])
                events = []
                for _ in range(6):
                    size = guest.submit(2, [(0x4000, bytes(128), True)])
                    events.append(guest.read(0x4000, size))
                assert any(event[:8] == struct.pack("<IHH", 1, 7, 0) and event[8:] == b"data\0" for event in events), events
                os.write(writer, b"to guest")
                size = guest.submit(4, [(0x5000, bytes(128), True)])
                assert guest.read(0x5000, size) == b"to guest"
                guest.submit(5, [(0x6000, b"to host", False)])
                def read_pipe():
                    try:
                        return os.read(reader, 128)
                    except BlockingIOError:
                        return None
                assert wait_for(read_pipe, "named output pipe stayed empty") == b"to host"
            print("PASS console: QEMU negotiated a named port and transferred both directions", flush=True)
        resize = Path(directory) / "resize.sock"
        device = "vhost-user-test-device-pci,virtio-id=3,num_vqs=4,config_size=12"
        with session(binary_dir, transport, "console", ["--output", str(output), "--resize", str(resize)], device) as guest:
            guest.start(4)
            for event in [0, 3]:  # DEVICE_READY, PORT_READY
                guest.submit(3, [(0x4000, struct.pack("<IHH", 0, event, 1), False)])
            for _ in range(3):  # PORT_ADD, CONSOLE_PORT, PORT_OPEN
                guest.submit(2, [(0x4000, bytes(128), True)])
            for cols, rows in [(300, 77), (81, 25)]:
                with socket.socket(socket.AF_UNIX) as client:
                    client.connect(str(resize))
                    dimensions = struct.pack("<HH", cols, rows)
                    client.sendall(dimensions[:2])
                    client.sendall(dimensions[2:])
                    size = guest.submit(2, [(0x4000, bytes(128), True)])
                    assert guest.read(0x4000, size) == struct.pack("<IHH", 0, 5, 0) + dimensions
        print("PASS console: QEMU received resize events across host reconnects", flush=True)


def filesystem(binary_dir, transport):
    with tempfile.TemporaryDirectory() as directory:
        (Path(directory) / "hello").write_bytes(b"cabassou")
        with session(binary_dir, transport, "fs", ["--root", directory, "--tag", "share"], "vhost-user-fs-pci,tag=share") as guest:
            guest.start(2)
            def request(opcode, identity, body):
                header = struct.pack("<IIQQIIII", 40 + len(body), opcode, identity, 1, 0, 0, 0, 0)
                used = guest.submit(1, [(0x4000, header + body, False), (0x5000, bytes(256), True)])
                response = guest.read(0x5000, used)
                length, error, unique = struct.unpack_from("<IiQ", response)
                assert (length, error, unique) == (used, 0, identity), response
                return response
            response = request(26, 1, struct.pack("<IIII", 7, 38, 0, 0))
            assert struct.unpack_from("<I", response, 16)[0] == 7
            response = request(1, 2, b"hello\0")
            assert struct.unpack_from("<Q", response, 16)[0] > 1
        print("PASS filesystem: QEMU negotiated FUSE and looked up an acquired directory entry", flush=True)


def network(binary_dir, transport):
    mac = bytes.fromhex("020000000001")
    device = "virtio-net-pci,disable-legacy=on,mac=02:00:00:00:00:01"
    if sys.platform == "darwin":
        device = "vhost-user-test-device-pci,virtio-id=1,num_vqs=2,config_size=12"
    with session(binary_dir, transport, "net", ["--mac", "02:00:00:00:00:01"], device) as guest:
        guest.start(2)
        guest.submit(0, [(0x6000, bytes(2048), True)], wait=False)
        ethernet = b"\xff" * 6 + mac + b"\x08\x06"
        arp = struct.pack("!HHBBH", 1, 0x0800, 6, 4, 1)
        arp += mac + socket.inet_aton("10.0.2.15") + bytes(6) + socket.inet_aton("10.0.2.2")
        guest.submit(1, [(0x4000, bytes(12) + ethernet + arp, False)])
        size = guest.wait_used(0)
        response = guest.read(0x6000, size)[12:]
        assert response[:6] == mac and response[12:14] == b"\x08\x06", response.hex()
        assert response[20:22] == b"\0\x02", response.hex()
        assert response[28:32] == socket.inet_aton("10.0.2.2")
    print("PASS network: QEMU frontend exchanged an ARP request and response", flush=True)


def vsock(binary_dir, transport):
    with tempfile.TemporaryDirectory() as directory:
        with socket.socket(socket.AF_UNIX) as listener:
            listener.bind(str(Path(directory) / "1234.sock"))
            listener.listen(1)
            listener.settimeout(10)
            received = []
            def echo():
                with listener.accept()[0] as stream:
                    stream.settimeout(10)
                    received.append(stream.recv(1024))
                    stream.sendall(received[0])
            worker = threading.Thread(target=echo)
            worker.start()
            try:
                with session(binary_dir, transport, "vsock", ["--cid", "3", "--directory", directory], "vhost-user-vsock-pci,disable-legacy=on") as guest:
                    guest.start(3)
                    def packet(op, data=b""):
                        return struct.pack("<QQIIIHHIII", 3, 2, 4321, 1234, len(data), 1, op, 0, 65536, 0) + data
                    guest.submit(0, [(0x6000, bytes(1024), True)], wait=False)
                    guest.submit(1, [(0x4000, packet(1), False)])
                    size = guest.wait_used(0)
                    assert size == 44 and guest.load(0x6000 + 30, 2) == 2
                    guest.submit(0, [(0x6000, bytes(1024), True)], wait=False)
                    guest.submit(1, [(0x4000, packet(5, b"vsock echo"), False)])
                    size = guest.wait_used(0)
                    assert guest.read(0x6000 + 44, size - 44) == b"vsock echo"
            finally:
                worker.join(timeout=11)
                assert not worker.is_alive(), "host vsock fixture did not stop"
            assert received == [b"vsock echo"]
        print("PASS vsock: QEMU frontend opened a stream and received host echo data", flush=True)


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("--bin-dir", type=Path, default=Path("target/debug"))
    parser.add_argument("--device", choices=["all", "block", "console", "filesystem", "network", "vsock"], default="all")
    parser.add_argument("--transport", choices=["all", "pci", "mmio"], default="all")
    args = parser.parse_args()
    for test in [block, console, filesystem, network, vsock]:
        if args.device in ["all", test.__name__]:
            for transport in ["pci", "mmio"]:
                if args.transport in ["all", transport]:
                    print(f"{transport}: {test.__name__}", flush=True)
                    test(args.bin_dir.resolve(), transport)
