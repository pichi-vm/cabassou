# Cabassou

Reusable virtio devices and standalone vhost-user backends for Linux, macOS,
and Windows. Each device is a library with typed configuration and a binary
that acquires resources, applies its sandbox policy, and serves the device.

The shared crates own device and queue lifecycles, the vhost-user protocol and
its Windows ALPC binding, and native sandbox mechanisms. Device libraries do
not depend on a VMM. Integration tests use QEMU.

This workspace is under development; published APIs are not yet stable.
