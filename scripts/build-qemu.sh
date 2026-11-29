#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
set -eu
qemu_root="${1:?build directory required}"
qemu_version=10.2.2
if [ ! -x "$qemu_root/build/qemu-system-aarch64" ]; then
    mkdir -p "$qemu_root"
    curl --fail --location "https://download.qemu.org/qemu-${qemu_version}.tar.xz" -o "$qemu_root/source.tar.xz"
    tar -xJf "$qemu_root/source.tar.xz" --strip-components=1 -C "$qemu_root"
    mkdir -p "$qemu_root/build"
    cd "$qemu_root/build"
    qemu_net=--enable-vhost-net
    # QEMU 10.2's accelerated net wrapper includes Linux ioctl headers even
    # for vhost-user. Other frontends and its generic test frontend are portable.
    if [ "$(uname -s)" = Darwin ]; then qemu_net=--disable-vhost-net; fi
    ../configure --target-list=x86_64-softmmu,aarch64-softmmu \
        --without-default-features --enable-tcg --enable-vhost-user "$qemu_net" \
        --disable-werror --disable-docs --disable-tools --disable-guest-agent
    ninja -j 4 qemu-system-x86_64 qemu-system-aarch64
fi
printf '%s\n' "$qemu_root/build" >> "${GITHUB_PATH:?GitHub Actions path file required}"
