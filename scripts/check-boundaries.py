#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Keep VMM dependencies and executable policy out of reusable libraries."""
import json
import subprocess

metadata = json.loads(subprocess.check_output(
    ["cargo", "metadata", "--format-version", "1", "--all-features"], text=True))
for package in metadata["packages"]:
    assert not package["name"].startswith("dillo"), package["name"]

for device in ["blk", "console", "net", "fs", "vsock"]:
    tree = subprocess.check_output(
        ["cargo", "tree", "-p", f"cabassou-{device}", "--no-default-features", "-e", "normal"], text=True)
    for executable_dependency in ["cabassou-protocol", "cabassou-sandbox", "argh", "env_logger"]:
        assert executable_dependency not in tree, (device, executable_dependency)
print("Dependency boundaries passed: independent libraries, executable-only policy and protocol")
