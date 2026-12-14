#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-or-later
"""Build the companion edge from a complete, checksum-verified stock renderer artifact."""
import argparse
import hashlib
from pathlib import Path
import shutil
import subprocess

parser = argparse.ArgumentParser(description=__doc__)
parser.add_argument("--renderer", required=True, type=Path)
parser.add_argument("--checksums", required=True, type=Path)
parser.add_argument("--context", required=True, type=Path)
parser.add_argument("--tag", required=True)
parser.add_argument("--node-apks", required=True, type=Path)
args = parser.parse_args()
root = args.renderer.resolve()
if args.context.exists():
    parser.error("Use a new private build context.")
expected = {}
for line in args.checksums.read_text().splitlines():
    digest, name = line.split("  ", 1)
    relative = Path(name)
    if relative.is_absolute() or ".." in relative.parts or relative in expected:
        parser.error("Invalid renderer manifest.")
    expected[relative] = digest
actual = set()
for file in root.rglob("*"):
    if file.is_symlink():
        parser.error("Renderer symlinks are unsupported.")
    if file.is_file():
        relative = file.relative_to(root)
        actual.add(relative)
        if expected.get(relative) != hashlib.sha256(file.read_bytes()).hexdigest():
            parser.error("Renderer checksum mismatch.")
if actual != set(expected) or not {Path("web/version.json"), Path("config/index.html"), Path("config/auth.html")} <= actual:
    parser.error("The manifest must cover the complete renderer artifact.")
package_checksums = Path(__file__).with_name("node-apks.SHA256SUMS")
package_names = set()
for line in package_checksums.read_text().splitlines():
    digest, name = line.split("  ", 1)
    if Path(name).name != name or not name.endswith(".apk") or name in package_names:
        parser.error("Invalid distro package manifest.")
    package_names.add(name)
    file = args.node_apks / name
    if file.is_symlink() or not file.is_file() or hashlib.sha256(file.read_bytes()).hexdigest() != digest:
        parser.error("Distro package checksum mismatch.")
if {file.name for file in args.node_apks.iterdir()} != package_names:
    parser.error("Distro package inputs must exactly match their manifest.")
args.context.mkdir(mode=0o700, parents=False)
shutil.copytree(args.node_apks, args.context / "node-apks")
here = Path(__file__).resolve().parent
for name in ("Dockerfile.edge", "edge.cjs"):
    shutil.copyfile(here / name, args.context / name)
shutil.copytree(root, args.context / "renderer")
revision = subprocess.check_output(["git", "-C", str(here), "rev-parse", "HEAD"], text=True).strip()
subprocess.run(["docker", "build", "--pull=false", "--network=none", "--platform", "linux/amd64",
                "--build-arg", "OCI_REVISION=" + revision,
                "-f", str(args.context / "Dockerfile.edge"), "-t", args.tag, str(args.context)], check=True)
