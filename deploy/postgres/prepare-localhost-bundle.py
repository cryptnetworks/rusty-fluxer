#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-or-later
"""Copy a pinned renderer and prepare a standalone localhost Compose bundle."""

import argparse
import hashlib
import json
import os
from pathlib import Path, PurePosixPath
import re
import runpy
import shutil
import stat
import sys


RENDERER_REVISION = "59c8ccd2b5ea59df175581c3d1a70713b4d854fc"
RENDERER_MANIFEST = "9cd6df037807b7a51ef919d95441dba0fbfd4cab1ab3ae2bf2e8c06c3f90a14d"
# Public renderer shell checksums followed by filenames, as in the manifest.
RENDERER_SHELLS = (
    ("6876af052d6b9242e0908956e59811d4e756e3c62884b05705bffca5a72e0fff", "index.html"),
    ("ea087fbc0c6733e92ec14db26c1e27ba6cf68d6a1ca5c969c651060e39788c69", "auth.html"),
)
BUNDLE_FILES = (
    "LICENSE",
    "deploy/postgres/Dockerfile",
    "deploy/postgres/compose.yaml",
    "deploy/postgres/compose.attachments.yaml",
    "deploy/postgres/entrypoint.sh",
    "deploy/postgres/init.sh",
    "deploy/postgres/pg_hba.conf",
    "deploy/postgres/pg_ident.conf",
    "deploy/postgres/localhost-candidate.ps1",
    "deploy/postgres/setup-operator.ps1",
    "scripts/reference/browser_lab/compose.postgres.yaml",
    "scripts/reference/browser_lab/relay.cjs",
)


def digest(path):
    with path.open("rb") as stream:
        return hashlib.file_digest(stream, "sha256").hexdigest()


def reparse_point(path):
    details = path.lstat()
    return stat.S_ISLNK(details.st_mode) or bool(
        getattr(details, "st_file_attributes", 0) & stat.FILE_ATTRIBUTE_REPARSE_POINT
    )


def renderer_layout(source):
    paths = source / "web", source / "config"
    if any(not path.is_dir() or reparse_point(path) for path in (source, *paths)):
        raise ValueError("The renderer snapshot requires ordinary web and config directories.")
    web, config = paths
    for parent, dirs, files in os.walk(web, followlinks=False):
        if any(reparse_point(Path(parent) / name) for name in (*dirs, *files)):
            raise ValueError("The renderer snapshot contains an unexpected reparse point.")
    manifest = config / "stock-renderer-sha256.txt"
    public = (manifest.name, *(name for _, name in RENDERER_SHELLS), "provenance.json")
    if any(not (config / name).is_file() or reparse_point(config / name) for name in public):
        raise ValueError("A required public renderer record is missing or redirected.")
    if digest(manifest) != RENDERER_MANIFEST or any(
        digest(config / name) != checksum for checksum, name in RENDERER_SHELLS
    ):
        raise ValueError("The renderer manifest or stock HTML shell differs from the pinned artifact.")
    files = {}
    for line in manifest.read_text(encoding="utf-8").splitlines():
        match = re.fullmatch(r"([0-9a-f]{64})  \./(.+)", line)
        if not match:
            raise ValueError("Unexpected renderer manifest entry.")
        value = PurePosixPath(match[2])
        if value.is_absolute() or ".." in value.parts or "\\" in match[2] or ":" in match[2] or value in files:
            raise ValueError("Unsafe renderer manifest path.")
        files[value] = match[1]
    if len(files) != 8401:
        raise ValueError("The renderer manifest has an unexpected file count.")
    return web, config, public, files


def copy_renderer(layout, bundle):
    web, config, public, files = layout
    target = bundle / "renderer"
    metadata = target / "config"
    metadata.mkdir(parents=True)
    for name in public:
        shutil.copy2(config / name, metadata / name)
    for name, expected in files.items():
        original = web.joinpath(*name.parts)
        copied = target.joinpath("web", *name.parts)
        if not original.is_file() or not original.resolve().is_relative_to(web):
            raise ValueError("A pinned renderer file is missing or outside the asset directory.")
        copied.parent.mkdir(parents=True, exist_ok=True)
        shutil.copy2(original, copied)
        if digest(copied) != expected:
            raise ValueError("A copied renderer file differs from the pinned manifest.")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("directory", type=Path)
    parser.add_argument("--renderer-root", type=Path, required=True)
    parser.add_argument("--project", required=True)
    parser.add_argument("--operator-port", type=int, required=True)
    parser.add_argument("--web-port", type=int, required=True)
    parser.add_argument("--backend-revision", required=True)
    for role in ("backend", "database", "relay"):
        parser.add_argument(f"--{role}-image", required=True)
    parser.add_argument("--openssl", default="openssl")
    args = parser.parse_args()
    bundle = args.directory.resolve()
    source = args.renderer_root.absolute()
    root = Path(__file__).resolve().parents[2]
    pins = {role: getattr(args, f"{role}_image") for role in ("backend", "database", "relay")}
    if (bundle.exists() or not bundle.parent.is_dir() or bundle.is_relative_to(root)
            or bundle.is_relative_to(source.resolve()) or any(ch in str(bundle) for ch in "'\r\n")):
        parser.error("Use a new private bundle directory outside the checkout and renderer snapshot.")
    if (not re.fullmatch(r"[a-z0-9][a-z0-9_-]{0,36}", args.project)
            or args.operator_port == args.web_port
            or any(not 1024 <= port <= 65535 for port in (args.operator_port, args.web_port))):
        parser.error("Use a valid Compose project name and two distinct, unprivileged ports.")
    if (not re.fullmatch(r"[0-9a-f]{40}", args.backend_revision)
            or any(not re.fullmatch(r"localhost/[a-z0-9._/-]+@sha256:[0-9a-f]{64}", pin) for pin in pins.values())):
        parser.error("Supply an exact backend commit and repository-qualified local SHA-256 pins.")
    if any(not (root / relative).is_file() for relative in BUNDLE_FILES):
        parser.error("The requested checkout is missing a required Compose bundle file.")

    layout = renderer_layout(source)
    prepare_path = Path(__file__).with_name("prepare-local.py")
    prepare = runpy.run_path(str(prepare_path))
    prepare["private_directory"](bundle)
    private = bundle / "private"
    original = sys.argv
    try:
        sys.argv = [
            str(prepare_path), str(private), "--image", pins["backend"], "--database-image", pins["database"],
            "--operator-port", str(args.operator_port), "--attachments", "--openssl", args.openssl,
        ]
        prepare["main"]()
    finally:
        sys.argv = original

    copy_renderer(layout, bundle)
    for relative in BUNDLE_FILES:
        destination = bundle / relative
        destination.parent.mkdir(parents=True, exist_ok=True)
        shutil.copy2(root / relative, destination)

    discovery_path = private / "discovery.json"
    discovery = json.loads(discovery_path.read_bytes())
    web_origin = f"http://127.0.0.1:{args.web_port}"
    admin_origin = f"http://127.0.0.1:{args.operator_port}"
    discovery["endpoints"].update({
        "api": web_origin + "/api", "api_client": web_origin + "/api", "api_public": web_origin + "/api",
        "gateway": f"ws://127.0.0.1:{args.web_port}/gateway", "media": web_origin + "/media",
        "static_cdn": web_origin, "marketing": web_origin, "admin": admin_origin + "/admin",
        "invite": web_origin + "/invite", "gift": web_origin + "/gift", "webapp": web_origin,
    })
    discovery["sso"]["redirect_uri"] = web_origin + "/sso/callback"
    discovery_path.write_text(json.dumps(discovery, indent=2) + "\n", encoding="utf-8")
    values = {
        "RUSTY_FLUXER_WEB_PORT": str(args.web_port),
        "RUSTY_FLUXER_STOCK_ASSETS": (bundle / "renderer/web").as_posix(),
        "RUSTY_FLUXER_STOCK_APP_SHELL": (bundle / "renderer/config/index.html").as_posix(),
        "RUSTY_FLUXER_STOCK_AUTH_SHELL": (bundle / "renderer/config/auth.html").as_posix(),
    }
    prepared_paths = private / "compose.paths"
    paths = prepared_paths.read_text(encoding="utf-8")
    prepare["private_file"](bundle / "compose.paths", paths + "".join(f"{key}='{value}'\n" for key, value in values.items()))
    prepared_paths.unlink()
    (bundle / "compose.pin.yaml").write_text(
        f"name: {args.project}\nservices:\n  web:\n    image: {pins['relay']}\n    restart: unless-stopped\n",
        encoding="utf-8",
    )
    (bundle / "artifact-lock.json").write_text(json.dumps({
        "backend_revision": args.backend_revision, "renderer_revision": RENDERER_REVISION,
        "renderer_manifest_sha256": RENDERER_MANIFEST, "renderer_files": len(layout[3]),
        "shell_sha256": {name: checksum for checksum, name in RENDERER_SHELLS},
        "images": pins, "operator_origin": admin_origin,
        "web_origin": web_origin, "project": args.project,
    }, indent=2) + "\n", encoding="utf-8")
    print(f"Prepared {len(layout[3])} verified renderer files and an empty deployment bundle.")


if __name__ == "__main__":
    main()
