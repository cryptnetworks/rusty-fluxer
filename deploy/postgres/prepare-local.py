#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-or-later
"""Prepare a fresh loopback Compose deployment. Never generates application users."""

import argparse
import csv
import json
import os
from pathlib import Path
import re
import secrets
import subprocess


def private_file(path, value):
    with os.fdopen(os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600), "w", encoding="utf-8") as stream:
        stream.write(value)


def private_directory(directory):
    directory.mkdir(mode=0o700)
    if os.name == "nt":
        who = subprocess.check_output(["whoami.exe", "/user", "/fo", "csv", "/nh"], text=True)
        sid = next(csv.reader(who.splitlines()))[1]
        if not re.fullmatch(r"S-1-[0-9-]+", sid):
            raise ValueError("Could not identify the Windows owner for private setup inputs.")
        subprocess.run(
            ["icacls.exe", str(directory), "/inheritance:r", "/grant:r",
             f"*{sid}:(OI)(CI)F", "*S-1-5-18:(OI)(CI)F"],
            check=True, stdout=subprocess.DEVNULL,
        )


def tls(directory, openssl):
    def run(*command):
        subprocess.run([openssl, *command], cwd=directory, check=True, stdout=subprocess.DEVNULL)

    private_file(directory / "tls-extensions.cnf", "subjectAltName=DNS:postgres\nextendedKeyUsage=serverAuth\n")
    run("req", "-x509", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:P-256", "-noenc", "-days", "30",
        "-subj", "/CN=Rusty Fluxer local PostgreSQL CA", "-addext", "basicConstraints=critical,CA:TRUE",
        "-keyout", "ca.key", "-out", "ca.crt")
    run("req", "-new", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:P-256", "-noenc",
        "-subj", "/CN=postgres", "-keyout", "server.key", "-out", "server.csr")
    run("x509", "-req", "-in", "server.csr", "-CA", "ca.crt", "-CAkey", "ca.key", "-CAcreateserial",
        "-days", "30", "-out", "server.crt", "-extfile", "tls-extensions.cnf")


def deployment_discovery(discovery, operator_port, attachments):
    """Supply the explicit disabled and nullable fields the stock renderer requires."""
    discovery["features"].update({
        "self_hosted": True, "account_identity": "username", "tag_style": "none",
        "emails_enabled": False, "voice_enabled": False, "stripe_enabled": False,
        "presigned_attachment_uploads": False, "proxy_attachments_through_api": attachments,
    })
    discovery["captcha"] = {"provider": "none"}
    discovery["sso"] = {
        "enabled": False, "enforced": False,
        "redirect_uri": discovery["endpoints"]["webapp"].rstrip("/") + "/sso/callback",
    }
    discovery["registration"]["admin_registration_urls_enabled"] = False
    discovery["community"].update({
        "single_community": False, "direct_messages_disabled": False,
        "friends_disabled": False, "personal_notes_enabled": False,
    })
    discovery["gif"] = {"provider": "none", "display_name": "Disabled", "attribution_required": False}
    discovery["services"].update({
        "gif_enabled": False, "youtube_enabled": False, "bluesky_enabled": False,
        "connection_providers": [],
    })
    discovery["limits"] = {"version": 1, "traitDefinitions": [], "rules": []}
    discovery["push"]["public_vapid_key"] = None
    public = discovery["app_public"]
    for key in ("icon_url", "symbol_url", "logo_url", "wordmark_url", "favicon_url", "theme_color"):
        public["branding"].setdefault(key, None)
    public["legal"].setdefault("terms_url", None)
    public["legal"].setdefault("privacy_url", None)
    public["registration"].setdefault("collect_date_of_birth", False)
    public["setup"]["admin_url"] = f"http://127.0.0.1:{operator_port}/admin/login"
    discovery["endpoints"]["admin"] = f"http://127.0.0.1:{operator_port}/admin"
    return discovery


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("directory", type=Path)
    parser.add_argument("--image", required=True, help="The local Rust image tag or digest.")
    parser.add_argument("--database-image", default="localhost/rusty-fluxer-postgres:17.12-hardened-local")
    parser.add_argument("--operator-port", type=int, default=18201)
    parser.add_argument("--attachments", action="store_true", help="Generate private local attachment inputs.")
    parser.add_argument("--openssl", default="openssl", help="Path to an existing OpenSSL executable.")
    args = parser.parse_args()
    directory = args.directory.resolve()
    if not 1024 <= args.operator_port <= 65535 or directory.exists():
        parser.error("Use an unused directory and an operator port from 1024 through 65535.")
    root = Path(__file__).resolve().parents[2]
    private_directory(directory)
    for scope in ("bootstrap", "migration", "runtime"):
        password = secrets.token_urlsafe(32)
        private_file(directory / f"{scope}.password", password)
        if scope != "bootstrap":
            role = "rusty_migrate" if scope == "migration" else "rusty_app"
            private_file(directory / f"{scope}.conf",
                         f"host=postgres port=5432 dbname=rusty_fluxer user={role} password={password}")
    tls(directory, args.openssl)
    discovery = deployment_discovery(
        json.loads((root / "rust-port/preview-discovery.json").read_bytes()), args.operator_port, args.attachments
    )
    if args.attachments:
        private_file(directory / "attachment-token.key", secrets.token_urlsafe(48))
    private_file(directory / "discovery.json", json.dumps(discovery, indent=2) + "\n")
    paths = {
        "RUSTY_FLUXER_POSTGRES_DISCOVERY_FILE": "discovery.json",
        "RUSTY_FLUXER_PG_BOOTSTRAP_PASSWORD_FILE": "bootstrap.password",
        "RUSTY_FLUXER_PG_MIGRATION_PASSWORD_FILE": "migration.password",
        "RUSTY_FLUXER_PG_RUNTIME_PASSWORD_FILE": "runtime.password",
        "RUSTY_FLUXER_PG_MIGRATION_CONFIG_FILE": "migration.conf",
        "RUSTY_FLUXER_PG_RUNTIME_CONFIG_FILE": "runtime.conf",
        "RUSTY_FLUXER_PG_TLS_CERT_FILE": "server.crt",
        "RUSTY_FLUXER_PG_TLS_KEY_FILE": "server.key",
        "RUSTY_FLUXER_PG_CA_FILE": "ca.crt",
    }
    if args.attachments:
        paths["RUSTY_FLUXER_ATTACHMENT_TOKEN_FILE"] = "attachment-token.key"
    values = {key: (directory / name).as_posix() for key, name in paths.items()}
    values.update({"RUSTY_FLUXER_POSTGRES_IMAGE": args.image, "RUSTY_FLUXER_DATABASE_IMAGE": args.database_image,
                   "RUSTY_FLUXER_OPERATOR_PORT": str(args.operator_port)})
    if any("'" in value or "\n" in value for value in values.values()):
        parser.error("Use paths and image references without newlines or apostrophes.")
    private_file(directory / "compose.paths", "".join(f"{key}='{value}'\n" for key, value in values.items()))
    print("Prepared private database defaults and a paths-only Compose inputs file. No application account exists.")


if __name__ == "__main__":
    main()
