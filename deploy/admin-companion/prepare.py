#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-or-later
"""Generate an opt-in private stock-admin Compose deployment without application users."""
import argparse
import json
import os
from pathlib import Path
import re
import secrets
import shlex
import shutil
import subprocess

def immutable(value):
    if not re.fullmatch(r"(?:[a-zA-Z0-9./:_-]+@)?sha256:[a-f0-9]{64}", value):
        raise argparse.ArgumentTypeError("Supply an immutable local image digest.")
    return value

# One private, previously observed native amd64 artifact; no public release claim.
NATIVE_IMAGE = "sha256:0b56b6de6950e15b2dfcdbebd2bc6312dbfe0c0fa3ce492b47d710024482ff08"
NATIVE_PROFILE = "native-admin-unqualified"
NATIVE_COMMAND = "/usr/local/bin/fluxer-admin"


def validate_runtime(args):
    if args.admin_runtime == "upstream":
        if args.acknowledge_unqualified_native:
            raise ValueError("Native acknowledgement requires --admin-runtime native.")
        return
    if args.admin_runtime != "native":
        raise ValueError("Unsupported admin runtime.")
    if not args.acknowledge_unqualified_native:
        raise ValueError("Native packaging is unqualified; explicit acknowledgement is required.")
    if args.publish_loopback:
        raise ValueError("Unqualified native packaging cannot publish a host port.")
    if args.stock_image.rsplit("@", 1)[-1] != NATIVE_IMAGE:
        raise ValueError("Native packaging requires the exact previously observed private amd64 artifact.")


def stock_admin_service(private_defaults, image, origin, runtime="upstream"):
    service = {
        **private_defaults, "image": image,
        "entrypoint": ["/bin/sh", "/etc/rusty-admin/entrypoint.sh"],
        "configs": [{"source": "admin_entrypoint", "target": "/etc/rusty-admin/entrypoint.sh"}],
        "secrets": [{"source": name, "target": name} for name in ("oauth_secret", "cookie_secret")],
        "environment": {
            "FLUXER_SERVER_SERVICES": "admin", "FLUXER_ADMIN_HOST": "127.0.0.1",
            "FLUXER_ADMIN_PORT": "3020", "FLUXER_ADMIN_BASE_PATH": "/admin",
            "FLUXER_PUBLIC_ORIGIN": origin, "FLUXER_API_ENDPOINT": origin + "/api/v1",
            "FLUXER_API_PUBLIC_ENDPOINT": origin + "/api/v1",
            "FLUXER_STATIC_CDN_ENDPOINT": origin, "FLUXER_SELF_HOSTED": "true",
            "FLUXER_ADMIN_SESSION_TTL_HOURS": "1", "RUST_LOG": "error", "TOKIO_WORKER_THREADS": "2"},
        "healthcheck": {"disable": True},
        "depends_on": {"admin-edge": {"condition": "service_started"}}}
    if runtime == "native":
        if image.rsplit("@", 1)[-1] != NATIVE_IMAGE:
            raise ValueError("Native image contract is not qualified for this digest.")
        service["entrypoint"] = [NATIVE_COMMAND]
        service["command"] = []
        service["platform"] = "linux/amd64"
        service["profiles"] = [NATIVE_PROFILE]
        service.pop("configs")
        env = service["environment"]
        env.pop("FLUXER_SERVER_SERVICES")
        env["FLUXER_ADMIN_SECRET_KEY_BASE_FILE"] = "/run/secrets/cookie_secret"
        env["FLUXER_ADMIN_OAUTH_CLIENT_SECRET_FILE"] = "/run/secrets/oauth_secret"
    elif runtime != "upstream":
        raise ValueError("Unsupported admin runtime.")
    return service


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("directory", type=Path)
    for name in ("rust-image", "database-image", "stock-image", "edge-image"):
        parser.add_argument("--" + name, required=True, type=immutable)
    parser.add_argument("--port", type=int, default=18390)
    parser.add_argument("--publish-loopback", action="store_true")
    parser.add_argument("--admin-runtime", choices=("upstream", "native"), default="upstream",
                        help="Existing monolith launcher, or gated private native amd64 contract.")
    parser.add_argument("--acknowledge-unqualified-native", action="store_true",
                        help="Source-only native option; no runtime or release qualification.")
    args = parser.parse_args(argv)
    try:
        validate_runtime(args)
    except ValueError as error:
        parser.error(str(error))
    if not 1024 <= args.port <= 65535:
        parser.error("Port must be in 1024 through 65535.")
    root = Path(__file__).resolve().parents[2]
    directory = args.directory.resolve()
    subprocess.run(["python3", str(root / "deploy/postgres/prepare-local.py"), str(directory),
                    "--image", args.rust_image, "--database-image", args.database_image,
                    "--operator-port", str(args.port)], check=True)
    values = {}
    for line in (directory / "compose.paths").read_text().splitlines():
        key, raw = line.split("=", 1)
        values[key] = shlex.split(raw)[0]
    env = {**os.environ, **values}
    config = json.loads(subprocess.check_output(
        ["docker", "compose", "--project-directory", str(root / "deploy/postgres"),
         "-f", str(root / "deploy/postgres/compose.yaml"), "config", "--format", "json"], env=env))
    config.pop("name", None)
    services = config["services"]
    app = services["rusty-fluxer"]
    app.pop("ports", None)
    app["networks"] = {"database": None, "operator": None}
    app["environment"].update({
        "FLUXER_OPERATOR_LISTEN": "127.0.0.1:8089",
        "FLUXER_STOCK_ADMIN_SECRET_FILE": "/run/secrets/oauth_secret"})
    app["environment"].pop("FLUXER_OPERATOR_PRIVATE_BRIDGE", None)
    origin = f"http://127.0.0.1:{args.port}"
    discovery_file = directory / "discovery.json"
    discovery = json.loads(discovery_file.read_text())
    discovery["endpoints"].update({key: origin + "/api" for key in ("api", "api_client", "api_public")})
    discovery["endpoints"].update({"webapp": origin, "static_cdn": origin,
                                   "gateway": f"ws://127.0.0.1:{args.port}/gateway", "admin": origin + "/admin"})
    discovery["sso"]["redirect_uri"] = origin + "/sso/callback"
    discovery_file.write_text(json.dumps(discovery, indent=2) + "\n")
    for name, count in (("oauth_secret", 24), ("cookie_secret", 32)):
        path = directory / name
        with path.open("x") as stream:
            os.chmod(path, 0o600)
            stream.write(secrets.token_hex(count))
        config["secrets"][name] = {"file": str(path)}
    app["secrets"].append({"source": "oauth_secret", "target": "oauth_secret"})
    if args.publish_loopback:
        app["ports"] = [{"target": args.port, "published": str(args.port), "host_ip": "127.0.0.1", "protocol": "tcp"}]
    private_defaults = {
        "pull_policy": "never", "user": "65532:65532", "read_only": True,
        "cap_drop": ["ALL"], "security_opt": ["no-new-privileges:true"],
        "network_mode": "service:rusty-fluxer", "pids_limit": 64,
        "cpus": 0.5, "mem_limit": "192m", "memswap_limit": "192m",
        "restart": "unless-stopped"}
    services["admin-edge"] = {
        **private_defaults, "image": args.edge_image,
        "environment": {"RUSTY_ADMIN_ORIGIN": origin, "RUSTY_ADMIN_PORT": str(args.port),
                        "RUSTY_ADMIN_BIND": "0.0.0.0", "RUSTY_ADMIN_RUST_PORT": "8088"},
        "depends_on": {"rusty-fluxer": {"condition": "service_healthy"}}}
    services["stock-admin"] = stock_admin_service(private_defaults, args.stock_image, origin,
                                                  args.admin_runtime)
    if args.admin_runtime == "upstream":
        config["configs"]["admin_entrypoint"] = {"file": str(Path(__file__).with_name("admin-entrypoint.sh"))}
    config["networks"] = {"database": {"internal": True}, "operator": {"internal": True}}
    for service in services.values():
        service.pop("build", None)
    # Compose file secrets are read-only binds. The parent directory stays owner-only.
    for secret in config["secrets"].values():
        os.chmod(secret["file"], 0o444)
    os.chmod(discovery_file, 0o444)
    for volume in config["volumes"].values():
        volume.pop("name", None)
    for name in ("db_entrypoint", "db_init", "db_hba", "db_ident"):
        path = directory / (name + ".txt")
        shutil.copyfile(config["configs"][name]["file"], path)
        os.chmod(path, 0o444)
        config["configs"][name]["file"] = str(path)
    output = directory / "compose.admin.json"
    output.write_text(json.dumps(config, indent=2) + "\n")
    os.chmod(output, 0o600)
    print("Prepared opt-in companion Compose inputs. No application account exists.")

if __name__ == "__main__":
    main()
