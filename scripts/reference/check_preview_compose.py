# SPDX-License-Identifier: AGPL-3.0-or-later
"""Render and verify the standalone Compose profiles with disposable inputs."""

import json
import os
import re
import subprocess
import tempfile
from pathlib import Path


ROOT = Path(__file__).resolve().parents[2]
FILES = ROOT / "deploy" / "compose"
BASE = FILES / "compose.yaml"
HTTPS = FILES / "compose.https.yaml"
PRODUCTION = FILES / "compose.https.production.yaml"
SYNTHETIC = FILES / "tests" / "compose.tls-test.yaml"
ACME = "TRAEFIK_CERTIFICATESRESOLVERS_LE_ACME_"


def require(condition, message):
    if not condition:
        raise RuntimeError(message)


def render(scratch, files, env, expect_error=None):
    command = ["docker", "compose", "--project-name", "rusty-fluxer-config-test",
               "--env-file", str(scratch / "empty"), "--profile", "https"]
    for path in files:
        command.extend(("-f", str(path)))
    result = subprocess.run([*command, "config", "--format", "json"], env=env,
                            capture_output=True, text=True, timeout=20)
    if expect_error:
        require(result.returncode != 0 and expect_error in result.stderr,
                "The HTTPS profile accepted a missing required setting.")
        return None
    require(result.returncode == 0, result.stderr.strip())
    return json.loads(result.stdout)


def check_https(plan, offline=False):
    app, proxy = (plan["services"][name] for name in ("rusty-fluxer", "traefik"))
    require(len(plan["services"]) == 2 and not app.get("ports") and not app.get("secrets"),
            "The HTTPS app publishes a port or receives a secret.")
    require(set(app["networks"]) == {"backend"} and plan["networks"]["backend"]["internal"],
            "The HTTPS app must be isolated on the backend network.")
    require(set(proxy["networks"]) == {"backend", "edge"} and proxy["networks"]["edge"]["gw_priority"] == 1,
            "The proxy must use the separate edge network for its default route.")
    require(proxy["profiles"] == ["https"] and proxy["user"] == "65532:65532" and proxy["read_only"],
            "The proxy is not isolated under the opt-in profile.")
    ports = proxy.get("ports", [])
    if offline:
        require(not ports, "The offline proxy must have no published port.")
    else:
        require(len(ports) == 1 and ports[0]["host_ip"] == "127.0.0.1"
                and ports[0]["target"] == 8443, "Unexpected HTTPS port exposure.")
    require(proxy["environment"]["TRAEFIK_API"] == "false"
            and not any(key.startswith("TRAEFIK_PROVIDERS_DOCKER") for key in proxy["environment"])
            and all("docker.sock" not in mount.get("source", "") for mount in proxy.get("volumes", [])),
            "The proxy API and Docker socket must be disabled.")
    require(re.search(r"@sha256:[a-f0-9]{64}$", proxy["image"]), "The proxy image is not digest-pinned.")
    require(Path(plan["configs"]["routes"]["file"]).resolve() == FILES / "routes.yaml",
            "The proxy must load routes from the checked-in read-only file.")
    return proxy


def main():
    env = {key: value for key, value in os.environ.items()
           if not key.upper().startswith(("RUSTY_FLUXER_", "COMPOSE_"))}
    with tempfile.TemporaryDirectory(prefix="rusty-fluxer-compose-config-") as folder:
        scratch = Path(folder)
        for name in ("empty", "discovery.json", "dummy-token", "synthetic.crt", "synthetic.key"):
            (scratch / name).touch()
        base = render(scratch, [BASE], env)
        require(set(base["services"]) == {"rusty-fluxer"}, "The default profile must start just the app.")
        ports = base["services"]["rusty-fluxer"]["ports"]
        require(len(ports) == 1 and ports[0]["host_ip"] == "127.0.0.1", "The default app is not loopback-only.")
        env.update(
            RUSTY_FLUXER_HOST="preview.example.test",
            RUSTY_FLUXER_ACME_EMAIL="contact@example.test",
            RUSTY_FLUXER_ACME_DIR=str(scratch),
            RUSTY_FLUXER_DISCOVERY_FILE=str(scratch / "discovery.json"),
            RUSTY_FLUXER_CLOUDFLARE_TOKEN_FILE=str(scratch / "dummy-token"),
            RUSTY_FLUXER_TEST_TLS_CERT=str(scratch / "synthetic.crt"),
            RUSTY_FLUXER_TEST_TLS_KEY=str(scratch / "synthetic.key"),
        )
        stage = check_https(render(scratch, [BASE, HTTPS], env))
        prod = check_https(render(scratch, [BASE, HTTPS, PRODUCTION], env))
        require(stage["environment"][ACME + "CASERVER"] == "https://acme-staging-v02.api.letsencrypt.org/directory"
                and prod["environment"][ACME + "CASERVER"] == "https://acme-v02.api.letsencrypt.org/directory",
                "The staging and production ACME origins are incorrect.")
        require([Path(item["volumes"][0]["source"]).name for item in (stage, prod)] == ["staging", "production"]
                and all(len(item["volumes"]) == 1 for item in (stage, prod)),
                "The certificate modes do not have separate mounts.")
        require(stage["environment"]["CF_DNS_API_TOKEN_FILE"] == "/run/secrets/cloudflare_dns_token"
                and stage["secrets"][0]["source"] == "cloudflare_dns_token", "The token mount is missing.")
        test_plan = render(scratch, [BASE, HTTPS, SYNTHETIC], env)
        test = check_https(test_plan, offline=True)
        require(test_plan["networks"]["edge"]["internal"] and not test.get("volumes") and not test.get("secrets")
                and not any(key.startswith((ACME, "CF_")) for key in test["environment"])
                and test["environment"]["RUSTY_FLUXER_SYNTHETIC_TLS"] == "true",
                "The offline fixture can reach external services or use credentials.")
        for key in ("RUSTY_FLUXER_HOST", "RUSTY_FLUXER_CLOUDFLARE_TOKEN_FILE"):
            render(scratch, [BASE, HTTPS], {name: value for name, value in env.items() if name != key}, key)
    print("Compose base, staging, production and offline TLS render checks passed.")


if __name__ == "__main__":
    main()
