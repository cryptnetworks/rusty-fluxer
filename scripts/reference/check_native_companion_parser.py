# SPDX-License-Identifier: AGPL-3.0-or-later
"""Real Compose config only, with public synthetic inputs. Never starts resources."""
import argparse
import contextlib
import hashlib
import importlib.util
import io
import json
import os
import re
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import types
from unittest.mock import patch

BASELINE = "6470179287dd95b4481c31077b67dd7a8c8b5c5a"
RESERVE = 12 * 1024 ** 3
MAX_FIXTURE = 1024 * 1024


def load_prepare(repo, old=False):
    path = repo / "deploy/admin-companion/prepare.py"
    if old:
        module = types.ModuleType("prior_admin_prepare")
        module.__file__ = str(path)
        data = subprocess.check_output(["git", "show", BASELINE + ":deploy/admin-companion/prepare.py"], cwd=repo)
        exec(compile(data, str(path), "exec"), module.__dict__)
        return module
    spec = importlib.util.spec_from_file_location("current_admin_prepare", path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def require(condition, message):
    if not condition:
        raise ValueError(message)


def byte_count(value):
    require(type(value) is int or (isinstance(value, str)
            and re.fullmatch(r"[0-9]+", value) is not None), "Memory is not normalized bytes")
    return int(value)


def inspect_native(model, native):
    services = model["services"]
    service = services["stock-admin"]
    require(service["image"] == native.NATIVE_IMAGE, "Wrong native image")
    require(service["entrypoint"] == [native.NATIVE_COMMAND] and service["command"] == [],
            "Wrong native binary launch")
    require(service["platform"] == "linux/amd64"
            and service["profiles"] == [native.NATIVE_PROFILE], "Wrong platform/profile")
    require(service["user"] == "65532:65532" and service["read_only"] is True,
            "Runtime identity/read-only controls differ")
    require(service["cap_drop"] == ["ALL"]
            and service["security_opt"] == ["no-new-privileges:true"], "Privilege controls differ")
    require(service["network_mode"] == "service:rusty-fluxer", "Wrong namespace")
    require(all(not value.get("ports") for value in services.values()), "Host ports present")
    require(all(value.get("internal") is True and not value.get("external")
                for value in model["networks"].values()), "Non-private network")
    env = service["environment"]
    require(env["FLUXER_ADMIN_HOST"] == "127.0.0.1" and env["FLUXER_ADMIN_PORT"] == "3020"
            and env["FLUXER_ADMIN_BASE_PATH"] == "/admin", "Private listen/base path differs")
    require(env["FLUXER_ADMIN_SECRET_KEY_BASE_FILE"] == "/run/secrets/cookie_secret"
            and env["FLUXER_ADMIN_OAUTH_CLIENT_SECRET_FILE"] == "/run/secrets/oauth_secret",
            "File references differ")
    require(not any(key in env for key in ["FLUXER_ADMIN_SECRET_KEY_BASE",
                                         "FLUXER_ADMIN_OAUTH_CLIENT_SECRET", "FLUXER_SERVER_SERVICES"]),
            "Plain secret or monolith environment present")
    require(not service.get("configs") and "admin_entrypoint" not in model.get("configs", {}),
            "Shell config mount present")
    require(service["pull_policy"] == "never" and service["pids_limit"] == 64
            and byte_count(service["mem_limit"]) == byte_count(service["memswap_limit"]) == 192 * 1024 ** 2
            and service["cpus"] == 0.5, "Resource/pull controls differ")
    require({entry["source"] for entry in service["secrets"]} == {"oauth_secret", "cookie_secret"},
            "Native credential set differs")
    for name in ["rusty-fluxer", "migrate", "admin-edge"]:
        value = services[name]
        require(value["read_only"] is True and value["cap_drop"] == ["ALL"]
                and value["security_opt"] == ["no-new-privileges:true"],
                "Neighboring service privilege controls differ")
    for value in services.values():
        require(not value.get("privileged") and not value.get("cap_add")
                and value.get("network_mode") != "host" and value["pull_policy"] == "never",
                "Unexpected elevated/network/pull mode")
        require(not any(mount.get("type") == "bind" for mount in value.get("volumes", [])),
                "Unexpected direct bind volume in synthetic Compose model")
    app_env = services["rusty-fluxer"]["environment"]
    require(app_env["FLUXER_RUST_LISTEN"] == "127.0.0.1:8088"
            and app_env["FLUXER_OPERATOR_LISTEN"] == "127.0.0.1:8089"
            and "FLUXER_OPERATOR_PRIVATE_BRIDGE" not in app_env, "Private Rust listeners differ")
    require(services["admin-edge"]["user"] == "65532:65532"
            and services["admin-edge"]["network_mode"] == "service:rusty-fluxer",
            "Edge identity/namespace differs")
    return {"binary": service["entrypoint"], "command": service["command"],
            "platform": service["platform"], "profile": service["profiles"],
            "privateNamespacesAndNetworks": True, "hostPublishedPorts": 0,
            "nonRootReadOnly": True, "fileSecretReferencesOnly": True,
            "neighborPrivilegeAndPrivateListenerChecks": True,
            "boundedResources": True,
            "memoryBytes": byte_count(service["mem_limit"])}


def run_check(repo, docker, capture_models=None):
    require(shutil.disk_usage(repo).free > RESERVE, "Disk reserve unavailable")
    native = load_prepare(repo)
    commands = []
    with tempfile.TemporaryDirectory(prefix="rusty-native-parser-") as tmp:
        root = Path(tmp)
        (root / "cli-config").mkdir()
        (root / "cli-home").mkdir()
        env = {"PATH": os.defpath, "HOME": str(root / "cli-home"),
               "DOCKER_CONFIG": str(root / "cli-config"),
               "DOCKER_HOST": f"unix:///run/user/{os.getuid()}/docker.sock"}
        version = subprocess.check_output([docker, "compose", "version", "--short"],
                                          env=env, stderr=subprocess.PIPE, text=True).strip()
        project = "rf-native-parser-" + root.name[-8:].replace("_", "")
        normalized = {}
        models = {}
        peak = 0

        def actual_base_config(command, **kwargs):
            expected = ["docker", "compose", "--project-directory", str(repo / "deploy/postgres"),
                        "-f", str(repo / "deploy/postgres/compose.yaml"), "config", "--format", "json"]
            require(command == expected, "Generator attempted an unexpected external command")
            commands.append("compose config --format json (base template)")
            return subprocess.check_output([docker, *command[1:]], env=kwargs["env"],
                                           stderr=subprocess.PIPE)

        for name in ["prior-default", "current-default", "native"]:
            directory = root / name
            selected = load_prepare(repo, old=name == "prior-default")

            def public_inputs(command, **kwargs):
                require(command[:2] == ["python3", str(repo / "deploy/postgres/prepare-local.py")],
                        "Unexpected preparer")
                directory.mkdir(mode=0o700)
                placeholder = directory / "PUBLIC-PARSER-PLACEHOLDER.txt"
                placeholder.write_text("PUBLIC PARSER INPUT; NOT A CREDENTIAL OR VALID TLS MATERIAL")
                placeholder.chmod(0o600)
                discovery = directory / "discovery.json"
                discovery.write_text(json.dumps({"endpoints": {}, "sso": {}}))
                keys = ["BOOTSTRAP_PASSWORD", "MIGRATION_PASSWORD", "RUNTIME_PASSWORD",
                        "MIGRATION_CONFIG", "RUNTIME_CONFIG", "TLS_CERT", "TLS_KEY", "CA"]
                values = {"RUSTY_FLUXER_PG_" + key + "_FILE": str(placeholder) for key in keys}
                values.update(RUSTY_FLUXER_POSTGRES_DISCOVERY_FILE=str(discovery),
                              RUSTY_FLUXER_POSTGRES_IMAGE="sha256:" + "1" * 64,
                              RUSTY_FLUXER_DATABASE_IMAGE="sha256:" + "2" * 64,
                              RUSTY_FLUXER_OPERATOR_PORT="18390")
                (directory / "compose.paths").write_text("".join(k + "='" + v + "'\n"
                                                               for k, v in values.items()))

            stock = native.NATIVE_IMAGE if name == "native" else "sha256:" + "4" * 64
            argv = ["prepare.py", str(directory), "--rust-image", "sha256:" + "1" * 64,
                    "--database-image", "sha256:" + "2" * 64, "--edge-image", "sha256:" + "3" * 64,
                    "--stock-image", stock]
            if name == "native":
                argv += ["--admin-runtime", "native", "--acknowledge-unqualified-native"]
            proxy = types.SimpleNamespace(run=public_inputs, check_output=actual_base_config)
            os_proxy = types.SimpleNamespace(environ=env, chmod=os.chmod)
            with patch.object(selected, "subprocess", proxy), patch.object(selected, "os", os_proxy), \
                    patch.object(selected, "secrets", types.SimpleNamespace(
                        token_hex=lambda count: "PUBLIC-PARSER-NON-CREDENTIAL")), \
                    patch.object(sys, "argv", argv), contextlib.redirect_stdout(io.StringIO()):
                selected.main()
            command = [docker, "compose", "--project-name", project]
            if name == "native":
                command += ["--profile", native.NATIVE_PROFILE]
            command += ["-f", str(directory / "compose.admin.json"), "config", "--format", "json"]
            commands.append("compose config --format json (generated " + name + ")")
            raw = subprocess.check_output(command, env=env, stderr=subprocess.PIPE, text=True)
            models[name] = json.loads(raw)
            normalized[name] = raw.replace(str(directory), "<synthetic-fixture>")
            peak = max(peak, sum(p.stat().st_size for p in root.rglob("*") if p.is_file()))
            require(peak <= MAX_FIXTURE, "Synthetic fixture exceeded its bound")
        require(normalized["prior-default"] == normalized["current-default"],
                "Real parser default output differs from previous generator")
        result = {"status": "real-compose-parser-passed-no-runtime",
                  "composeVersion": version, "project": project, "baselineGenerator": BASELINE,
                  "defaultNormalizedOutputEquivalent": True,
                  "native": inspect_native(models["native"], native),
                  "fixturePeakBytes": peak, "fixtureByteLimit": MAX_FIXTURE,
                  "dockerCommands": commands, "containersStarted": 0,
                  "imageResolutionOrPullRequested": False, "credentialsGenerated": False,
                  "profileStartupSemanticsTested": False, "fullAcceptancePromotions": 0}
        if capture_models is not None:
            capture_models.update({k: json.loads(v) for k, v in normalized.items()})
    require(not root.exists(), "Temporary synthetic fixture not cleaned")
    result["temporaryFixtureRemoved"] = True
    require(shutil.disk_usage(repo).free > RESERVE, "Disk reserve fell below policy")
    return result


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--repo", type=Path, default=Path(__file__).resolve().parents[2])
    parser.add_argument("--report", type=Path)
    parser.add_argument("--models-report", type=Path,
                        help="Optional normalized synthetic parsed models; not runnable deployments.")
    args = parser.parse_args()
    models = {}
    try:
        docker = shutil.which("docker")
        require(docker is not None, "Installed Docker CLI unavailable")
        result = run_check(args.repo.resolve(), docker, models)
    except (ValueError, OSError, KeyError, subprocess.CalledProcessError):
        result = {"status": "blocked-real-parser-or-scope-check",
                  "runtimeStarted": False, "fullAcceptancePromotions": 0}
        if args.report:
            args.report.write_text(json.dumps(result, indent=2) + "\n")
        print(json.dumps(result))
        return 2
    if args.report:
        args.report.write_text(json.dumps(result, indent=2) + "\n")
    if args.models_report:
        args.models_report.write_text(json.dumps(models, indent=2) + "\n")
    print(json.dumps(result))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
