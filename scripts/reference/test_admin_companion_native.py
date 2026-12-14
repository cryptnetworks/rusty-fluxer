# SPDX-License-Identifier: AGPL-3.0-or-later
"""Offline generator tests. Docker, TLS tools and real secret generation are mocked."""
import argparse
import contextlib
import copy
import hashlib
import importlib.util
import io
import json
from pathlib import Path
import subprocess
import sys
import tempfile
import types
import unittest
from unittest.mock import patch

REPO = Path(__file__).resolve().parents[2]
PATH = REPO / "deploy/admin-companion/prepare.py"
BASE = "6470179287dd95b4481c31077b67dd7a8c8b5c5a"


def module():
    spec = importlib.util.spec_from_file_location("admin_companion_prepare", PATH)
    value = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(value)
    return value


def baseline():
    value = types.ModuleType("admin_companion_baseline")
    value.__file__ = str(PATH)
    data = subprocess.check_output(["git", "show", BASE + ":deploy/admin-companion/prepare.py"], cwd=REPO)
    exec(compile(data, str(PATH), "exec"), value.__dict__)
    return value


def defaults():
    return {"pull_policy": "never", "user": "65532:65532", "read_only": True,
            "cap_drop": ["ALL"], "security_opt": ["no-new-privileges:true"],
            "network_mode": "service:rusty-fluxer", "pids_limit": 64, "cpus": 0.5,
            "mem_limit": "192m", "memswap_limit": "192m", "restart": "unless-stopped"}


def args(m, **changes):
    values = dict(admin_runtime="native", acknowledge_unqualified_native=True,
                  publish_loopback=False, stock_image=m.NATIVE_IMAGE)
    values.update(changes)
    return argparse.Namespace(**values)


class NativeCompanionOfflineTests(unittest.TestCase):
    def setUp(self):
        self.m = module()

    def render(self, selected, extra=()):
        with tempfile.TemporaryDirectory(prefix="native-companion-unit-") as tmp:
            root = Path(tmp)
            output = root / "inputs"
            fixture_files = root / "public-fixture-files"
            fixture_files.mkdir()
            scripts = {}
            for name in ["db_entrypoint", "db_init", "db_hba", "db_ident"]:
                p = fixture_files / name
                p.write_text("synthetic fixture, not a runtime database config")
                scripts[name] = {"file": str(p)}
            base = {
                "name": "synthetic-parser-fixture",
                "services": {
                    "postgres": {"image": "sha256:" + "2" * 64, "build": "not-used"},
                    "migrate": {"image": "sha256:" + "1" * 64},
                    "rusty-fluxer": {
                        "image": "sha256:" + "1" * 64,
                        "ports": [{"target": 8089, "published": "18390", "host_ip": "127.0.0.1"}],
                        "environment": {"FLUXER_OPERATOR_PRIVATE_BRIDGE": "old-fixture"},
                        "secrets": [],
                    },
                },
                "configs": scripts,
                "secrets": {},
                "volumes": {"database": {"name": "not-a-real-volume"}},
            }

            def fake_prepare(command, **kwargs):
                self.assertEqual(command[0], "python3")
                self.assertTrue(command[1].endswith("deploy/postgres/prepare-local.py"))
                output.mkdir(mode=0o700)
                (output / "compose.paths").write_text("SYNTHETIC_ONLY='not-a-credential'\n")
                (output / "discovery.json").write_text(json.dumps({"endpoints": {}, "sso": {}}))

            def fake_compose(command, **kwargs):
                self.assertEqual(command[:2], ["docker", "compose"])
                self.assertEqual(command[-3:], ["config", "--format", "json"])
                return json.dumps(base).encode()

            command = ["prepare.py", str(output), "--rust-image", "sha256:" + "1" * 64,
                       "--database-image", "sha256:" + "2" * 64,
                       "--edge-image", "sha256:" + "3" * 64,
                       "--stock-image", self.m.NATIVE_IMAGE, *extra]
            with patch.object(sys, "argv", command), patch.object(selected.subprocess, "run", side_effect=fake_prepare), \
                    patch.object(selected.subprocess, "check_output", side_effect=fake_compose), \
                    patch.object(selected.secrets, "token_hex", return_value="synthetic-placeholder"), \
                    contextlib.redirect_stdout(io.StringIO()):
                selected.main()
            raw = (output / "compose.admin.json").read_text()
            content = json.loads(raw)
            files = {p.name: {"mode": p.stat().st_mode & 0o777,
                             "sha256": hashlib.sha256(p.read_bytes()).hexdigest()}
                     for p in output.iterdir() if p.is_file() and p.name != "compose.admin.json"}
            # Only the intentionally distinct temporary fixture root is normalized.
            normalized = raw.replace(str(root), "<temporary-fixture>")
        self.assertFalse(root.exists(), "Owned temporary fixture was not cleaned")
        return content, normalized, files

    def test_default_output_and_generated_file_behavior_equal_exact_previous_generator(self):
        old, old_raw, old_files = self.render(baseline())
        current, current_raw, current_files = self.render(self.m)
        self.assertEqual(current_raw, old_raw)
        self.assertEqual(current_files, old_files)
        self.assertEqual(current["services"]["stock-admin"], old["services"]["stock-admin"])
        self.assertNotIn("profiles", current["services"]["stock-admin"])

    def test_existing_loopback_publish_output_is_unchanged(self):
        _, old, _ = self.render(baseline(), ["--publish-loopback"])
        current, new, _ = self.render(self.m, ["--publish-loopback"])
        self.assertEqual(new, old)
        self.assertEqual(current["services"]["rusty-fluxer"]["ports"][0]["host_ip"], "127.0.0.1")

    def test_native_explicit_binary_file_secrets_profile_and_no_host_ports(self):
        d, _, _ = self.render(self.m, ["--admin-runtime", "native", "--acknowledge-unqualified-native"])
        service = d["services"]["stock-admin"]
        self.assertEqual(service["entrypoint"], ["/usr/local/bin/fluxer-admin"])
        self.assertEqual(service["command"], [])
        self.assertEqual(service["platform"], "linux/amd64")
        self.assertEqual(service["profiles"], ["native-admin-unqualified"])
        self.assertNotIn("configs", service)
        self.assertNotIn("admin_entrypoint", d["configs"])
        self.assertNotIn("FLUXER_SERVER_SERVICES", service["environment"])
        self.assertEqual(service["environment"]["FLUXER_ADMIN_HOST"], "127.0.0.1")
        self.assertEqual(service["environment"]["FLUXER_ADMIN_PORT"], "3020")
        self.assertEqual(service["environment"]["FLUXER_ADMIN_BASE_PATH"], "/admin")
        self.assertEqual(service["environment"]["FLUXER_ADMIN_SECRET_KEY_BASE_FILE"], "/run/secrets/cookie_secret")
        self.assertEqual(service["environment"]["FLUXER_ADMIN_OAUTH_CLIENT_SECRET_FILE"], "/run/secrets/oauth_secret")
        self.assertNotIn("FLUXER_ADMIN_SECRET_KEY_BASE", service["environment"])
        self.assertNotIn("FLUXER_ADMIN_OAUTH_CLIENT_SECRET", service["environment"])
        self.assertTrue(all(not v.get("ports") for v in d["services"].values()))
        self.assertEqual(d["networks"], {"database": {"internal": True}, "operator": {"internal": True}})
        self.assertEqual(service["secrets"], [
            {"source": "oauth_secret", "target": "oauth_secret"},
            {"source": "cookie_secret", "target": "cookie_secret"}])
        for name, value in defaults().items():
            self.assertEqual(service[name], value)
        self.assertTrue(all("build" not in v for v in d["services"].values()))

    def test_native_never_silently_accepts_an_unobserved_image(self):
        with self.assertRaises(ValueError):
            self.m.validate_runtime(args(self.m, stock_image="sha256:" + "4" * 64))
        with self.assertRaises(ValueError):
            self.m.stock_admin_service(defaults(), "sha256:" + "4" * 64, "http://127.0.0.1:18390", "native")

    def test_native_requires_acknowledgement_and_disallows_host_publish(self):
        for change in [dict(acknowledge_unqualified_native=False), dict(publish_loopback=True),
                       dict(admin_runtime="other"), dict(admin_runtime="upstream")]:
            with self.subTest(change=change), self.assertRaises(ValueError):
                self.m.validate_runtime(args(self.m, **change))

    def test_invalid_native_args_fail_before_any_generation(self):
        common = ["prepare.py", "/unused-native-fixture", "--rust-image", "sha256:" + "1" * 64,
                  "--database-image", "sha256:" + "2" * 64, "--edge-image", "sha256:" + "3" * 64,
                  "--stock-image", self.m.NATIVE_IMAGE]
        variants = [
            ["--admin-runtime", "native"],
            ["--admin-runtime", "native", "--acknowledge-unqualified-native", "--publish-loopback"],
            ["--admin-runtime", "upstream", "--acknowledge-unqualified-native"],
            ["--admin-runtime", "other"],
            ["--admin-runtime", "native", "--acknowledge-unqualified-native", "--port", "80"],
        ]
        for extra in variants:
            with self.subTest(extra=extra), patch.object(sys, "argv", common + extra), \
                    patch.object(self.m.subprocess, "run") as run, \
                    patch.object(self.m.subprocess, "check_output") as check_output, \
                    patch.object(self.m.secrets, "token_hex") as token, \
                    contextlib.redirect_stderr(io.StringIO()):
                with self.assertRaises(SystemExit) as error:
                    self.m.main()
                self.assertEqual(error.exception.code, 2)
                run.assert_not_called()
                check_output.assert_not_called()
                token.assert_not_called()

    def test_image_references_must_be_immutable(self):
        self.assertEqual(self.m.immutable(self.m.NATIVE_IMAGE), self.m.NATIVE_IMAGE)
        for value in ["stock-admin:latest", "stock-admin:main", "sha256:short"]:
            with self.subTest(value=value), self.assertRaises(argparse.ArgumentTypeError):
                self.m.immutable(value)

    def test_native_contract_matches_exact_pins_and_pinned_file_secret_source(self):
        d = json.loads((REPO / "deploy/admin-companion/native-contract.json").read_text())
        self.assertEqual(d["imageIndex"], self.m.NATIVE_IMAGE)
        self.assertEqual(d["entrypoint"], [self.m.NATIVE_COMMAND])
        self.assertEqual(d["command"], [])
        self.assertEqual(d["profile"], self.m.NATIVE_PROFILE)
        self.assertEqual(d["platform"], "linux/amd64")
        self.assertFalse(d["newNativeRuntimeTested"])
        self.assertIsNone(d["nativeArm64Image"])
        self.assertIn("blocked", d["wholeImageReleaseSecurity"])
        for key in ["stockConfigSource", "fileSecretSource"]:
            source = d[key]
            raw = subprocess.check_output(["git", "show", "HEAD:" + source["path"]], cwd=REPO)
            self.assertEqual(hashlib.sha256(raw).hexdigest(), source["sha256"])
        self.assertIn('both set, set only one', raw.decode())

    def test_unknown_runtime_never_silently_uses_default_launcher(self):
        with self.assertRaises(ValueError):
            self.m.stock_admin_service(defaults(), self.m.NATIVE_IMAGE, "http://127.0.0.1:18390", "other")

    def test_native_fixture_fragment_matches_actual_renderer(self):
        fixture = json.loads((REPO / "deploy/admin-companion/native-service.example.json").read_text())
        service = self.m.stock_admin_service(defaults(), self.m.NATIVE_IMAGE,
                                             "http://127.0.0.1:18390", "native")
        self.assertEqual(fixture["services"]["stock-admin"], service)
        self.assertEqual(set(fixture), {"services"})


if __name__ == "__main__":
    unittest.main()
