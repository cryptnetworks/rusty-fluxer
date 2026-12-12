# SPDX-License-Identifier: AGPL-3.0-or-later

import json
import os
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import patch

from lifecycle_smoke import Image, isolated_env, KIND_CONFIG, main, smoke


NAME = "rusty-smoke-1234123412341234"
CONTEXT = f"kind-{NAME}"
NODE = Image("kindest/node:v1.34.0", "sha256:" + "1" * 64)
OLD = Image("rusty-fluxer:test-old", "sha256:" + "2" * 64, "sha256:" + "a" * 64)
NEW = Image("rusty-fluxer:test-new", "sha256:" + "3" * 64, "sha256:" + "b" * 64)


class FakeTools:
    def __init__(self, root):
        self.root = root
        self.calls = []
        self.endpoint = f"unix:///run/user/{os.getuid()}/docker.sock"
        self.clusters = ""
        self.server = "https://127.0.0.1:34567"
        self.previous_id = OLD.id
        self.service = {"type": "ClusterIP", "ports": [{"port": 8088}]}
        self.loaded_id = NEW.config_id
        self.stage = 0
        self.fail = None
        self.image = None

    def __call__(self, *args, **kwargs):
        self.calls.append(args)
        if args[:2] == self.fail:
            raise RuntimeError("synthetic tool failure")
        if args[:3] == ("docker", "context", "inspect"):
            return self.endpoint
        if args[:2] == ("docker", "info"):
            return '["name=rootless","name=cgroupns"]'
        if args[:3] == ("docker", "image", "inspect"):
            return {NODE.ref: NODE.id, OLD.ref: self.previous_id, NEW.ref: NEW.id}[args[-1]]
        if args == ("kind", "get", "clusters"):
            return self.clusters
        if args[:3] == ("kind", "create", "cluster"):
            assert args[args.index("--name") + 1] == NAME
            assert args[args.index("--image") + 1] == NODE.ref
            assert Path(args[args.index("--kubeconfig") + 1]) == self.root / "kubeconfig"
            assert json.loads((self.root / "kind.json").read_text()) == KIND_CONFIG
            (self.root / "kubeconfig").touch()
            return ""
        if args[:3] == ("kind", "delete", "cluster"):
            assert args[3:] == ("--name", NAME)
            return ""
        if args[:3] == ("docker", "container", "inspect"):
            return NODE.id
        if args[:3] == ("kind", "load", "docker-image"):
            assert args[3:] == ("--name", NAME, OLD.ref, NEW.ref)
            return ""
        if args[:2] == ("docker", "exec"):
            return json.dumps({"status": {"id": OLD.config_id if args[-1] == OLD.ref else self.loaded_id}})
        if args[0] == "kubectl":
            assert args[1:3] == ("--kubeconfig", str(self.root / "kubeconfig"))
            if args[3:5] == ("config", "view"):
                return json.dumps({
                    "current-context": CONTEXT,
                    "clusters": [{"name": CONTEXT, "cluster": {
                        "server": self.server, "certificate-authority-data": "synthetic"}},
                    ],
                    "contexts": [{"name": CONTEXT, "context": {"cluster": CONTEXT, "user": CONTEXT}}],
                    "users": [{"name": CONTEXT, "user": {}}],
                })
            assert args[3:7] == ("--context", CONTEXT, "--namespace", "installer-smoke")
            if args[7] == "rollout":
                return ""
            if args[7:9] == ("get", "service"):
                return json.dumps({"spec": self.service})
            if args[7:9] == ("get", "pods"):
                return json.dumps({"items": [{
                    "metadata": {"name": "synthetic", "uid": str(self.stage)},
                    "spec": {"containers": [{"image": self.image.ref, "imagePullPolicy": "Never"}]},
                    "status": {"containerStatuses": [{"ready": True}]},
                }]})
            if args[7] == "exec":
                assert args[8] == "pod/synthetic"
                if args[-1] == "http://127.0.0.1:8088/.well-known/fluxer":
                    return '{"api_code_version":1,"endpoints":{"api_client":"synthetic"}}'
                assert args[-1] == "http://127.0.0.1:8088/openapi.json"
                return '{"openapi":"3.0.1","servers":[{"url":"synthetic/v1"}],"paths":{"/channels/{channel_id}/messages":{}}}'
        if args[0] == "helm":
            assert args[1:7] == ("--kubeconfig", str(self.root / "kubeconfig"), "--kube-context", CONTEXT,
                                 "--namespace", "installer-smoke")
            self.stage += 1
            assert args[7] == ("install", "upgrade", "rollback")[self.stage - 1]
            assert args[8] == "rusty-fluxer" and "--wait" in args
            self.image = NEW if args[7] == "upgrade" else OLD
            if args[7] == "rollback":
                assert args[9] == "1"
            else:
                assert args[-8:] == tuple(self.image.helm_values())
            return ""
        raise AssertionError(f"Unexpected command {args}")


class LifecycleSmokeTests(unittest.TestCase):
    def setUp(self):
        directory = TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.root = Path(directory.name)
        self.tools = FakeTools(self.root)

    def run_smoke(self):
        with patch("builtins.print"):
            smoke(self.tools, self.root, NODE, OLD, NEW, NAME)

    def test_exact_images_roll_out_and_roll_back_then_cluster_is_deleted(self):
        self.run_smoke()
        self.assertEqual(self.tools.stage, 3)
        self.assertEqual(self.tools.calls[-1], ("kind", "delete", "cluster", "--name", NAME))

    def test_remote_docker_is_rejected_before_contacting_a_daemon(self):
        self.tools.endpoint = "tcp://192.0.2.1:2376"
        with self.assertRaisesRegex(ValueError, "local rootless Docker"):
            self.run_smoke()
        self.assertEqual(len(self.tools.calls), 1)

    def test_missing_or_changed_image_rejected_before_cluster_creation(self):
        self.tools.previous_id = NEW.id
        with self.assertRaisesRegex(ValueError, "Local image ID differs"):
            self.run_smoke()
        self.assertFalse(any(call[0] in ("kind", "helm", "kubectl") for call in self.tools.calls))

    def test_wrong_image_loaded_into_cluster_never_reaches_helm(self):
        self.tools.loaded_id = OLD.config_id
        with self.assertRaisesRegex(ValueError, "Loaded application image ID differs"):
            self.run_smoke()
        self.assertFalse(any(call[0] == "helm" for call in self.tools.calls))
        self.assertEqual(self.tools.calls[-1], ("kind", "delete", "cluster", "--name", NAME))

    def test_existing_cluster_name_never_creates_or_deletes_any_cluster(self):
        self.tools.clusters = NAME
        with self.assertRaisesRegex(ValueError, "cluster name already exists"):
            self.run_smoke()
        self.assertEqual([call for call in self.tools.calls if call[0] == "kind"], [("kind", "get", "clusters")])

    def test_nonlocal_generated_kubeconfig_stops_before_application_install(self):
        self.tools.server = "https://192.0.2.1:34567"
        with self.assertRaisesRegex(ValueError, "IPv4 loopback"):
            self.run_smoke()
        self.assertFalse(any(call[0] == "helm" for call in self.tools.calls))
        self.assertEqual(self.tools.calls[-1], ("kind", "delete", "cluster", "--name", NAME))

    def test_unexpected_external_service_is_not_treated_as_a_pass(self):
        self.tools.service.update(type="NodePort", ports=[{"port": 8088, "nodePort": 30080}])
        with self.assertRaisesRegex(ValueError, "internal ClusterIP"):
            self.run_smoke()
        self.assertEqual(self.tools.stage, 1)
        self.assertEqual(self.tools.calls[-1], ("kind", "delete", "cluster", "--name", NAME))

    def test_create_failure_only_cleans_up_the_fresh_name(self):
        self.tools.fail = ("kind", "create")
        with self.assertRaisesRegex(RuntimeError, "synthetic tool failure"):
            self.run_smoke()
        self.assertEqual(self.tools.calls[-1], ("kind", "delete", "cluster", "--name", NAME))
        self.assertFalse(any(call[0] == "kubectl" for call in self.tools.calls))

    def test_environment_discards_cluster_and_docker_overrides(self):
        with patch.dict(os.environ, {
            "HELM_KUBEAPISERVER": "https://192.0.2.1", "KUBERNETES_MASTER": "https://192.0.2.1",
            "DOCKER_HOST": "tcp://192.0.2.1:2376", "DOCKER_CONTEXT": "live",
            "KUBECONFIG": "/example/live", "KIND_EXPERIMENTAL_DOCKER_NETWORK": "shared",
        }):
            env = isolated_env(self.root / "kubeconfig")
        self.assertEqual(env["KUBECONFIG"], str(self.root / "kubeconfig"))
        self.assertEqual(env["DOCKER_CONTEXT"], "rootless")
        self.assertEqual(env["KIND_EXPERIMENTAL_PROVIDER"], "docker")
        for setting in ("HELM_KUBEAPISERVER", "KUBERNETES_MASTER", "DOCKER_HOST", "KIND_EXPERIMENTAL_DOCKER_NETWORK"):
            self.assertNotIn(setting, env)

    def test_cli_requires_explicit_opt_in_and_installed_tools(self):
        arguments = ["lifecycle_smoke.py"]
        for label, image in (("node", NODE), ("previous", OLD), ("candidate", NEW)):
            arguments.extend((f"--{label}-image", image.ref, f"--{label}-id", image.id))
            if image.config_id:
                arguments.extend((f"--{label}-config-id", image.config_id))
        with patch("sys.argv", arguments), patch("sys.stderr"), patch("lifecycle_smoke.shutil.which") as which:
            with self.assertRaisesRegex(SystemExit, "2"):
                main()
            which.assert_not_called()
        with patch("sys.argv", arguments + ["--create-disposable-kind"]), patch("sys.stderr"), \
                patch("lifecycle_smoke.shutil.which", return_value=None), patch("lifecycle_smoke.smoke") as run:
            with self.assertRaisesRegex(SystemExit, "2"):
                main()
            run.assert_not_called()


if __name__ == "__main__":
    unittest.main()
