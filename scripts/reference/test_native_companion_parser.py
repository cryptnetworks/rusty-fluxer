# SPDX-License-Identifier: AGPL-3.0-or-later
"""Parser-checker tests only; real Docker config is run by the explicit CLI."""
import copy
import json
from pathlib import Path
import types
import unittest
from unittest.mock import patch

import check_native_companion_parser as check

REPO = Path(__file__).resolve().parents[2]


def model():
    native = check.load_prepare(REPO)
    service = json.loads((REPO / "deploy/admin-companion/native-service.example.json").read_text())["services"]["stock-admin"]
    service.update(mem_limit="201326592", memswap_limit="201326592")
    common = {"read_only": True, "cap_drop": ["ALL"], "security_opt": ["no-new-privileges:true"],
              "pull_policy": "never"}
    data = {"services": {
        "stock-admin": service,
        "rusty-fluxer": {**common, "environment": {"FLUXER_RUST_LISTEN": "127.0.0.1:8088",
                                               "FLUXER_OPERATOR_LISTEN": "127.0.0.1:8089"}},
        "migrate": dict(common),
        "admin-edge": {**common, "user": "65532:65532", "network_mode": "service:rusty-fluxer"},
        "postgres": {"pull_policy": "never", "volumes": [{"type": "volume"}]},
    }, "networks": {"database": {"internal": True}, "operator": {"internal": True}}}
    return data, native


class NativeParserCheckerTests(unittest.TestCase):
    def test_actual_decimal_byte_representation_has_exact_same_bound(self):
        self.assertEqual(check.byte_count("201326592"), 192 * 1024 ** 2)
        self.assertEqual(check.byte_count(201326592), 192 * 1024 ** 2)
        for unknown in ["192m", "", None, True]:
            with self.subTest(value=unknown), self.assertRaises(ValueError):
                check.byte_count(unknown)

    def test_known_normalized_model_passes_only_configuration_scope(self):
        value, native = model()
        result = check.inspect_native(value, native)
        self.assertEqual(result["memoryBytes"], 201326592)
        self.assertTrue(result["neighborPrivilegeAndPrivateListenerChecks"])
        self.assertEqual(result["hostPublishedPorts"], 0)

    def test_different_normal_memory_value_is_not_silently_accepted(self):
        value, native = model()
        value["services"]["stock-admin"]["mem_limit"] = "134217728"
        with self.assertRaises(ValueError):
            check.inspect_native(value, native)

    def test_host_publication_is_rejected(self):
        value, native = model()
        value["services"]["rusty-fluxer"]["ports"] = [{"target": 8089}]
        with self.assertRaises(ValueError):
            check.inspect_native(value, native)

    def test_required_read_only_controls_cannot_disappear(self):
        value, native = model()
        value["services"]["admin-edge"]["read_only"] = False
        with self.assertRaises(ValueError):
            check.inspect_native(value, native)

    def test_unexpected_shell_command_is_not_native_binary_proof(self):
        value, native = model()
        value["services"]["stock-admin"]["entrypoint"] = ["/bin/sh", "entrypoint.sh"]
        with self.assertRaises(ValueError):
            check.inspect_native(value, native)

    def test_disk_guard_blocks_before_any_external_tool(self):
        with patch.object(check.shutil, "disk_usage", return_value=types.SimpleNamespace(free=check.RESERVE)), \
                patch.object(check.subprocess, "check_output") as command:
            with self.assertRaises(ValueError):
                check.run_check(REPO, "/usr/bin/docker")
            command.assert_not_called()


if __name__ == "__main__":
    unittest.main()
