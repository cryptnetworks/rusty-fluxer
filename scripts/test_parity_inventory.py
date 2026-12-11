# SPDX-License-Identifier: AGPL-3.0-or-later

import json
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

from parity_inventory import SPEC_PATHS


SCRIPT = Path(__file__).with_name("parity_inventory.py")


class ParityInventoryTests(unittest.TestCase):
    def setUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.baseline = Path(directory.name) / "upstream"
        self.candidate = Path(directory.name) / "port"
        self.baseline.mkdir()
        self.candidate.mkdir()

    def write_file(self, snapshot, path, contents):
        file = snapshot / path
        file.parent.mkdir(parents=True, exist_ok=True)
        file.write_text(contents, encoding="utf-8")

    def spec(self, version):
        return {
            "openapi": version,
            "info": {"title": "Test API", "version": "1.0.0"},
            "paths": {
                "/channels/{channel_id}": {
                    "parameters": [],
                    "get": {"operationId": "get_channel", "responses": {"200": {"description": "Success"}}},
                },
                "/gateway": {"get": {"tags": ["Gateway"], "responses": {"200": {"description": "Success"}}}},
            },
            "components": {"schemas": {"ChannelID": {"type": "string"}}},
        }

    def run_cli(self, *args):
        return subprocess.run(
            [sys.executable, str(SCRIPT), str(self.baseline), *map(str, args)],
            capture_output=True, text=True, check=False,
        )

    def test_inventories_source_and_ignores_dependency_and_build_caches(self):
        self.write_file(self.baseline, "Cargo.toml", "[workspace]")
        self.write_file(self.baseline, "fluxer_gateway/src/gateway.erl", "")
        self.write_file(self.baseline, "packages/parser/parse.ts", "")
        self.write_file(self.baseline, "packages/parser/package.json", "{}")
        self.write_file(self.baseline, "packages/parser/node_modules/generated.js", "")
        self.write_file(self.baseline, "target/generated.rs", "")
        self.write_file(self.baseline, SPEC_PATHS["public"], json.dumps(self.spec("3.1.0")))

        result = self.run_cli()
        self.assertEqual(result.returncode, 0, result.stderr)
        inventory = json.loads(result.stdout)["baseline"]
        sources = inventory["source_components"]
        self.assertEqual(sources["(root)"]["manifests"], ["Cargo.toml"])
        self.assertEqual(sources["fluxer_gateway"]["files_by_type"], {"Erlang": 1})
        self.assertEqual(sources["packages/parser"]["files_by_type"], {"TypeScript": 1})
        self.assertNotIn("target", sources)
        self.assertEqual(inventory["openapi"]["public"]["operation_count"], 2)
        self.assertEqual(inventory["openapi"]["public"]["schema_count"], 1)
        self.assertEqual(inventory["openapi"]["admin"]["status"], "missing")

    def test_reports_documented_route_and_schema_differences(self):
        baseline = self.spec("3.1.0")
        candidate = self.spec("3.1.0")
        candidate["paths"]["/channels/{channel_id}"]["get"]["operationId"] = "different"
        candidate["paths"]["/health"] = candidate["paths"].pop("/gateway")
        candidate["components"]["schemas"]["ChannelID"]["type"] = "integer"
        candidate_path = "generated/api.json"
        self.write_file(self.baseline, SPEC_PATHS["public"], json.dumps(baseline))
        self.write_file(self.candidate, candidate_path, json.dumps(candidate))

        result = self.run_cli("--candidate", self.candidate, "--candidate-api", candidate_path)
        self.assertEqual(result.returncode, 0, result.stderr)
        comparison = json.loads(result.stdout)["comparison"]["public"]
        self.assertEqual(comparison["operations"]["shared_count"], 1)
        self.assertEqual(comparison["operations"]["missing"], ["GET /gateway"])
        self.assertEqual(comparison["operations"]["added"], ["GET /health"])
        self.assertEqual(comparison["operations"]["changed"], ["GET /channels/{channel_id}"])
        self.assertEqual(comparison["components"]["schemas"]["changed"], ["ChannelID"])

    def test_strict_matching_requires_both_specs_and_ignores_json_formatting(self):
        for name, version in (("public", "3.1.0"), ("admin", "3.0.3")):
            spec = self.spec(version)
            path = SPEC_PATHS[name]
            self.write_file(self.baseline, path, json.dumps(spec))
            self.write_file(self.candidate, path, json.dumps(spec, indent=2, sort_keys=True))
        args = ("--candidate", self.candidate, "--require-match")
        self.assertEqual(self.run_cli(*args).returncode, 0)
        (self.candidate / SPEC_PATHS["admin"]).unlink()
        self.assertEqual(self.run_cli(*args).returncode, 1)

    def test_rejects_ambiguous_documents(self):
        self.write_file(self.baseline, SPEC_PATHS["public"], '{"openapi":"3.1.0","paths":{},"paths":{}}')
        result = self.run_cli()
        self.assertEqual(result.returncode, 2)
        self.assertIn("duplicate JSON key 'paths'", result.stderr)


if __name__ == "__main__":
    unittest.main()
