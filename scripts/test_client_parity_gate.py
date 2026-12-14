# SPDX-License-Identifier: AGPL-3.0-or-later

import hashlib
import json
from pathlib import Path
import tempfile
import unittest

from client_parity_gate import RECONCILIATION, audit_acceptance, case_digest


class ClientParityGateTests(unittest.TestCase):
    baseline = "1" * 40
    candidate = "2" * 40
    flutter = "3" * 40
    states = {"loading": "Pending until fetched", "empty": "No synthetic rows", "error": "Retry offered", "permission": "Denied"}

    def setUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.root = Path(directory.name)
        self.row = "NAV-001"
        self.case = {
            "id": "NAV-001.pointer", "row": self.row, "platform": "web", "modality": "pointer",
            "fixture": "Synthetic ordinary account", "start": "A guild channel", "control": "Direct messages button",
            "action": "Click", "expect": "Friends is visible", "states": self.states,
            "side_effect": "No social or chat writes", "runner": {"path": "scripts/fake_runner.cjs", "selector": "NAV-001.pointer"},
            "evidence": {"state": "unverified"},
        }
        self.report = {
            "version": 1, "case": self.case["id"], "platform": "web", "modality": "pointer",
            "runner": self.case["runner"], "case_sha256": case_digest(self.case),
        }
        for side, revision in (("reference", self.baseline), ("candidate", self.candidate)):
            self.report[side] = {
                "revision": revision, "client_source": self.baseline, "client_build": "test mock",
                "client_sha256": "a" * 64, "environment": "isolated test mock", "unchanged_stock": True,
                "synthetic_isolated_fixture": True, "passed": True,
                "assertions": {"control": "Direct messages button", "focus": "main", "route": "/channels/@me",
                               "visible": "Friends", "states": self.states.copy(), "side_effect": "zero writes"},
            }
        runner = self.root / "scripts/fake_runner.cjs"
        runner.parent.mkdir()
        runner.write_text("// Gate unit-test mock: NAV-001.pointer\n", encoding="utf-8")
        self.write("docs/parity/reconciliation.json", {"version": 1, "groups": {
            group: {"state": "pending", "anchors": [self.row], "scope": "Test only"} for group in RECONCILIATION
        }})

    def write(self, name, value):
        path = self.root / name
        path.parent.mkdir(parents=True, exist_ok=True)
        contents = json.dumps(value).encode()
        path.write_bytes(contents)
        return hashlib.sha256(contents).hexdigest()

    def attach(self):
        name = "docs/parity/evidence/test.json"
        self.case["evidence"] = {"state": "matched", "report": name, "sha256": self.write(name, self.report),
                                 "candidate_revision": self.candidate}

    def audit(self, cases=None, candidate=None):
        self.write("docs/parity/tests/example.json", {"version": 1, "cases": [self.case] if cases is None else cases})
        return audit_acceptance(self.root, {self.row}, self.baseline, candidate or self.candidate, self.flutter)

    def test_mapped_executable_workflow_stays_unverified_without_report(self):
        self.case["evidence"]["live_observation"] = "Named control visible during read-only reference walkthrough."
        record = self.audit()
        self.assertEqual(record["runners"], {"executable": 1, "planned": 0})
        self.assertEqual(record["evidence"], {"unverified": 1})
        self.assertEqual(record["live_observations"], 1)
        self.assertEqual(record["unmatched_cases"], [self.case["id"]])
        self.assertSetEqual(set(record["reconciliation_pending"]), RECONCILIATION)

    def test_runner_and_evidence_work_with_an_aliased_repository_root(self):
        self.attach()
        # An existing directory and its parent give a portable alias even
        # on systems where creating symlinks requires extra privileges.
        self.root = self.root / "scripts" / ".."
        record = self.audit()
        self.assertEqual(record["evidence"], {"matched": 1})

    def test_missing_row_cannot_pass_the_audit(self):
        with self.assertRaisesRegex(ValueError, "Missing acceptance tests.*ADM-035"):
            self.write("docs/parity/tests/example.json", {"version": 1, "cases": [self.case]})
            audit_acceptance(self.root, {self.row, "ADM-035"}, self.baseline, self.candidate, self.flutter)

    def test_duplicate_or_unknown_cases_are_rejected(self):
        with self.assertRaisesRegex(ValueError, "duplicate acceptance case"):
            self.audit([self.case, self.case])
        self.case.update({"row": "NAV-002", "id": "NAV-002.pointer", "runner": None})
        with self.assertRaisesRegex(ValueError, "no backlog row"):
            self.audit()

    def test_runner_entry_has_to_exist(self):
        self.case["runner"]["selector"] = "absent-entry-point"
        with self.assertRaisesRegex(ValueError, "runner does not contain"):
            self.audit()

    def test_matched_claim_needs_a_valid_report_digest(self):
        self.attach()
        self.case["evidence"]["sha256"] = "b" * 64
        with self.assertRaisesRegex(ValueError, "checksum differs"):
            self.audit()

    def test_changed_control_or_fixture_invalidates_the_report(self):
        self.attach()
        self.case["control"] = "Different control"
        with self.assertRaisesRegex(ValueError, "different acceptance definition"):
            self.audit()

    def test_differing_focus_and_failed_runs_are_rejected(self):
        self.report["candidate"]["assertions"]["focus"] = "different"
        self.attach()
        with self.assertRaisesRegex(ValueError, "normalized observed outcomes differ"):
            self.audit()
        self.report["candidate"]["passed"] = False
        self.attach()
        with self.assertRaisesRegex(ValueError, "assertions did not pass"):
            self.audit()

    def test_reference_or_client_provenance_mismatch_is_rejected(self):
        self.report["reference"]["revision"] = self.candidate
        self.attach()
        with self.assertRaisesRegex(ValueError, "reference revision"):
            self.audit()
        self.report["reference"]["revision"] = self.baseline
        self.report["candidate"]["unchanged_stock"] = False
        self.attach()
        with self.assertRaisesRegex(ValueError, "unchanged stock client"):
            self.audit()

    def test_matched_test_outcomes_are_scoped_to_the_exact_runtime(self):
        self.attach()
        result = self.audit()
        self.assertEqual(result["evidence"], {"matched": 1})
        self.assertEqual(result["unmatched_cases"], [])
        later = self.audit(candidate="4" * 40)
        self.assertEqual(later["evidence"]["matched_other_revision"], 1)
        self.assertEqual(later["unmatched_cases"], [self.case["id"]])


if __name__ == "__main__":
    unittest.main()
