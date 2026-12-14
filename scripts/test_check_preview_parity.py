# SPDX-License-Identifier: AGPL-3.0-or-later

import os
from pathlib import Path
import subprocess
from tempfile import TemporaryDirectory
import unittest


SCRIPT = Path(__file__).resolve().with_name("check_preview_parity.sh")
HEAD = "a" * 40
PIN = "b" * 40
GIT = """#!/bin/sh
printf 'git %s\\n' "$*" >> "$CALLS"
case "$*" in
    'rev-parse --verify HEAD') printf '%s\\n' "$TEST_HEAD" ;;
    'cat-file -e '*) exit "$TEST_MISSING" ;;
    'fetch --no-tags --depth=1 https://github.com/fluxerapp/fluxer.git '*)
        exit "$TEST_FETCH_STATUS" ;;
    'rev-parse --verify FETCH_HEAD') printf '%s\\n' "$TEST_FETCHED" ;;
    *) exit 99 ;;
esac
"""
PYTHON = """#!/bin/sh
printf 'python %s\\n' "$*" >> "$CALLS"
case "$1 $2" in
    '-B -c') printf '%s\\n' "$TEST_PIN" ;;
    '-B scripts/check_client_parity.py') exit "$TEST_CHECKER_STATUS" ;;
    *) exit 99 ;;
esac
"""


class PreviewParityTests(unittest.TestCase):
    def run_check(self, event, **overrides):
        with TemporaryDirectory() as directory:
            root = Path(directory)
            calls = root / "calls"
            calls.touch()
            for name, script in (("git", GIT), ("python3", PYTHON)):
                command = root / name
                command.write_text(script, encoding="utf-8")
                command.chmod(0o700)
            env = dict(os.environ, PATH=f"{root}{os.pathsep}{os.environ['PATH']}",
                       CALLS=str(calls), GITHUB_EVENT_NAME=event, GITHUB_SHA=HEAD,
                       TEST_HEAD=HEAD, TEST_PIN=PIN, TEST_FETCHED=PIN,
                       TEST_MISSING="0", TEST_FETCH_STATUS="0", TEST_CHECKER_STATUS="0")
            env.update(overrides)
            result = subprocess.run(["bash", str(SCRIPT)], cwd=root, env=env,
                                    capture_output=True, text=True, check=False)
            return result, calls.read_text(encoding="utf-8").splitlines()

    def test_pull_request_and_push_require_strict_check(self):
        for event in ("pull_request", "push"):
            with self.subTest(event=event):
                result, calls = self.run_check(event)
                self.assertEqual(result.returncode, 0, result.stderr)
                self.assertEqual(calls[-1], f"python -B scripts/check_client_parity.py --candidate {HEAD} --release")
                self.assertFalse(any(call.startswith("git fetch ") for call in calls))

    def test_schedule_runs_inventory_check_only(self):
        result, calls = self.run_check("schedule")
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(calls[-1], f"python -B scripts/check_client_parity.py --candidate {HEAD}")

    def test_checkout_mismatch_stops_before_the_audit(self):
        result, calls = self.run_check("pull_request", TEST_HEAD="c" * 40)
        self.assertEqual(result.returncode, 1)
        self.assertEqual(calls, ["git rev-parse --verify HEAD"])

    def test_unexpected_event_cannot_choose_the_non_strict_audit(self):
        result, calls = self.run_check("workflow_dispatch")
        self.assertEqual(result.returncode, 1)
        self.assertEqual(calls, [])

    def test_absent_baseline_fetches_only_the_upstream_pin(self):
        result, calls = self.run_check("pull_request", TEST_MISSING="1")
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn(f"git fetch --no-tags --depth=1 https://github.com/fluxerapp/fluxer.git {PIN}", calls)
        self.assertIn("git rev-parse --verify FETCH_HEAD", calls)

    def test_missing_or_different_baseline_never_reaches_the_audit(self):
        for overrides in ({"TEST_PIN": "invalid"}, {"TEST_MISSING": "1", "TEST_FETCH_STATUS": "1"},
                          {"TEST_MISSING": "1", "TEST_FETCHED": "c" * 40}):
            with self.subTest(overrides=overrides):
                result, calls = self.run_check("pull_request", **overrides)
                self.assertNotEqual(result.returncode, 0)
                self.assertFalse(any("scripts/check_client_parity.py" in call for call in calls))

    def test_audit_error_and_unmatched_evidence_fail_the_check(self):
        for status in (1, 2):
            with self.subTest(status=status):
                result, _ = self.run_check("pull_request", TEST_CHECKER_STATUS=str(status))
                self.assertEqual(result.returncode, status)
