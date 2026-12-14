# SPDX-License-Identifier: AGPL-3.0-or-later
"""Validate links between the parity backlog, acceptance cases and stock evidence."""

from collections import Counter
import hashlib
import json
from pathlib import PurePosixPath
import re


CASE_ID = re.compile(r"([A-Z][A-Z0-9]*(?:-[A-Z0-9]+)*-\d{2,})\.[a-z0-9][a-z0-9_.-]*")
DIGEST = re.compile(r"[a-f0-9]{64}")
STATES = {"loading", "empty", "error", "permission"}
OUTCOMES = {"control", "focus", "route", "visible", "states", "side_effect"}
EVIDENCE_STATES = {"unverified", "historical", "reference_only", "candidate_only", "blocked", "matched"}
RECONCILIATION = {
    "live-chat", "live-settings", "live-admin", "pinned-web", "pinned-admin", "first-run-auth",
    "messaging-permissions", "media-notifications", "voice-video", "accessibility-input",
    "electron", "flutter-mobile", "oxygen",
}
FLUTTER_CORE_PIN = "d1e5d89460194b6fcf1dd1b4d2f01c19a7e5a212"


def unique_object(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise ValueError(f"duplicate JSON key {key!r}")
        result[key] = value
    return result


def parse_json(raw, label):
    try:
        result = json.loads(raw, object_pairs_hook=unique_object)
    except (UnicodeError, ValueError) as error:
        raise ValueError(f"{label}: {error}") from error
    if not isinstance(result, dict) or type(result.get("version")) is not int or result["version"] != 1:
        raise ValueError(f"{label}: expected a version 1 JSON object")
    return result


def strings(record, names, label):
    if not isinstance(record, dict) or any(
        not isinstance(record.get(name), str) or not record[name].strip() for name in names
    ):
        raise ValueError(f"{label}: missing a non-empty field from {', '.join(sorted(names))}")


def repository_file(root, name, directory, label):
    path = PurePosixPath(name)
    if "\\" in name or ":" in name or path.is_absolute() or ".." in path.parts or not path.is_relative_to(directory):
        raise ValueError(f"{label}: expected a repository path in {directory}")
    root = root.resolve()
    candidate = (root / path).resolve()
    if not candidate.is_relative_to(root / directory) or not candidate.is_file():
        raise ValueError(f"{label}: missing repository file {name}")
    return candidate


def checked_report(root, evidence, label):
    strings(evidence, {"report", "sha256"}, label)
    path = repository_file(root, evidence["report"], "docs/parity/evidence", label)
    raw = path.read_bytes()
    if not DIGEST.fullmatch(evidence["sha256"]) or hashlib.sha256(raw).hexdigest() != evidence["sha256"]:
        raise ValueError(f"{label}: evidence file checksum differs")
    return parse_json(raw, evidence["report"])


def case_digest(case):
    acceptance = {key: value for key, value in case.items() if key != "evidence"}
    encoded = json.dumps(acceptance, ensure_ascii=False, sort_keys=True, separators=(",", ":")).encode()
    return hashlib.sha256(encoded).hexdigest()


def validate_match(root, case, baseline, flutter_pin):
    label = case["id"]
    evidence = case["evidence"]
    strings(evidence, {"candidate_revision"}, label)
    candidate = evidence["candidate_revision"]
    if not re.fullmatch(r"[a-f0-9]{40}", candidate):
        raise ValueError(f"{label}: matched evidence needs the full candidate runtime revision")
    report = checked_report(root, evidence, label)
    identity = {"case": label, "platform": case["platform"], "modality": case["modality"], "runner": case["runner"]}
    if case["runner"] is None or "source-listed" in (case["platform"], case["modality"]) or any(
        report.get(key) != value for key, value in identity.items()
    ):
        raise ValueError(f"{label}: matched evidence needs the mapped runner, case, platform and modality")
    if report.get("case_sha256") != case_digest(case):
        raise ValueError(f"{label}: matched evidence uses a different acceptance definition")
    mobile = case["platform"] in {"flutter", "flutter-mobile", "oxygen", "android", "ios"}
    compared = []
    for side, revision in (("reference", FLUTTER_CORE_PIN if mobile else baseline), ("candidate", candidate)):
        record = report.get(side)
        strings(record, {"revision", "client_source", "client_build", "client_sha256", "environment"}, f"{label} {side}")
        client_pin = flutter_pin if mobile else baseline
        if record["revision"] != revision or record["client_source"] != client_pin or not DIGEST.fullmatch(record["client_sha256"]):
            raise ValueError(f"{label}: {side} revision, stock client source or artifact digest differs")
        if record.get("unchanged_stock") is not True or record.get("synthetic_isolated_fixture") is not True:
            raise ValueError(f"{label}: {side} did not attest to an unchanged stock client and isolated fixture")
        observed = record.get("assertions")
        strings(observed, OUTCOMES - {"states"}, f"{label} {side} assertions")
        strings(observed.get("states"), STATES, f"{label} {side} states")
        if record.get("passed") is not True:
            raise ValueError(f"{label}: {side} assertions did not pass")
        compared.append((record["client_build"], record["client_sha256"], record["environment"], observed))
    if compared[0] != compared[1]:
        raise ValueError(f"{label}: stock builds, environments or normalized observed outcomes differ")
    return candidate


def validate_case(root, case, label):
    strings(case, {"id", "row", "platform", "modality", "fixture", "start", "control", "action", "expect", "side_effect"}, label)
    case_id = CASE_ID.fullmatch(case["id"])
    if not case_id or case_id.group(1) != case["row"]:
        raise ValueError(f"{label}: case ID must be qualified by its backlog row")
    strings(case.get("states"), STATES, case["id"])
    if "runner" not in case:
        raise ValueError(f"{case['id']}: specify a runner or null for a planned case")
    if case["runner"] is not None:
        strings(case["runner"], {"path", "selector"}, case["id"])
        path = repository_file(root, case["runner"]["path"], "scripts", case["id"])
        if case["runner"]["selector"] not in path.read_text(encoding="utf-8"):
            raise ValueError(f"{case['id']}: runner does not contain the mapped entry point")
    evidence = case.get("evidence")
    strings(evidence, {"state"}, case["id"])
    if evidence["state"] not in EVIDENCE_STATES:
        raise ValueError(f"{case['id']}: unknown evidence state {evidence['state']!r}")
    if evidence["state"] not in {"unverified", "matched"}:
        strings(evidence, {"notes"}, f"{case['id']} evidence")
    if "live_observation" in evidence:
        strings(evidence, {"live_observation"}, f"{case['id']} evidence")


def reconcile(root, rows, baseline):
    source = root / "docs/parity/reconciliation.json"
    obj = parse_json(source.read_bytes(), source.name)
    groups = obj.get("groups")
    if not isinstance(groups, dict) or set(groups) != RECONCILIATION:
        raise ValueError(f"{source.name}: reconciliation group roster differs")
    pending = []
    for name, group in sorted(groups.items()):
        strings(group, {"state", "scope"}, name)
        anchors = group.get("anchors")
        if not isinstance(anchors, list) or not anchors or any(not isinstance(row, str) or row not in rows for row in anchors):
            raise ValueError(f"{name}: missing reconciliation anchor rows")
        if group["state"] == "pending":
            pending.append(name)
        elif group["state"] == "reconciled":
            report = checked_report(root, group, name)
            if report.get("group") != name or report.get("baseline") != baseline or report.get("unresolved") != []:
                raise ValueError(f"{name}: reconciliation report is out of scope or has unresolved entries")
            strings(report, {"source_review", "stock_walkthrough", "reviewer"}, name)
        else:
            raise ValueError(f"{name}: unknown reconciliation state {group['state']!r}")
    return pending


def audit_acceptance(root, rows, baseline, candidate, flutter_pin):
    cases = {}
    evidence = Counter()
    runners = Counter({"executable": 0, "planned": 0})
    live_observations = 0
    unmatched = []
    mapped = set()
    by_manifest = {}
    for path in sorted((root / "docs/parity/tests").glob("*.json")):
        manifest = parse_json(path.read_bytes(), path.name)
        if not isinstance(manifest.get("cases"), list) or not manifest["cases"]:
            raise ValueError(f"{path.name}: expected a nonempty case list")
        summary = Counter({"cases": 0, "executable": 0, "live_observations": 0, "matched": 0})
        by_manifest[path.name] = summary
        for case in manifest["cases"]:
            validate_case(root, case, path.name)
            case_id = case["id"]
            if case_id in cases:
                raise ValueError(f"{path.name}: duplicate acceptance case {case_id} from {cases[case_id]}")
            if case["row"] not in rows:
                raise ValueError(f"{case_id}: acceptance case has no backlog row")
            cases[case_id] = path.name
            mapped.add(case["row"])
            summary["cases"] += 1
            summary["executable"] += case["runner"] is not None
            runners["executable" if case["runner"] else "planned"] += 1
            state = case["evidence"]["state"]
            evidence[state] += 1
            live_observations += "live_observation" in case["evidence"]
            summary["live_observations"] += "live_observation" in case["evidence"]
            if state == "matched":
                tested = validate_match(root, case, baseline, flutter_pin)
                if tested != candidate:
                    evidence[state] -= 1
                    evidence["matched_other_revision"] += 1
                    unmatched.append(case_id)
                else:
                    summary["matched"] += 1
            else:
                unmatched.append(case_id)
    if rows - mapped:
        raise ValueError(f"Missing acceptance tests for backlog rows: {', '.join(sorted(rows - mapped))}")
    return {
        "cases": len(cases), "runners": dict(runners), "evidence": dict(sorted(evidence.items())),
        "live_observations": live_observations, "unmatched_cases": sorted(unmatched),
        "manifests": by_manifest, "reconciliation_pending": reconcile(root, rows, baseline),
    }
