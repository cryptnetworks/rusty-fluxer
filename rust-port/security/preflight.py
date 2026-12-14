#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-or-later
"""Run the pinned Rusty Fluxer security gates locally and retain a redacted summary."""

import argparse
from datetime import datetime, timedelta, timezone
import json
import os
from pathlib import Path
import platform
import re
import shutil
import stat
import subprocess
import sys
import tempfile

import policy


ROOT = Path(__file__).resolve().parents[2]
SECURITY = ROOT / "rust-port" / "security"
SHA = re.compile(r"[0-9a-f]{40}\Z")
HASH = re.compile(r"[0-9a-f]{64}\Z")
ADVISORY = re.compile(r"(?:RUSTSEC-\d{4}-\d{4,}|CVE-\d{4}-\d{4,}|GHSA-(?:[a-z0-9]{4}-){2}[a-z0-9]{4}|GO-\d{4}-\d{4,})\Z")
SOURCE_TOOLS = ("cargo", "shellcheck", "cargo-audit", "gitleaks", "helm", "actionlint", "hadolint", "yq")


class Parser(argparse.ArgumentParser):
    def error(self, message):
        # argparse's usual error may echo arbitrary arguments.
        self.exit(2, "Invalid preflight options. Run with --help for usage.\n")


def run(args, env, capture=False):
    return subprocess.run(args, cwd=ROOT, env=env, stdin=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                          stdout=subprocess.PIPE if capture else subprocess.DEVNULL, text=True)


def resolve_commit(ref, env):
    result = run(["git", "rev-parse", "--verify", "--end-of-options", ref + "^{commit}"], env, capture=True)
    value = result.stdout.strip()
    return value if result.returncode == 0 and SHA.fullmatch(value) else None


def read_report(path):
    try:
        return json.loads(path.read_bytes())
    except (OSError, ValueError):
        return None


def database_state(directory):
    metadata = directory / "metadata.json"
    database = directory / "trivy.db"
    if not metadata.is_file() or not database.is_file() or database.stat().st_size == 0:
        return {"status": "missing"}
    data = read_report(metadata)
    if not isinstance(data, dict) or data.get("Version") != 2:
        return {"status": "invalid"}
    try:
        stamp = datetime.fromisoformat(data["UpdatedAt"].replace("Z", "+00:00"))
        policy.freshness(data["UpdatedAt"], datetime.now(timezone.utc), timedelta(hours=36))
    except policy.PolicyError:
        return {"status": "stale-or-invalid-timestamp"}
    except (TypeError, KeyError, ValueError, AttributeError):
        return {"status": "invalid"}
    return {"status": "fresh", "updated_at": stamp.isoformat()}


def rustsec_summary(report):
    metadata = read_report(report / "rustsec-db.json")
    audit = read_report(report / "rustsec.json")
    result = {"database": "not-produced", "audit": "not-produced"}
    if isinstance(metadata, dict):
        try:
            stamp = datetime.fromisoformat(metadata["timestamp"].replace("Z", "+00:00"))
            policy.freshness(metadata["timestamp"], datetime.now(timezone.utc), timedelta(days=14))
            if SHA.fullmatch(metadata["revision"]):
                result.update(database="fresh", revision=metadata["revision"], updated_at=stamp.isoformat())
        except policy.PolicyError:
            result["database"] = "stale-or-invalid-timestamp"
        except (KeyError, TypeError, ValueError, AttributeError):
            result["database"] = "invalid"
    if isinstance(audit, dict):
        try:
            notices = audit["warnings"]
            findings = audit["vulnerabilities"]["list"]
            ids = {item["advisory"]["id"] for item in findings + [row for group in notices.values() for row in group]
                   if item.get("advisory")}
            count = audit["lockfile"]["dependency-count"]
            if type(count) is int:
                result.update(audit="report-produced", dependencies=count, vulnerabilities=len(findings),
                              advisory_ids=sorted(item for item in ids if isinstance(item, str) and ADVISORY.fullmatch(item)))
        except (KeyError, TypeError, AttributeError):
            result["audit"] = "invalid"
    return result


def scan_source(env, work, base, summary):
    source = summary["source"]
    tools = work / "bin"
    if run(["bash", SECURITY / "install-ci-tools.sh", tools, "source"], env).returncode:
        source.update(status="pinned-tools-unavailable", missing_tools=[tool for tool in SOURCE_TOOLS if not (tools / tool).is_file()])
        return False
    env["PATH"] = str(tools) + ":" + env["PATH"]
    report = work / "source"
    passed = run(["bash", SECURITY / "scan-source.sh", report, base or ""], env).returncode == 0
    source["rustsec"] = rustsec_summary(report)
    source["gitleaks_reports_produced"] = [name for name in ("release", "change") if (report / f"gitleaks-{name}.json").is_file()]
    source["helm_renders_produced"] = [profile for profile in policy.HELM_KINDS if (report / f"helm-{profile}.json").is_file()]
    expected_secret_reports = ["release", "change"] if base else ["release"]
    has_evidence = (source["rustsec"]["database"] == "fresh" and source["rustsec"]["audit"] == "report-produced" and
                    source["gitleaks_reports_produced"] == expected_secret_reports and
                    len(source["helm_renders_produced"]) == len(policy.HELM_KINDS))
    range_passed = bool(base and "change" in source["gitleaks_reports_produced"] and
                        (passed or source["helm_renders_produced"]))
    if base:
        source["change_range"]["status"] = "passed" if range_passed else "unverified"
    if not passed:
        source["status"] = "gate-failed"
    elif not has_evidence:
        source["status"] = "incomplete-gate-evidence"
    else:
        source["status"] = "passed" if range_passed else "change-range-not-run"
    return source["status"] == "passed"


def image_summary(report, arch):
    data = read_report(report / f"trivy-{arch}.json")
    if not isinstance(data, dict):
        return {}
    try:
        image_id = data["Metadata"]["ImageID"]
        findings = [item for group in data["Results"] for item in group.get("Vulnerabilities") or []]
        blockers = {item["VulnerabilityID"] for item in findings if item["Severity"] in {"HIGH", "CRITICAL"}}
        result = {"vulnerabilities": len(findings), "high_or_critical": sum(
            item["Severity"] in {"HIGH", "CRITICAL"} for item in findings),
            "blocking_advisory_ids": sorted(item for item in blockers if isinstance(item, str) and ADVISORY.fullmatch(item))}
        if policy.DIGEST.fullmatch(image_id):
            result["image_config_digest"] = image_id
        return result
    except (KeyError, TypeError, AttributeError):
        return {}


def scan_images(args, env, work, archives, revision, summary):
    images = summary["images"]
    report_cache = work / "trivy-cache"
    existing = args.trivy_cache / "db" if args.trivy_cache else None
    if existing:
        images["database"] = database_state(existing)
        if images["database"]["status"] != "fresh":
            images["status"] = "database-unavailable"
            return False
        (report_cache / "db").mkdir(parents=True)
        for name in ("metadata.json", "trivy.db"):
            shutil.copyfile(existing / name, report_cache / "db" / name)

    tools = work / "bin"
    if run(["bash", SECURITY / "install-ci-tools.sh", tools, "image"], env).returncode:
        images["status"] = "pinned-tools-unavailable"
        return False
    env.update(PATH=str(tools) + ":" + env["PATH"], TRIVY_DISABLE_TELEMETRY="true", TRIVY_SKIP_VERSION_CHECK="true",
               RUSTY_TRIVY_CACHE=str(report_cache))
    if not existing:
        downloaded = run(["trivy", "--cache-dir", report_cache, "image", "--download-db-only",
                          "--db-repository", "ghcr.io/aquasecurity/trivy-db:2"], env).returncode == 0
        if not downloaded:
            images["status"] = "database-download-failed"
    images["database"] = database_state(report_cache / "db")
    if images["database"]["status"] != "fresh" or images["status"] == "database-download-failed":
        if images["status"] != "database-download-failed":
            images["status"] = "database-unavailable"
        return False

    images["revision"] = revision
    for arch, archive in archives.items():
        report = work / f"image-{arch}"
        result = {"platform": "linux/" + arch, "scanner": "same-architecture" if arch == "amd64" else "cross-architecture",
                  "build_provenance": "unverified", "execution": "not-run", "status": "gate-failed"}
        with tempfile.TemporaryDirectory(prefix="archive-", dir=work) as snapshot:
            saved = Path(snapshot) / "runtime.tar"
            shutil.copyfile(archive, saved)
            passed = run(["bash", SECURITY / "scan-image.sh", saved, arch, revision, report], env).returncode == 0
        result.update(image_summary(report, arch))
        if passed:
            digest = (report / f"passed-{arch}.sha256").read_text().strip()
            if HASH.fullmatch(digest):
                result.update(status="passed", archive_sha256=digest, sbom="validated-in-scratch")
        images["archives"].append(result)
    success = all(result["status"] == "passed" for result in images["archives"])
    images["status"] = "passed" if success else "gate-failed"
    return success


def preflight(args, work, summary):
    summary["scanner_platform"] = "linux/amd64"
    env = {"PATH": "/usr/local/bin:/usr/bin:/bin", "HOME": str(work), "TMPDIR": str(work), "LC_ALL": "C.UTF-8",
           "GIT_TERMINAL_PROMPT": "0", "GIT_CONFIG_NOSYSTEM": "1", "GIT_CONFIG_GLOBAL": "/dev/null",
           "GIT_OPTIONAL_LOCKS": "0", "GIT_NO_REPLACE_OBJECTS": "1", "GIT_NO_LAZY_FETCH": "1"}
    required = ("bash", "git", "python3", "curl", "tar", "sha256sum", "install")
    missing = [name for name in required if shutil.which(name, path=env["PATH"]) is None]
    if missing:
        summary.update(status="missing-prerequisites", missing_prerequisites=missing)
        return 2
    revision = resolve_commit("HEAD", env)
    if revision is None:
        summary["status"] = "checkout-revision-unavailable"
        return 2
    summary["source_revision"] = revision
    base = resolve_commit(args.base or "HEAD^1", env)
    if base == revision or (base and run(["git", "merge-base", "--is-ancestor", base, revision], env).returncode):
        base = None
    summary["source"].update(working_tree_scope="selected-tracked-release-paths", change_range={
        "base": base, "selection": "explicit" if args.base else "first-parent", "status": "not-run"})
    if args.base and not base:
        summary.update(status="invalid-input")
        summary["source"]["status"] = "invalid-explicit-base"
        return 2
    archives = {arch: Path(file).resolve() for arch, file in args.archive}
    if any(not archive.is_file() or not os.access(archive, os.R_OK) for archive in archives.values()):
        summary["images"]["status"] = "archive-missing-or-unreadable"
        summary["status"] = "invalid-input"
        return 2
    image_revision = resolve_commit(args.image_revision, env) if args.image_revision else revision
    if not image_revision:
        summary["images"]["status"] = "archive-revision-unavailable"
        summary["status"] = "invalid-input"
        return 2

    source_passed = scan_source(env.copy(), work, base, summary)
    images_passed = not archives or scan_images(args, env, work, archives, image_revision, summary)
    if resolve_commit("HEAD", env) != revision:
        summary["status"] = "checkout-revision-changed"
        return 2
    summary["status"] = "passed" if source_passed and images_passed else "failed-or-incomplete"
    return 0 if summary["status"] == "passed" else 1


def report_directory():
    parent = Path.home() / ".local" / "state" / "rusty-fluxer" / "security-preflight"
    parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    metadata = parent.lstat()
    if not stat.S_ISDIR(metadata.st_mode) or metadata.st_uid != os.getuid() or metadata.st_mode & 0o077:
        raise PermissionError
    return Path(tempfile.mkdtemp(prefix="run-", dir=parent))


def main():
    parser = Parser(prog="rusty-fluxer-preflight", description=__doc__)
    parser.add_argument("--base", help="trusted local ancestor commit or ref (default: HEAD's first parent)")
    parser.add_argument("--archive", action="append", nargs=2, metavar=("ARCH", "IMAGE_TAR"), default=[],
                        help="scan one saved Rusty Fluxer image per requested architecture (amd64 or arm64)")
    parser.add_argument("--image-revision", help="local revision matching the archive labels (default: HEAD)")
    parser.add_argument("--trivy-cache", type=Path, help="reuse a fresh local Trivy cache without changing it")
    args = parser.parse_args()
    archs = [arch for arch, _ in args.archive]
    if any(arch not in {"amd64", "arm64"} for arch in archs) or len(set(archs)) != len(archs) or (
            (args.image_revision or args.trivy_cache) and not archs):
        parser.error("invalid archive selection")
    if platform.system() != "Linux" or platform.machine() != "x86_64":
        print("The pinned scanners require a Linux amd64 environment.", file=sys.stderr)
        return 2

    os.umask(0o077)
    summary = {"version": 1, "source": {"status": "not-run"},
               "images": {"status": "not-run" if archs else "not-requested", "archives": []}}
    try:
        report = report_directory()
    except OSError:
        print("Could not create an owner-only preflight report directory.", file=sys.stderr)
        return 2
    try:
        with tempfile.TemporaryDirectory(prefix="rusty-security-preflight-", dir="/tmp") as scratch:
            exit_code = preflight(args, Path(scratch), summary)
    except KeyboardInterrupt:
        summary["status"] = "interrupted"
        exit_code = 130
    except (OSError, ValueError):
        summary["status"] = "local-io-or-report-failure"
        exit_code = 2
    output = json.dumps(summary, indent=2) + "\n"
    try:
        (report / "summary.json").write_text(output, encoding="utf-8")
    except OSError:
        print("Could not save the local preflight summary.", file=sys.stderr)
        return 2
    print(output, end="")
    print(f"Local summary saved to {report / 'summary.json'}")
    return exit_code


if __name__ == "__main__":
    raise SystemExit(main())
