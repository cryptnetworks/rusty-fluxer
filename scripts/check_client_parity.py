#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-or-later
"""Check client backlog IDs and make omitted or changed source surfaces reviewable."""

import argparse
from collections import Counter
import json
from pathlib import Path
import re
import subprocess
import sys

from client_parity_gate import audit_acceptance, parse_json


ROOT = Path(__file__).resolve().parents[1]
BACKLOG = ROOT / "docs" / "parity"
PIN = "59c8ccd2b5ea59df175581c3d1a70713b4d854fc"
FLUTTER_PIN = "97887fdfbeb6a05d357864ec2aabf9793b8f5932"
SOURCE_GROUPS = {
    "web": ("fluxer_app/src",),
    "desktop": ("fluxer_desktop/src",),
    "admin": ("fluxer_admin/src", "fluxer_admin/templates", "fluxer_admin/static"),
}
TRACKED = ("FOUNDATIONS.md", "MESSAGING.md", "MEDIA.md", "PLATFORMS.md", "ADMIN.md", "SETTINGS.md")
ROW = re.compile(r"^\|\s*([A-Z][A-Z0-9]*(?:-[A-Z0-9]+)*-\d{2,})\s*\|")
SELECTOR = re.compile(r'''data-flx\s*=\s*["']([^"']+)["']''')
HOOK = re.compile(r"\b(onClick|onDoubleClick|onContextMenu|onKeyDown|onKeyUp|onPointerDown|onTouchStart|onPress|useLongPress|useKeyboardNavigation|registerShortcut|openDMChannel|openDMChannelOrShowError|ensureDMChannel|ensureDMChannelResponse)\b")
ROUTE = re.compile(r"\b(?:createRoute|createHashRouter|registerRoute|registerProtocol|setAsDefaultProtocolClient)\b")
STRUCTURE = re.compile(r"(?:aria-label\s*=|tab[Ii]ndex\s*=|role\s*=)")
NATIVE_CONTROL = re.compile(r"\b(MenuItem|setApplicationMenu|globalShortcut|accelerator|ipcMain\.handle)\b")
MARKUP_CONTROL = re.compile(r"\b(onclick|hx-(?:get|post|put|patch|delete)|href|formaction)\s*=|<(?:button|input|select|textarea|form)\b")
GIT_PATTERN = (
    "data-flx|onClick|onDoubleClick|onContextMenu|onKeyDown|onKeyUp|onPointerDown|onTouchStart|onPress|"
    "useLongPress|useKeyboardNavigation|registerShortcut|openDMChannel|ensureDMChannel|createRoute|createHashRouter|registerRoute|"
    "registerProtocol|setAsDefaultProtocolClient|aria-label[[:space:]]*=|tab[Ii]ndex[[:space:]]*=|role[[:space:]]*=|"
    "MenuItem|setApplicationMenu|globalShortcut|accelerator|ipcMain\\.handle|onclick[[:space:]]*=|"
    "hx-(get|post|put|patch|delete)[[:space:]]*=|href[[:space:]]*=|formaction[[:space:]]*=|<(button|input|select|textarea|form)"
)
SOURCE_SUFFIXES = {".ts", ".tsx", ".js", ".jsx", ".svelte", ".rs", ".html", ".hbs", ".askama"}
LOCAL_SOURCE_LINK = re.compile(r"\]\((?:\u003c)?(\.\./[^\s)\u003e]+)")
FLUTTER_PATTERN = r"onTap|onLongPress|onSecondaryTap|Semantics|FocusNode|Shortcuts|Intent|ValueKey|GoRoute|Navigator"
FLUTTER_HOOK = re.compile(r"\b(?:" + FLUTTER_PATTERN + r")\b")


def git(*args, success=(0,), checkout=ROOT):
    result = subprocess.run(["git", *args], cwd=checkout, capture_output=True, text=True, encoding="utf-8")
    if result.returncode not in success:
        raise ValueError(result.stderr.strip() or f"git {args[0]} failed with exit {result.returncode}")
    return result.stdout


def markdown_cells(line):
    # Ignore escaped separators and incidental TypeScript union characters in inline code.
    cells = []
    start = 1
    inline_code = False
    for match in re.finditer(r"(?<!\\)[`|]", line[1:]):
        if match.group() == "`":
            inline_code = not inline_code
        elif not inline_code:
            end = match.start() + 1
            cells.append(line[start:end].strip())
            start = end + 1
    return cells


def load_backlog():
    rows = {}
    texts = []
    source_paths = set()
    for name in TRACKED:
        path = BACKLOG / name
        doc = path.read_text(encoding="utf-8")
        texts.append(doc)
        for link in LOCAL_SOURCE_LINK.findall(doc):
            source = (path.parent / link.split("#", 1)[0]).resolve()
            if not source.exists():
                raise ValueError(f"{name} links to a missing path: {link}")
            if source.is_relative_to(ROOT):
                source_paths.add(source.relative_to(ROOT).as_posix())
        before = len(rows)
        for number, line in enumerate(doc.splitlines(), 1):
            match = ROW.match(line)
            if not match:
                continue
            row_id = match.group(1)
            cells = markdown_cells(line)
            if len(cells) != 7 or not all(cells):
                raise ValueError(f"{name}:{number}: {row_id} needs seven non-empty table cells")
            if row_id in rows:
                raise ValueError(f"{name}:{number}: duplicate parity ID {row_id}")
            rows[row_id] = name
        if len(rows) == before:
            raise ValueError(f"{name} contains no recognized parity rows")
    return rows, "\n".join(texts), source_paths


def source_controls(revision):
    objects = {}
    for group, paths in SOURCE_GROUPS.items():
        entries = set()
        matched = git("grep", "-I", "-n", "-E", GIT_PATTERN, revision, "--", *paths, success=(0, 1))
        for line in matched.splitlines():
            _, path, _, source = line.split(":", 3)
            if Path(path).suffix not in SOURCE_SUFFIXES or "/locales/" in path:
                continue
            for selector in SELECTOR.findall(source):
                entries.add((path, "selector", selector))
            for hook in HOOK.findall(source) + NATIVE_CONTROL.findall(source):
                entries.add((path, "interaction", hook))
            if group == "admin" and MARKUP_CONTROL.search(source):
                entries.add((path, "interaction", "HTML action or link"))
            for route in ROUTE.findall(source):
                entries.add((path, "route", route))
            if STRUCTURE.search(source):
                entries.add((path, "accessibility", "role/label/tab order"))
        objects[group] = entries
    return objects


def flutter_controls(checkout, revision):
    output = git("grep", "-I", "-n", "-E", FLUTTER_PATTERN, revision, "--", "*.dart", success=(0, 1), checkout=checkout)
    leads = set()
    for line in output.splitlines():
        _, path, _, source = line.split(":", 3)
        leads.update((path, hook) for hook in FLUTTER_HOOK.findall(source))
    return leads


def reconcile_flutter(checkout, candidate):
    git("rev-parse", "--verify", f"{FLUTTER_PIN}^{{commit}}", checkout=checkout)
    current = git("rev-parse", "--verify", "--end-of-options", f"{candidate}^{{commit}}", checkout=checkout).strip()
    baseline = flutter_controls(checkout, FLUTTER_PIN)
    proposed = baseline if current == FLUTTER_PIN else flutter_controls(checkout, current)
    return {
        "baseline": FLUTTER_PIN, "candidate": current,
        "added_since_baseline": sorted(proposed - baseline),
        "removed_since_baseline": sorted(baseline - proposed),
        "source_sites_for_platform_review": sorted(proposed),
    }


def report_for(base, current, rows, catalog, paths):
    baseline = source_controls(base)
    proposed = baseline if current == base else source_controls(current)
    groups = {}
    for group in SOURCE_GROUPS:
        source = proposed[group]
        groups[group] = {
            "source_site_keys": dict(sorted(Counter(kind for _, kind, _ in source).items())),
            "added_since_baseline": sorted(source - baseline[group]),
            "removed_since_baseline": sorted(baseline[group] - source),
            "selectors_without_literal_backlog_reference": sorted(
                (file, selector) for file, kind, selector in source if kind == "selector" and selector not in catalog
            ),
            "interactive_files_without_backlog_source_link": sorted(
                {file for file, kind, _ in source if kind in ("interaction", "route") and file not in paths}
            ),
        }
    return {
        "baseline": base, "candidate": current,
        "backlog_rows": dict(sorted(Counter(rows.values()).items())),
        "discovery": "Static source leads for review, including decorative selectors. Run stock journeys for client evidence.",
        "external_platforms": "Reconcile the separately pinned Flutter/Oxygen checkout and each stock client against PLATFORMS.md.",
        "groups": groups,
    }


def release_runtime(current):
    path = BACKLOG / "release.json"
    if not path.exists():
        return current
    record = parse_json(path.read_bytes(), path.name)
    runtime = record.get("runtime_revision")
    if not isinstance(runtime, str) or not re.fullmatch(r"[a-f0-9]{40}", runtime):
        raise ValueError("release.json needs the full tested runtime commit SHA")
    git("merge-base", "--is-ancestor", runtime, current)
    changed = git("diff", "--name-only", runtime, current, "--", ".", ":(exclude)docs/parity")
    if changed.strip():
        raise ValueError("The release differs from the tested runtime outside docs/parity. Test the proposed build again.")
    return runtime


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--baseline", default=PIN, help="Pinned core commit to audit")
    parser.add_argument("--candidate", default="HEAD", help="Commit to reconcile against the pinned baseline")
    parser.add_argument("--report", type=Path, help="Write source review leads as a new JSON report")
    parser.add_argument("--release", action="store_true", help="Require reconciled source coverage and matching stock runtime evidence")
    parser.add_argument("--flutter-checkout", type=Path, help="An existing Flutter/Oxygen checkout containing the pinned commit")
    parser.add_argument("--flutter-candidate", default="HEAD", help="Flutter/Oxygen commit to reconcile when the checkout is supplied")
    args = parser.parse_args()
    try:
        rows, catalog, paths = load_backlog()
        baseline = git("rev-parse", "--verify", "--end-of-options", f"{args.baseline}^{{commit}}").strip()
        current = git("rev-parse", "--verify", "--end-of-options", f"{args.candidate}^{{commit}}").strip()
        report = report_for(baseline, current, rows, catalog, paths)
        runtime = release_runtime(current) if args.release else current
        coverage = audit_acceptance(ROOT, set(rows), baseline, runtime, FLUTTER_PIN)
        coverage["runtime_revision"] = runtime
        report["acceptance"] = coverage
        if args.flutter_checkout:
            report["external_platforms"] = reconcile_flutter(args.flutter_checkout, args.flutter_candidate)
        if args.report:
            with args.report.open("x", encoding="utf-8") as stream:
                json.dump(report, stream, indent=2)
                stream.write("\n")
        print(f"Validated {len(rows)} unique backlog IDs in {len(TRACKED)} files.")
        print(f"Acceptance: {coverage['cases']} cases, {coverage['runners']['executable']} executable, "
              f"{coverage['runners']['planned']} planned. Evidence: {coverage['evidence']}.")
        print(f"Live reference observation notes: {coverage['live_observations']} cases.")
        print(f"Reconciliation: {len(coverage['reconciliation_pending'])} review groups open.")
        for group, evidence in report["groups"].items():
            print(f"{group}: {len(evidence['added_since_baseline'])} added and {len(evidence['removed_since_baseline'])} removed source keys, "
                  f"{len(evidence['selectors_without_literal_backlog_reference'])} selectors and "
                  f"{len(evidence['interactive_files_without_backlog_source_link'])} interactive files for review.")
        if args.release and (coverage["unmatched_cases"] or coverage["reconciliation_pending"]):
            print(f"Full parity release blocked: {len(coverage['unmatched_cases'])} cases lack matched stock evidence "
                  f"and {len(coverage['reconciliation_pending'])} review groups are open.", file=sys.stderr)
            return 2
    except (OSError, ValueError) as error:
        print(f"Client parity audit failed: {error}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
