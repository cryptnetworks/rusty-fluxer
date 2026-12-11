#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-or-later
"""Inventory source files and compare Fluxer's checked-in OpenAPI declarations."""

import argparse
import hashlib
import json
import os
from collections import Counter
from pathlib import Path


SPEC_PATHS = {
    "public": Path("fluxer_api/src/api/openapi/openapi.json"),
    "admin": Path("fluxer_admin/openapi-admin.json"),
}
HTTP_METHODS = {"delete", "get", "head", "options", "patch", "post", "put", "trace"}
SOURCE_TYPES = {
    ".rs": "Rust",
    ".ts": "TypeScript", ".tsx": "TypeScript", ".cts": "TypeScript", ".mts": "TypeScript",
    ".js": "JavaScript", ".jsx": "JavaScript", ".cjs": "JavaScript", ".mjs": "JavaScript",
    ".erl": "Erlang", ".hrl": "Erlang",
    ".ex": "Elixir", ".exs": "Elixir",
    ".go": "Go",
    ".dart": "Dart",
    ".swift": "Swift",
    ".kt": "Kotlin", ".kts": "Kotlin",
    ".java": "Java",
    ".c": "C", ".h": "C/C++ header",
    ".cpp": "C++", ".cc": "C++", ".cxx": "C++", ".hpp": "C++",
    ".m": "Objective-C", ".mm": "Objective-C++",
    ".py": "Python",
    ".sh": "Shell", ".ps1": "PowerShell",
    ".astro": "Astro", ".css": "CSS", ".scss": "SCSS", ".html": "HTML",
    ".proto": "Protocol Buffers", ".sql": "SQL", ".cql": "CQL",
}
MANIFESTS = {
    "Cargo.toml", "package.json", "pnpm-workspace.yaml", "rebar.config", "mix.exs",
    "go.mod", "pubspec.yaml", "pyproject.toml", "CMakeLists.txt",
}
SKIPPED_DIRECTORIES = {".git", ".dart_tool", ".venv", "__pycache__", "node_modules", "target"}


def source_inventory(snapshot):
    components = {}
    for directory, children, filenames in os.walk(snapshot):
        root = Path(directory)
        children[:] = [
            name for name in children
            if name not in SKIPPED_DIRECTORIES and not (root / name).is_symlink()
        ]
        for name in filenames:
            file = root / name
            source_type = SOURCE_TYPES.get(file.suffix.lower())
            if (source_type is None and name not in MANIFESTS) or file.is_symlink():
                continue
            relative = file.relative_to(snapshot)
            component = "(root)"
            if len(relative.parts) > 1:
                depth = 2 if relative.parts[0] in {"crates", "packages", "tools"} else 1
                component = "/".join(relative.parts[:-1][:depth])
            counts = components.setdefault(component, {"files_by_type": Counter(), "manifests": []})
            if source_type:
                counts["files_by_type"][source_type] += 1
            if name in MANIFESTS:
                counts["manifests"].append(relative.as_posix())
    for counts in components.values():
        counts["manifests"].sort()
    return components


def definition_hash(value):
    normalized = json.dumps(value, sort_keys=True, separators=(",", ":"), allow_nan=False)
    return hashlib.sha256(normalized.encode("ascii")).hexdigest()


def unique_object(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise ValueError(f"duplicate JSON key {key!r}")
        result[key] = value
    return result


def json_object(value, location):
    if not isinstance(value, dict):
        raise ValueError(f"{location} must be a JSON object")
    return value


def spec_inventory(snapshot, relative):
    file = snapshot / relative
    if not file.exists():
        return {"path": relative.as_posix(), "status": "missing"}

    data = file.read_bytes()
    try:
        doc = json_object(json.loads(data, object_pairs_hook=unique_object), "document")
        version = doc.get("openapi")
        if not isinstance(version, str) or not version.startswith(("3.0.", "3.1.")):
            raise ValueError("expected OpenAPI 3.0 or 3.1")

        operations = {}
        paths = json_object(doc.get("paths", {}), "paths")
        for path, item in paths.items():
            if path.startswith("x-"):
                continue
            for method, definition in json_object(item, path).items():
                if method not in HTTP_METHODS:
                    continue
                key = f"{method.upper()} {path}"
                operation = json_object(definition, key)
                operations[key] = {
                    "operation_id": operation.get("operationId"),
                    "tags": operation.get("tags", []),
                    "definition_sha256": definition_hash(operation),
                }

        components = {
            group: {name: definition_hash(definition) for name, definition in json_object(items, group).items()}
            for group, items in json_object(doc.get("components", {}), "components").items()
            if not group.startswith("x-")
        }
        return {
            "path": relative.as_posix(),
            "status": "present",
            "openapi_version": version,
            "file_sha256": hashlib.sha256(data).hexdigest(),
            "definition_sha256": definition_hash(doc),
            "operation_count": len(operations),
            "schema_count": len(components.get("schemas", {})),
            "operations": operations,
            "components": components,
        }
    except ValueError as error:
        raise ValueError(f"{file}: {error}") from error


def compare_named(baseline, candidate):
    shared = baseline.keys() & candidate.keys()
    return {
        "baseline_count": len(baseline),
        "candidate_count": len(candidate),
        "shared_count": len(shared),
        "missing": sorted(baseline.keys() - candidate.keys()),
        "added": sorted(candidate.keys() - baseline.keys()),
        "changed": sorted(name for name in shared if baseline[name] != candidate[name]),
    }


def compare_specs(baseline, candidate):
    comparison = {
        "baseline_status": baseline["status"],
        "candidate_status": candidate["status"],
        "same_document": False,
    }
    if baseline["status"] == candidate["status"] == "present":
        before = baseline["components"]
        after = candidate["components"]
        comparison.update({
            "same_document": baseline["definition_sha256"] == candidate["definition_sha256"],
            "operations": compare_named(baseline["operations"], candidate["operations"]),
            "components": {
                group: compare_named(before.get(group, {}), after.get(group, {}))
                for group in before.keys() | after.keys()
            },
        })
    return comparison


def snapshot_inventory(snapshot, specs):
    if not snapshot.is_dir():
        raise ValueError(f"snapshot directory does not exist: {snapshot}")
    return {
        "source_components": source_inventory(snapshot),
        "openapi": {name: spec_inventory(snapshot, path) for name, path in specs.items()},
    }


def main():
    parser = argparse.ArgumentParser(
        description=__doc__,
        epilog="The JSON report covers declarations and file extensions. Use runtime checks for "
        "resolved schemas, undocumented routes, WebSockets, and client behavior.",
    )
    parser.add_argument("baseline", type=Path, help="path to a pinned Fluxer source checkout or archive")
    parser.add_argument("--candidate", type=Path, help="path to the candidate source checkout or archive")
    parser.add_argument("--candidate-api", type=Path, default=SPEC_PATHS["public"],
                        help="candidate public OpenAPI JSON path relative to candidate root")
    parser.add_argument("--candidate-admin", type=Path, default=SPEC_PATHS["admin"],
                        help="candidate admin OpenAPI JSON path relative to candidate root")
    parser.add_argument("--require-match", action="store_true",
                        help="exit 1 unless both specifications match as JSON, including descriptive text")
    args = parser.parse_args()
    if args.require_match and args.candidate is None:
        parser.error("--require-match requires --candidate")

    report = {"format_version": 1, "scope": "source files and declared OpenAPI surfaces"}
    try:
        report["baseline"] = snapshot_inventory(args.baseline, SPEC_PATHS)
        if args.candidate is not None:
            candidate_specs = {"public": args.candidate_api, "admin": args.candidate_admin}
            report["candidate"] = snapshot_inventory(args.candidate, candidate_specs)
            report["comparison"] = {
                name: compare_specs(report["baseline"]["openapi"][name], report["candidate"]["openapi"][name])
                for name in SPEC_PATHS
            }
    except (OSError, ValueError) as error:
        parser.exit(2, f"{parser.prog}: {error}\n")

    print(json.dumps(report, indent=2, sort_keys=True))
    if args.require_match:
        return int(any(not spec["same_document"] for spec in report["comparison"].values()))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
