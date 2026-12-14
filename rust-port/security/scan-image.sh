#!/usr/bin/env bash
# SPDX-License-Identifier: AGPL-3.0-or-later
set -euo pipefail
root="$(git rev-parse --show-toplevel)"
cd "$root"
artifact="${1:?usage: scan-image.sh IMAGE_TAR amd64|arm64 SOURCE_REVISION ABS_REPORT_DIR}"
arch="${2:?missing OCI architecture}"
revision="${3:?missing source revision}"
report="${4:?missing report directory}"
test "${report:0:1}" = /
[[ "$arch" =~ ^(amd64|arm64)$ && "$revision" =~ ^[0-9a-f]{40}$ ]]
policy=rust-port/security/policy.py
mkdir -p "$report"
scratch="$(mktemp -d)"
trap 'rm -rf -- "$scratch"' EXIT

archive_hash="$(sha256sum "$artifact" | cut -d' ' -f1)"
export TRIVY_DISABLE_TELEMETRY=true TRIVY_SKIP_VERSION_CHECK=true TRIVY_PARALLEL=2
cache="$scratch/cache"
if [[ -n "${RUSTY_TRIVY_CACHE:-}" ]]; then
  cache="$RUSTY_TRIVY_CACHE"
  test "${cache:0:1}" = /
else
  trivy --cache-dir "$cache" image --download-db-only --db-repository ghcr.io/aquasecurity/trivy-db:2
fi
python3 -B "$policy" trivy-db "$cache/db/metadata.json"
trivy --version | tee "$report/trivy-version.txt"
cp "$cache/db/metadata.json" "$report/trivy-db.json"
flags=(--input "$artifact" --offline-scan --skip-db-update --skip-java-db-update --scanners vuln)
trivy --cache-dir "$cache" image "${flags[@]}" --list-all-pkgs --format json \
  --output "$report/trivy-$arch.json"
trivy --cache-dir "$cache" image "${flags[@]}" --format cyclonedx \
  --output "$report/rusty-fluxer-$arch.cdx.json"
python3 -B "$policy" image "$report/trivy-$arch.json" --archive "$artifact" --arch "$arch" --revision "$revision"
python3 -B "$policy" sbom "$report/rusty-fluxer-$arch.cdx.json" --pkg pkg:apk/alpine/ --pkg pkg:cargo/argon2@
printf '%s\n' "$archive_hash" > "$report/passed-$arch.sha256"
