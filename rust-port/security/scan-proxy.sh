#!/usr/bin/env bash
# SPDX-License-Identifier: AGPL-3.0-or-later
set -euo pipefail
root="$(git rev-parse --show-toplevel)"
cd "$root"
arch="${1:?usage: scan-proxy.sh amd64|arm64 ABS_REPORT_DIR}"
report="${2:?missing report directory}"
[[ "$arch" =~ ^(amd64|arm64)$ && "$report" = /* ]]
compose=deploy/compose/compose.https.yaml
policy=rust-port/security/policy.py
image="$(yq eval -e -r '.services.traefik.image' "$compose")"
if [[ ! "$image" =~ ^docker\.io/library/traefik:v[0-9]+\.[0-9]+\.[0-9]+@sha256:[0-9a-f]{64}$ ]]; then
    echo 'The Compose proxy must use a digest-pinned official Traefik version.' >&2
    exit 1
fi
digest="${image##*@}"
reference="docker.io/library/traefik@$digest"
mkdir -p "$report"
scratch="$(mktemp -d)"
archive="$scratch/traefik-$arch.tar"
owned=0
image_id=""
cleanup() {
    if (( owned )) && [[ -n "$image_id" ]]; then
        if [[ "$(docker image inspect "$reference" --format '{{.Id}}' 2>/dev/null)" == "$image_id" ]] &&
            users="$(docker container ls --all --quiet --filter "ancestor=$image_id")" && [[ -z "$users" ]]; then
            docker image rm "$reference" >/dev/null || echo 'Could not clean up the exact scanned image reference.' >&2
        fi
    fi
    rm -rf -- "$scratch"
}
trap cleanup EXIT

if ! docker image inspect "$reference" >/dev/null 2>&1; then
    owned=1
fi
docker image pull --platform "linux/$arch" "$reference"
docker image inspect "$reference" > "$scratch/inspect.json"
image_id="$(docker image inspect "$reference" --format '{{.Id}}')"
docker image save --platform "linux/$arch" --output "$archive" "$reference"
archive_hash="$(sha256sum "$archive" | cut -d' ' -f1)"
python3 -B - "$scratch/inspect.json" "$archive" "$arch" "$image" "$archive_hash" > "$report/traefik-$arch-image.json" <<'PY'
import json
import sys

sys.path.insert(0, "rust-port/security")
from policy import DIGEST, archive_image, read, require

inspect, archive, arch, reference, archive_hash = sys.argv[1:]
(image,) = read(inspect)
require(DIGEST.fullmatch(image["Id"]), "Docker did not identify the pulled proxy image.")
digest = reference.rsplit("@", 1)[1]
repositories = {"traefik", "library/traefik", "docker.io/library/traefik", "index.docker.io/library/traefik"}
require(not repositories.isdisjoint(item.rsplit("@", 1)[0] for item in image["RepoDigests"] if item.endswith(f"@{digest}")),
        "Docker did not report the pinned registry digest for the proxy.")
print(json.dumps({
    "platform": f"linux/{arch}",
    "image": reference,
    "archive_sha256": archive_hash,
    "archive_image_config_digest": archive_image(archive, arch),
    "docker_inspect_id": image["Id"],
}, indent=2))
PY

export TRIVY_DISABLE_TELEMETRY=true TRIVY_SKIP_VERSION_CHECK=true TRIVY_PARALLEL=2
cache="${RUSTY_TRIVY_CACHE:-$scratch/cache}"
[[ "$cache" = /* ]]
if [[ -z "${RUSTY_TRIVY_CACHE:-}" ]]; then
    trivy --cache-dir "$cache" image --download-db-only --db-repository ghcr.io/aquasecurity/trivy-db:2
fi
python3 -B "$policy" trivy-db "$cache/db/metadata.json"
cp "$cache/db/metadata.json" "$report/trivy-proxy-db.json"
trivy --version > "$report/trivy-proxy-version.txt"
flags=(--input "$archive" --offline-scan --skip-db-update --skip-java-db-update --scanners vuln)
trivy --cache-dir "$cache" image "${flags[@]}" --list-all-pkgs --format json \
    --output "$report/trivy-proxy-$arch.json"
trivy --cache-dir "$cache" image "${flags[@]}" --format cyclonedx \
    --output "$report/traefik-$arch.cdx.json"
python3 -B "$policy" image "$report/trivy-proxy-$arch.json" --archive "$archive" --arch "$arch" --language gobinary
python3 -B "$policy" sbom "$report/traefik-$arch.cdx.json" --pkg pkg:apk/alpine/ --pkg pkg:golang/github.com/traefik/traefik/v3@
