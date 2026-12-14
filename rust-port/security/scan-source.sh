#!/usr/bin/env bash
# SPDX-License-Identifier: AGPL-3.0-or-later
set -euo pipefail
root="$(git rev-parse --show-toplevel)"
cd "$root"
report="${1:?usage: scan-source.sh ABS_REPORT_DIR [BASE_SHA]}"
test "${report:0:1}" = /
base="${2:-}"
policy=rust-port/security/policy.py
mkdir -p "$report"
scratch="$(mktemp -d)"
trap 'rm -rf -- "$scratch"' EXIT

for tool in cargo shellcheck cargo-audit gitleaks hadolint actionlint yq; do
  "$tool" --version
done
helm version --short
python3 -B -m unittest discover -s rust-port/security -p 'test_*.py'

# Use a fresh public sparse index. --no-fetch also disables uncached yank checks.
export CARGO_HOME="$scratch/cargo"
mkdir "$CARGO_HOME"
audit_exit=0
cargo-audit audit --file "$root/rust-port/Cargo.lock" --db "$scratch/advisory-db" \
  --json > "$report/rustsec.json" 2>"$scratch/audit-errors" || audit_exit=$?
if test -s "$scratch/audit-errors"; then
  echo 'Cargo audit produced diagnostics. Registry or advisory coverage is incomplete.' >&2
  exit 1
fi
git -C "$scratch/advisory-db" log -1 --format='{"timestamp":"%cI","revision":"%H"}' > "$report/rustsec-db.json"
python3 -B "$policy" rustsec-db "$report/rustsec-db.json"
# JSON mode can silently skip registry checks if Cargo is unavailable.
python3 -B - "$CARGO_HOME" "$root/rust-port/Cargo.lock" <<'PYTHON'
import pathlib
import sys
import tomllib

cache = pathlib.Path(sys.argv[1]) / "registry/index"
cached = {p.name for p in cache.glob("index.crates.io-*/.cache/**/*") if p.is_file() and p.stat().st_size}
with open(sys.argv[2], "rb") as lock:
    required = {p["name"] for p in tomllib.load(lock)["package"] if p.get("source", "").startswith("registry+")}
if not required or required - cached:
    sys.exit("Incomplete public Cargo registry coverage")
print(f"Fresh registry metadata for {len(required)} locked crate names.")
PYTHON
python3 -B "$policy" rustsec "$report/rustsec.json"
test "$audit_exit" = 0

actionlint .github/workflows/preview.yaml
hadolint --failure-threshold warning rust-port/Dockerfile
hadolint --failure-threshold warning scripts/reference/browser_lab/Dockerfile.relay

# Prove the scanner returns the finding exit code and redacts match text
# using an ordinary test marker and a disposable local detector.
mkdir "$scratch/canary"
printf '%s\n' RUSTY_FLUXER_SECURITY_CANARY > "$scratch/canary/marker.txt"
cat > "$scratch/canary.toml" <<'TOML'
[[rules]]
id = "local-redaction-canary"
description = "Local scanner redaction fixture"
regex = '''RUSTY_FLUXER_SECURITY_CANARY'''
TOML
canary_exit=0
gitleaks dir --config "$scratch/canary.toml" --redact=100 --no-banner --exit-code 17 \
  --report-format json --report-path "$scratch/canary-report.json" \
  "$scratch/canary" > "$scratch/canary.log" 2>&1 || canary_exit=$?
test "$canary_exit" = 17
if grep -Fq RUSTY_FLUXER_SECURITY_CANARY "$scratch/canary-report.json" "$scratch/canary.log"; then
  echo "Secret scanner failed the synthetic redaction check." >&2
  exit 1
fi

# Scan tracked release sources, tool inputs and active workflows. Keep inherited pre-port
# services in the separate change-range scan so known upstream test fixtures are not release findings.
mkdir "$scratch/source"
git ls-files -z -- rust-port deploy/helm/rusty-fluxer deploy/compose deploy/postgres .github/workflows rust-toolchain.toml \
  scripts/reference/browser_lab scripts/reference/RunReferenceGuildCreate.test.ts \
  scripts/reference/RunReferenceChannelSearch.test.ts scripts/reference/check_channel_search.py \
  scripts/reference/RunReferenceDirectMessages.test.ts scripts/reference/check_direct_messages.py \
  scripts/reference/RunReferenceReadState.test.ts scripts/reference/check_read_states.py \
  scripts/reference/prepare_read_state_fixture.ps1 \
  scripts/reference/RunReferenceUnicodeReactions.test.ts scripts/reference/check_unicode_reactions.py \
  scripts/reference/build_emoji_reaction_catalog.py scripts/reference/RunReferenceLiveUnicodeReactions.test.ts \
  scripts/reference/run_live_unicode_reactions.ps1 scripts/reference/LIVE_UNICODE_REACTIONS.md \
  scripts/reference/RunReferenceSetupWizard.test.ts scripts/reference/check_browser_wizard.py \
  scripts/reference/check_browser_recovery.py \
  fluxer_gateway/rust/crates/perm_core fluxer_gateway/rust/crates/zstd_stream fluxer_media_proxy/src/thumbhash.rs \
  packages/markdown_parser/rust fluxer_api/src/api/openapi/openapi.json \
  | tar --null -T - -cf - | tar -xf - -C "$scratch/source"
gitleaks dir --redact=100 --no-banner --report-format json --report-path "$report/gitleaks-release.json" \
  "$scratch/source" > /dev/null 2> "$scratch/gitleaks-release.log" || {
  echo "Release source secret scan failed. Check the redacted artifact and runner availability." >&2
  exit 1
}
if [[ -n "$base" && "$base" != 0000000000000000000000000000000000000000 ]]; then
  [[ "$base" =~ ^[0-9a-f]{40}$ ]]
  git cat-file -e "$base^{commit}"
  gitleaks git --redact=100 --no-banner --report-format json --report-path "$report/gitleaks-change.json" \
    --log-opts "$base..HEAD" . > /dev/null 2> "$scratch/gitleaks-change.log" || {
    echo "Repository change-range secret scan failed. Check the redacted artifact and runner availability." >&2
    exit 1
  }
else
  echo "No event base SHA. The tracked release source scan ran; no change range was supplied."
fi

chart=deploy/helm/rusty-fluxer
digest=sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef
helm lint --strict "$chart"
render() {
  local profile="$1"
  shift
  helm template security-test "$chart" --namespace disposable --set "image.digest=$digest" "$@" \
    | yq eval-all -o=json -I=0 '[.]' > "$report/helm-$profile.json"
  python3 -B "$policy" kubernetes "$report/helm-$profile.json" --profile "$profile" --digest "$digest"
}
render default
render auth --set discovery.existingConfigMap=disposable-discovery \
  --set localAuth.enabled=true --set localAuth.accountsSecret=disposable-accounts \
  --set localAuth.existingClaim=disposable-sessions
render static --set ingress.enabled=true --set ingress.host=fluxer.example.com --set ingress.tlsSecret=disposable-tls
render dns01 --set ingress.enabled=true --set ingress.host=fluxer.example.com \
  --set ingress.dns01.enabled=true --set ingress.dns01.secretName=disposable-tls \
  --set ingress.dns01.issuerRef.kind=Issuer --set ingress.dns01.issuerRef.name=disposable-issuer

# These are separate manifests with synthetic references to operator-owned files.
postgres=(
  --set postgres.enabled=true --set postgres.runtimeSecret=disposable-postgres-runtime
  --set postgres.runtimeKey=runtime.conf --set postgres.caSecret=disposable-postgres-ca
  --set postgres.caKey=database-ca.pem
)
discovery=(--set discovery.existingConfigMap=disposable-discovery)
render postgres "${postgres[@]}" "${discovery[@]}"
render postgres-operator "${postgres[@]}" "${discovery[@]}" --set postgres.operatorEnabled=true \
  --set postgres.operatorOrigin=http://127.0.0.1:18188
render postgres-migrate "${postgres[@]}" --set postgres.migrationJob.enabled=true \
  --set postgres.migrationJob.connectionSecret=disposable-postgres-migrator \
  --set postgres.migrationJob.connectionKey=migrator.conf
