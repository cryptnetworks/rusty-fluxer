#!/usr/bin/env bash
# SPDX-License-Identifier: AGPL-3.0-or-later
set -euo pipefail

if [[ $# != 2 ]]; then
  printf 'Usage: %s CERT_MANAGER_CRDS_YAML KUBERNETES_NETWORKING_OPENAPI_JSON\n' "$0" >&2
  exit 2
fi

chart=$(cd -- "$(dirname -- "$0")" && pwd)
exec "${RUSTY_DNS_TEST_PYTHON:-python3}" "$chart/test_dns01.py" \
  --helm "${RUSTY_DNS_TEST_HELM:-helm}" --chart "$chart" "$@"
