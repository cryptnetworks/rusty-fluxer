#!/usr/bin/env bash
# SPDX-License-Identifier: AGPL-3.0-or-later
set -euo pipefail

case "${GITHUB_EVENT_NAME:?}" in
    pull_request|push) mode=(--release) ;;
    schedule) mode=() ;;
    *) echo 'Unsupported event for the stock-client parity check.' >&2; exit 1 ;;
esac

candidate="${GITHUB_SHA:?}"
if [[ ! "$candidate" =~ ^[0-9a-f]{40}$ || "$(git rev-parse --verify HEAD)" != "$candidate" ]]; then
    echo 'The checkout does not match the workflow candidate SHA.' >&2
    exit 1
fi

baseline="$(PYTHONPATH=scripts python3 -B -c 'from check_client_parity import PIN; print(PIN)')"
if [[ ! "$baseline" =~ ^[0-9a-f]{40}$ ]]; then
    echo 'Expected a full pinned upstream commit SHA.' >&2
    exit 1
fi
if ! git cat-file -e "$baseline^{commit}" 2>/dev/null; then
    git fetch --no-tags --depth=1 https://github.com/fluxerapp/fluxer.git "$baseline"
    if [[ "$(git rev-parse --verify FETCH_HEAD)" != "$baseline" ]]; then
        echo 'The fetched commit does not match the upstream pin.' >&2
        exit 1
    fi
fi

exec python3 -B scripts/check_client_parity.py --candidate "$candidate" "${mode[@]}"
