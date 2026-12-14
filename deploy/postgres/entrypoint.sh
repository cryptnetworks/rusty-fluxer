#!/bin/sh
# SPDX-License-Identifier: AGPL-3.0-or-later
set -eu
install -o postgres -g postgres -m 0600 /run/secrets/database_tls_key /run/postgres-tls/server.key
install -o postgres -g postgres -m 0644 /run/secrets/database_tls_cert /run/postgres-tls/server.crt
exec /usr/local/bin/docker-entrypoint.sh "$@"
