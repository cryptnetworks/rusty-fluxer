#!/bin/sh
set -eu
export FLUXER_ADMIN_SECRET_KEY_BASE="$(cat /run/secrets/cookie_secret)"
export FLUXER_ADMIN_OAUTH_CLIENT_SECRET="$(cat /run/secrets/oauth_secret)"
exec /opt/fluxer/current/bin/fluxer-server
