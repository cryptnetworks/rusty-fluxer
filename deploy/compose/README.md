# Rusty Fluxer on Docker Compose

The standalone Compose profile serves discovery and the pinned OpenAPI document from the published preview container. The default listens on `127.0.0.1:8088`. It runs a single read-only, non-root container with dropped capabilities and explicit CPU, memory and process limits. The app and Traefik image references use OCI indexes for both Linux AMD64 and ARM64. [Preview scope](../../rust-port/RELEASE.md)

```sh
docker compose -p rusty-fluxer -f deploy/compose/compose.yaml config
docker compose -p rusty-fluxer -f deploy/compose/compose.yaml up -d --wait
curl --fail http://127.0.0.1:8088/.well-known/fluxer
```

Set `RUSTY_FLUXER_HTTP_PORT` to change the loopback host port. Set `RUSTY_FLUXER_IMAGE` to a compatible pinned image reference when upgrading or testing a local build.

## Opt-in DNS-01 HTTPS

The HTTPS overlay requires Docker Compose 2.33.1 or later for the explicit default gateway on Traefik's edge network. It removes the app's published port. The app connects only to an internal network. Traefik starts with the `https` profile and connects to the internal network and a separate egress network for DNS and HTTPS to Cloudflare and Let's Encrypt. The only host port is TLS on `127.0.0.1:8443` by default. Set `RUSTY_FLUXER_HTTPS_BIND_IP` and `RUSTY_FLUXER_HTTPS_PORT` explicitly for the intended interface and port. DNS-01 uses TXT records and requires no inbound HTTP port. [Compose service networking](https://docs.docker.com/reference/compose-file/services/#gw_priority) · [Traefik DNS-01](https://doc.traefik.io/traefik/v3.8/reference/install-configuration/tls/certificate-resolvers/acme/)

The proxy uses a file provider with one hostname and a single backend, TLS 1.2 or later, and strict SNI. Its health endpoint is internal to the proxy container. The proxy runs as UID/GID 65532 with all capabilities dropped. The Docker socket, dashboard, and local-auth routes are absent. Hostname and certificate settings must come from the operator.

| Setting | Required value |
| --- | --- |
| `RUSTY_FLUXER_HOST` | The public DNS hostname, with no scheme, port or path. |
| `RUSTY_FLUXER_ACME_EMAIL` | Contact email for the ACME account. |
| `RUSTY_FLUXER_DISCOVERY_FILE` | Absolute path to the instance discovery JSON. Start from the [preview example](../../rust-port/preview-discovery.json) and use the external `https://` API and `wss://` Gateway endpoints, including the public port when it is nonstandard. These URLs advertise the instance and the preview still serves discovery and OpenAPI only. |
| `RUSTY_FLUXER_CLOUDFLARE_TOKEN_FILE` | Absolute path to an existing token file for this DNS zone. Grant `Zone / Zone / Read` and `Zone / DNS / Edit` for that zone only. |
| `RUSTY_FLUXER_ACME_DIR` | Absolute path to a dedicated directory for the proxy's certificate state. Its `staging` and `production` subdirectories are mounted independently. |

The token mounts as a Compose secret only in Traefik. The environment holds `CF_DNS_API_TOKEN_FILE`, which points to the mounted file. Grant Traefik's UID access to the token file and keep access restricted to its owner or a dedicated group. File-based Compose secrets retain bind-mounted file permissions. [Docker Compose secrets](https://docs.docker.com/compose/how-tos/use-secrets/) · [Cloudflare token scopes](https://go-acme.github.io/lego/dns/cloudflare/)

Create each certificate state directory before starting that mode. On a Linux host with ordinary Docker user mapping, `sudo install -d -m 0700 -o 65532 -g 65532 "$RUSTY_FLUXER_ACME_DIR/staging"` creates the staging directory. Apply the same ownership to the production directory when needed. Traefik creates `acme.json` in the selected directory with mode `0600`. Existing certificate files must retain mode `0600` and be accessible to the proxy UID. Protect and back up these directories as private key material. Use one Traefik instance per certificate store. [Traefik ACME certificate storage](https://doc.traefik.io/traefik/v3.8/reference/install-configuration/tls/certificate-resolvers/acme/)

Export the required values in the shell, then render the staging profile before starting it. The default ACME server is Let's Encrypt staging and its certificates require the staging trust chain for verification.

```sh
docker compose -p rusty-fluxer --profile https \
  -f deploy/compose/compose.yaml -f deploy/compose/compose.https.yaml config
docker compose -p rusty-fluxer --profile https \
  -f deploy/compose/compose.yaml -f deploy/compose/compose.https.yaml up -d --wait
```

After validating staging, explicitly add the production override. Review the rendered certificate server, separate production store, and single published interface before running `up`.

```sh
docker compose -p rusty-fluxer --profile https \
  -f deploy/compose/compose.yaml -f deploy/compose/compose.https.yaml \
  -f deploy/compose/compose.https.production.yaml config
docker compose -p rusty-fluxer --profile https \
  -f deploy/compose/compose.yaml -f deploy/compose/compose.https.yaml \
  -f deploy/compose/compose.https.production.yaml up -d --wait
```

Verify the certificate with a trusted TLS client and fetch `/.well-known/fluxer` and `/openapi.json` through the configured external origin. Use the same project name and configuration files with `down` for rollback. Starting the base configuration again restores loopback HTTP while retaining the two certificate stores on disk.

## Offline TLS fixture

The [synthetic overlay](tests/compose.tls-test.yaml) removes the resolver, certificate-state bind, token mount, and all host port publication. Both networks are internal. The probe shares the proxy's network namespace and uses numeric loopback plus the DNS name from a freshly generated, disposable certificate. [Traefik file provider](https://doc.traefik.io/traefik/v3.8/reference/routing-configuration/other-providers/file/)

Render and check all four configurations from the repository root.

```sh
python -B scripts/reference/check_preview_compose.py
```

With the app and Traefik image references preloaded, use a fresh temporary directory and project name for the runtime fixture. The Python probe image is `docker.io/library/python:3.14-alpine@sha256:612257d84643cd0004760235eac1b33ca0b4b7d45910a9644033020e9a316487`. Preload it before starting the offline test. The staging overlay requires settings during Compose parsing, so this example supplies inert placeholders for the fields removed by the synthetic overlay.

```sh
scratch=$(mktemp -d)
project="rusty-fluxer-tls-test-$(openssl rand -hex 8)"
export RUSTY_FLUXER_HOST=preview.rusty-fluxer.test
export RUSTY_FLUXER_ACME_EMAIL=preview-fixture@example.test
export RUSTY_FLUXER_ACME_DIR="$scratch"
export RUSTY_FLUXER_DISCOVERY_FILE="$scratch/discovery.json"
export RUSTY_FLUXER_CLOUDFLARE_TOKEN_FILE="$scratch/unused-token"
export RUSTY_FLUXER_TEST_TLS_CERT="$scratch/preview.crt"
export RUSTY_FLUXER_TEST_TLS_KEY="$scratch/preview.key"
: > "$RUSTY_FLUXER_CLOUDFLARE_TOKEN_FILE"
: > "$scratch/empty-env"
sed -e "s|http://127.0.0.1:8088|https://$RUSTY_FLUXER_HOST|g" \
    -e "s|ws://127.0.0.1:8088|wss://$RUSTY_FLUXER_HOST|g" \
    rust-port/preview-discovery.json > "$RUSTY_FLUXER_DISCOVERY_FILE"
openssl req -x509 -newkey rsa:2048 -nodes -days 1 -subj "/CN=$RUSTY_FLUXER_HOST" \
    -addext "subjectAltName=DNS:$RUSTY_FLUXER_HOST" \
    -keyout "$RUSTY_FLUXER_TEST_TLS_KEY" -out "$RUSTY_FLUXER_TEST_TLS_CERT"
# Make the disposable test-only key readable by the unprivileged proxy.
chmod 0444 "$RUSTY_FLUXER_TEST_TLS_KEY"
set -- --project-name "$project" --env-file "$scratch/empty-env" --profile https \
    -f deploy/compose/compose.yaml -f deploy/compose/compose.https.yaml \
    -f deploy/compose/tests/compose.tls-test.yaml
docker compose "$@" config
docker compose "$@" up -d --pull never --no-build --wait --wait-timeout 35
proxy=$(docker compose "$@" ps -q traefik)
docker run --rm --pull never --read-only --cap-drop ALL --security-opt no-new-privileges \
    --cpus 0.5 --memory 64m --pids-limit 32 --user 65532:65532 --network "container:$proxy" \
    --mount "type=bind,source=$PWD/scripts/reference/probe_preview_tls.py,target=/probe.py,readonly" \
    --mount "type=bind,source=$RUSTY_FLUXER_TEST_TLS_CERT,target=/fixture.crt,readonly" \
    docker.io/library/python:3.14-alpine@sha256:612257d84643cd0004760235eac1b33ca0b4b7d45910a9644033020e9a316487 \
    python -B /probe.py --host "$RUSTY_FLUXER_HOST" --certificate /fixture.crt
docker compose "$@" down
rm -- "$RUSTY_FLUXER_CLOUDFLARE_TOKEN_FILE" "$RUSTY_FLUXER_DISCOVERY_FILE" \
    "$RUSTY_FLUXER_TEST_TLS_KEY" "$RUSTY_FLUXER_TEST_TLS_CERT" "$scratch/empty-env"
rmdir -- "$scratch"
```

The runtime probe verifies discovery and OpenAPI with certificate validation, rejects unknown SNI, and checks 404 for a mismatched HTTP Host and the dashboard and health paths. This exercises TLS routing without staging or production certificate issuance. Add `--workload` to the Python probe for a bounded 80-second HTTP workload over TLS. Its maximum concurrency is four. The probe reports latency, successful rate, skipped requests, errors, and recovery. It performs a fresh TLS connection for each request.

## Validation

Docker Compose 5.7.1 on Docker Desktop rendered the base, staging, production and offline overlays. The native Linux AMD64 fixture passed certificate verification, discovery and OpenAPI HTTP 200, wrong Host and dashboard and health HTTP 404, and rejection of unknown TLS SNI. The registry indexes were checked for Linux AMD64 and ARM64. The runtime smoke covered AMD64. Certificate issuance and renewals require validation in the target environment. A separate resource run was interrupted when the two disposable services received SIGTERM and were removed during recovery sampling. It produced no completed memory baseline.
