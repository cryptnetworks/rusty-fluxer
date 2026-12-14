# Rusty Fluxer preview

Rusty Fluxer is an independent, incomplete Rust port based on [Fluxer at `59c8ccd2b5ea59df175581c3d1a70713b4d854fc`](https://github.com/fluxerapp/fluxer/commit/59c8ccd2b5ea59df175581c3d1a70713b4d854fc). The [parity matrix](PARITY.md) distinguishes live comparisons, stock-client observations, and unfinished features. The [repository license](../LICENSE) and [upstream notices](../UPSTREAM.md#license) apply.

## What the preview runs

| Mode | Implemented behavior |
| --- | --- |
| Default container and Helm installation | `GET` and `HEAD` discovery on `/.well-known/fluxer` and `/v1/.well-known/fluxer`, including cache validators and discovery preflight. `GET /openapi.json` and `/v1/openapi.json` serve the pinned public API specification. The included discovery document uses loopback URLs. |
| Explicit loopback test mode | Disposable username/password sign-in, current-user profile and session listing, and logout on the unversioned and `/v1` routes. `/gateway` accepts imported guildless accounts with JSON or zstd streaming, heartbeat, own-presence updates, and single-process resume and replay for detached sessions retained for 60 seconds. |

The stock Chrome sign-in test used a separately built, unchanged upstream renderer with the Rust candidate. The preview image contains the Rust binary and the discovery example. Guilds, messaging, media, voice, client builds, upstream data migration, and clustered operation remain outside the shipped functionality. The OpenAPI document describes the full upstream protocol.

## Run a local container

Once the publisher makes the GHCR package available, select the architecture automatically by using its multi-architecture tag. Pin a published digest for a repeatable deployment.

```sh
docker run --rm --name rusty-fluxer-preview \
  --read-only --cap-drop ALL --security-opt no-new-privileges \
  -p 127.0.0.1:8088:8088 ghcr.io/cryptnetworks/rusty-fluxer:main
```

```sh
curl --fail http://127.0.0.1:8088/.well-known/fluxer
curl --fail http://127.0.0.1:8088/openapi.json
```

Build the same container from the repository root on a local Docker builder. Set `--platform linux/arm64` on an ARM64 machine.

```sh
docker buildx build --platform linux/amd64 -f rust-port/Dockerfile \
  --build-arg "OCI_REVISION=$(git rev-parse HEAD)" \
  --build-arg "SOURCE_DATE_EPOCH=$(git show -s --format=%ct HEAD)" \
  --target runtime --load -t rusty-fluxer:local .
```

The Docker build uses digest-pinned Rust and Alpine images and `cargo build --locked`. The final container runs as UID and GID 65532. Its health check uses the local discovery endpoint.

## Configuration and persistence

| Variable | Purpose |
| --- | --- |
| `FLUXER_DISCOVERY_FILE` | Discovery JSON path. The container defaults to `/etc/rusty-fluxer/discovery.json`. Mount a disposable export read-only to supply other endpoint addresses. |
| `FLUXER_RUST_LISTEN` | Numeric listener. The native binary defaults to `127.0.0.1:8088`. The container defaults to `0.0.0.0:8088` for its discovery-only profile. |
| `FLUXER_LOCAL_ACCOUNTS_FILE` | Optional array of disposable account imports with `profile`, `password_hash`, and optional `gateway_ready`. Keep it in a read-only volume or Secret. |
| `FLUXER_LOCAL_SESSIONS_DB` | Writable redb path required with local accounts. Use a dedicated file in a persistent volume writable by UID/GID 65532. |
| `FLUXER_LOCAL_TEST_SESSION_LOCATION` | Optional synthetic session location for loopback tests only. |

Local auth requires a numeric loopback listener and a discovery export for username mode with email, CAPTCHA, and SSO disabled. Set both account and session paths together. A process restart preserves HTTP sessions in redb and discards Gateway replay state. The supported fixture format and upstream exporter are in the [development runbook](README.md).

## Helm

The [Rusty Fluxer chart](../deploy/helm/rusty-fluxer) installs a discovery-only Deployment and ClusterIP Service by default. It supports an optional ingress in discovery mode. For local auth, set an existing discovery ConfigMap or Secret, an existing account Secret, and a writable PVC. The chart runs a single replica on loopback in that mode. Use `kubectl port-forward` to the Deployment for testing. See the [chart values and commands](../deploy/helm/rusty-fluxer/README.md).

Discovery-only deployments can use an existing static TLS Secret, the chart's opt-in [cert-manager DNS-01 profile](../deploy/helm/rusty-fluxer/DNS01.md), or the [standalone Compose profile](../deploy/compose/README.md). The Compose base publishes only loopback by default and its TLS override publishes through a pinned Traefik proxy. Both automatic paths use staging examples and require explicit operator configuration for production.

## Build and publish policy

The [registry workflow](../.github/workflows/preview.yaml) uses native Linux amd64 and ARM64 jobs to run the locked Rust suite and smoke-test each OCI image. Pull requests use read-only contents permission. Main pushes and pull requests run checks only. The publish job on explicit version tags requires both native checks, source and image security checks, and the [stock-client parity release gate](../docs/parity/README.md#client-control-reconciliation). The parity gate remains open until the reconciled stock acceptance inventory has paired evidence for the tested runtime. After those gates pass, a separate job with `packages: write` publishes the tested images and multi-architecture manifest to the project's registry. No external package credentials or live deployments are required.

Inherited Fluxer Actions workflows, reusable Actions, and GitHub metadata are preserved in the [inactive upstream archive](../docs/upstream/github). The publication snapshot records the exact upstream revision while omitting the original upstream environment files and local commit metadata. Older upstream development and release tooling can obtain its original environment templates from the upstream revision.
