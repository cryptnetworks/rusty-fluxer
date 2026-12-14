# Rust port development

This checkout is based on the pinned Fluxer source. The Rust service serves exported discovery and the pinned public OpenAPI document. It supports opt-in local password sessions and a loopback WebSocket Gateway for imported guildless accounts. The Rust client library parses discovery documents and resolves the API and Gateway endpoints. See the [compatibility matrix](PARITY.md) for runtime and client coverage.

For a clean PostgreSQL deployment with the pinned renderer, use the localhost Compose bundle and finish setup in the browser. [Browser setup](../deploy/postgres/LOCALHOST.md#complete-first-run-setup-in-the-browser) · [LAN upgrade rehearsal](../deploy/postgres/BROWSER-SETUP-UPGRADE.md)

## Run on loopback

From the repository root, use the Rust version in `rust-toolchain.toml`, a system linker, and a C compiler for Fluxer's existing zstd stream crate. Export the discovery document from a disposable reference instance using its direct API URL. Include an edge prefix such as `/api` in `reference` if needed.

```sh
reference=http://127.0.0.1:8080
curl --fail --silent --show-error "$reference/.well-known/fluxer" -o /tmp/fluxer-discovery.json
FLUXER_DISCOVERY_FILE=/tmp/fluxer-discovery.json \
  cargo run --locked --manifest-path rust-port/Cargo.toml
```

On PowerShell, set `FLUXER_DISCOVERY_FILE` with `$env:FLUXER_DISCOVERY_FILE = 'C:\path\to\discovery.json'` before running Cargo. `FLUXER_RUST_LISTEN` defaults to `127.0.0.1:8088`. The export should come from the instance configuration under test. Restart the Rust process to load an updated export.

The Rust process serves `GET` and `HEAD` on both `/.well-known/fluxer` and `/v1/.well-known/fluxer`, with discovery preflight and conditional requests. It serves `/openapi.json` and `/v1/openapi.json` with the deployment's `api_client` base URL. It builds the response buffers and validators once at startup. The OpenAPI document describes the full upstream HTTP API.

## Verify

```sh
cargo fmt --manifest-path rust-port/Cargo.toml --all -- --check
cargo test --locked --manifest-path rust-port/Cargo.toml
cargo clippy --locked --manifest-path rust-port/Cargo.toml --all-targets -- -D warnings
python -B -m unittest discover -s scripts -p 'test_*.py'
python scripts/parity_inventory.py /path/to/pinned/checkout --candidate .
python scripts/check_instance_discovery.py --reference "$reference" \
  --candidate http://127.0.0.1:8088 --route-only
```

Use the discovery checker's strict mode to compare middleware behavior against the isolated upstream API. The native service still needs live instance configuration, production API middleware and rate limits, and a production Gateway. The OpenAPI inventory measures declared operations and schemas. Runtime parity needs differential tests with equivalent data and configuration on both servers.

The bootstrap-only configuration uses its own listener and makes no datastore writes. Stop the Rust process to roll back the preview. Keep the upstream service available while testing.

## Compare authenticated HTTP requests

The opt-in Rust auth routes support password sign-in, `GET /users/@me`, `GET /auth/sessions`, and current-session logout, with `/v1` aliases. They require a disposable username-mode self-hosted instance with CAPTCHA, SSO, and email disabled. The candidate takes an imported private profile and Argon2id credential hash from the reference seed. Its redb file stores session-token digests, user IDs, approximate activity, and client metadata. To launch it directly, set `FLUXER_LOCAL_ACCOUNTS_FILE` to a JSON array of objects with `profile` and `password_hash` fields and set `FLUXER_LOCAL_SESSIONS_DB` to a new test file. Keep `FLUXER_RUST_LISTEN` on a numeric loopback address. Discard the seed and session database after testing.

Use Node 26.8.1, pnpm 11.27.0, and a disposable NATS 2.14.8 process with JetStream. The [reference launcher](../scripts/reference/RunReferenceHttp.test.ts) starts the pinned upstream HTTP application with its test adapters for persistence, Gateway, media, and background work. It creates its own random account. This setup exercises the upstream auth controllers over HTTP and the Rust candidate in a separate process.

From the port checkout, prepare a scratch copy of upstream and start a dedicated NATS process in a separate terminal. Keep that broker and its data separate from any existing installation.

```sh
port_source=$PWD
umask 077
scratch=$(mktemp -d)
git init "$scratch/upstream"
git -C "$scratch/upstream" fetch --depth=1 https://github.com/fluxerapp/fluxer.git \
  59c8ccd2b5ea59df175581c3d1a70713b4d854fc
git -C "$scratch/upstream" checkout --detach FETCH_HEAD
cp "$port_source/scripts/reference/RunReferenceHttp.test.ts" \
  "$scratch/upstream/fluxer_api/src/api/test/RunReferenceHttp.test.ts"
(cd "$scratch/upstream" && pnpm --filter 'fluxer_api...' install --frozen-lockfile \
  --ignore-scripts --store-dir "$scratch/pnpm-store")
nats-server -a 127.0.0.1 -p 61012 -js -sd "$scratch/nats"
```

Choose an unused loopback port for NATS and use that same port in the four variables below. In a second terminal, use the same `scratch` value and start the reference. Its `reference.port` file signals readiness.

```sh
export FLUXER_REFERENCE_NATS_URL=nats://127.0.0.1:61012
export FLUXER_NATS_URL=$FLUXER_REFERENCE_NATS_URL
export FLUXER_NATS_CORE_URL=$FLUXER_REFERENCE_NATS_URL
export FLUXER_NATS_JETSTREAM_URL=$FLUXER_REFERENCE_NATS_URL
export FLUXER_REFERENCE_SCRATCH="$scratch/reference"
cd "$scratch/upstream/fluxer_api"
pnpm exec vitest run src/api/test/RunReferenceHttp.test.ts --project api --maxWorkers 1
```

From the port checkout, build and run the differential check. The runner launches the candidate on an ephemeral loopback port, checks both servers, revokes the test sessions, and stops the candidate. On Windows, pass `rust-port/target/release/fluxer-rust-port.exe` as the binary path.

```sh
cargo build --locked --release --manifest-path rust-port/Cargo.toml
python -B scripts/run_local_auth_differential.py \
  --reference-scratch "$scratch/reference" \
  --candidate-bin rust-port/target/release/fluxer-rust-port \
  --include-sessions
```

To repeat against the unversioned routes with the legacy sign-in field, pass `--unversioned --identifier-field email`. The runner also accepts `--client electron` and `--client android` for session metadata comparisons. The launcher clears its setup sessions before binding so the session counts start at zero. The runner supplies the reference's synthetic loopback location to the candidate for this check. Create `$scratch/reference/reference.stop` when finished, then stop the dedicated NATS process. The upstream reference also stops after fourteen minutes.

## Compare live Gateway sign-in

The candidate mounts `/gateway` when an imported account has a `gateway_ready` object alongside its `profile` and `password_hash`. Use the launcher's disposable session RPC capture as that object. The socket accepts a raw token from local HTTP login and negotiates JSON or JSON with zstd streaming. Initial READY includes the account, settings, read state, and the current socket's sessions. After a transport loss, reconnect with the original token, the READY session ID, and the last dispatch sequence the client processed. The server retains detached sessions for 60 seconds, replays retained dispatches newer than that sequence, and sends `RESUMED` at the current sequence. Normal closes with codes 1000 and 1001 and HTTP logout end the session. If the session is gone or the replay window no longer covers the sequence, Identify again after `INVALID_SESSION`.

Removing `gateway_ready` from the imports and restarting disables the Gateway when no other account opts in. A restart discards in-memory replay, and the redb file format is unchanged.

Run the native socket tests from the port checkout. They start their own HTTP and Gateway listener and use a disposable redb file.

```sh
cargo test --locked --manifest-path rust-port/Cargo.toml --test live_gateway
FLUXER_GATEWAY_REFERENCE_SCRATCH="$scratch/reference" \
  cargo test --locked --manifest-path rust-port/Cargo.toml --test live_gateway \
  live_zstd_gateway_preserves_the_pinned_http_session_rpc_capture -- --ignored
```

For the live comparison, run the pinned HTTP reference above and the pinned Gateway in the same loopback namespace. The workstation check used Erlang/OTP 29.1.3, Gleam 1.19.2, and Rust 1.100.1. Build before starting the HTTP reference if compilation may outlast its fourteen-minute limit. The upstream wrapper builds the Rust NIF with the local C toolchain.

```sh
cd "$scratch/upstream/fluxer_gateway"
export ERL_EPMD_ADDRESS=127.0.0.1
export FLUXER_GATEWAY_BIND_HOST=127.0.0.1 FLUXER_GATEWAY_PORT=0 FLUXER_GATEWAY_STATUS_PORT=0
export FLUXER_GATEWAY_CLUSTER_ENABLED=false
FLUXER_INTERNAL_API_ENDPOINT=http://127.0.0.1:1 \
  FLUXER_TEST_ONLY=scenario_socket_test,scenario_compress_test,scenario_timers_test \
  ./scripts/gleam.sh test --target erlang
./scripts/gleam.sh build --target erlang
```

With the reference HTTP launcher ready, run the upstream Gateway in a separate terminal. Set `rpc_port` to the HTTP port or to a loopback bridge to that listener if the reference and Gateway run in separate namespaces. The RPC token comes from the pinned synthetic test config.

```sh
cd "$scratch/upstream/fluxer_gateway"
rpc_port=$(cat "$scratch/reference/reference.port")
export ERL_EPMD_ADDRESS=127.0.0.1
export FLUXER_GATEWAY_BIND_HOST=127.0.0.1 FLUXER_GATEWAY_PORT=0 FLUXER_GATEWAY_STATUS_PORT=0
export FLUXER_GATEWAY_CLUSTER_ENABLED=false FLUXER_NATS_URL=nats://127.0.0.1:1
export FLUXER_INTERNAL_API_ENDPOINT="http://127.0.0.1:$rpc_port"
export FLUXER_GATEWAY_API_RPC_ENDPOINT="$FLUXER_INTERNAL_API_ENDPOINT/internal/rpc"
FLUXER_GATEWAY_RPC_AUTH_TOKEN=$(sed -n "s/.*FLUXER_GATEWAY_RPC_AUTH_TOKEN: '\([^']*\)'.*/\1/p" \
  ../fluxer_api/src/api/test/Setup.ts)
export FLUXER_GATEWAY_RPC_AUTH_TOKEN
erl -noshell -pa build/dev/erlang/*/ebin -kernel logger_level warning -eval "
  {ok, _} = application:ensure_all_started(fluxer_gateway),
  {ok, Port} = 'fluxer_gateway@app@http':bound_port(),
  io:format(\"GATEWAY_PORT ~B~n\", [Port]),
  receive stop -> ok after 300000 -> ok end,
  halt(0).
"
```

From the port checkout, pass the reference HTTP port visible from the test process and the printed `GATEWAY_PORT` as numeric values. The test compares the live sockets with disposable tokens issued by each HTTP API. It sends real presence changes, reconnects after transport loss, and checks replay order, token and sequence rejection, active-socket replacement, and fresh Identify after normal close.

```sh
FLUXER_GATEWAY_REFERENCE_SCRATCH="$scratch/reference" \
FLUXER_UPSTREAM_HTTP_PORT="$(cat "$scratch/reference/reference.port")" \
FLUXER_UPSTREAM_GATEWAY_PORT="$gateway_port" \
  cargo test --locked --manifest-path rust-port/Cargo.toml --test live_gateway \
  live_zstd_gateway_preserves_the_pinned_http_session_rpc_capture -- --ignored --nocapture
```

Stop the Gateway and any loopback bridge, signal `reference.stop`, stop the dedicated NATS process, and discard the scratch seed and session files. The seed contains the disposable account's plaintext password.
