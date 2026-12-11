# Fluxer compatibility and Rust port acceptance

## Baseline

The compatibility target is Fluxer core at [`59c8ccd2b5ea59df175581c3d1a70713b4d854fc`](https://github.com/fluxerapp/fluxer/commit/59c8ccd2b5ea59df175581c3d1a70713b4d854fc) and the official Flutter Mobile/Oxygen reference at [`97887fdfbeb6a05d357864ec2aabf9793b8f5932`](https://github.com/fluxerapp/flutter_client/commit/97887fdfbeb6a05d357864ec2aabf9793b8f5932). The Flutter commit pins its core source submodule at [`d1e5d89460194b6fcf1dd1b4d2f01c19a7e5a212`](https://github.com/fluxerapp/fluxer/tree/d1e5d89460194b6fcf1dd1b4d2f01c19a7e5a212). Test that snapshot against both the pinned core reference and the Rust server so any version skew is visible.

Upstream already implements Rust services for users, messages, snowflakes, GIFs, unfurling, push, the app proxy and the admin panel. It also has a Rust/C media proxy, Rust Gateway primitives, Rust browser WASM, and desktop native modules. Reuse these where compatible. The port still covers the TypeScript API and worker, Gleam/Erlang Gateway, Go supervisor and stage relay, Go installer, and the web, Electron desktop, and Flutter clients. Preserve platform APIs and protocol-compatible infrastructure integrations. [Pinned development environment](https://github.com/fluxerapp/fluxer/blob/59c8ccd2b5ea59df175581c3d1a70713b4d854fc/fluxer_docs/src/content/docs/development-environment.md) · [Rust Gateway workspace](https://github.com/fluxerapp/fluxer/blob/59c8ccd2b5ea59df175581c3d1a70713b4d854fc/fluxer_gateway/rust/Cargo.toml)

Carry forward the AGPL-3.0-or-later license and source notices for reused code. Redistributed artwork carries CC BY-SA 4.0 or its documented third-party terms. Use a distinct app name, logo, interface design, package identifiers, and publisher identity. Credit upstream and describe compatibility with Fluxer. Keep wire identifiers such as `/.well-known/fluxer` intact. [Core license and attribution](https://github.com/fluxerapp/fluxer/blob/59c8ccd2b5ea59df175581c3d1a70713b4d854fc/README.md#license) · [Fluxer trademark policy](https://fluxer.com/trademark)

## Port and verification matrix

| Area | State | Evidence required for parity |
| --- | --- | --- |
| Instance bootstrap | Rust discovery from exported configuration and OpenAPI serving | Port live configuration and API middleware, including shared rate limiting. Compare responses, headers, caching and feature flags against upstream. Verify an upstream client can discover the Rust instance. |
| HTTP API and worker | Local username/password login, current-user profile, session listing, and revoking the current session | Match every operation in the pinned OpenAPI and cover client-facing and internal routes from the controller registry. The local auth slice still needs upstream-compatible account persistence and policy, management of other sessions, email sign-in, MFA, SSO, bearer and bot authorization, and production rate limits. |
| Gateway | Live loopback sign-in, READY, single-process Resume, and missed presence event replay for imported guildless accounts. JSON and zstd-stream. | Verify populated accounts, permissions, guild subscriptions and dispatch, cross-socket presence, and sharding. Exercise clustered failover and reconnect storms. |
| Media, voice and notifications | Reference implementation only | Compare upload and download semantics, attachment access, range handling, transformations, voice, camera, screen share and stage audience routing. Check notification delivery across browser, desktop and supported mobile configurations. |
| App behavior | Rust discovery endpoint resolver | Verify sign-in, rich messaging, settings, accessibility, localization, notifications, voice and media. Include passkeys, platform capture, app updates, permission prompts and recovery where each upstream client supports them. |
| Data and operations | Remaining | Test PostgreSQL and object migrations on disposable snapshots, background job retries, backup and restore, and upgrades through container, Helm and systemd deployments. Check ARM64 and x64 artifacts on their target platforms. |

Use the pinned source and its tests to resolve version differences and the public docs to interpret the protocol. [Pinned OpenAPI document](https://github.com/fluxerapp/fluxer/blob/59c8ccd2b5ea59df175581c3d1a70713b4d854fc/fluxer_api/src/api/openapi/openapi.json) · [Controller registry and middleware](https://github.com/fluxerapp/fluxer/tree/59c8ccd2b5ea59df175581c3d1a70713b4d854fc/fluxer_api/src/api/app) · [API test harness](https://github.com/fluxerapp/fluxer/blob/59c8ccd2b5ea59df175581c3d1a70713b4d854fc/fluxer_api/src/api/test/ApiTestHarness.ts) · [Gateway tests](https://github.com/fluxerapp/fluxer/tree/59c8ccd2b5ea59df175581c3d1a70713b4d854fc/fluxer_gateway/test) · [Public API and Gateway documentation](https://docs.fluxer.com/)

The pinned OpenAPI documents declare 459 public operations with 771 schemas and 182 admin operations with 386 schemas. The documents have no overlapping method and path pairs. The [inventory tool](../scripts/parity_inventory.py) measures declaration drift. The [discovery checker](../scripts/check_instance_discovery.py) compares HTTP observations from two running deployments.

The bootstrap aliases passed a strict loopback comparison using upstream's pinned Hono discovery validator, CORS, and cache code with synthetic configuration. The response bytes and SHA-256 ETag matched the fixture. This covers the tested transport behavior. A full upstream deployment and live client sessions are still required for release validation.

### Authenticated HTTP checkpoint

On December 10, 2026, the [reference launcher](../scripts/reference/RunReferenceHttp.test.ts) ran the pinned upstream application's actual controllers with its test adapters and a separate loopback JetStream broker. The [differential runner](../scripts/run_local_auth_differential.py) launched the native Rust candidate on a second loopback port using the reference's disposable username record and Argon2id hash. Both the `/v1` run with `login` and the unversioned run with the legacy `email` field passed 14 request comparisons each. The checks covered successful and failed password sign-in, authenticated profile responses with raw and Bearer sessions, missing and tampered tokens, OAuth and case variants, logout and revocation, and an independent session remaining valid. See the [reproduction and cleanup commands](README.md#compare-authenticated-http-requests).

The candidate imports the profile into its isolated account snapshot. These checks exercise private profile delivery and authentication around that snapshot. Upstream profile projection from the live datastore, production auth policy, and stock-client sign-in remain unverified. Rust tests also verify session digests and revocation across storage reopen.

The next checkpoint added session listing. All 23 HTTP comparisons passed with browser request metadata on `/v1`, with Electron metadata on the unversioned legacy sign-in path, and with Android metadata on `/v1`. These runs also checked that unknown usernames and incorrect passwords return the same error, that only the current token is marked active, that two sessions can coexist, and that logout removes the selected session from the list. The Rust suite verified upgrade and rollback reconciliation of session indexes and durable revocation. Activity writes use a five-minute debounce and commit on the next eligible request. Upstream batches activity writes. The Rust client classifier covers common signatures, and the harness supplies the synthetic loopback GeoIP result. Other Bowser rules and production GeoIP remain open.

The full development stack could not run on this workstation. `docker.exe version --format '{{.Server.Version}}'` failed to open `npipe:////./pipe/dockerDesktopLinuxEngine` because the pipe was absent. The existing WSL distribution had no PostgreSQL or Valkey executables. The reference exports its test configuration's `localhost:8088` discovery endpoints and listens on a separate ephemeral API port. The differential runner connects to that port directly. A stock-client test requires an isolated deployment or edge serving matching discovery, API, and Gateway endpoints plus the unmodified client build.

### Live Gateway checkpoint

On December 10, 2026, the Rust process upgraded TCP loopback connections on `/gateway` and authenticated raw tokens issued by the existing HTTP login. The candidate uses Fluxer's existing Rust/C zstd stream codec. The reference launcher captured the pinned API's actual `session` RPC response for a disposable guildless account and exported its private HTTP profile. Rust uses that data for READY and generates its own socket session ID, auth digest and presence rows. This verifies READY for the imported account shape. Guild memberships, relationships and live backing data projection remain open. [Gateway socket](../fluxer_gateway/src/fluxer_gateway/gateway/socket.gleam) · [READY handling](../fluxer_gateway/src/fluxer_gateway/session/ready.gleam) · [API RPC](../fluxer_api/src/api/rpc/RpcService.ts)

The live differential ran both on Windows and in Ubuntu 24.04 WSL. The pinned upstream HTTP controllers ran on Windows with their test adapters and a dedicated JetStream broker. The actual pinned Gleam/Erlang Gateway ran on WSL loopback with its native Rust NIF and reached the upstream HTTP `/internal/rpc` over a temporary loopback bridge. The test performed separate login and WebSocket sign-in against both servers. It matched HELLO at 41,250 ms, zstd-framed READY at sequence 1 with 16 stable fields including the private user profile, and heartbeat ACK. It independently checked each runtime session ID and auth digest. The upstream socket rejected a revoked token with close code 4004 on fresh Identify after HTTP logout. The API test adapter omits the upstream Gateway logout notification, so only the Rust live test verifies immediate invalidation of an already attached socket and isolation from an independent session.

The initial local tests also covered plain JSON, invalid versions and tokens, and an own-presence update with `SESSIONS_REPLACE`. Cross-socket presence, guild dispatch, sharding, production limits, and older WebSocket upgrade versions remain open. The 256-connection cap and bounded outbound send wait are local test-service limits.

Windows and WSL each passed 43 default Rust tests and the opt-in live comparison. The current Windows build passed all 23 HTTP auth and session regression comparisons with browser metadata. Rust format, Clippy with warnings denied, and the seven Python tests passed on Windows. The pinned upstream checkout passed all 68 scenarios selected from `scenario_socket_test`, `scenario_compress_test`, and `scenario_timers_test` with its scenario adapters. [Exact test commands and cleanup](README.md#compare-live-gateway-sign-in) · [HTTP differential command](README.md#compare-authenticated-http-requests)

Source review traced the web and Electron client's zstd Identify, READY identity match and settings, and the own-presence update after readiness. The Flutter client also applies the private READY data before post-login preloads. Stock-client sign-in remains unverified. The test checkout lacked the pinned Rspack binary, generated `libfluxcore`, `libfluxwebp` and Markdown WebAssembly, built renderer, and Electron executable. The staged Rust toolchain lacked `wasm32-unknown-unknown`. Flutter, Dart, and a device or emulator were unavailable. A stock-client run also requires coherent loopback discovery and transport URLs. The stable desktop build defaults to `https://web.fluxer.app`. [Web build commands](../fluxer_app/package.json) · [Desktop packaging prerequisites](../fluxer_desktop/PACKAGING.md) · [Desktop origins](../fluxer_desktop/src/common/Constants.ts) · [Account boot flow](../fluxer_app/src/features/auth/state/AccountAccess.ts)

To roll back the local Gateway, omit the `gateway_ready` field from the disposable account imports and restart. The HTTP session schema is unchanged, so the previous local binary can also use the same local session database.

### Gateway reconnect and replay checkpoint

The live differential used the pinned HTTP API and the actual upstream Gateway. Each client acknowledged sequence 2 by heartbeat, received two scripted own-presence changes, then dropped the transport and resumed from sequence 2. The candidate and upstream replayed the two original `SESSIONS_REPLACE` events at sequences 3 and 4 in order, then sent `RESUMED` at sequence 4 with an empty object. The comparator normalized the generated IDs between servers and compared each replay to its original frames. An exact token digest is required. Both servers closed with 4004 for a wrong token and 4007 for sequences below the acknowledged floor or beyond the current sequence. A live takeover sent opcode 7 and closed the previous socket with 4000. Normal close 1000 ended the session, after which Resume returned opcode 9 with `false` and the same replacement socket could Identify for a new READY. [Live differential and reproduction commands](README.md#compare-live-gateway-sign-in)

The Rust registry keeps detached state for 60 seconds, caps each session at 4,096 retained dispatches and 16 MiB, and rejects a resume through an evicted gap. Local tests covered timeout, byte and entry limits, continuation after replay, logout of a detached session, and a zstd connection resuming over plain JSON. A separate upstream probe confirmed a detached session was gone after 61.5 seconds. Replay state belongs to the current process. This slice has one live replayable event producer for the socket's own presence, so guild and messaging events, cross-server handoff, and multi-session presence remain unverified. [Pinned session implementation](../fluxer_gateway/src/fluxer_gateway/session/server.gleam) · [Pinned replay buffer](../fluxer_gateway/src/fluxer_gateway/session/replay_buffer.gleam)

Windows and Ubuntu 24.04 WSL each passed 48 default Rust tests and the opt-in live comparison. Rust format, Clippy with warnings denied, and seven Python tests passed on Windows. The pinned upstream Gateway also passed all 14 tests across the Gateway and session resume scenario modules with `FLUXER_TEST_ONLY=scenario_resume_test ./scripts/gleam.sh test --target erlang` under the runbook's loopback configuration. [Verification commands](README.md#verify)

### Isolated stock web client

On December 10, 2026, the pinned monolith and unmodified renderer were built from source on a Windows workstation with Docker Desktop Engine 29.9.3 and Compose 5.7.1. The first build exposed CRLF shell files from the Windows Git archive. Re-exporting with LF fixed the build without changing the pinned source. Docker's internal network suppressed the requested host port publication. The final Compose configuration gave the upstream container an internal network only and used a read-only relay with the Node binary bundled in the pinned image. Only the relay published `127.0.0.1:15487`. The configuration used a project-scoped state volume and no bind mounts. [Compose fixture](../scripts/reference/StockWebCompose.yaml)

The `fluxerd health` command reported `ready`. `fluxerd ps --json` showed PostgreSQL, Meilisearch, the Rust services, API, Gateway, and media proxy healthy, with zero restarts. The Rust service health entries included the app proxy. The Windows edge returned HTTP 200 for `/_health` and the pinned app shell. LiveKit, email delivery, updates, and unfurling were disabled for this disposable sign-in instance.

The pinned upstream stock-web run passed in Chrome 158.0.8127.109 on Windows 11 build 26200. A fresh profile received discovery and login HTTP 200, upgraded the v1 zstd Gateway socket with HTTP 101, received HELLO, sent Identify, and received READY sequence 1 for the ordinary account. The signed-in account area appeared at `/channels/@me`. Browser requests carrying authorization to `GET /api/v1/experiments` and `POST /api/v1/users/@me/profile-badges/preview` returned 200. Logout returned 204 and the test profile was removed.

The same pinned renderer passed against Rust checkpoint `012cad8b` in a second fresh Chrome profile. The proxied app shell and upstream app shell were byte-identical after setup. Candidate discovery and login returned 200, the v1 zstd Gateway upgrade returned 101, and the trace showed HELLO at 41,250 ms, Identify, and a matching READY at sequence 1. Chrome displayed the signed-in account area at `/channels/@me`. The candidate run used visible signed-in state as its acceptance evidence. It recorded no successful authenticated browser read. `GET /api/ip`, `GET /api/v1/experiments`, `POST /api/v1/users/@me/profile-badges/preview`, and `GET /api/v1/premium/state` returned 404 and sign-in completed. Logout returned 204 and the test profile was removed. The Rust candidate code required no changes for this flow.

Reproduce the pinned build and upstream readiness check from the repository root in PowerShell. Use an unused loopback port 15487 and a fresh project name and scratch directory.

```powershell
$fluxerRevision = '59c8ccd2b5ea59df175581c3d1a70713b4d854fc'
$fluxerProject = 'forge-fluxer-web-' + [Guid]::NewGuid().ToString('N').Substring(0, 10)
$fluxerScratch = Join-Path ([IO.Path]::GetTempPath()) $fluxerProject
$env:FLUXER_SMOKE_SOURCE = Join-Path $fluxerScratch 'source'
$env:FLUXER_SMOKE_IMAGE = "localhost/$($fluxerProject):pinned"
$fluxerTar = Join-Path $fluxerScratch 'upstream.tar'
$fluxerCompose = (Resolve-Path scripts/reference/StockWebCompose.yaml).Path
$fluxerArgs = @('--context', 'desktop-linux', 'compose', '-p', $fluxerProject, '-f', $fluxerCompose)
New-Item -ItemType Directory -Path $env:FLUXER_SMOKE_SOURCE | Out-Null
git -c core.autocrlf=false -c core.eol=lf archive --format=tar "--output=$fluxerTar" $fluxerRevision
tar.exe -xf $fluxerTar -C $env:FLUXER_SMOKE_SOURCE
docker.exe @fluxerArgs config --format json
# Check the resolved project, volume, source path and sole loopback port before starting.
docker.exe @fluxerArgs build upstream
docker.exe --context desktop-linux image inspect $env:FLUXER_SMOKE_IMAGE --format '{{index .Config.Labels "org.opencontainers.image.revision"}}'
docker.exe @fluxerArgs up -d --no-build --pull never --wait --wait-timeout 180 loopback-edge
docker.exe @fluxerArgs exec -T upstream fluxerd health
docker.exe @fluxerArgs exec -T upstream fluxerd ps --json
curl.exe -4 --fail --silent --show-error http://localhost:15487/_health
```

Use `docker.exe @fluxerArgs exec -T upstream fluxerd setup-token` privately to initialize the disposable instance in username mode. Complete the instance's ALTCHA challenge during first-admin setup if enabled. Configure open registration without email, CAPTCHA or instant accounts, then create a separate ordinary user for browser sign-in. Use a fresh browser profile for each server. In DevTools, capture status codes and Gateway opcodes without recording credentials. For a candidate test, use the real disposable account's private profile, Argon2id hash and pinned `session` RPC data as described in the [local Gateway runbook](README.md#compare-live-gateway-sign-in). Set the candidate's public discovery, API and Gateway URLs to the local candidate edge. That edge serves the pinned shell and static assets from upstream, forwards `/api` to the candidate with the prefix removed, and forwards `/gateway` to the candidate WebSocket.

The on-host run used the following commands with a scratch copy of the capture and proxy utilities. `stock-web-check.cjs` started Chrome in a fresh profile and recorded opcode names, matching IDs as booleans, HTTP statuses, and signed-in UI presence through DevTools. It issued the login by operating the stock browser UI.

```powershell
$fluxerScratch = Join-Path $env:LOCALAPPDATA 'Temp\forge-fluxer-web-59c8ccd2-fd07c9'
$fluxerBrowserCheck = Join-Path $env:LOCALAPPDATA 'Temp\forge-fluxer-browser-check\stock-web-check.cjs'
$fluxerCredentials = Join-Path $fluxerScratch 'browser-credentials.json'
$fluxerCandidate = Join-Path $env:LOCALAPPDATA 'Temp\forge-fluxer-rust-target\debug\fluxer-rust-port.exe'
node (Join-Path $fluxerScratch 'capture-browser-seed.cjs')
node $fluxerBrowserCheck --base http://localhost:15487 --seed $fluxerCredentials --evidence-dir $fluxerScratch --name upstream
node (Join-Path $fluxerScratch 'prepare-browser-discovery.cjs') (Join-Path $fluxerScratch 'upstream-discovery.json') (Join-Path $fluxerScratch 'candidate-discovery.json') $fluxerCandidate
$env:FLUXER_DISCOVERY_FILE = Join-Path $fluxerScratch 'candidate-discovery.json'
$env:FLUXER_LOCAL_ACCOUNTS_FILE = Join-Path $fluxerScratch 'candidate-accounts.json'
$env:FLUXER_LOCAL_SESSIONS_DB = Join-Path $fluxerScratch 'candidate-sessions.redb'
$env:FLUXER_RUST_LISTEN = '127.0.0.1:15489'
# Run the candidate and relay in separate terminals before the browser command.
& $fluxerCandidate
node (Join-Path $fluxerScratch 'candidate-browser-proxy.cjs')
node $fluxerBrowserCheck --base http://localhost:15488 --seed $fluxerCredentials --evidence-dir $fluxerScratch --name candidate
```

After checking that the Compose labels on the test containers, state volume, and networks match `$fluxerProject`, run `docker.exe @fluxerArgs down --volumes --remove-orphans`. Check the project labels and loopback listener again. Remove the unique local image tag after confirming its revision and that no unrelated container uses it. Remove the disposable account export, browser profiles, and local session database after stopping their owning processes.

Cleanup removed the test containers, project networks and state volume, local test image, account exports, browser profiles, and Rust session database. Listeners on 15487, 15488 and 15489 were closed. Sanitized browser traces and reproduction utilities remain in the scratch directory.

## Client compatibility

| Reference client | Upstream client → Rust server | Rust client → upstream server |
| --- | --- | --- |
| Pinned stock web, Chrome on Windows | Guildless username sign-in and signed-in shell verified | Unimplemented |
| Electron desktop and other browsers or platforms | Unverified | Unimplemented |
| Flutter mobile on Android and iOS, and Oxygen desktop | Unverified | Unimplemented |
| Bots and API integrations | Unverified | Unverified for port-provided tools and SDKs |

Run the same account, guild, direct message, upload, reconnect and voice flows in each applicable pairing. Record the build, platform, server configuration, enabled integrations, and observed result. Preserve bot and user authorization, WebSocket and media URL discovery, and decimal-string snowflakes.

The server depends on external protocols and services including PostgreSQL, NATS, search, object storage, LiveKit/WebRTC, SMTP, and configured identity or billing providers. Keep optional-service and hosted-versus-self-hosted behavior consistent with Fluxer's deployment modes. Official mobile push requires Fluxer's relay with consent. Independently signed apps require their own APNs and FCM configuration. [Self-hosted architecture](https://docs.fluxer.com/operator/how-it-works/) · [Feature availability](https://docs.fluxer.com/http-api/deployment-availability/)

## Performance and release evidence

Compare release builds on the same hardware and network with identical data, dependency versions, service placement and feature flags. Use a warm-up and repeated runs. Record workload, concurrency, duration and commit IDs. Measure p50, p95 and p99 latency, request/error rate, throughput, process and total-stack CPU and RSS, storage I/O, and network usage. Cover idle, sustained messaging, large-guild fanout, reconnects, media uploads, live voice, and client cold start, navigation and memory on representative devices. Publish raw measurements with results and investigate regressions before claiming a gain.

Before a cutover, rehearse an upstream restore from a snapshot that includes the database, object store and instance configuration. For compatible schemas, return traffic to the previous build after verifying data integrity. For irreversible migrations, recover from the tested snapshot and account for writes after the recovery point. Declare parity only after every applicable matrix entry has reproducible evidence and the rollback rehearsal passes.
