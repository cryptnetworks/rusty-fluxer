# Rusty Fluxer preview memory requirement

## Deployment scope

The [preview Helm chart](../deploy/helm/rusty-fluxer) installs one Rust server container by default. Its ClusterIP Service and optional Ingress are API objects. The chart does not install an ingress controller or sidecar. The server holds the discovery export and the rendered OpenAPI response in memory and serves those immutable bytes. This mode has no database, persistent volume, object store, worker, search, broker, media proxy, or voice service.

The optional local authentication profile uses the same container and mounts an existing Secret and an existing PVC for embedded redb. Password verification and live Gateway state run inside that process. The measurements below cover only discovery and OpenAPI. They exclude authentication, Gateway sessions, the separate guild checkpoint, and Kubernetes node or volume-provider overhead.

The upstream monolith used earlier for parity runs its own PostgreSQL, Meilisearch, API and workers, Gateway, media proxy, supervisor and other services. Its optional integrations and storage path are separate from this benchmark. Object storage and the media proxy served no requests in the measured Rust preview, so this checkpoint provides no evidence for a storage rewrite or backend change.

## Reproduction and acceptance

Use the [bounded loopback benchmark](../scripts/reference/measure_preview_memory.py) with a locally built image from the audited preview source. Each run uses one disposable non-root container, 256 MiB of memory with no extra swap, up to four in-flight requests, and a loopback listener. Run one platform at a time. The request mix is fixed between discovery and OpenAPI. The phases are 15 seconds idle, 45 seconds at 8 requests/s, 15 seconds at 16 requests/s, 90 seconds sustained at 8 requests/s, and 15 seconds recovery.

For this workload, the preview must complete every scheduled request with zero HTTP failures, queue skips, OOM events, or container restarts, and return HTTP 200 after recovery. The regression limits are **64 MiB peak cgroup memory charge** and **32 MiB sampled working set**. These limits apply to the benchmark workload and its measurement scope. The Helm memory request and container limit remain 64 MiB and 256 MiB. Production capacity and the optional local-auth profile require separate measurements.

```sh
revision=fe589d429393b0e74c90b17669560645c2075472
preview_source=$(mktemp -d)
git archive "$revision" | tar -xf - -C "$preview_source"
for platform in amd64 arm64; do
  docker buildx build --platform "linux/$platform" -f "$preview_source/rust-port/Dockerfile" \
    --build-arg "OCI_REVISION=$revision" \
    --build-arg "SOURCE_DATE_EPOCH=$(git show -s --format=%ct "$revision")" \
    --target runtime --load -t "rusty-fluxer:local-$platform" "$preview_source"
done

python scripts/reference/measure_preview_memory.py \
  --context desktop-linux --image rusty-fluxer:local-amd64 --platform amd64 \
  --expected-revision "$revision" \
  --cpus 0.5 --max-cgroup-peak-mib 64 --max-working-set-mib 32 \
  --output preview-amd64.json

python scripts/reference/measure_preview_memory.py \
  --context desktop-linux --image rusty-fluxer:local-arm64 --platform arm64 \
  --expected-revision "$revision" \
  --cpus 1 --max-cgroup-peak-mib 64 --max-working-set-mib 32 \
  --output preview-arm64.json
```

Use the appropriate local Docker context if it has a different name. The script runs the inspected immutable image ID and verifies the source revision when `--expected-revision` is set. Five-second samples from Linux cgroup v2 and `/proc/1/status` accompany individual request latency, status, and recovery health. Cgroup `memory.peak` includes reclaimable cache. Sampled working set subtracts inactive file cache from cgroup current charge. The sample process and the image's health probe also run inside the measured cgroup. Process RSS and working-set peaks are sampled, so bursts between samples may appear only in the kernel cgroup peak. Goodput reports what the test completed at the offered rate and does not establish maximum throughput.

## Measured baseline

Both profiles ran sequentially on a Windows 11 build 26200 AMD64 host using Docker Desktop Linux engine 29.9.3 and cgroup v2. ARM64 ran under emulation. The profiles have different CPU caps, so their results describe separate test conditions. Memory figures are MiB.

| Profile | Idle / sustained median working set | Peak working set | Peak cgroup charge | Peak PID 1 RSS | Peak recovery working set |
| --- | ---: | ---: | ---: | ---: | ---: |
| AMD64 native, 0.5 CPU | 9.17 / 10.24 | 11.25 | 31.03 | 5.93 | 9.46 |
| ARM64 emulated, 1 CPU | 22.06 / 24.78 | 25.64 | 56.70 | 16.36 | 25.38 |

| Profile | Normal goodput / p95 | Burst goodput / p95 | Sustained goodput / p95 | Requests completed | Recovery |
| --- | --- | --- | --- | ---: | --- |
| AMD64 native, 0.5 CPU | 8.0 req/s / 31 ms | 16.0 req/s / 32 ms | 8.0 req/s / 31 ms | 1,320 / 1,320 | HTTP 200 |
| ARM64 emulated, 1 CPU | 8.0 req/s / 31 ms | 16.0 req/s / 31 ms | 8.0 req/s / 31 ms | 1,320 / 1,320 | HTTP 200 |

The two runs above recorded zero queue skips, HTTP errors, OOM events and restarts. The first extended AMD64 attempt separately completed 1,319 of 1,320 requests. A discovery GET failed during burst with a Windows transport `OSError` before an HTTP status. That attempt stayed within both memory budgets at 25.58 MiB peak cgroup charge and 9.60 MiB sampled working set, recovered to HTTP 200, and failed the workload gate. The retry is the AMD64 row above.

The first extended ARM64 emulation run also passed with all 1,320 requests and had a higher peak charge of 63.68 MiB and peak working set of 26.02 MiB. That left 0.32 MiB below the cgroup regression gate. This variation, the emulator's footprint, and the unmeasured optional profiles make the benchmark gate unsuitable as a Kubernetes memory limit. The 256 MiB container limit remains in place and native ARM64 capacity is unmeasured.

## Matched populated reads

Pinned upstream `59c8ccd2b5ea59df175581c3d1a70713b4d854fc` and Rust `5ec67a0c64184930a707b5a3bd808a054323d02f` ran on the same native AMD64 Docker Desktop Linux engine. The two authorized accounts, guild and imported message history matched. Each target kept two identified Gateway sessions and used the same 1 CPU and 1536 MiB cgroup caps, with equal memory and swap caps. A separate per-target loopback relay used 0.25 CPU and 128 MiB. Benchmark phases ran sequentially. The idle peer remained running throughout, and upstream private channel smoke activity resumed during the Rust half.

| Main cgroup memory, MiB | Pinned upstream monolith | Rust |
| --- | ---: | ---: |
| Lifetime kernel peak charge | 469.04 | 77.09 |
| Timed sampled peak charge | 443.77 | 18.28 |
| Timed sampled peak working set | 395.01 | 11.19 |
| Median idle / sustained working set | 375.75 / 387.88 | 10.36 / 10.82 |
| Peak sampled anonymous / file-backed charge | 321.25 / 103.88 | 6.65 / 8.31 |
| Separate relay lifetime peak / timed sampled charge | 23.38 / 23.38 | 25.32 / 22.94 |

Both lifetime peaks preceded the timed workload and include startup and seeding. The upstream process RSS for PID 1 covers its supervisor. The full upstream main cgroup includes PostgreSQL, search, API, Gateway and other monolith processes. The Rust main cgroup runs the selected Rust features and embedded redb. Cgroup working set is current charge minus inactive file cache.

| Phase | Offered rate | Upstream goodput / p95 / p99 | Rust goodput / p95 / p99 |
| --- | ---: | --- | --- |
| Normal, 30 s | 4 req/s | 4.0 req/s / 32 ms / 32 ms | 4.0 req/s / 31 ms / 31 ms |
| Burst, 15 s | 8 req/s | 7.991 req/s / 32 ms / 47 ms | 8.0 req/s / 31 ms / 31 ms |
| Sustained, 60 s | 4 req/s | 4.0 req/s / 31 ms / 47 ms | 4.0 req/s / 31 ms / 31 ms |

Each target completed 480 of 480 requests with no skips, errors, OOMs or restarts. Recovery returned HTTP 200 for each account and both Gateway connections completed 11 of 11 heartbeat acknowledgments. The evidence covers an authenticated read workload at fixed load. The optional private administration slice, native ARM64, uploads, downloads, object storage and restore capacity are outside its scope.

Use the [populated benchmark](../scripts/reference/measure_populated_memory.py) with the pinned Compose reference and a build from a clean archive of the listed Rust revision. Set both main cgroups to 1 CPU, `--memory 1536m --memory-swap 1536m`, both relays to 0.25 CPU, `--memory 128m --memory-swap 128m`, and loopback-only published ports. The Rust service listens on container loopback with the read-only discovery, account and guild exports and a new writable redb volume. Its TCP relay can share the Rust service's network namespace. Give both Rust containers the same unique `org.fluxer.test.populated-owner` label and set `$owner` to its value. Set each container variable below to a verified disposable container and use a fresh report filename.

```powershell
python -B scripts/reference/measure_populated_memory.py --context desktop-linux `
  --credentials $credentials --reference-project $project `
  --reference-container $upstream --reference-relay $upstreamRelay `
  --reference-http http://127.0.0.1:15497/api/v1 `
  --reference-gateway 'ws://127.0.0.1:15497/gateway?v=1&encoding=json' `
  --reference-revision 59c8ccd2b5ea59df175581c3d1a70713b4d854fc `
  --candidate-owner $owner --candidate-container $candidate --candidate-relay $candidateRelay `
  --candidate-http http://127.0.0.1:15499/v1 `
  --candidate-gateway 'ws://127.0.0.1:15499/gateway?v=1&encoding=json' `
  --candidate-revision 5ec67a0c64184930a707b5a3bd808a054323d02f --output $report
```

## Empty PostgreSQL deployment startup

The native AMD64 Compose profile at `986bd9595f60dec70ad956f515f6b4b654e69477` starts Rust and PostgreSQL plus a migrator that exits before the runtime is ready. It starts no web renderer, proxy, object store or broker. The private operator listener was idle on the Windows test host after a cold start and anonymous readiness checks. These are single cgroup v2 readings in MiB. The peak column is the lifetime kernel charge and includes cold initialization.

| Container | Current charge | Lifetime peak | Current working set | Anonymous | File-backed | OOM events / restarts |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| Rust | 8.93 | 23.53 | 8.93 | 6.17 | 0.01 | 0 / 0 |
| PostgreSQL | 74.20 | 77.27 | 35.57 | 9.57 | 56.44 | 0 / 0 |

Both services used their configured 256 MiB caps. Working set is current charge minus `inactive_file`. For an isolated running Compose project, use `docker compose exec -T SERVICE cat /sys/fs/cgroup/memory.current /sys/fs/cgroup/memory.peak /sys/fs/cgroup/memory.stat /sys/fs/cgroup/memory.events` with the project's normal arguments. PostgreSQL accounts for most of the sampled idle charge, including 38.63 MiB of inactive file cache. This snapshot does not set a resource budget. Matched populated PostgreSQL load, storage and native ARM64 still need measurement. The optional Traefik timing run was interrupted when its disposable containers stopped, so no complete proxy memory result was recorded.

The separate native AMD64 browser smoke on `dd6a3b22` used one small guild, one signed-in Chrome session and a stock renderer reload. A passive cgroup snapshot after the test recorded 9.59 MiB working set for Rust, 42.09 MiB for PostgreSQL and 22.66 MiB for the temporary original Node relay. Raw current charges were 9.59, 109.60 and 23.17 MiB. Kernel lifetime peaks were 23.68, 112.19 and 34.50 MiB. Anonymous charge was 6.41, 10.82 and 19.30 MiB, and file charge was 0.00, 89.45 and 0.79 MiB in the same order. The sampled containers had zero OOM events and zero automatic restarts. Chrome host memory was outside these cgroups.

## Bounded attachment workload

The native AMD64 Compose deployment on `86fa6d0e780f569314cde840d54bd726fdc391d0` used one populated ordinary guild, one signed-in Gateway connection, PostgreSQL 17.12 and the Node 24.24.0 stock renderer relay. Rust used a private local attachment volume inside its existing container. The stack started no external object store or media proxy. Each service used half a CPU. The memory and memory-plus-swap caps were both 256 MiB for Rust and PostgreSQL and 128 MiB for the relay.

After seeding two synthetic files, the probe sampled 10 seconds of idle time, 30 seconds of work and 10 seconds of recovery, with one two-request read burst. It completed 31 of 31 offered requests at 1.03 requests per second and 31 ms overall p95. The 29 downloads were 256 KiB or 1 MiB and their checksums matched. Both timed uploads succeeded and took 47 ms and 31 ms, respectively. All three services recorded zero OOM events, OOM kills or automatic restarts.

The table reports MiB per cgroup. The working set subtracts `inactive_file` from current charge. The phase maxima come from ten sampling rounds per service across the run. Load maxima in separate columns can come from different samples.

| Container | Idle max charge / working set | Load max charge / working set | Load median working set | Load max anon / file / inactive file | Kernel lifetime peak | Recovery max charge / working set |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| Rust | 10.85 / 10.85 | 11.54 / 11.54 | 10.73 | 6.62 / 2.51 / 0.00 | 24.34 | 12.45 / 12.45 |
| PostgreSQL | 113.56 / 44.20 | 113.91 / 44.55 | 44.32 | 10.70 / 93.97 / 69.36 | 117.20 | 113.75 / 44.39 |
| Stock relay | 29.42 / 29.42 | 33.71 / 33.71 | 29.88 | 29.74 / 0.00 / 0.00 | 43.98 | 33.19 / 33.19 |

The separate restored deployment also completed 121 of 121 requests in 120 seconds, at 1.01 requests per second and 32 ms overall p95. All 113 reads passed their checksum check, including reads of the eight files uploaded during the run. No sampled service recorded an OOM event or restart. The table uses 28 samples per service.

| Container | Idle max charge / working set | Load max charge / working set | Load median working set | Load max anon / file / inactive file | Kernel lifetime peak | Recovery max charge / working set |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| Rust | 10.87 / 10.87 | 16.20 / 16.19 | 13.88 | 10.02 / 6.26 / 1.00 | 23.98 | 15.97 / 15.97 |
| PostgreSQL | 78.93 / 39.85 | 80.33 / 40.91 | 40.20 | 10.52 / 60.90 / 39.45 | 83.08 | 79.59 / 40.32 |
| Stock relay | 22.72 / 22.72 | 30.36 / 30.36 | 26.82 | 26.89 / 0.01 / 0.00 | 43.35 | 30.66 / 30.66 |

PostgreSQL had the largest measured working set and raw charge in both runs. Much of its charge was inactive filesystem cache. Rust and the relay remained above their pre-load samples through the 10-second recovery window. These low-rate runs establish a baseline under the configured caps. Native ARM64, maximum sustainable throughput, a matched upstream media/storage run and Chrome host memory remain unmeasured.

```powershell
python -B scripts/reference/measure_attachments.py --context desktop-linux --project $disposableProject `
  --api http://127.0.0.1:18312/api/v1 --gateway 'ws://127.0.0.1:18312/gateway?v=1&encoding=json' `
  --credentials $credentials --guild-id $ids.guildId --channel-id $ids.channelId --seconds 120 `
  --report $memoryReport
```

## Raster attachment samples

The `7c71be7d7f3439053d38a6abadc52f5764218805` native AMD64 stack used the same half-CPU and memory caps as the earlier attachment workload. A snapshot just after readiness and a second after the small PNG/JPEG HTTP and stock Chrome runs recorded the following MiB. Kernel lifetime peak includes startup and activity between the two samples. Raw charge includes file cache. Chrome runs on the host and is outside these cgroups.

| Container | Ready charge / working set | After charge / working set | After anon / file / inactive file | Lifetime peak after test |
| --- | ---: | ---: | ---: | ---: |
| Rust | 8.80 / 8.80 | 9.53 / 9.53 | 6.47 / 0.04 / 0.00 | 24.68 |
| PostgreSQL | 117.15 / 54.36 | 117.72 / 54.90 | 10.46 / 98.11 / 62.82 | 120.79 |
| Stock relay | 20.55 / 20.55 | 25.36 / 25.36 | 21.50 / 0.00 / 0.00 | 35.95 |

All three recorded zero OOM events and automatic restarts in this smoke. The calls served actual images, including the tested 1,280 × 800 input and two simultaneous preview requests. Long-run raster throughput and native ARM64 remain unmeasured.

## Channel search samples

The native AMD64 Compose run at `477d31a1f3f472384eb71c25d7c6397536f049cf` used 36 migrated message rows, with 28 hits in the selected channel. It reused the existing bounded PostgreSQL service. The 18-request HTTP probe had 13 successful search calls with a 27.4 ms nearest-rank p95 on loopback. Five calls checked expected errors. The same short trial included six permission checks, two stock Chrome result pages and an authorized text download. The table uses cgroup v2 MiB from one readiness sample and one after the trial. `memory.current` includes file cache, and the working set subtracts `inactive_file`. PostgreSQL's lifetime peak includes the migration and earlier work in that container.

| Container | Ready charge / working set | After charge / working set | After anon / file / inactive file | Lifetime peak after test |
| --- | ---: | ---: | ---: | ---: |
| Rust | 9.19 / 9.19 | 8.89 / 8.89 | 6.62 / 0.00 / 0.00 | 23.77 |
| PostgreSQL | 117.15 / 54.37 | 118.13 / 55.35 | 10.91 / 97.73 / 62.78 | 120.84 |
| Stock relay | 20.39 / 20.39 | 24.73 / 24.73 | 20.48 / 0.00 / 0.00 | 33.45 |

The three containers reported zero OOM events or automatic restarts in these samples. A separate planner preflight used `SET LOCAL enable_seqscan=off` and observed a bitmap scan of the new GIN index. The latency run used normal planner settings. This sample measures a small populated fixture. Index growth and maintenance on large histories, sustained search throughput, native ARM64, Chrome host memory and a matched Meilisearch memory run remain unmeasured. [Search reproduction](PARITY.md#channel-scoped-message-search)

## Direct message samples

The exact native AMD64 image `6e6964be711cb282415133865c2cbae131ac57c8` used the existing Rust, PostgreSQL and reference relay containers. The first cgroup v2 reading was taken after the new app was ready. The second followed the two-user stock Chrome flow and the independent HTTP and live Gateway capture, with controlled app restarts for discovery changes between samples. The working set subtracts inactive file cache from `memory.current`. The kernel lifetime peaks are for the container cgroups as observed in the last snapshot. The numbers are MiB.

| Container | Ready charge / working set | After charge / working set | After anon / file / inactive file | Lifetime peak after test |
| --- | ---: | ---: | ---: | ---: |
| Rust | 9.20 / 9.20 | 9.23 / 9.23 | 6.64 / 0.00 / 0.00 | 24.05 |
| PostgreSQL | 80.36 / 41.64 | 81.10 / 42.32 | 10.70 / 62.06 / 38.78 | 84.07 |
| Stock relay | 19.92 / 19.92 | 22.17 / 22.17 | 19.63 / 0.00 / 0.00 | 33.88 |

Each sample recorded zero OOM events, OOM kills or automatic restarts. This is a small deployment smoke with a single two-party flow and an independent API/Gateway probe. Chrome host RAM, sustained DM latency and throughput, clustered behavior and native ARM64 remain unmeasured. [DM reproduction](PARITY.md#consented-one-to-one-direct-messages)

## Read-state samples

The disposable Linux AMD64 image from `6cad06ce` used the scoped PostgreSQL and stock relay bundle with three synthetic accounts. Twelve serial successful ACK requests through the same-origin loopback relay had p95 of 31.017 ms. An independent single-account check repeatedly acknowledged the same already-read cursor within each request. A 20-entry request returned 200 in 48.209 ms, a 100-entry request returned 200 in 95.626 ms, and a 101-entry request returned 400 in 2.845 ms. These are individual bounded samples. They do not establish peak request capacity or remote PostgreSQL latency.

The empty read-state relation used 0 KiB of heap and 8 KiB of index space. After recovery of seven rows it used 8 KiB of heap and 16 KiB of index space. These figures exclude WAL, the rest of the schema and filesystem allocation.

| Container | Cold current charge / working set | After browser current charge / working set | After browser anon / file | Lifetime peak at browser sample |
| --- | ---: | ---: | ---: | ---: |
| Rust | 8.63 / 8.62 | 9.02 / 9.02 | 6.34 / 0.00 | 24.40 |
| PostgreSQL | 73.07 / 34.11 | 78.77 / 39.86 | 10.76 / 59.55 | 84.22 |
| Stock relay | 20.36 / 20.36 | 25.75 / 25.75 | 21.48 / 0.00 | 36.09 |

Values are MiB from live cgroup v2 samples. Working set is current charge minus inactive file cache. Lifetime peaks include startup within the sampled container's lifetime. These are whole-service samples with browser and fixture traffic. They do not isolate the feature's memory delta. The service samples recorded zero OOM events and automatic restarts. Recovery was checked separately through an intentional Compose stop and start. Remote PostgreSQL, sustained fanout and Chrome host memory remain outside this sample. [Read-state reproduction](PARITY.md#durable-ordinary-read-state)

## Unicode reaction samples

The disposable native AMD64 Compose profile used the Rust binary from `bf8f3e17`, PostgreSQL, and the stock renderer relay. The cold sample followed service readiness. The second sample followed the differential reaction probe and the two-account Chrome run. Values are MiB from cgroup v2. Working set subtracts inactive file cache from current charge.

| Container | Cold charge / working set | After browser charge / working set | After browser anon / file / inactive file | Lifetime peak at browser sample |
| --- | ---: | ---: | ---: | ---: |
| Rust | 8.95 / 8.94 | 9.75 / 9.75 | 6.77 / 0.00 / 0.00 | 24.75 |
| PostgreSQL | 72.50 / 33.48 | 77.76 / 38.70 | 10.50 / 59.61 / 39.06 | 81.28 |
| Stock relay | 19.89 / 19.89 | 25.83 / 25.83 | 22.07 / 0.00 / 0.00 | 37.83 |

All sample phases recorded zero OOM events, OOM kills and automatic restarts. The separate controlled stop and start recovered stored reactions. These are whole-service readings over a bounded local test. Sustained reaction performance, native ARM64, and browser host memory remain unmeasured for this checkpoint. [Reaction reproduction](PARITY.md#unicode-guild-reactions)
