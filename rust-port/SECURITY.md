# Rusty Fluxer security verification

These checks cover the development workflow that builds Rusty Fluxer release candidates. The separately published preview at `fe589d429393b0e74c90b17669560645c2075472` predates these gates.

## Artifact inventory and coverage

| Artifact | Shipped contents | Evidence |
| --- | --- | --- |
| Rusty Fluxer `linux/amd64` and `linux/arm64` OCI runtime | One non-root Rust server, Alpine base packages and BusyBox probe, read-only discovery document and upstream license. The binary contains the OpenAPI document, Fluxer's permission and zstd components, HTTP and WebSocket stack, Argon2 password verification and embedded redb. `zstd-sys 2.2.0+zstd.1.6.0` includes native zstd 1.6.0. | Native build, Clippy, Rust tests, isolated HTTP/SIGTERM smoke, and a Trivy report and versioned CycloneDX SBOM from the same saved archive. Each SBOM must contain both the Alpine and Cargo package ecosystems. See the `trivy-ARCH.json` and `rusty-fluxer-ARCH.cdx.json` artifacts for the exact package inventory and image configuration digest. |
| Helm chart, default | One Deployment, one ClusterIP Service, opt-in Ingress. No separate application datastores, workers or controllers. | Hadolint, strict Helm lint and default and TLS renders evaluated for image digest, pod identity, seccomp, filesystem and capabilities, resources, and network exposure. |
| Helm chart, local auth | Single loopback pod with a read-only existing accounts Secret reference and one existing claim for embedded redb. | Rendered deployment policy checks the loopback listener, absence of a Service/Ingress, Secret and PVC, and single-replica replacement. Rust tests exercise auth, Gateway and local guild authorization using disposable inputs. |
| PostgreSQL deployment | Rust API and private operator console, one-shot Rust migrator, and a derived PostgreSQL 17.12 Compose image. Helm connects to an operator-provisioned PostgreSQL server through separate mounted credentials and CA. | Actual TLS and role checks, database restart and restore, the native database-image scan, and source policy on three Helm renders of the runtime, runtime with operator, and migrator. The policy verifies the expected image digest, private listeners, projected role credentials and CA, and bounded security contexts and migration lifecycle. See the [PostgreSQL validation](PARITY.md#postgresql-persistence-and-empty-deployment) and [derived image checks](../deploy/postgres/HARDENING.md#local-validation). |
| PostgreSQL attachment overlay | The same Rust application process and image. A private named volume holds attachment bytes, and an attachment signing key is mounted from a Compose Secret. | Actual loopback Compose startup checked the volume and key owner/modes. Ordinary HTTP and Gateway tests checked channel and session authorization, download token revocation, checksum, bounded multipart rejection, and restart and mismatched-volume refusal. [Attachment validation](PARITY.md#attachment-and-object-storage-contracts) |
| Standalone Compose opt-in HTTPS | Rust discovery and OpenAPI behind the official Traefik 3.8.2 image. The proxy runs a file provider with a scoped DNS Secret and persistent ACME state. | The image scanner evaluates the digest-pinned AMD64 and ARM64 proxy archives with the same advisory database as the Rust runtime. Each proxy report and CycloneDX SBOM inventories Alpine and Go packages. Compose checks verify the default, staging, production and synthetic TLS configuration. |
| Upstream reference | Reference applications, inherited workflows and fixtures remain in the source tree. The preview image carries the Rust port's selected reused libraries and pinned API document. | The release source secret check selects shipped or active release inputs. The event-range Git scan additionally covers changed upstream paths. The upstream TypeScript clients, stores, proxy, media, voice, and other reference components have no separate vulnerability gate in this suite. |

Cargo-Auditable 0.7.8 embeds the runtime Rust dependency list. RustSec matches all entries in `rust-port/Cargo.lock`, including development-only packages. Trivy matches recognized OS and compiled language packages in each exact image. Package tools can miss component-level flaws in vendored C and inherited code. Source lint, lockfile and binary inventory provide different coverage.

## Gates and reproduction

The [release workflow](../.github/workflows/preview.yaml) uses read-only PR and scheduled jobs. Native builders run on Linux AMD64 and ARM64. Scanner jobs read the tested native archives and have no package write permission. The separate package publishing job requires the native jobs, source scan, and both image scans. It verifies archive SHA-256 against the scanner records before authenticating to GHCR. Scheduled checks run weekly and have no publishing path. The pinned [tool installer](security/install-ci-tools.sh) verifies public release asset SHA-256 values. Scanning runs locally on the runner without a remote scanner. Network contact is limited to the named scanner/tool distribution URLs, crates and base images for builds, and the public advisory feeds.

### One-command local preflight

From a trusted Rusty Fluxer checkout on Linux AMD64, run the preflight before pushing your changes. Python 3.11+ (tomllib), Bash, Git, curl, GNU tar with xz support and coreutils are required. On the Windows test host the existing Ubuntu 24.04 WSL distribution can run the same command. The preflight installs the existing checksum-pinned scanners into a disposable directory and downloads the public advisory data it needs. It requires no Jenkins, Actions runner, Docker service, cluster or credentials.

```sh
python3 -B rust-port/security/preflight.py
```

```powershell
wsl.exe -d Ubuntu-24.04 --cd (Get-Location).Path --exec python3 -B rust-port/security/preflight.py
```

The default Git range is `HEAD`'s first parent through `HEAD`, excluding the parent. For a multi-commit change, add `--base <trusted-local-ancestor>` to cover every commit you intend to send. The preflight resolves the base to a local commit and checks ancestry without fetching refs. An invalid explicit base stops the run. If the default parent is unavailable, the preflight still attempts the release-source checks, records the missing range and exits nonzero. The tracked release scan reads selected paths from the working tree. The range scan reads committed changes across the repo. Commit the changes you want covered for both checks. Untracked or ignored files and uncommitted changes outside the tracked release scope have no coverage in this report.

The source gate installs pinned Cargo 1.100.1 and ShellCheck 0.11.0 in the disposable tool directory. Cargo Audit fetches the public sparse index for registry dependencies and checks for yanked packages. Missing index entries or scanner diagnostics stop the gate. Actionlint runs with ShellCheck locally and in CI.

The source gate checks RustSec advisory freshness and the Cargo lockfile, Gitleaks redaction and secret scans, the active preview workflow, both CI-scoped Dockerfiles, and strict Helm lint and seven policy renders. A scanner failure exits nonzero. Later checks in the existing ordered gate may remain unverified after an earlier failure. The summary distinguishes artifacts produced from completed gate results. It excludes separate policies for inherited npm or Go lockfiles and the runtime validation of Compose services.

To include an exact local Rusty Fluxer runtime archive, supply a single-platform Docker-save tar per requested architecture. No archive is scanned by default. The command copies the archive into its private scratch directory and reuses the image gate to verify its platform, expected revision, image configuration digest, inventories and versioned SBOM. Use `--image-revision` only when intentionally checking an older local build. The source and archive revisions are recorded independently. An optional existing Trivy cache is read into scratch and validated against the same freshness gate. Missing, stale, invalid and failed downloads are surfaced. The preflight does not load or execute the archive. Its AMD64 scanner can inspect an ARM64 archive without emulation, and either scan leaves native versus emulated build and runtime coverage unverified.

```sh
python3 -B rust-port/security/preflight.py --base "$verified_local_base" \
  --archive amd64 "$saved_amd64_runtime" --archive arm64 "$saved_arm64_runtime" \
  --trivy-cache "$fresh_trivy_cache"
```

Omit `--trivy-cache` to download the current public Trivy DB. The local command covers the Rust runtime archive. The proxy image, other service images, native tests and GitHub release gates retain their separate workflows. The preflight prints the path to an owner-only `summary.json` under `~/.local/state/rusty-fluxer/security-preflight/` and keeps only allowlisted statuses, revisions, digests, counts and advisory IDs. It discards raw scanner output, rendered manifests, match metadata and SBOM files with scratch cleanup. There is no upload step.

### Individual gate commands

Run these for detailed scanner output in an isolated trusted scratch workspace. Treat the raw reports as private.

```sh
report_dir=$(mktemp -d)
bash rust-port/security/install-ci-tools.sh "$report_dir/bin" source
bash rust-port/security/install-ci-tools.sh "$report_dir/bin" image
export PATH="$report_dir/bin:$PATH"
bash rust-port/security/scan-source.sh "$report_dir/source" "$(git rev-parse HEAD^)"

arch=amd64
revision=$(git rev-parse HEAD)
docker buildx build --platform "linux/$arch" -f rust-port/Dockerfile --target test .
docker buildx build --platform "linux/$arch" -f rust-port/Dockerfile --target runtime \
  --build-arg "OCI_REVISION=$revision" --build-arg "SOURCE_DATE_EPOCH=$(git show -s --format=%ct HEAD)" \
  --provenance=false --sbom=false --load -t "rusty-fluxer-preview:$arch" .
docker save -o "$report_dir/runtime-$arch.tar" "rusty-fluxer-preview:$arch"
bash rust-port/security/scan-image.sh "$report_dir/runtime-$arch.tar" "$arch" "$revision" "$report_dir/image-$arch"
```

Repeat the image commands on native Linux ARM64 with `arch=arm64`. Emulation can exercise packaging and scanner operation and provides separate evidence from the native runner. A local fresh Trivy cache may be supplied through `RUSTY_TRIVY_CACHE`. The RustSec checkout must be less than 14 days old and the Trivy database less than 36 hours old. Stale data, scanner errors, missing package coverage, unsafe manifests, detected secrets or any RustSec vulnerability fail the gate. Trivy blocks HIGH and CRITICAL image findings. Warnings and lower-severity findings remain visible in the reports. A scheduled scan without an event base scans tracked release inputs, while ordinary PR and push checks also scan the Git event range.

There are no security finding exceptions registered in this checkpoint. Any requested exception needs an exact advisory, artifact and architecture scope, named owner, expiry, documented exposure rationale and approval before a release decision.

## Local evidence and exclusions

On Dec. 11, the preflight ran on Ubuntu 24.04 WSL, Linux AMD64, with Python 3.12.3 and Git 2.43.0. The source-only command `python3 -B rust-port/security/preflight.py --base 3a086d67` passed on source `552550d4` with both Gitleaks scans and all seven Helm policy renders. RustSec DB `9af89d8dc6de67777f9d58b78106c8add835ea2b` audited 251 Cargo dependencies with zero vulnerabilities and the two existing unmaintained-package notices. [RUSTSEC-2025-0134](https://rustsec.org/advisories/RUSTSEC-2025-0134.html) · [RUSTSEC-2026-0543](https://rustsec.org/advisories/RUSTSEC-2026-0543.html)

The same preflight with `--archive amd64 "$saved_runtime" --image-revision 50f399a6a36b000d51526ea158fa8716187c31e4 --trivy-cache "$fresh_trivy_cache"` passed against the saved archive SHA-256 `25b26337a79a47696b6bd518e914ad97530a6155cf868825a500d77cf506f042`. Trivy DB `2026-12-11T01:20:18.653126Z` reported zero vulnerabilities and the image gate accepted the versioned SBOM. The archive was inspected without executing it. A missing archive and an unresolved explicit Git base separately returned 2 before scanners ran. This preflight verification leaves ARM64, uncached Trivy DB download, other service images and the inherited npm and Go alerts outside its results.

The reviewed tool versions are Cargo-Audit 0.23.0, Trivy 0.76.2, Gitleaks 8.30.0, Hadolint 2.14.0, Actionlint 1.7.12, Helm 3.22.2 and yq 4.54.3. RustSec advisory database `b6bd079d7ce4e1ea314929f0f34728f9a4bef488` reported zero vulnerabilities across 208 lockfile dependencies in the PostgreSQL checkpoint. It reported two unmaintained dependencies, `chrono 0.4.46` and `rustls-pemfile 2.2.0`. Actionlint, Hadolint, strict Helm lint, the tracked release Gitleaks scan, the Git change-range scan and 15 scanner-policy assertions passed on the PostgreSQL source tree. [RUSTSEC-2026-0543](https://rustsec.org/advisories/RUSTSEC-2026-0543.html) · [RUSTSEC-2025-0134](https://rustsec.org/advisories/RUSTSEC-2025-0134.html)

Trivy evaluated both exact Traefik 3.8.2 archives using Alpine 3.25.0 advisories. The native AMD64 and ARM64 archive reports each inventoried 18 Alpine and 369 Go packages with no HIGH or CRITICAL findings. Both reported unscored `CVE-2026-97044` and `CVE-2026-97047` for x/net 0.63.0. The upstream Go advisory records x/net 0.64.0 as fixed. Both findings remain open in the scan evidence. [GO-2026-7051](https://go.googlesource.com/vulndb/+/refs/heads/master/data/osv/GO-2026-7051.json) · [GO-2026-7052](https://go.googlesource.com/vulndb/+/refs/heads/master/data/osv/GO-2026-7052.json)

The native AMD64 image for `599754c6` correctly failed the image gate with twelve HIGH APK findings in Alpine 3.24.1 (six distinct CVEs). The affected packages were BusyBox, OpenSSL libraries, musl and zlib. The deployment checkpoint replaces that runtime base with pinned Alpine 3.25.0. The official base was scanned for both architectures and its installed versions meet the Alpine fixes. The static application binary needs separate provenance and vulnerability coverage for any embedded C code. [Alpine 3.25 advisory data](https://secdb.alpinelinux.org/v3.25/main.json)

The exact native AMD64 Rust image at `986bd9595f60dec70ad956f515f6b4b654e69477` passed the local gate. Trivy used its database updated at `2026-12-11T01:20:18.653126441Z` and found zero advisories across 16 APK packages and 152 linked Rust packages. The CycloneDX 1.7 report contained 170 components. Image configuration digest `sha256:3a872c1e0fa1d4953515eeacfbee9e4ccb888ea1a37f0462edb2bcca3d80ba02` identifies the scanned image from the same saved archive. Runtime and exact-image evidence for this revision are native AMD64 only.

The next exact native AMD64 application image, `dd6a3b22d6d7b0370ddf07219df7d80aa0a44e63`, passed the same Trivy gate after it was built for the provisioned-guild Compose test. It contained 16 APK packages, 152 linked Rust packages, and no reported advisories. CycloneDX 1.7 recorded 170 components. Its image configuration digest is `sha256:4cd2c9451215383b79ee74951c5ce707379ff0420d72bd9090af52838ef28159`.

The owner-facing native AMD64 image `50f399a6a36b000d51526ea158fa8716187c31e4` was scanned and smoke-tested before starting the clean stock candidate. The exact saved archive passed the same Trivy gate and produced the versioned CycloneDX report. The scan identifies image configuration digest `sha256:1e78d25cfa5b4824d9398854759c77bc40942cd0ec9f531b83c748051472fea4`. The source gate at this revision passed the tracked and Git change-range secret scans, 20 policy tests, Helm rendering and strict lint. RustSec retained the two unmaintained dependency warnings listed above.

The local native AMD64 attachment image at `86fa6d0e780f569314cde840d54bd726fdc391d0` has image configuration digest `sha256:e7d50755c2fb146ae1be7afc8d5fd1ce4fe0ee4b5ce86df57e1a87dadb2b7820`. Trivy detected 16 Alpine packages and 157 linked Rust dependencies with zero findings and wrote a CycloneDX 1.7 SBOM. RustSec found zero vulnerabilities across 214 lockfile dependencies and reported the same two unmaintained dependency notices. The attachment overlay has only been exercised in local Compose on native AMD64. It is absent from the chart.

The native AMD64 raster image at `7c71be7d7f3439053d38a6abadc52f5764218805` has image configuration digest `sha256:a3cf86d2b58eb0cb2529ffd4a3fac3cb7a721db118ab8f01b23dd6d01e602c77`. Trivy inventoried 16 Alpine and 175 linked Rust packages with zero findings and generated a 193-component CycloneDX 1.7 SBOM. RustSec found zero vulnerabilities across 232 lockfile dependencies, with the same two unmaintained dependency notices. The image includes bounded PNG and JPEG decoding and a lossless WebP encoder. The original and the derived preview require the same live session and channel authorization. [Raster smoke evidence](PARITY.md#raster-attachments-and-stock-previews) · [Image crate WebP encoder](https://docs.rs/image/0.25.10/image/codecs/webp/struct.WebPEncoder.html)

The exact native AMD64 channel-search image at `477d31a1f3f472384eb71c25d7c6397536f049cf` passed Trivy 0.76.2 using the advisory database updated at `2026-12-11T01:20:18.653126441Z`. It reported zero findings across 16 Alpine packages and 175 linked Rust packages and wrote a 193-component CycloneDX 1.7 SBOM. The image configuration digest is `sha256:ad3fd33a2fc38df5b51bbcead8f5b5575b52c6e68df45a465307f6268451eb93`. The app image uses the existing PostgreSQL dependency without a dedicated search service. Loopback regressions checked search from the same ordinary session after an overwrite change and from an ordinary account after membership removal. [Channel search evidence](PARITY.md#channel-scoped-message-search)

The exact native AMD64 DM image at `6e6964be711cb282415133865c2cbae131ac57c8` passed the same Trivy gate with zero findings across 16 Alpine and 175 linked Rust packages. It produced a 193-component CycloneDX 1.7 SBOM. The image configuration digest is `sha256:6cf465b631268f9e79afb701960c3652b51dc42196d447259d35ffe20bef7716`. The live local probes verified consent, persisted blocking, anonymous and nonparticipant denial, token-scoped Gateway resume and no private content in guild search. The runtime database role can change which participant has opened a private channel. It cannot modify its participant identities or delete the channel row. [DM authorization evidence](PARITY.md#consented-one-to-one-direct-messages)

The original reference Node relay image produced 35 HIGH findings across Alpine and its installed npm dependency tree. The replacement uses the pinned Node 24.24.0 executable on Alpine 3.25.0 with three pinned runtime libraries. It excludes npm, Corepack and their dependency trees. The build verified the upstream security-release versions of Node, OpenSSL and Undici inside the executable. Trivy 0.76.2 inventoried 19 installed Alpine packages and reported zero package findings in the native AMD64 replacement image configuration `sha256:c303cbb56c093d0a2cee22eb258e461a077a82804f36f8df61a3bc1ec32a175c`. The CycloneDX report covers the recognized packages. Bundled Node components are checked using the runtime version assertion and Node's security release. This relay is a separate reference test service. Its native ARM64 runtime remains unverified. [Node 24.24.0 release](https://nodejs.org/en/blog/release/v24.24.0) · [Pinned Dockerfile](../scripts/reference/browser_lab/Dockerfile.relay)

Trivy reported one CRITICAL and 25 HIGH findings on both official PostgreSQL image architectures, all in the bundled `gosu` helper's Go inventory. The optional PostgreSQL Compose deployment uses the derived image and a pinned Alpine `su-exec` package for the startup scripts' privilege drop. Trivy inventoried 46 APK packages and reported zero findings in the derived native AMD64 image `sha256:716ca9998eac59f96b08a7cd2ec70ced6adfbc129cdcd3816f6bbabb3586db87`. The exact derived ARM64 image remains unverified. The scanner's package inventory excludes the source-built PostgreSQL server binary. Image metadata, source hashes and the published PostgreSQL 17 advisory list provide separate evidence. [PostgreSQL 17 advisories](https://www.postgresql.org/support/security/17/) · [Hardening details](../deploy/postgres/HARDENING.md)

Loopback Rust regressions cover anonymous and revoked-token denial, Gateway replay revocation, channel/role authorization transitions, the request body cap, and restoring a stopped redb copy with the same fixture. The synthetic scanner tests cover stale data, missing package and image identity evidence, high/critical results and rejected unsafe manifests. Gitleaks tests its own failure/redaction path with an ordinary disposable marker. The preview has no applicable upload, object storage or production backup APIs. Active scanning of external or live application endpoints is outside this runbook.

The PostgreSQL Helm policy extension passed 20 policy assertions and all seven real chart renders under the pinned source tools. Helm also rejected configured public ingress, a shared runtime and migrator credential, and a non-loopback operator origin. These renders used placeholder references to external Secrets. Live Secret material, certificate trust and database connectivity were verified separately by the local Compose tests.

### Workspace `cross-spawn` remediation

The workspace resolved one `cross-spawn` version, `7.0.6`, in four dependency edges. GitHub's reviewed advisories give `7.1.0` as the 7.x fix for CVE-2026-137198 and CVE-2026-137199. CVE-2026-137197 requires `7.1.1`. The workspace pins `7.1.2` for 7.x consumers, which also restores ordinary Windows PATH batch files' ability to find files beside their own script. The public npm registry's package-only advisory queries returned those three advisories for `7.0.6`, only CVE-2026-137197 for `7.1.0`, and zero matches for `7.1.2` on Dec. 11. [CVE-2026-137197](https://github.com/advisories/GHSA-w3gc-668g-rf8f) · [CVE-2026-137198](https://github.com/advisories/GHSA-m6qr-m48x-3xhh) · [CVE-2026-137199](https://github.com/advisories/GHSA-ghv9-86vm-4v8m) · [7.1.2 release](https://github.com/moxystudio/node-cross-spawn/releases/tag/v7.1.2)

`eslint@10.16.0` uses the package in the root lint toolchain. Electron packaging uses it through `builder-util@27.0.0-alpha.8` and `@electron/rebuild`'s `@malept/cross-spawn-promise@2.0.0`. The upstream TypeScript API's `argon2` dependency includes `cross-env@10.1.0` for native build tooling. Every parent already accepts `7.1.2`. The regenerated lockfile contains the same four edges and one `cross-spawn` package with registry integrity for `7.1.2`. The Rust runtime copies Cargo inputs, Rust source and static assets. The reference relay copies Node and its license. Both images are outside this pnpm dependency graph. [Rust runtime inputs](Dockerfile) · [Reference relay inputs](../scripts/reference/browser_lab/Dockerfile.relay)

In a clean Ubuntu 24.04 WSL snapshot, Node `26.8.1` and the pinned pnpm `11.27.0` ran the following. The lockfile-only frozen check covered all 41 workspace projects and the scoped frozen install materialized 11 projects. Supply-chain policy checks, the ESLint config check and 25 desktop tests passed. The Electron Builder version command exited successfully and reported `unknown`. A separate native Windows fixture with Node `24.22.3` and the same pinned pnpm resolved `cross-env@10.1.0` to `cross-spawn@7.1.2`. Its ordinary Node subprocess and a harmless PATH batch file both passed, including the batch file reporting its own directory from a different working directory.

```sh
pnpm install --lockfile-only --ignore-scripts --no-frozen-lockfile
pnpm install --lockfile-only --ignore-scripts --frozen-lockfile
pnpm --filter fluxer --filter 'fluxer_desktop...' --filter fluxer_api install --ignore-scripts --frozen-lockfile
pnpm exec eslint eslint.config.mjs
pnpm --filter fluxer_desktop exec electron-builder --version
pnpm --filter fluxer_desktop test
```

This evidence covers the resolved graph, scoped installs with lifecycle scripts disabled, and the listed tooling paths. Full desktop packaging and other npm and Go advisories remain separate checks.

### Workspace `tar` remediation

The published preview source at `fe589d429393b0e74c90b17669560645c2075472` and the pre-fix local source at `f84b2d46` both resolved one `tar@7.5.22` version in two direct dependency edges. The public preview lockfile matched the local Git object byte for byte, with SHA-256 `3601f6a3f3ee6d4bd50fd5480ae0154e2b6b8135bce89997e6c61ba970858c20`. Anonymous npm package-only checks and GitHub's public reviewed advisory data matched 23 advisories for that version, 22 high and one moderate. The fix range for 21 of those advisories starts at `8.0.0`. One has a `7.5.24` fix and one requires `8.0.2`. npm returned 22 matches for `7.5.24`, one each for `8.0.0` and `8.0.1`, and zero for `8.0.2`. GitHub's reviewed advisory query for `8.0.2` also returned zero. These results describe the workspace package version, with private Dependabot alert status unverified. [Public preview lockfile](https://raw.githubusercontent.com/cryptnetworks/rusty-fluxer/fe589d429393b0e74c90b17669560645c2075472/pnpm-lock.yaml) · [Reviewed 7.5.22 advisory data](https://api.github.com/advisories?ecosystem=npm&affects=tar%407.5.22&type=reviewed&per_page=100) · [7.5.24 backport](https://github.com/advisories/GHSA-ph3c-p786-j4rp) · [Final fix floor](https://github.com/advisories/GHSA-7c32-79xj-j3jp)

The two pinned overrides apply to Electron Builder's `app-builder-lib@27.0.0-alpha.8` and Electron Rebuild's `node-gyp@12.4.0`. The builder's file-based archive calls use the API that tar 8 retains. Node-gyp needs the stream migration from its `13.2.0` release for downloaded headers. The workspace patch backports that change to `12.4.0` and preserves hashing over the complete download before installation. This keeps the existing Electron build chain and avoids the unrelated dependency upgrades in a node-gyp major version change. Tar `8.0.2` requires Node 22 or newer, which the pinned Node `26.8.1` build toolchain satisfies. [Tar 8.0.2](https://github.com/isaacs/node-tar/releases/tag/v8.0.2) · [Node-gyp upstream changes](https://github.com/nodejs/node-gyp/releases/tag/v13.2.0)

The affected edges belong to the desktop development packaging and native rebuild toolchain. The stock renderer relay copies Node and its license. The published Rust runtime takes its Rust binary and static files. Neither container includes this pnpm workspace graph. [Desktop manifest](../fluxer_desktop/package.json) · [Rust runtime inputs](Dockerfile) · [Relay inputs](../scripts/reference/browser_lab/Dockerfile.relay)

On Ubuntu 24.04 WSL on Linux AMD64, checksum-verified Node `26.8.1` and pnpm `11.27.0` regenerated the lockfile and verified the frozen graph for 41 projects. A frozen install of ten root and desktop projects verified the node-gyp patch and the registry integrity of both consumers' single `tar@8.0.2` resolution. The resolver kept the existing package versions and pruned the four dependencies used only by tar 7. The Electron Builder help command and 25 desktop tests passed with lifecycle scripts disabled.

```sh
pnpm install --lockfile-only --ignore-scripts --no-frozen-lockfile
pnpm install --lockfile-only --ignore-scripts --frozen-lockfile
pnpm --filter fluxer --filter 'fluxer_desktop...' install --ignore-scripts --frozen-lockfile
pnpm --filter fluxer_desktop exec electron-builder --help
pnpm --filter fluxer_desktop test
```

The frozen `app-builder-lib` package's `dist/util/electronGet.js` `extractArchive` entry point extracted the expected file and bytes from a generated gzip toolset. The patched node-gyp resolved by `@electron/rebuild@4.2.0` ran `install --target=26.8.1 --devdir=<scratch>` against both a local `--tarball` and a disposable `--dist-url` mirror bound to `127.0.0.1`. Both installed the exact fixture header. Serving the same ordinary archive with a mismatched published SHA-256 returned an error that included the locally computed digest and left the header uninstalled. A separate native Windows fixture using Node `24.22.3` and pnpm `11.27.0` confirmed that the `node-gyp` patch applied in a frozen install after CRLF conversion, with identical lockfile bytes. Full desktop packaging, native compilation, and tar bundled in external package managers remain outside this check.

### Dependabot reconciliation and Happy DOM

On Dec. 11 the published repository showed 41 open Dependabot alerts. The table compares that read-only inventory against the workspace lockfile, the selected modules from the Native Go graph, and the matching public advisory ranges. The local dependency graph clears 38 alerts in that inventory by version or removal. The remaining three match by version and have local source backports in the tested Node paths. Version-based audits still report those three. GitHub alert state reflects its published branch.

| Affected package | Alert count | Local versions and coverage |
| --- | ---: | --- |
| tar | 23 | 8.0.2 is outside the reported ranges. |
| cross-spawn | 3 | 7.1.2 is outside the reported ranges. |
| happy-dom | 2 | 21.0.4 is outside the reported ranges. |
| zod | 1 | All selected consumers resolve 4.6.7 and use its patched v4 runtime. |
| ws | 1 | 8.23.0 is outside the reported range. |
| minimatch | 2 | The single resolved and bundled matcher, 11.0.12, is outside both tracked ranges. |
| glob | 3 | The single resolved version, 15.0.3, is outside all three tracked ranges. |
| css-what | 3 | 6.2.2 and 7.0.0 still match all three by version. Both selected Node packages carry the upstream source fixes via pnpm patches. SVGO's published tarballs still include a prebuilt browser bundle. The packaged docs server excludes the unused browser bundle. |
| github.com/go-jose/go-jose/v3 | 3 | v3 is absent from selected modules, package dependencies, and the Linux AMD64 Native binary. The binary links v4.1.9. |

The two Happy DOM findings matched 20.14.6. The server-side request forgery advisory is fixed in 21.0.0 and the import validation advisory is fixed in 21.0.4. The package-only npm query returned zero matches for 21.0.4. Happy DOM is a Vitest test environment outside the application and Rust container runtime graphs. The root declares it as a development dependency so both existing Vitest 5.1.2 optional peer contexts keep their DOM provider when pnpm resolves from the manifests. The regenerated lock changes only Happy DOM's registry package version and its references. [SSRF advisory](https://github.com/advisories/GHSA-c8p4-j97h-3vg8) · [Import validation advisory](https://github.com/advisories/GHSA-834v-8h66-3h79) · [Maintainer release](https://github.com/capricorn86/happy-dom/releases/tag/v21.0.4)

On the Ubuntu 24.04 AMD64 build VM, integrity-verified Node 26.8.1 and pinned pnpm 11.27.0 regenerated the graph. Frozen lockfile validation passed for all 41 projects and the scoped frozen install passed for 11 projects with lifecycle scripts disabled. All 25 desktop and 40 Snowflake tests passed. Both workspace Vitest contexts also loaded 21.0.4 and passed a disposable DOM test that rendered a button and delivered its click. The DOM fixtures used ordinary local documents.

```sh
pnpm install --lockfile-only --ignore-scripts --no-frozen-lockfile
pnpm install --lockfile-only --ignore-scripts --frozen-lockfile
pnpm --filter fluxer --filter 'fluxer_desktop...' --filter @fluxer/snowflake install --ignore-scripts --frozen-lockfile
pnpm --filter fluxer_desktop test
pnpm --filter @fluxer/snowflake test
pnpm --filter fluxer_desktop exec vitest run --environment happy-dom src/happy-dom-workspace-smoke.test.ts
pnpm --filter @fluxer/snowflake exec vitest run --environment happy-dom src/happy-dom-workspace-smoke.test.ts
```

The two smoke commands used a disposable test file placed in each scratch workspace's src directory. These results cover the dependency graph and test environments. Full client and release verification stay separate.

### Workspace ws remediation

The VM baseline at ed2beb32 resolved ws 8.21.3 only through happy-dom 21.0.4. Happy DOM declares ws ^8.21.0, which accepts 8.23.0. The maintainer fixes CVE-2026-140009 at 8.23.0 on the 8.x line. The public npm advisory response included that finding for 8.21.3 and returned zero matches for 8.23.0. The scoped override updates that single edge, and the lockfile diff retains all unrelated resolutions. This pnpm edge serves the Vitest development environment outside the Rust runtime and reference relay images. [Maintainer advisory](https://github.com/websockets/ws/security/advisories/GHSA-37g9-w4hg-h9qr) · [8.23.0 release](https://github.com/websockets/ws/releases/tag/8.23.0)

On the Ubuntu build VM, the shared build lock serialized verification with integrity-checked Node 26.8.1 and pnpm 11.27.0. The frozen lockfile check covered all 41 workspaces and the scoped frozen install covered 11 projects with lifecycle scripts disabled. The 25 desktop and 40 Snowflake tests passed. A disposable fixture loaded Happy DOM and resolved its own ws 8.23.0. A Happy DOM WebSocket connected to a loopback server using the same resolved package, exchanged a synthetic text echo, and closed cleanly with code 1000 at both ends. These checks cover the development dependency and ordinary WebSocket behavior.

### Workspace glob and minimatch remediation

The baseline resolved glob 13.0.6 through ASAR 4.1.1, JS Beautifier and Typed CSS Modules. The legacy glob 7.2.3 paths ran through Electron Builder's Squirrel package and electron-winstaller, via ASAR 3.4.1 and temp's rimraf 2.6.3. The two tracked minimatch advisories match 10.2.6 and are fixed from 11.0.1 and 11.0.8 respectively. The maintainer's later advisories also cover the baseline's 11.0.10 and require 11.0.12 to clear both. Of the tracked glob findings, the cancellation issue has fixes in 13.0.7 and 14.0.2, while the other two are fixed from 14.0.6. Additional maintainer advisories require 14.0.9 or 15.0.3. [Minimatch ranges](https://github.com/advisories/GHSA-g3hv-75wg-m249) · [Minimatch escape fix](https://github.com/advisories/GHSA-c859-jr93-m5j4) · [Minimatch 11.0.12 floor](https://github.com/isaacs/minimatch/security/advisories/GHSA-49wm-jrhm-7jr8) · [Glob cancellation](https://github.com/advisories/GHSA-3g3m-2fjr-6pw4) · [Glob ignore limit](https://github.com/advisories/GHSA-qxr8-q827-836c) · [Glob legacy range](https://github.com/advisories/GHSA-c6wh-w8c3-cv3g) · [Glob maintainer follow-up](https://github.com/isaacs/node-glob/security/advisories/GHSA-c2rc-mfgr-7g6v)

Glob 14.0.9's default bundle embeds minimatch 11.0.10. The published 15.0.3 bundles include 11.0.12. Both ESM and CommonJS source maps in the frozen install match the separately resolved 11.0.12 source. npm's package-only advisory queries returned zero matches for the exact 15.0.3 and 11.0.12 versions. The pinned Node 26.8.1 meets their engine requirements. The updated consumers use string-returning glob calls, ordinary matching and include or exclude filters. [Glob v15 API changes](https://github.com/isaacs/node-glob/blob/v15.0.3/changelog.md) · [Glob 15.0.3 release](https://github.com/isaacs/node-glob/releases/tag/v15.0.3)

Electron Builder moved from 27.0.0-alpha.8 to alpha.16, the first release in its current prerelease series that both removes the legacy electron-winstaller chain and requests the maintained ASAR and minimatch ranges. The universal ASAR patch was carried to the published universal 3.0.6 package. The existing desktop config's Windows directory target remains selected, with Velopack packaging defined separately. The alpha.16 loader converts the legacy root file rules to fileOptions and logs a migration warning. The tested conversion preserved file selection and resource mappings. The retargeted tar pin and node-gyp patch preserve the earlier tar fix. The lockfile changes outside the desktop chain are the scoped glob and matcher resolutions and the supported ts-morph common patch release admitted by ts-morph. The additional SDK package records belong to Electron Publish. The existing API S3 package snapshots stayed byte-identical. These are workspace and desktop build dependencies outside the published Rust image and reference relay. [Electron Builder releases](https://github.com/electron-userland/electron-builder/releases) · [Desktop config](../fluxer_desktop/electron-builder.config.cjs)

On the Ubuntu build VM, Node 26.8.1 and pnpm 11.27.0 passed frozen lockfile validation across all 41 projects and a frozen install of 14 projects with lifecycle scripts disabled. Ordinary fixtures verified async and sync glob matching, the Electron file matcher and config validation, EditorConfig indentation in the actual JS Beautifier CLI, Typed CSS Modules output, ts-morph source selection, and the paths and bytes of an Archiver ZIP. ASAR creation, listing, extraction and a Linux fixture merge preserved packed and unpacked entries, including a mixed directory. Root ESLint and all 25 desktop tests passed. Full Windows installer creation and a signed macOS universal build remain unverified.

### AT Protocol Zod 4 migration

The remaining Zod 3.25.76 came from eleven packages in the reference API's AT Protocol SDK. The published parent versions still require Zod 3. Each affected parent now explicitly resolves the workspace's Zod 4.6.7. The SDK imports the v4 runtime. Upstream's 4.6.6 fix only changes v4, so switching the SDK to the legacy zod/v3 entry point would retain the vulnerable behavior. The regenerated lock removes the 3.25.76 registry record and changes no workspace importers or existing registry records. The package-only npm query returned the tracked advisory for 3.25.76 and zero matches for 4.6.7. This SDK is outside the Rust and reference relay runtime images. [GHSA-mrhx-c7xc-m3w5](https://github.com/advisories/GHSA-mrhx-c7xc-m3w5) · [Zod 4.6.6 fixes](https://github.com/colinhacks/zod/releases/tag/v4.6.6) · [Legacy v3 status](https://github.com/colinhacks/zod/issues/6653)

Four exact SDK patches preserve arbitrary string keys in the legacy DID service map, partial enum-keyed OIDC claims, validation error wrapping, and the JWK URL validation issue. On the Ubuntu build VM with Node 26.8.1 and pnpm 11.27.0, frozen resolution covered all 41 workspace projects and the frozen API dependency install covered 33 projects. The API typecheck passed on both revisions. A paired local fixture imported all eleven consumer packages, exercised ordinary DID, Lexicon, metadata, OIDC claims and JWK validation, verified an ephemeral ES256 signature, and ran the real Node SDK authorization entry point with in-memory responses for the two metadata fetches. Ordinary rejection decisions and accepted data matched, as did redirect, PKCE and state storage behavior. The fixture made no DNS or network requests and did not exercise a live Bluesky callback. [Zod 4 migration guide](https://zod.dev/v4/changelog)

```sh
pnpm install --lockfile-only --frozen-lockfile --ignore-scripts
pnpm --filter fluxer --filter 'fluxer_api...' install --frozen-lockfile --ignore-scripts
pnpm --filter fluxer_api exec tsc --noEmit --incremental false --pretty false
python3 -B rust-port/security/preflight.py
```

### Native Go JOSE migration

All three tracked advisories apply to Go JOSE v3.0.5, with no fixed v3 release. The v4 patch floors are 4.1.5 for CBC-HMAC processing and JSON parsing, and 4.1.6 for RSA JWK parsing. The Native graph now resolves 4.1.9, using the Smallstep certificates, CLI utilities and crypto versions selected together in Caddy's upstream dependency change. This includes Smallstep certificates pseudo-version v0.30.3-0.20261105213751-6d5a251fbe01 and its required transitive changes. The v2.11.9 Caddy release remains pinned. Its upstream manifest retains a legacy v3.0.5 requirement after the Smallstep migration, so the Native module excludes that exact unused version. None of the new selections substitutes another version for a v3 import. [CBC-HMAC advisory](https://github.com/advisories/GHSA-4w3g-jfj2-cw2q) · [JSON parser advisory](https://github.com/advisories/GHSA-vvm8-gf78-28g4) · [RSA JWK advisory](https://github.com/advisories/GHSA-mgcc-cww5-fp2q) · [Caddy upstream migration](https://github.com/caddyserver/caddy/commit/31f9f0cb99491fdd1a27f82793b78d216c5b2a76)

Go 1.27.4 on Linux AMD64 verified module integrity and a clean tidy diff. The selected module and dependency lists for Native contain JOSE v4 only, and neither other Go workspace module selects v3. The OSV package-only query returned the three tracked CVEs for v3.0.5 and zero for v4.1.9. The CGO-disabled Native build linked Caddy v2.11.9 and JOSE v4.1.9, and its help command ran. Five Native tests passed, including live loopback Caddy routing. The database backup round trip skipped because initdb was unavailable. A local fixture passed ordinary signed claims, CBC-HMAC encrypt/decrypt, and RSA public JWK round trips using ephemeral keys. No public listener or ACME request was used. This verifies the Linux AMD64 Native reference artifact and does not extend to other architectures or the Rust runtime image.

```sh
cd fluxer_native
go mod tidy -diff
go mod verify
go list -m all
go list -mod=readonly -deps -test ./...
CGO_ENABLED=0 go test -mod=readonly -count=1 ./...
CGO_ENABLED=0 go build -mod=readonly -trimpath -ldflags='-s -w' -o /tmp/fluxerd-local-check ./cmd/fluxerd
go version -m /tmp/fluxerd-local-check
```

### Workspace selector parser backports

All three tracked advisories affect both locked versions of CSS What. The published fix is 8.1.0. Released Cheerio-select 2.1.0, CSS Select 5.2.2 and SVGO 3.3.5 require the 6.x package. CSS Select 6.0.0 and SVGO 4.1.0 require the 7.x package. The latest published SVGO and Cheerio-select releases still use those older ranges. CSS What 8 changes its packaging to ESM and CSS Select 7 removes interfaces the released Cheerio-select uses. [CVE-2026-141399](https://github.com/advisories/GHSA-9j36-46c5-8qff) · [CVE-2026-141400](https://github.com/advisories/GHSA-2xp8-p559-r942) · [CVE-2026-141401](https://github.com/advisories/GHSA-4x64-245j-54h4) · [CSS Select 7 release](https://github.com/fb55/css-select/releases/tag/v7.0.0)

The pnpm patches preserve the original package versions, module entry points, types, notices and consumer graph. They incorporate the upstream iterative parser and serializer, name-validation and identifier-escaping changes. Their context was adapted to the older source without importing unrelated 8.x grammar changes. TypeScript 4.6.3 and 5.8.3 reproduced the untouched published CommonJS and ESM JavaScript byte for byte before generating the changed modules for 6.2.2 and 7.0.0 respectively. The frozen lockfile changes consist of the patch declarations and resolved patch references. npm's package-only endpoint still returns all three advisories for the published 6.2.2 and 7.0.0 and returned zero for 8.1.0. This is a local backport, with the scanner findings retained. [Iterative parser](https://github.com/fb55/css-what/commit/bcb0bdb6f01e33b84d19ec02e7ca1a5dd28650a1) · [Iterative serializer](https://github.com/fb55/css-what/commit/f65a6cbdff1adecf999d808c1ce81d991f77d769) · [Name validation](https://github.com/fb55/css-what/commit/b97940b368511f7bc34a905ab9bab5f920b7f1c1) · [Identifier escaping](https://github.com/fb55/css-what/commit/b8420ca444cc569d8ec3950bfa1b5a53945d255d)

The active paths are the application SVG webpack loader, Astro and PostCSS optimization, and the reference MJML/Juice email toolchain. The Rust container and reference relay do not install this npm graph. The two SVGO tarballs also contain prebuilt browser distributions with embedded older parsers. The workspace does not name those exports, and the tested callers use Node entry points that load the patched dependencies. The embedded copies remain outside this fix. A full web or docs production build and an artifact-wide bundle scan remain unverified here. Remove the backports when maintained parent releases resolve a fixed package and their selected entry points have been revalidated. [SVGO 3 build configuration](https://github.com/svg/svgo/blob/v3.3.5/rollup.config.js) · [SVGO 4 build configuration](https://github.com/svg/svgo/blob/v4.1.0/rollup.config.js)

On the Ubuntu build VM (Ubuntu 24.04 AMD64, Node 26.8.1, pnpm 11.27.0) the frozen lockfile check passed for all 41 projects. The five-project install materialized 1,617 dependencies with lifecycle scripts disabled. A disposable fixture exercised both installed module formats, comparing ASTs and round trips for nine ordinary selectors against the identical unpatched release. Both Cheerio versions retained positional filtering, and Juice inlined fixture styles. The actual Fluxer SVGR webpack loader generated the expected typed SVG component. Astro's ESM optimizer and SVGO 4's CommonJS Node optimizer produced identical SVG. The email compiler reproduced the checked-in layout byte for byte, and all 2,021 email tests passed.

```sh
pnpm install --lockfile-only --frozen-lockfile --ignore-scripts
pnpm --filter fluxer --filter fluxer_app --filter fluxer_docs --filter fluxer_api --filter @pkgs/email install --frozen-lockfile --ignore-scripts
pnpm --filter @pkgs/email run html:compile
pnpm --filter @pkgs/email test
python3 -B rust-port/security/preflight.py
```

### Selector code in built release artifacts

This check used source revision **001ea3a47d0612200a658c1c1e250a02a3381157** on the Ubuntu build VM, Ubuntu 24.04 AMD64, Node 26.8.1 and pnpm 11.27.0. Frozen lockfile validation passed for all 41 projects. A clean six-project install verified both CSS What patches in the CommonJS and ESM files. Ordinary selector round trips and SVG stylesheet processing passed through the actual SVGR loader, Astro optimizer and PostCSS-SVGO plugin. Those Node paths use CSS What 6.2.2 and 7.0.0 with the backports applied. The registry browser bundles still contain the original parser. Static controls matched the untouched parser expression and five parser markers in both browser bundles, and the patched expression was absent from those bundles. [SVGO 3 Node manifest](https://github.com/svg/svgo/blob/v3.3.5/package.json) · [SVGO 4 entry points](https://github.com/svg/svgo/blob/v4.1.0/package.json) · [SVGO 4 build](https://github.com/svg/svgo/blob/v4.1.0/rollup.config.js)

| Output exercised | Selector evidence |
| --- | --- |
| Active Rust preview on Linux AMD64 | The exported runtime filesystem had 91 regular files, with zero JavaScript or npm package files. The Rust executable contained none of the parser markers. The exact image passed a discovery request inside a network-disabled container without published ports. |
| Upstream web asset production target | The rootless app-assets build produced 947 scanned files, including 455 Brotli assets checked after decompression. The cached app-dist output added 942 files including 451 source maps for module-origin checks. Neither set matched the browser bundle hashes, parser markers or selector module-source references. Rspack emitted CSS ordering and other build warnings. |
| Upstream docs | The built public client directory (184 scanned files, including 160 HTML pages) and emitted server output (33 files) had no matches. The production dependency tree still contains an exact, unchanged SVGO 4.1.0 browser bundle under server node_modules. The docs static server serves dist/client. Normal Astro optimization uses the patched Node dependency. |
| Upstream TypeScript API | 9,772 scanned production dependency files and 235 generated server files had no matches. The API build passed after restoring the frozen development install following production staging. |
| Upstream desktop | The staged production dependency tree had no matches across 2,060 scanned files. The eventual ASAR, unpacked desktop renderer, signed installers and native packaging were outside this check. |
| Stock browser relay | Its image recipe copies the Node executable and license. Stock renderer assets are a separate read-only bind mount. This check did not obtain or revalidate the previously captured stock renderer. |

The asset inventory used hashes of the two known browser bundles, a threshold of four co-occurring parser markers, package paths and source-map origins. The exact controls were SHA-256 308ce102809fce37a7d3846711b79aad359a755feef97194113cd105e3f4499c for SVGO 3.3.5 and 76a415be3ead7a8b0e109c77b7b20cec478c46fe8a09a1b1ad42a80ecd91b0ee for SVGO 4.1.0. The inherited docs server package therefore still carries stale code even though it was absent from the tested browser and emitted server files. The active Rust image and the tested web outputs have no identified copy. The three version-based findings remain reported. This local check covers the artifacts and module paths listed above.

The local rootless AMD64 Rust build used the active preview workflow's Dockerfile and source revision label. Trivy 0.76.2 passed the exact Docker archive with zero scanner findings and a validated CycloneDX SBOM. The advisory DB was fresh at 2026-12-11T19:05:46.652929Z. The scanner and the separate runtime smoke used the same local image. An ARM64 rebuild and scan at this revision remain unverified.

| Image identity | SHA-256 |
| --- | --- |
| OCI manifest | 2aff0fe534720c3e240b5b6ec2c48961ae3d08888bd5cb0c6f380e79f813fb18 |
| Image config | 0556b7208cad8e0a55ca395e2dd71da2b58eb777164b39e62ae10d6161067dda |
| Saved Docker archive | aaf32a0682c8fb0ed08418ad6dd9eaf5637a4f0bb9750ad05a817b1d17cb574a |

Reproduce the production dependency staging with the inherited Dockerfiles' pnpm deploy command, using a separate output directory per filter. The renderer stages below are artifact targets that start no listener. Use an isolated checkout of the audited revision and a verified user-owned rootless engine.

```sh
pnpm install --lockfile-only --frozen-lockfile --ignore-scripts
pnpm --filter fluxer --filter fluxer_app --filter fluxer_docs --filter fluxer_desktop --filter fluxer_api --filter @pkgs/email install --frozen-lockfile --ignore-scripts
pnpm deploy --legacy --filter=fluxer_docs --prod --config.allow-unused-patches=true --ignore-scripts "$scratch/docs-production"
ASTRO_TELEMETRY_DISABLED=1 FLUXER_DOCS_ENDPOINT=http://127.0.0.1:18749 FLUXER_DOCS_SEARCH_INDEXING=true pnpm --filter fluxer_docs run build
docker --host "unix:///run/user/$(id -u)/docker.sock" buildx build --platform linux/amd64 --target app-assets --output "type=local,dest=$scratch/web-output" -f fluxer_app_proxy/Dockerfile .
docker --host "unix:///run/user/$(id -u)/docker.sock" buildx build --platform linux/amd64 --target app-dist --output "type=local,dest=$scratch/web-source-maps" -f fluxer_app_proxy/Dockerfile .
python3 -B rust-port/security/preflight.py --archive amd64 "$scratch/rusty-fluxer-amd64.tar" --image-revision 001ea3a47d0612200a658c1c1e250a02a3381157
```

### Docs server selector dependency packaging

The docs server now removes SVGO's standalone browser bundle from the production dependency staging directory before copying it into the runtime image. Astro continues to load SVGO's Node entry points, which use the backported CSS What dependency. The server's Node modules and licenses remain intact. The three CSS What advisories still match the workspace by version. Other SVGO distributions are outside this image check. [SVGO package exports](https://github.com/svg/svgo/blob/v4.1.0/package.json) · [SVGO build configuration](https://github.com/svg/svgo/blob/v4.1.0/rollup.config.js)

The rootless Linux AMD64 build ran the docs Dockerfile with its frozen workspace install and `pnpm deploy --prod`. The staging log confirmed removal of the SVGO 4.1.0 browser bundle. An inventory of all 10 shipped layers and 34,453 regular-file entries found neither known stale browser bundle, using file paths and both known SHA-256 controls. It found no earlier-layer copy hidden by a deletion marker. The patched Node parser remained present. A network-disabled container with no published ports served its health route, the documentation index, and a same-origin stylesheet. SVGO's CommonJS entry point and Astro's ESM optimizer both inlined a style in the same ordinary SVG fixture.

| Verified artifact | SHA-256 |
| --- | --- |
| OCI manifest | 9fb9b0645a20bed18e2ae01a0142df24cd4f6478a48d4da105f6b5877b9e5674 |
| Image config | db2071e9e22aeb48eecdba6ddca2b5377befeda2bb1df179080126804cf81526 |
| Docker archive | 82ae78b02326ddd6a44740c1a5df24fb45c2a730ea83d9e7401604e49883bac2 |

ARM64 and the complete stock-client release gate remain unverified by this check.

### Integrated localhost artifacts

The combined native AMD64 deployment ran the exact Rust backend built from `7b8b07ef775ad4ed43e5af5025957579bf3fa800`. Its release-test target ran from that revision with an uncached test stage and passed 93 tests with three feature-dependent tests ignored. Trivy 0.76.2 used its database updated at `2026-12-11T01:20:18.653126441Z`. It produced CycloneDX 1.7 SBOMs and reported zero package findings in the three exact saved archives below. The runtime services, including the one-shot migrator, resolved these same image pins in both Compose projects.

| Image | Repository-qualified local pin | Inventoried packages |
| --- | --- | --- |
| Rust backend and migrator | `localhost/rusty-fluxer-morning@sha256:27d081a397f7c6d685486be34c702ac911de2b810ff565d2274ec04fd3a6c48c` | 16 Alpine and 175 Cargo |
| Hardened PostgreSQL 17.12 | `localhost/rusty-fluxer-postgres@sha256:716ca9998eac59f96b08a7cd2ec70ced6adfbc129cdcd3816f6bbabb3586db87` | 46 Alpine |
| Stock renderer relay | `localhost/rusty-fluxer-stock-relay@sha256:a12dc4a35fa1c6a84d7b410440473caab4184cab3850a9b61b311a82a3b16f60` | 19 Alpine |

The image configuration digests, in the same order, are:

```text
sha256:fb1ab93911361f1034e47eba8c74fae5c727885f8d3663f5cf6e833eaec9562c
sha256:52506dec09dc5428aceb3b95286535d66d4081c228de0de25bf1a29b239d7c99
sha256:c303cbb56c093d0a2cee22eb258e461a077a82804f36f8df61a3bc1ec32a175c
```

The relay runtime reported Node 24.24.0, OpenSSL 3.5.10 and Undici 7.30.4. Version checks on these bundled components and PostgreSQL complement the APK inventory. The read-only stock renderer snapshot was verified by digest. Its bundled JavaScript has no separate dependency scan in this gate. The localhost profile uses no public ingress or ACME proxy. Only native AMD64 runtime archives were scanned for this checkpoint.

The packaging source passed both Gitleaks gates, all 20 policy tests, Actionlint, Hadolint and seven Helm render checks with strict lint. RustSec audited 232 lockfile dependencies with zero vulnerabilities and retained the two existing unmaintained dependency warnings. The integrated runtime checked actual admin isolation, first-owner replay refusal, persisted blocking, nonmember and attachment access denial and post-restart access through the same pinned images. [Integrated runtime evidence](PARITY.md#integrated-localhost-candidate)

### Durable read-state runtime

The exact local native AMD64 image at `6cad06ceeba30a33a224f30f7603187b96c8d866` uses manifest digest `sha256:0751f091dfcff21428cc951bad401cece31c0aa5a57fd4ca779fdcaf28eaa4fa` and image configuration digest `sha256:b6cb7eb5929299cff8d1321e7c37fa6003971a6440dc56205951bf3ce1ed59b5`. Trivy 0.76.2 used the database updated at `2026-12-11T01:20:18.653126441Z`. It found zero advisories across 16 Alpine packages and 175 linked Rust packages and produced a 193-component CycloneDX 1.7 SBOM. PostgreSQL and the stock renderer relay retained the preceding integrated deployment's pins.

Source verification used RustSec advisory DB `9af89d8dc6de67777f9d58b78106c8add835ea2b`. It audited 232 lockfile entries with zero vulnerabilities and the same two unmaintained dependency warnings. Gitleaks tracked-source and change-range scans, all 20 policy assertions and all seven Helm render checks passed. The local test uses the migration's ordinary account foreign key and a scoped runtime role that can change the cursor and mention count. It keeps unrelated accounts, out-of-scope channels and now-hidden history out of acknowledged rows, READY and later replay. [Read-state validation](PARITY.md#durable-ordinary-read-state)

### Unicode guild reaction runtime

The exact local native AMD64 image from `bf8f3e1734e727216b08613d60513adbc954c64e` has manifest digest `sha256:d5eeb5db7428a8db6e73feae65304eed4d3981d5fd03acf5d4fb0c560c9be2b3` and configuration digest `sha256:72bf570d508df17fc251713711ff0e88ce4af203f8162ab534c2defd96bece55`. Trivy 0.76.2 used the locally cached advisory DB updated at `2026-12-11T01:20:18.653126441Z`. It found zero advisories across 16 Alpine and 175 linked Rust packages and generated a 193-component CycloneDX 1.7 SBOM.

The Rust lockfile is unchanged from the read-state checkpoint. Its RustSec result carries forward from that exact lockfile. The image adds the static set of 5,301 Unicode emoji sequences derived from pinned `emoji-regex` 11.0.0 and Fluxer's regional-indicator rule. It retains the MIT notice. This data adds no JavaScript runtime or Rust dependency. The offline tracked-source and change-range Gitleaks checks, Actionlint, Hadolint, all 20 policy tests, strict Helm lint and all seven Helm renders passed. [Unicode guild reaction validation](PARITY.md#unicode-guild-reactions)

### Browser setup runtime

The native AMD64 image from `d5cd6da382fda6b90c70c01ad6f3e7a4a23214e3` has manifest digest `sha256:1d3c3f8036660efbe008c02c36ecde737c62237e94d530c8155867107dc2aaac` and configuration digest `sha256:42703d761d6a4b9ad0575ad12a2bfa9840bb54e369d442340f7730f8a42d538a`. Trivy 0.76.2 used the local advisory database updated at `2026-12-11T01:20:18.653126441Z`. It reported zero advisories in 16 Alpine packages and 175 linked Rust packages and produced a 193-component CycloneDX 1.7 SBOM. The wizard adds no package dependencies. Offline source, tracked and range secret scans, 20 policy assertions, strict Helm lint, and seven chart renders passed. The Rust lockfile matches the prior locally audited version. [First-run validation](PARITY.md#stock-browser-first-run-setup)
