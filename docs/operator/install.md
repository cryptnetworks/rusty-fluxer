# Install and first run

Choose a profile before choosing a deployment method. The [published preview](../../rust-port/RELEASE.md) serves discovery and OpenAPI only. Use a separate project and synthetic data for the [PostgreSQL candidate](../../deploy/postgres/README.md). These are not production installation steps.

## Requirements

- The preview builds Linux amd64 and arm64 images. Check that the selected **image digest** actually includes your architecture; do not infer support for a given native host, NAS, or an unpublished candidate from the preview manifest.
- Use a container engine for the preview; the optional Compose HTTPS profile requires Docker Compose 2.33.1 or later. For Kubernetes use Helm and a private test namespace.
- Native development uses the version in [rust-toolchain.toml](../../rust-toolchain.toml), a linker, and a C compiler for zstd. Follow the [native development runbook](../../rust-port/README.md) rather than installing the full upstream platform.
- A PostgreSQL candidate additionally needs a compatible app image, a new private database and matching CA, distinct migration/runtime logins, and storage for database backups. The localhost browser bundle also needs pinned stock web assets. Do not use the discovery-only image as the candidate.

## Run the discovery preview with Compose

From the repository root, on a disposable project:
~~~sh
docker compose -p rusty-fluxer-docs -f deploy/compose/compose.yaml config --quiet
docker compose -p rusty-fluxer-docs -f deploy/compose/compose.yaml up -d --wait
curl --fail --show-error http://127.0.0.1:8088/.well-known/fluxer
curl --fail --show-error http://127.0.0.1:8088/openapi.json
docker compose -p rusty-fluxer-docs -f deploy/compose/compose.yaml stop
~~~
The base Compose file binds to host loopback. If 8088 is already in use, set RUSTY_FLUXER_HTTP_PORT to a free port and use it in both checks. The discovery example contains loopback endpoints; fetching it proves only discovery, not client sign-in or database health. The [Compose guide](../../deploy/compose/README.md) also covers alternative image references, certificate staging, proxy and rollback. The [preview release guide](../../rust-port/RELEASE.md#run-a-local-container) covers a direct Docker run and the native preview build.

## Render the Helm preview

~~~sh
helm lint deploy/helm/rusty-fluxer
helm template rusty-fluxer-docs deploy/helm/rusty-fluxer \
  --namespace rusty-fluxer-test
~~~
Default values render a single discovery Deployment and a ClusterIP Service, not a public ingress or a database. Use an exact image digest appropriate for your intended profile. In the opt-in redb profile use an existing Secret and exclusive PVC; in the external PostgreSQL profile provision the database and role-specific Secrets first. Both stateful profiles require private loopback access and do not install a public app Service. See [chart instructions](../../deploy/helm/rusty-fluxer/README.md) before applying anything.

## Start a clean PostgreSQL candidate and use the browser

1. Read the [clean-instance runbook](../../deploy/postgres/README.md#run-a-clean-instance). Use a new project, names, mounts and database. Build the candidate from a fixed revision and record the output digest. Keep the migration and runtime connections separate.
2. Use the [localhost bundle](../../deploy/postgres/LOCALHOST.md) if you want the actual stock web app. Follow the bundle's discovery, origin, and browser entry points exactly. The renderer is a separate pinned artifact; it does not come from the Rust binary.
3. Validate discovery and the database storage probe on the candidate before opening the wizard. An uninitialized candidate has no users or admin. Obtain the short-lived setup token from the private operator path, then complete the [browser first-run setup](../../deploy/postgres/LOCALHOST.md#complete-first-run-setup-in-the-browser). Do not seed fixture accounts to make a real install work.
4. After setup verify ordinary sign-in and an allowed, supported workflow in the candidate. Confirm an ordinary account cannot administer the instance. If completing setup changed discovery or instance configuration, keep the public preview and other operators' instances untouched.
5. Keep this candidate isolated. A working HTTPS certificate, welcome page, or login does not prove chat, voice, backups, or production readiness.

## Deployment modes not qualified

Do not follow upstream systemd or rexctl instructions for this port. Distribution packages, NAS/panel installers, rootless Podman/Quadlet, and vendor-specific cluster installers are not documented here as working profiles. Standard Compose/Helm templates do not certify any named hosting platform. [Compatibility and release requirements](compatibility.md)
