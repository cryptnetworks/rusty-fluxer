# PostgreSQL image privilege drop

The derived image uses the official PostgreSQL 17.12 Alpine 3.25 index pinned in the [Dockerfile](Dockerfile). Its AMD64 and ARM64 manifests point to the same Docker Library source revision, `d01214e73b32f5c9795c54fc70ee169fbb9ea03d`. The image keeps the upstream PostgreSQL binary, initialization files, data volume, entrypoint, and stop signal. [Official image](https://hub.docker.com/_/postgres) · [Pinned Docker Library source](https://github.com/docker-library/postgres/tree/d01214e73b32f5c9795c54fc70ee169fbb9ea03d)

The native AMD64 base-image scan localized the critical and high findings to the Go runtime linked into `/usr/local/bin/gosu`. This build removes that executable from the merged image filesystem. Both upstream startup scripts are checksum-checked before changing their single privilege-drop call to Alpine's signed `su-exec=0.3-r0` package. `su-exec` resolves the `postgres` user, sets its supplementary groups, group ID, user ID and home, and replaces itself with the startup script. The build checks that the resulting command uses UID and GID 70, group 70 and `/var/lib/postgresql` as its home. The Docker Library scripts still prepare directory ownership as root and run initialization and PostgreSQL as `postgres`. [Alpine packaging recipe](https://github.com/alpinelinux/aports/blob/3.25-stable/main/su-exec/APKBUILD) · [su-exec 0.3 implementation](https://github.com/ncopa/su-exec/blob/v0.3/su-exec.c)

Build for the local platform before using the corresponding Compose profile. Use `linux/arm64` in place of `linux/amd64` on an ARM64 host.

```sh
docker buildx build --platform linux/amd64 --load \
  --tag localhost/rusty-fluxer-postgres:17.12-hardened-local \
  --file deploy/postgres/Dockerfile deploy/postgres
```

The derived image retains the official base layers as provenance. Run the image scanner against the derived runtime filesystem after a build. Use a fresh test volume to verify cold initialization, then restart the same test volume and check that initialization is skipped. Verify certificate hostname and CA trust with a TLS client as well as the configured readiness probe. The existing project entrypoint still stages the TLS key into its protected tmpfs before handing off to the patched upstream entrypoint.

## Local validation

The native Linux AMD64 image `sha256:716ca9998eac59f96b08a7cd2ec70ced6adfbc129cdcd3816f6bbabb3586db87` initialized a fresh labeled volume using the project bootstrap scripts. PostgreSQL 17.12 ran as UID and GID 70, and the staged server key retained mode `0600` and ownership `70:70`. The readiness probe passed. `psql` with `sslmode=verify-full` accepted the disposable CA and IP SAN. HBA rejected plaintext, certificate verification rejected a mismatched hostname, and the runtime role was denied schema DDL. A warm restart skipped initialization, retained a migration-role test row, and recovered readiness. The test container had no Docker network, host port, or shared data and was removed with its disposable files and volume. The official ARM64 base and signed ARM64 package were located. Runtime checks ran on AMD64.

An offline Trivy 0.76.2 scan of the exact AMD64 image used the cached database updated on December 10, 2026, at 8:20 p.m. Eastern. The scan inventoried 46 APK packages and reported zero critical or high findings and zero findings overall. The same scan baseline on the official image reported one critical and 25 high findings in the bundled Go binary. The derived image scan discovered no Go binary target. Trivy coverage here is the package and language inventory. The PostgreSQL server executable is built from source upstream and requires separate PostgreSQL advisory tracking. [PostgreSQL 17 security advisories](https://www.postgresql.org/support/security/17/)
