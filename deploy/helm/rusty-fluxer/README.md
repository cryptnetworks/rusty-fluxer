# Rusty Fluxer Helm chart

The default release serves discovery and the pinned OpenAPI document from a ClusterIP Service on port 8088. It starts with the image's built-in preview discovery document. Supply an exported discovery document through an existing ConfigMap or Secret when clients need real instance URLs. Use the resource's `discovery.json` key or set `discovery.key` to its key name. Restart the Deployment after changing the document because the process reads it on startup.

```sh
helm lint deploy/helm/rusty-fluxer
helm template rusty-fluxer deploy/helm/rusty-fluxer
```

Set `image.digest` to a `sha256:<64 lowercase hex characters>` registry digest for a repeatable image reference. Set `imagePullSecrets` to a list of existing Secret name objects if the registry requires authentication. To enable the optional Ingress, set `ingress.enabled=true` and `ingress.host`. Set `ingress.className` and `ingress.tlsSecret` when needed. Use the same external origin in the mounted discovery document.

For automatic Let's Encrypt renewal, use the optional DNS-01 Certificate with an existing cert-manager Issuer or ClusterIssuer. The [DNS-01 runbook](DNS01.md) covers staging, production, rollback and Cloudflare and Route 53 credentials. Linux hosts outside Kubernetes can use the [standalone Compose profile](../../compose/README.md).

## Disposable installer lifecycle smoke

`lifecycle_smoke.py` uses one new, randomly named [kind](https://kind.sigs.k8s.io/) cluster. It never uses the active Kubernetes context. The cluster API binds to IPv4 loopback and the script accepts no external kubeconfig, chart override or exposure settings.

Prerequisites: Python 3, existing Helm, kubectl and kind, a working local `rootless` Docker context on a [rootless-capable Linux host](https://kind.sigs.k8s.io/docs/user/rootless/), and three already-loaded local images. Use the architecture-appropriate kind node image and distinct tags for the previously tested and candidate Rusty Fluxer images. Supply each image's full Docker ID and the two application images' OCI config digests from the exact build receipts. Determine the latter by hashing the config blob referenced by `Config` in the single-image `docker save` archive's `manifest.json`. An engine image ID may instead refer to an image manifest; it is not a substitute for the config digest. Do not reuse mutable tags from unverified builds. The script verifies local IDs and loaded application config digests and does not pull images itself.

```sh
python3 -B deploy/helm/rusty-fluxer/lifecycle_smoke.py --create-disposable-kind \
  --node-image "$NODE_TAG" --node-id "$NODE_IMAGE_ID" \
  --previous-image "$PREVIOUS_TAG" --previous-id "$PREVIOUS_IMAGE_ID" --previous-config-id "$PREVIOUS_CONFIG_ID" \
  --candidate-image "$CANDIDATE_TAG" --candidate-id "$CANDIDATE_IMAGE_ID" --candidate-config-id "$CANDIDATE_CONFIG_ID"
```

The smoke installs the default chart with the previous image, upgrades to the candidate image, and rolls back to Helm revision 1. Each step checks for a new ready pod with the expected local image, a private ClusterIP and working discovery and OpenAPI endpoints. It deletes only the cluster it created. This exercises the default, stateless installer path; it does not demonstrate a previous chart version upgrade, database backup/restore, migration rollback, or production ingress. Those require separate release evidence. The offline guard tests below use fake tools and do not establish a real cluster pass.

```sh
python3 -B -m unittest discover -s deploy/helm/rusty-fluxer -p test_lifecycle_smoke.py
```

## Memory

The default chart starts one discovery and OpenAPI container. It installs no storage service, volume, worker or sidecar. The chart requests 64 MiB and limits the container to 256 MiB. The bounded regression requires a peak cgroup charge of at most 64 MiB and a sampled working set of at most 32 MiB while completing every request and recovering without an OOM or restart. The gated run measured 31.03 MiB peak cgroup charge and 11.25 MiB peak working set on native AMD64 at half a CPU, and 56.70 MiB and 25.64 MiB on emulated ARM64 at one CPU. Optional local auth uses the same container and an existing PVC for redb. It needs a separate memory baseline. See the [memory baseline](../../../rust-port/MEMORY.md) for all attempts, measurements and commands.

## Disposable local auth

Local auth requires an exported username-mode self-hosted discovery document with email, CAPTCHA and SSO disabled, an existing accounts Secret, and an existing PVC. The default accounts key is `accounts.json`. Its format is described in the [local auth runbook](../../../rust-port/README.md#compare-authenticated-http-requests). Use disposable credentials and a dedicated PVC writable by UID or group 65532. The Deployment uses a single replica and replaces the pod before starting its successor to preserve redb's exclusive access. It listens on pod loopback and renders only the Deployment.

```sh
helm template rusty-fluxer deploy/helm/rusty-fluxer \
  --set discovery.existingConfigMap=disposable-discovery \
  --set localAuth.enabled=true \
  --set localAuth.accountsSecret=disposable-accounts \
  --set localAuth.existingClaim=disposable-sessions
```

If an isolated test release is installed, use pod port-forwarding and bind the local listener to loopback.

```sh
kubectl port-forward --address 127.0.0.1 deployment/rusty-fluxer 8088:8088
```

## External PostgreSQL

Use a PostgreSQL-capable application image and set `postgres.enabled: true`. Select the tested image digest when rendering. The earlier discovery preview image lacks the PostgreSQL routes. The chart uses one `Recreate` Deployment and opens port 8088 on pod loopback. PostgreSQL holds the exclusive application lease. The chart creates no Service, Ingress, Certificate, PVC, or database in this mode.

Provision an empty database with the `rusty` and `rusty_migrations` schemas and distinct migration and application logins. Let the migration role own the schemas. Give the runtime role data access in `rusty` and read access to the migration ledger. Use the role and schema grants in the [standalone provisioning example](../../postgres/init.sh) as a reference for the database administrator.

Supply the existing Secrets in the release namespace. Their names and selected file keys belong in the values file. Store each PostgreSQL connection string in its own Secret using the corresponding role. The connection hostname must match the database certificate, and the CA Secret must contain its trusted CA certificate. Only the required files are projected into each pod under mode `0440`. [Kubernetes projected volumes](https://kubernetes.io/docs/concepts/storage/projected-volumes/)

| Values | Purpose |
| --- | --- |
| `postgres.runtimeSecret`, `postgres.runtimeKey` | Runtime connection file. The default key is `postgres.conf`. |
| `postgres.caSecret`, `postgres.caKey` | Database CA file. The default key is `ca.crt`. |
| `postgres.migrationJob.connectionSecret`, `postgres.migrationJob.connectionKey` | Separate migration connection file. The default key is `postgres.conf`. |
| `discovery.existingConfigMap` or `discovery.existingSecret` | Username-mode self-hosted discovery document with email, CAPTCHA and SSO disabled. Set `discovery.key` for a custom key. |
| `postgres.operatorEnabled`, `postgres.operatorOrigin` | Optional operator console under `/admin` on its own pod-loopback listener at 8089. Use an exact `http://127.0.0.1:<port>` origin matching the operator port-forward. |

Example `postgres.values.yaml` containing Secret references and an opt-in operator origin:

```yaml
discovery:
  existingConfigMap: rusty-discovery
postgres:
  enabled: true
  runtimeSecret: rusty-db-runtime
  caSecret: rusty-db-ca
  operatorEnabled: true
  operatorOrigin: http://127.0.0.1:8089
  migrationJob:
    connectionSecret: rusty-db-migrator
```

### Apply migrations

Run the application image with `--migrate` using the migration connection and trusted CA. The chart can render a standalone Job for that command. The Job is off by default, runs once without retries or a Helm hook, and mounts only the migration Secret and CA. Before an upgrade, stop the existing application and wait for its pod to terminate and release the database lease. Preserve the database backup and the previous image and values before migrating.

```sh
helm template rusty-fluxer deploy/helm/rusty-fluxer -n rusty-fluxer-test \
  -f postgres.values.yaml --set-string image.digest="$IMAGE_DIGEST" \
  --set postgres.migrationJob.enabled=true \
  --show-only templates/postgres-migration-job.yaml > migration-job.yaml
kubectl -n rusty-fluxer-test apply -f migration-job.yaml
kubectl -n rusty-fluxer-test wait --for=condition=Complete job/rusty-fluxer-migrate --timeout=120s
```

Inspect the Job logs if the migration fails. Resolve the cause and remove the completed or failed Job before creating its replacement. Use the normal app values without the migration Job flag when installing or upgrading the Deployment. If rollback requires a previous schema, restore the corresponding database backup and pair it with the previous application image.

### Check the application

Render the runtime profile and inspect its single private Deployment before applying it. Discovery is the startup and liveness probe. Readiness checks `/_health/storage` through pod loopback. The deployment starts without importing demo accounts or guilds.

```sh
helm template rusty-fluxer deploy/helm/rusty-fluxer -n rusty-fluxer-test \
  -f postgres.values.yaml --set-string image.digest="$IMAGE_DIGEST"
kubectl -n rusty-fluxer-test port-forward --address 127.0.0.1 \
  deployment/rusty-fluxer 8088:8088
curl --fail http://127.0.0.1:8088/.well-known/fluxer
curl --fail http://127.0.0.1:8088/_health/storage
```

When the operator console is enabled, forward its separate listener and open `http://127.0.0.1:8089/admin`. Change the forwarded local port and `postgres.operatorOrigin` together when needed. Restrict pod port-forward access to authorized operators. [Kubernetes port-forwarding](https://kubernetes.io/docs/reference/kubectl/generated/kubectl_port-forward/) · [Kubernetes probe behavior](https://kubernetes.io/docs/concepts/workloads/pods/probes/)

```sh
kubectl -n rusty-fluxer-test port-forward --address 127.0.0.1 \
  deployment/rusty-fluxer 8089:8089
```

With Helm and the existing Python YAML and `jsonschema` test dependencies, run `python -B deploy/helm/rusty-fluxer/test_postgres.py` for offline renders and rejection checks. This requires no cluster or database.
