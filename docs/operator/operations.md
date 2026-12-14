# Architecture and operations

## Request paths and data

| Component | Boundary | Durable state |
| --- | --- | --- |
| Preview Rust process | HTTP discovery and pinned OpenAPI. No sign-in just because the spec lists an auth route. | Supplied discovery JSON; the binary loads it at start. |
| Local-auth Rust process | Numeric loopback HTTP and selected live Gateway behavior for synthetic accounts. | Account fixture and redb session file; detached Gateway replay lives in memory and does not survive restart. |
| PostgreSQL Rust process | Application HTTP/Gateway, storage readiness and optional private operator listener. Single application lease. | The Rust application and migration schemas in PostgreSQL. This is not an upstream database import target. |
| Browser renderer | Optional, separately pinned stock artifacts and isolated relay. The app uses the candidate's advertised API/Gateway origins. | Browser-local state is not a database backup. Match renderer revision and origin before comparing client behavior. |
| Attachment service | Optional local filesystem profile, served by Rust behind application and channel permissions. | Matching dataset marker, object files, metadata in PostgreSQL, and separate link-signing key. |
| TLS edge | Standalone discovery-only Compose or Helm profile. DNS-01 does not supply an app backend. | Protect TLS and ACME data as private key material. |

For service diagrams, commands and component exclusions see the [PostgreSQL inventory](../../deploy/postgres/README.md#service-inventory) and the [localhost bundle](../../deploy/postgres/LOCALHOST.md). No claim of automatic failover, replicas sharing a volume, or compatibility with an upstream backup.

## Health and trouble isolation

| What you see | Next useful check |
| --- | --- |
| Connection refused or wrong service | Confirm the chosen Docker/Helm profile, intended local bind, forwarded port and running pod/container. Do not remove a loopback boundary to get a health check to succeed. |
| Discovery succeeds but sign-in is unavailable | Check which image is running; the published preview is discovery-only. On a candidate inspect the stored instance state and verify the browser discovered the intended backend. |
| Browser loads but does not connect | Compare advertised API/Gateway origin and path with the pinned relay and browser origin. Confirm the login and WebSocket paths separately. Do not use an upstream renderer build with an unverified backend. |
| PostgreSQL readiness fails | Check the separate storage probe, certificate hostname and CA, runtime connection file, schema ledger and storage lease. Resolve the first error in the correct project's logs; don't disable TLS or start a second app process. |
| First-run owner exists and wizard will not reopen | Restoring the database also restores setup state. Use the documented administrative path; do not restore an unrelated database, reuse a setup token, or remove authentication. |
| Attachment unavailable | Confirm attachment mounts and the correct dataset pairing, authorization and allowed format/size. Do not point the app at a different volume merely to make startup pass. |
| Calls connect but audio is absent | The ordinary PostgreSQL profile does not run the media server. A usable chat or connected web UI does not prove media, TURN, video, or production voice. |

For the published preview use an actual GET against `/.well-known/fluxer` and `/openapi.json`. The PostgreSQL candidate also exposes `GET /_health/storage` on loopback: 204 indicates a healthy storage check and 503 an unavailable check. For browser behavior, verify with a nonoperator test account. Use targeted, sanitized logs; never include connection files, session tokens, raw backups, or user content in reports.

## Backup, restore and upgrade

1. **Inventory:** Record the exact image/binary, migration set and trusted configuration. Keep the previous deploy settings. The published discovery preview is stateless; preserve the configuration and any separate certificate state. The local redb test profile uses synthetic inputs and a dedicated session file; keep a consistent copy only with its writer stopped.
2. **Quiesce for a candidate backup:** Stop the candidate app and its renderer relay in the intended isolated project, not the database. Prevent concurrent writes from any other app process. Take a PostgreSQL logical backup of the Rust application and migration schemas with a scoped role. If attachments are enabled, also snapshot the entire matching attachment volume and maintain the protected signing-key backup. Treat all backed-up data as sensitive.
3. **Prove restore somewhere separate:** Use a new database and volume with matching roles and ownership. Test with the matching binary before changing any live connection. Confirm expected state, sign-in, and original attachment checksums where applicable. A successful dump is not a restore test.
4. **Upgrade:** Compare migrations before changes. On the candidate, stop the app to release its database lease, then use only the one-shot migration command or Helm Job with its migration credential. Check the migration result before starting the runtime. Verify discovery, storage, ordinary sign-in and rehearsed workflows on the new build.
5. **Roll back:** Use the previous binary and matching pre-upgrade database and attachment snapshot when the schema changed. A binary-only rollback is not established. Account for writes after the backup before replacing anything. Preserve both snapshots until verification.

[Candidate maintenance steps](../../deploy/postgres/README.md#check-and-maintain) · [Attachment backup](../../deploy/postgres/README.md#attachment-backup-and-rollback) · [Helm migration Job](../../deploy/helm/rusty-fluxer/README.md#apply-migrations)

## Security and support

Keep accounts, database access, admin listener and certificates scoped to the intended environment. Discovery-only DNS-01 is not authorization for publishing an authenticated candidate. Use separate database credentials and restrict files to the service that reads them. Encryption in transit, TLS at an edge, attachment signing, encryption of disks and backups, and end-to-end encryption are different guarantees; do not infer one from another. Report suspected security issues with the affected revision and sanitized details, without posting secrets or real data. [Security verification guide](../../rust-port/SECURITY.md)
