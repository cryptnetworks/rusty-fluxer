# Rusty Fluxer PostgreSQL deployment candidate

The default Compose configuration starts with an empty application database. It creates no users, roles in the application, guilds, messages or administrator. It provisions separate database roles and runs the Rust migration command before starting the Rust application. The operator console uses its own authentication and listens on a host loopback port. A separate [localhost bundle](LOCALHOST.md) combines this profile with the pinned web renderer and private attachment volume.

## Service inventory

| Component | State |
| --- | --- |
| Rust API and Gateway | One candidate binary. PostgreSQL supports scoped sessions, token revocation, selected guild and channel operations, text history, channel search and consented one-to-one text DMs. Live delivery follows channel authorization. A clean deployment starts with no ordinary accounts, guilds or private channels. Once the first owner finishes setup, optional open registration creates ordinary password accounts. |
| PostgreSQL 17 | Internal TLS and SCRAM, one scoped runtime role and one migration role, bounded server resources, a named database volume, and versioned schema. The PostgreSQL server is built by the upstream Docker library. The derived local image replaces the unpatched bundled Go privilege helper with Alpine's pinned su-exec. |
| Operator console | Separate private listener, short-lived setup-token issuance, independent admin sessions, and live read-only status/configuration. No default account. The first-run wizard saves supported instance settings through the Rust API. Upstream OAuth/PKCE and MFA/SSO remain unsupported. |
| Stock web renderer | The localhost bundle serves unchanged pinned assets and uses Rust for setup, account creation, chat and Gateway. The base PostgreSQL Compose file starts the operator console and API. Add the localhost renderer profile for browser onboarding. |
| TLS ingress | DNS-01 discovery-only deployments remain available through [Helm](../helm/rusty-fluxer/DNS01.md) and [standalone Compose](../compose/README.md). The PostgreSQL profile publishes only the operator console on loopback. It starts no ACME client. |
| Ordinary attachments | Optional volume-backed Rust filesystem profile. The same Rust process serves authenticated multipart uploads, private originals and bounded WebP previews for supported images. |
| Object storage, dedicated media, voice, external search, broker/workers, email and external identity providers | Application integration remains open. This deployment starts none of these services. |

Pinned upstream runs PostgreSQL 17 through its monolith. The Rust migrations use their own schema and require a Rust database. Migration 009 adds an integrated PostgreSQL index for channel message search. Presigned attachment finalization, background queues, dedicated media processing and LiveKit voice remain outside the PostgreSQL deployment profile. [Port parity matrix](../../rust-port/PARITY.md)

## Run a clean instance

Use an isolated project and new private directory. The Compose application and operator console run non-root. Before starting, prepare a local Rust image and locally build the derived PostgreSQL image. The private preparation command uses an existing OpenSSL executable to generate a local database CA and scoped database credentials. Operators can instead supply existing TLS trust material and connection files. PostgreSQL checks the server name against the mounted CA. The PostgreSQL server accepts TCP only over TLS. Keep live secret files outside source control and readable by the relevant container identities alone.

```powershell
$project = 'rusty-fluxer-clean-candidate'
$root = Join-Path ([Environment]::GetFolderPath('MyDocuments')) 'Rusty Fluxer Deployment Candidate'
$tag = 'localhost/rusty-fluxer-postgres-app:local'
$revision = (git rev-parse HEAD).Trim()
$epoch = (git show -s --format=%ct HEAD).Trim()
docker buildx build --platform linux/amd64 --target runtime --provenance=false --sbom=false --load `
  -f rust-port/Dockerfile --build-arg "OCI_REVISION=$revision" --build-arg "SOURCE_DATE_EPOCH=$epoch" -t $tag .
python -B deploy/postgres/prepare-local.py $root --image $tag --operator-port 18201
$compose = @('compose','--project-name',$project,'--env-file',(Join-Path $root 'compose.paths'),'-f','deploy/postgres/compose.yaml')
docker @compose config --quiet
docker @compose build postgres
docker @compose up -d --wait
docker @compose ps
```

The `compose.paths` file contains image names and paths. Passwords, connection configurations, CA and keys remain in the private input directory as separate files. For a Linux host running Compose, grant UID/GID 65532 read access to the mounted migration and runtime connection file and CA via host ACL (or mode/group) on those exact files. Keep other access closed. PostgreSQL copies its private TLS key to a 0600 file owned by postgres in tmpfs. Its runtime server never uses the bootstrap database credentials for application operations.

For stock browser onboarding, start the localhost bundle and finish setup before changing its origin. The private operator console supplies the one-time token. [Browser setup](LOCALHOST.md#complete-first-run-setup-in-the-browser)

The earlier API-only deployment without a renderer supports a local maintenance bootstrap. Its isolated one-shot maintenance containers use a fresh Linux volume, the migrator Secret, and the private database network. That path creates a private console owner and closes browser setup for that deployment.

```powershell
pwsh -NoProfile -File deploy/postgres/setup-operator.ps1 `
  -Project $project -InputsFile (Join-Path $root 'compose.paths') -Username operator
```

The operator console and normal user API listeners are separate. The post-bootstrap console reads live PostgreSQL status and configuration. It keeps the password out of command arguments and stores one-way session hashes. A completed bootstrap cannot be reused or reissued. An ordinary app bearer token grants no operator access. Use [the Helm profile](../helm/rusty-fluxer/README.md#external-postgresql) for a cluster with a separately provisioned PostgreSQL service and mounted Secrets. The chart uses loopback admin port-forwarding and no admin ingress.

## Provision ordinary accounts

Use the matching fully migrated database after setting up the first owner. The maintenance command reads the identity mode stored by migration 013. Run the binary in a trusted maintenance environment with the migration role configuration and the TLS CA file. Use a protected password file, accessible only to the maintenance identity. The default Compose candidate exposed at `18201` was verified on the earlier five-migration revision. Install and verify a matching new build before running this command against an existing deployment.

For username sign-in, the Compose helper can use a disposable protected input volume and prompt for the ordinary user's password. The interactive operator setup and ordinary user commands use independent authentication and authorization.

```powershell
pwsh -NoProfile -File deploy/postgres/setup-operator.ps1 -OrdinaryAccount `
  -Project $project -InputsFile (Join-Path $root 'compose.paths') -Username $username
docker @compose restart rusty-fluxer
```

```powershell
$env:FLUXER_POSTGRES_CONFIG_FILE = $migrationConnectionFile
$env:FLUXER_POSTGRES_CA_FILE = $databaseCaFile
& $rustyFluxerBinary --ordinary-account create $username $privatePasswordFile
```

For **email sign-in** with delivery off, use the maintenance binary directly with the same protected database connection. Supply the address in a second owner-only file inside a private directory. The username-only helper cannot supply this file.

```powershell
& $rustyFluxerBinary --ordinary-account create $username $privatePasswordFile --email-file $privateEmailFile
```

The command rejects missing email in email mode, unexpected email in username mode and duplicate identities. Restart the application to load the new account, then sign in using its email address in a fresh browser. This local provisioning path sends no invitation and proves no mailbox ownership. Do not use the delivery-off profile as proof of email verification or enable recovery based on it. See the [alpha checks](../../rust-port/ALPHA-CHECKS.md).

Use an ASCII username from 1 to 32 letters, digits or underscores and a password that passes ordinary username sign-in normalization. The runtime's account directory is loaded on startup, so restart the application after provisioning. The account grants no operator privilege. Remove the temporary password input after securely conveying it to the intended account owner. This flow keeps public registration closed and does not load test fixtures. The browser check used a separate loopback relay with unchanged pinned renderer assets. The Compose profile above does not package that renderer.

With migration 006 and a stock renderer served on a compatible loopback origin, a newly provisioned user can create a community, open General and use ordinary text messages. The voice channels created alongside General carry metadata only. To reproduce the separate HTTP and live Gateway probe, start a disposable installation with two ordinary accounts created through the preceding maintenance command. Use protected password files and a fresh report path, run the `create` phase, restart Rust against the same disposable database, then run `verify`.

```powershell
$arguments = @(
  '--api','http://127.0.0.1:18220/v1',
  '--gateway','ws://127.0.0.1:18220/gateway?v=1&encoding=json',
  '--owner',$owner,'--owner-password-file',$ownerPasswordFile,
  '--nonmember',$nonmember,'--nonmember-password-file',$nonmemberPasswordFile,
  '--report',$proofFile
)
python -B scripts/reference/check_provisioned_guild.py create @arguments
# Restart the disposable Rust process with the same PostgreSQL database.
python -B scripts/reference/check_provisioned_guild.py verify @arguments
```

The [stock renderer reference](../../scripts/reference/browser_lab/README.md#postgresql-browser-check) describes the optional loopback test overlay. The default deployment starts only Rust, the migrator, and PostgreSQL.

## Search one text channel

Open Search in the stock client, enter a word, add `in:`, and select the text channel from autocomplete before submitting. With migration 009, ordinary messages match case-insensitive whole words. Multiple words require every term. Newest and oldest sort by message ID, with up to 25 results on a page. Search applies the caller's current channel permissions and checks the session before reading results. Inserts, edits and deletes update the index in the existing message transaction. Whole-community search, advanced filters, phrase and prefix search, typo tolerance and relevance ranking are outside this deployment profile.

Use the existing application stop and backup procedure before upgrading a populated database. Migration 009 builds the index transactionally over existing ordinary message rows. Index creation time, disk use and write overhead depend on the amount of saved history. Plan the maintenance window using a disposable restore of representative data. Downgrading across migration 009 requires the matching pre-upgrade database snapshot and, when enabled, its paired attachment volume. [Attachment backup and rollback](#attachment-backup-and-rollback) · [PostgreSQL GIN text-search indexes](https://www.postgresql.org/docs/17/textsearch-indexes.html)

## Start a one-to-one conversation

Use the provisioned PostgreSQL application and the compatible stock renderer. A fresh account accepts requests from mutual contacts or community members by default. For two accounts with no connection, the recipient can opt in to requests from Everyone in **Settings → Privacy & Safety → Connections**. From Home, the sender opens **Add Friend** and enters the recipient's exact username. The recipient accepts in **Pending**, then either friend can open the conversation and send plain text. The recipient can turn off requests from Everyone again without closing a friendship already accepted.

The preparation helper includes the explicit disabled-feature flags and nullable fields that the pinned renderer requires. When using the optional stock test relay, set discovery's web, API, and Gateway URLs to that relay's loopback origin and set `app_public.setup.configured` to `true` after completing operator bootstrap. Keep the discovery admin URL on the separate private operator listener. [Stock DM reproduction](../../rust-port/PARITY.md#consented-one-to-one-direct-messages)

Migration 010 saves each account's friend-request preference, both relationship directions and a single channel for the pair. Only the participants can read or receive its messages. Removing a friendship or blocking preserves earlier history and prevents subsequent sends between the two accounts. The application keeps private message bodies outside the guild search index. This profile requires friendship for a new conversation. Direct messages between nonfriends, group DMs, message requests, DM attachments, edits, deletes, calls and DM search remain unavailable.

Migration 010 rebuilds the guild search index with a private-message exclusion. Quiesce the application and save the pre-upgrade PostgreSQL snapshot and matching attachment volume before migrating. Check build time on a disposable restore with representative history. Restoring the earlier binary and paired snapshot rolls back the index and removes changes made after that snapshot. [Attachment backup and rollback](#attachment-backup-and-rollback)

## Enable the private attachment volume

Use an attachment-capable image. Migration 007 adds text attachments and migration 008 adds raster attachments. For a fresh disposable project, pass `--attachments` to `prepare-local.py` and append the overlay to the existing Compose arguments.

```powershell
$compose += @('-f','deploy/postgres/compose.attachments.yaml')
docker @compose config --quiet
docker @compose up --no-build -d --wait
```

With the stock renderer overlay, use a pinned renderer-compatible discovery document. Set `features.proxy_attachments_through_api` to `true`, `features.presigned_attachment_uploads` to `false`, and `endpoints.api_client` to the numeric loopback relay origin with its `/api` prefix. Follow the existing operator bootstrap and ordinary account flow. Use a new project name and unused loopback ports for testing.

The app accepts nonempty UTF-8 `.txt` files, static PNG and single-scan baseline JPEG with ordinary ASCII filenames. Image validation checks the actual format and decodes the file. The accepted PNG chunks and JPEG segments carry pixels or standard format and color information. Images with EXIF, comments, animation or other unsupported metadata are rejected so accepted originals can be downloaded byte for byte. Each original may be up to 2,048 pixels per edge and 2,097,152 pixels total. The authenticated `format=webp` representation fits the requested bounds without enlarging the original and caps the result at 1,024 pixels per edge and 4 MiB. The application derives it on demand under the same channel, message and session authorization as the original.

Each message can carry up to four files and 4 MiB total. The process allows two concurrent uploads, eight concurrent downloads and one WebP encode at a time. A preview can wait for the encoder for up to three seconds within that download budget. The store supports up to 2,000 live objects occupying at most 256 MiB. Files in this profile expire after 1,095 days. The mounted attachment token secret is copied to a mode-0600 file on a private tmpfs. Keep the source key in private storage and give the container identity read access on that exact file. Changing the key invalidates existing five-minute attachment links. Users can request new links with their current session.

Provision the named volume on a local filesystem offering atomic link or rename, durable file writes and an exclusive writer lock. The application checks that the volume belongs to its PostgreSQL dataset and that the expected objects exist before serving traffic. Uploads publish complete files before committing the message and metadata. Reads verify SHA-256 and length before streaming from the same handle. Use one application replica per database and volume. See the [attachment parity record](../../rust-port/PARITY.md#attachment-and-object-storage-contracts) for the exercised client and protocol coverage.

### Attachment backup and rollback

1. Stop the Rust service and its renderer relay in the intended Compose project. Leave its PostgreSQL service running for backup. Quiesce any other writer to that database and attachment volume.
2. Take a PostgreSQL custom-format backup of the `rusty` and `rusty_migrations` schemas. Snapshot the attachment volume from a read-only mount, including `.dataset` and `objects/`, retaining owner and file modes. Capture configuration and the token key through the operator's secure backup process. Keep the paired backups private and encrypted.
3. Restore to a separate database and new volume. The database needs the same scoped role names and the matching schema version. Restore volume files as UID/GID 65532 and preserve owner-only permissions. Start the same candidate revision with discovery pointing to the restore instance. Verify an ordinary session sees the original message and downloads the correct checksum. Confirm a nonmember still receives 404.
4. For rollback across a migration, use the matching pre-upgrade binary, database and volume snapshot. Keep the current paired backup until the rollback verifies. Account for writes after the restore point before switching traffic.

## Check and maintain

Inspect `docker @compose ps` and `docker @compose logs --tail 50 postgres migrate rusty-fluxer` for readiness. The in-container application storage probe checks the actual database via Rust. The operator console reports only implemented backend and configuration state. A database connection loss closes the application lease and requires a new process to reload the authorization catalog. Compose restarts the app after the process exits. Only one Rust process can own this catalog.

Use `docker @compose stop` to pause only this project. Its database volume remains. A standard PostgreSQL logical backup requires `pg_dump` with the scoped backup or migration credentials. Keep the dump encrypted and private. Provision a separate database, restore with `pg_restore --exit-on-error`, verify the migrated schema and application smoke tests, then switch the connection Secret during a planned stop. Stop the application before applying a new migration. The migrator applies the ordered checksum-verified set in one transaction, refuses drift and newer schemas, and can repeat an already current schema without taking down the running application. A code rollback across changed schemas requires a proven matching database snapshot.

Store the first owner's credentials in the operator's password manager. Restoring the database also restores the first owner and the consumed bootstrap state. This profile has no operator password reset command. The original bootstrap token expires and cannot reopen setup after an owner exists.

The [deployment acceptance record](../../rust-port/PARITY.md#postgresql-persistence-and-empty-deployment) records native AMD64 cold start, browser operator setup and restart evidence. To reproduce the browser check, pass a disposable initialized project's numeric loopback URL, username and protected password file to `node scripts/reference/check_operator_browser.cjs`. The helper runs Chrome in a fresh profile, uses the operator sign-in and sign-out forms and checks live status and PostgreSQL TLS configuration. Use live setup credentials only through the interactive operator form.

Never mount the test account/guild import files into the default profile. Disposable regression runs intentionally enable `FLUXER_POSTGRES_ALLOW_TEST_FIXTURES=1` on an isolated candidate process. The [browser fixture helper](../../scripts/reference/prepare_pg_browser_fixture.cjs) rotates synthetic account passwords. The [persistence probe](../../scripts/reference/check_postgres_persistence.py) performs ordinary authenticated sends and restart/restore checks. Its intermediate private session file belongs in the disposable directory, and `verify --cleanup` revokes the test sessions and removes the probe state.
