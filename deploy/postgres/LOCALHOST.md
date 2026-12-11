# Rusty Fluxer localhost Compose bundle

This profile starts the Rust API and Gateway, internal TLS PostgreSQL, the pinned stock renderer relay, and a private attachment volume. It publishes two ports on `127.0.0.1`. The web relay forwards API and Gateway traffic to Rust in the same container network namespace. The operator console has its own port and authentication.

## Prepare an independent bundle

Use a new directory and Compose project for each instance. The preparation helper generates unique scoped database credentials, a local database CA and an attachment signing key under `private/`. It verifies each copied stock renderer file against the pinned manifest and keeps the captured same-origin HTML shells separate from the renderer files. It copies the necessary Compose and administration files into the bundle, then writes its local image pins and origins to `artifact-lock.json`.

The following example assumes three loaded, repository-qualified local image digests for the Rust backend, hardened PostgreSQL and stock relay. The renderer input is the pinned stock artifact layout documented by the browser lab, with `web/` and `config/` directories. Supply the full Rust source revision used for the backend image. [Renderer artifact](../../scripts/reference/browser_lab/README.md) · [Exact image builds](../../rust-port/SECURITY.md)

```powershell
python -B deploy/postgres/prepare-localhost-bundle.py $bundle `
  --renderer-root $stockRenderer --project $project --operator-port $operatorPort --web-port $webPort `
  --backend-revision $revision --backend-image $backend --database-image $database --relay-image $relay `
  --openssl $openssl

Set-Location -LiteralPath $bundle
pwsh -NoProfile -File .\deploy\postgres\localhost-candidate.ps1 -Action Start -Project $project -InputsFile .\compose.paths
```

Use the same wrapper and arguments with `Status` to view the project, `Stop` to pause it, and `Start` to resume on its existing volumes. The wrapper validates the named bundle's digest pins, origins and loopback port bindings before operating. Docker Engine must have the pinned images locally.

## Complete first-run setup in the browser

Open `/admin/setup` on the operator origin and select **Issue setup token**. In a separate tab on the same workstation, open `/channels/@me` on the web origin. Enter the token in the stock Fluxer setup wizard. It expires after ten minutes and is consumed when the first owner account is created. Keep the token out of shell history, URLs, and logs.

Choose username sign-in and save the recovery kit where only you can access it. The wizard also supports unique usernames with email-and-password sign-in and email delivery deferred. Finish the review before opening the instance. If you leave after creating the first owner, sign back in as that owner to resume. Use the owner's username and password at `/admin/login` on the private operator origin. This creates a separate operator session.

Open `/login` on the web origin for ordinary chat. Setup persists in PostgreSQL and stays locked after restart. Registration defaults to closed. Choose open in the wizard only if people should be able to register themselves. Keep the private inputs and the named database and attachment volumes together for backup and rollback. [LAN upgrade](BROWSER-SETUP-UPGRADE.md) · [Paired backup and rollback](README.md#attachment-backup-and-rollback)

The supported chat features include ordinary text guild channels and history, private text and still-image attachments with PNG/JPEG originals and WebP previews, explicit single-channel message search and consented one-to-one text DMs. New private conversations require friendship. Rich messaging, wider search, group DMs, hosted identity, calls, and native desktop and mobile compatibility remain outside this profile. [Port parity matrix](../../rust-port/PARITY.md)
