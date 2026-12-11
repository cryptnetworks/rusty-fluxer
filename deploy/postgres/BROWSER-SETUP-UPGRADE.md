# Browser setup and LAN upgrade

## Rehearse on an isolated instance

Prepare a new localhost Compose bundle with the reviewed backend digest, the digest-pinned PostgreSQL and relay images, and the verified stock renderer export. Choose a new project name, scratch directory and two free loopback ports. Resolve the full Compose definition privately. Confirm that only the web relay and operator listener publish host ports, both on `127.0.0.1`. Use the bundle's own project name and keep the test database, attachment volume and local CA separate. [Localhost bundle preparation](LOCALHOST.md#prepare-an-independent-bundle)

Open the private operator console using the numeric loopback URL and generate a browser setup token there. In a separate tab, open `/channels/@me` on the numeric loopback web URL. Enter the token in the stock setup wizard. Complete the sign-in choice, account creation, recovery kit and review in the browser. Save the recovery kit in the operator's password manager. Use the local web origin for the whole setup and keep the token, password and recovery key out of command arguments, URLs, traces and reports.

For username sign-in, create and save the recovery kit in the wizard. For email sign-in, select unique usernames and defer email delivery. Choose to keep attachments in the wizard. The storage profile retains its existing limits and expiry, and size-based attachment cleanup is unavailable. Choose standard multi-community operation and closed or open registration during review.

Once the wizard creates the first account, only that owner's authenticated app session may continue setup. The private operator console uses a separate authenticated session. The browser token expires in ten minutes and is consumed at the first-owner transition. An expired token may be replaced on the private operator console while no owner exists. If the browser is closed after account creation, sign in as that same owner to resume. A completed instance keeps its locked state across restarts.

Start a fresh browser profile after setup to verify normal sign-in, a live Gateway connection and a stored read or write. Restart the app and database to verify private operator sign-in, the instance name and setup lock, and the stored result. The ordinary profile should receive a denial from the setup configuration endpoints. Check the registration option you intend to deploy with a second synthetic account. Use the parity notes for actual browser, account identity and option coverage. [Parity notes](../../rust-port/PARITY.md)

The stock browser probe can drive a fresh synthetic instance through the same screens. Store the synthetic account's `username`, `password` and `email` in a private JSON file. Use a separate fresh bundle for each identity branch. The probe obtains the token in the private operator browser and keeps it out of the JSON file.

```powershell
node scripts/reference/browser_lab/stock_setup_check.cjs `
  --base http://127.0.0.1:18386 --operator-port 18385 `
  --credentials $privateFixture --branch email-unique
```

### Rehearse the LAN origin without opening a LAN listener

After the loopback wizard succeeds, use an additional disposable Compose overlay and a new loopback web port. Attach a dedicated digest-pinned Caddy to only the disposable app's proxy network. Publish its HTTP port using `127.0.0.1` and use a fictitious hostname such as `setup-preview.test`. Map the hostname to `127.0.0.1` only inside a disposable Chrome session with `--host-resolver-rules="MAP setup-preview.test 127.0.0.1"`. Set the copied relay's exact allowed origin to the same hostname and port. Give the disposable discovery document matching web, API and Gateway URLs while keeping the operator origin numeric loopback. Keep the stock assets and HTML shells unchanged. The stock localhost wrapper expects a numeric loopback host and fixed service set, so use the verified isolated Compose definition for this separate edge rehearsal.

The edge must preserve the browser `Host` and `Origin` on the web route and forward only to port `8080` of the disposable app. Check `/.well-known/fluxer` for exact same-origin URLs. Verify ordinary sign-in and Gateway through the fictitious hostname. Verify that the wrong Host or Origin is rejected and that the edge denies these routes.

```caddyfile
@operatorAndSetup path /admin /admin/* /api/admin /api/admin/* /api/v1/admin /api/v1/admin/* /api/instance/setup /api/instance/setup/* /api/v1/instance/setup /api/v1/instance/setup/*
respond @operatorAndSetup 404
reverse_proxy rusty-fluxer:8080
```

Keep the private operator listener inaccessible through the edge. Use synthetic accounts for this unencrypted loopback test. Remove the named disposable services and their test volumes after verifying their Compose project labels.

```powershell
node scripts/reference/browser_lab/stock_setup_check.cjs `
  --base http://127.0.0.1:18387 --host setup-preview.test --operator-port 18385 `
  --credentials $privateFixture --branch email-unique --phase sign-in
```

## Upgrade an existing LAN deployment

1. Record the existing image digests and Compose files, certificate and key references, network and port mappings, and current PostgreSQL and attachment volume names. Inspect the resolved config privately. Keep the existing external edge, operator binding and unrelated projects intact.
2. During the approved maintenance window, stop only the intended Rust service and its web relay. Back up the PostgreSQL schemas, attachment volume and private configuration as a pair. Restore those backups to a separate Compose project with the same scoped PostgreSQL roles. Confirm the old revision can open the restore and verify an existing authorized read and attachment checksum. [Paired backup and rollback](README.md#attachment-backup-and-rollback)
3. Run the exact new migrator against the restore. Start the reviewed image and confirm the migration ledger, storage health, existing accounts, normal sign-in and an authorized attachment download. A deployment with a legacy operator owner stays configured. Keep the legacy operator password and current data. Leave its browser wizard closed.
4. For a later approved cutover, stage the exact digest pin and configuration in the intended project, resolve the definition again and apply its migrator while application writes are stopped. Recreate only this project's Rust service and web relay.
5. If the deployment has never had an owner, start the updated app with a temporary numeric loopback web origin. Keep its existing project and named volumes. Update discovery's app, API and Gateway URLs and the relay origin together. The LAN edge retains its private-route denials, and the relay will reject the LAN Host during this maintenance. Finish the wizard from the Windows test host loopback. After confirming persisted completion, restore the reviewed LAN origin configuration. Keep the setup token on the Windows test host.
6. Verify storage health, local operator sign-in and normal client sign-in through the existing LAN origin. Confirm the edge still denies operator endpoints and that unrelated containers retain their health and image identities.

If an upgrade must be rolled back across a schema change, stop the new app and restore the pre-upgrade PostgreSQL and attachment backups together with the corresponding image and configuration. Account for writes after the backup before switching traffic. Keep both backups through verification.
