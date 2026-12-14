# Private stock admin companion

See the [route and access matrix](MATRIX.md) before enabling any role. The stock admin at /admin uses ordinary app sign-in, OAuth consent and PKCE. The private operator setup and status service has a different login. No accounts or role grants are created by the generator.

## Isolated review

Use an empty directory, a fresh project name and independently verified local images. The native profile requires the precise Linux AMD64 admin image in native-contract.json. The image and renderer are not distributed by this branch. That file records the original eligibility assessment. Its release and ARM64 gates remain closed. The native launcher has since been exercised in an isolated browser fixture. The default launcher requires the upstream monolith and its shell.

    umask 077
    python3 deploy/admin-companion/prepare.py "$NEW_DIRECTORY" \
      --rust-image "$RUST_IMAGE" --database-image "$POSTGRES_IMAGE" \
      --stock-image "$STOCK_IMAGE" --edge-image "$EDGE_IMAGE" \
      --admin-runtime native --acknowledge-unqualified-native
    docker compose --profile native-admin-unqualified -p "$NEW_PROJECT" \
      -f "$NEW_DIRECTORY/compose.admin.json" config --quiet

Keep the generated inputs private, including OAuth, cookies and database TLS materials. Validate that both networks are internal and no port is published. Native mode rejects host publication. In the isolated network the edge listens on 18390 by default. It serves the matching stock renderer and routes to the ordinary app on 8088, the private operator on 8089 and the stock admin on 3020. A browser fixture needs a matching numeric loopback origin in its own isolated namespace. Do not expose the operator or admin backend directly.

For a new disposable project start PostgreSQL first, run the migration service, then use the documented operator bootstrap and ordinary account commands on the maintenance connection. With the same connection run the backend binary with one of the following arguments per synthetic account. Each assignment replaces the previous role.

    --stock-admin-role grant-authenticate example_restricted
    --stock-admin-role grant-lookup example_users
    --stock-admin-role grant-guild-lookup example_communities
    --stock-admin-role grant-report-view example_reports
    --stock-admin-role grant-audit-view example_auditor

Start the application and companions with the same profile and project. Sign in through /admin and consent as the assigned account. Confirm that a restricted account cannot read the selected pane. Use the maintenance command with --stock-admin-role revoke and the account name to remove its access. Keep disabled by omitting the companion and the stock admin secret file setting.

## Migration and rollback

This branch follows Connections 016 and assigns 017 through 025 to admin lookup, password upgrades, user details, report reads, time format and typed audit history. Never apply over a different ledger with the same numbers. In particular the separate Community name branch needs reconciliation. Preserve the original database and matching binary, configuration, keys and attachment state before testing an upgrade on a restored copy. Roll back by restoring that pre-upgrade set into a separate destination and verifying login and readback before redirecting traffic. A restart test alone does not qualify an upgrade or restore.

## Packaging limits

The edge builder requires a complete checksummed renderer with web/version.json and configured index and authentication shells, plus the exact signed Alpine packages listed in node-apks.SHA256SUMS. Retain upstream licenses and verify provenance independently. No public image, release scan, renderer supply chain, ARM64, external TLS, or Kubernetes qualification is provided. Keep the native profile gated.
