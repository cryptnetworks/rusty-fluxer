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
    --stock-admin-role grant-user-guilds example_membership_reader
    --stock-admin-role grant-user-guild-detail example_directory_reader
    --stock-admin-role grant-user-audit-view example_user_auditor
    --stock-admin-role grant-guild-lookup example_communities
    --stock-admin-role grant-report-view example_reports
    --stock-admin-role grant-user-report-view example_case_reader
    --stock-admin-role grant-report-resolve example_resolver
    --stock-admin-role grant-audit-view example_auditor

For **Users → Guilds**, back up the database before applying migration 033. Existing roles have membership access disabled. Only assign `grant-user-guilds` to staff authorized to look up users and see their guild memberships across the instance. This combines `user:lookup` with `user:list:guilds`. Guild detail remains separately protected. Reassigning `grant-lookup` alone removes membership access. Roll back with the previous binary and a separate restored pre-upgrade database.

Verify a known member and an empty account. The stock tab also shows zero guilds when access is denied, so a zero count alone cannot confirm a successful read. The stock tab requests up to 200 memberships ordered by guild ID and has no page controls. Back up before migration 034. The private API accepts `with_counts=true`, a limit from 1 to 200 and optional exclusive `after` and `before` guild IDs. Matching follows the reference. It applies after first and ignores boundaries absent from the remaining memberships. Requested cursor IDs are visible in the read audit. The tab shows stored member counts. Live presence, approximate counts, owner profiles and other query modes are outside this scope.

Assign `grant-user-guild-detail` only to staff also authorized for **instance-wide guild lookup**. It pairs the membership reader with `guild:lookup` so a guild row opens Overview. The membership reader alone cannot open these details.

For **Users → Audit Logs**, `grant-user-audit-view` pairs user lookup with **instance-wide Audit Logs access**. It does not grant membership access. The tab requests writes against the selected ID, so reading the user does not populate it. View in Audit Logs retains the target and write filter. An empty page covers only events supported by this backend.

For **Users → Reports**, use `grant-user-report-view` only for staff authorized to read **both the full Users directory and the full Reports queue**. It pairs the existing `user:lookup` and `report:view` permissions. It does not grant resolution or Audit Logs access. Each grant replaces the previous role. Running the two single-role commands in sequence leaves only the last role.

Select a username and open Reports. Check Reports Sent by User and Reports Against User separately. A lookup-only operator sees failed loads here. Empty lists require successful reads. The stock report page can show a resolution form even to a reader. The server still requires a separate resolution grant.

Start the application and companions with the same profile and project. Sign in through /admin and consent as the assigned account. Confirm that a restricted account cannot read the selected pane. Use the maintenance command with --stock-admin-role revoke and the account name to remove its access. Keep disabled by omitting the companion and the stock admin secret file setting.

## Migration and rollback

The integration migrator validates earlier ledger hashes, including the Community and Profile variants. Slot 028 appends report snapshots, staff notes and typed read auditing after the 28 existing entries. Slot 029 adds the independent resolver grant (off for all prior viewers), immutable decisions and read projections. Use the matching backend and edge together. Never alter a prior migration or skip the ledger check. Preserve the original database and matching binary, configuration, keys and attachment state before testing an upgrade on a restored copy. Roll back by restoring that pre-upgrade set into a separate destination and verifying login and readback before redirecting traffic. A restart test alone does not qualify an upgrade or restore.

## Packaging limits

The edge builder requires a complete checksummed renderer with web/version.json and configured index and authentication shells, plus the exact signed Alpine packages listed in node-apks.SHA256SUMS. Retain upstream licenses and verify provenance independently. No public image, release scan, renderer supply chain, ARM64, external TLS, or Kubernetes qualification is provided. Keep the native profile gated.

## Account report review

Use a dedicated report viewer with the scoped role above. Open Reports, select a report group, then choose Peek and Open full report, or Details. Back to Reports returns to the queue. The current scope requires a stored text-only account snapshot matching the target and no message, channel, guild, DM or hold context. The service reads up to 100 ordered notes and refuses larger sets without truncation. No snapshot is manufactured for existing catalog records. A missing or unsupported record can show a failed Peek or return to the queue.

Only full details include the stored snapshot and staff notes. Reporter contact fields are withheld. Each successful API read records the actor and report ID with type and status. Audit Logs require the separate audit viewer role. The runtime cannot edit snapshots or write notes. Richer evidence, bulk moderation and reporter notification are unavailable. No existing report data is imported by this migration.

## Single account report resolution

In an isolated review use a synthetic pending account report with the evidence above. As a viewer, submitting the visible Resolve report form must leave the report pending. Sign in separately with the resolver role. Choose Duplicate and enter the ID of another pending report. Resolve once, reload Details, and check the Resolved list. Confirm the original remains pending. As a separate auditor, filter Audit Logs to writes and expand Resolve report. Expect one decision with the acting account, target, original ID and reason for skipped notice. Repeat after restarting the app and database. A second submission must never replace the decision.

The private PATCH accepts one decision. The decision row supplies both the report state and the redacted write audit. It does not edit evidence or apply account sanctions. No violation and Actioned (with an outcome) require a reporter account absent from the local account store. Keep imported records with incomplete account mappings out of this profile. Active reporters requiring delivery, legal reports and duplicates of resolved records without a known outcome are unsupported. The comment switch controls sharing the comment only. A private comment is stored separately from visible fields and is unavailable through the audit viewer. No DM or email is sent. Do not use this limited workflow for live moderation.

## Isolated profile report exercise

Migration 030 appends an index and grants the bundled runtime named insert columns on the catalog and account snapshots. It adds no update or delete grants. These database grants apply on migration even with the HTTP routes disabled. Retain the original database and binary as described above.

Use only the isolated private companion with provisioned PostgreSQL users, the stock admin secret file, and no published ports. In the generated Compose project set `FLUXER_PROFILE_REPORTS: "1"` only in the `rusty-fluxer` service environment before startup. Omit this setting to keep the routes off.

1. Use three ordinary synthetic verified username accounts. Have two befriend the same third account. Each reporter opens Friends → All → the friend row → More → Report profile → Something in their profile → Names → Next → Spam or unwanted ads → Their profile is used for spam or advertising → Submit. Check Report sent and two pending records. To exercise the second reason, use fresh accounts and select **A fake or deceptive account** instead of the advertising option. Confirm Details retains the selected answer. The two reasons share the same category. Filtering by **Fake or deceptive account** should return only the second reason.
2. Change the subject's bio after filing. Check the stored profile at filing in Reports → group → Peek → Open full report. Confirm the answers and earlier snapshot. Verify a repeat filing returns conflict without another row.
3. Use the separate resolver role to mark one as a duplicate of the other pending report. Reload after restarting the application and database and verify one write as the audit viewer. A reporter's ordinary session must have no admin read access.

The static English in-app form comes from the pinned AGPL Fluxer server at revision `59c8ccd2b5ea59df175581c3d1a70713b4d854fc` without a guidelines URL. The compact JSON plus newline for GET `/api/v1/reports/flows/user?surface=in_app&locale=en-US` has SHA-256 `460e1d453f3d446e3cb0c555d8ef44d613dd89d5658e4e7e747316d523d4336d`. Only the current text profile paths for Spam and Fake or deceptive account are accepted. The stock menu also displays unsupported choices. Do not use it for real safety reports. Other locales, alternate revisions, images, guild context, report bans, limited-account policy, urgent escalation, notices and other reasons remain unqualified. The lab bounds form reads globally at 40 per ten seconds and filing attempts per account at 100 per hour in memory, with a separate persisted hourly check for stored reports.

## Isolated guild message report exercise

Use only the internal, unpublished companion and synthetic data. Keep the profile flag separate. Set `FLUXER_MESSAGE_REPORTS: "1"` on the backend to enable the pinned English in-app message form. Omit it to keep intake disabled. Migration 031 adds report-owned text evidence and message audit typing. It applies even when intake is off. Retain the prior binary and pre-upgrade database backup. Restoring that backup loses subsequent filings unless reconciled separately. Never downgrade the ledger in place.

1. Prepare two verified ordinary members and a separate author in a standard guild text channel. Both members need visibility and full history. The lab uses provisioned memberships on Rust. Invite acceptance is outside this exercise.
2. Post five synthetic plain messages as the author. Use the middle message as the target. Each member right-clicks it, then chooses **Report message** → **Spam or unwanted ads** → **Submit**. Check **Report sent**. An unrelated account must have no access to submit for that channel.
3. Edit and then delete the target as its author. As a Reports viewer open the group, Peek and full Details. Look for the original message. In the detail response, expect the two earlier messages oldest first, the target, then the two later messages newest first. Verify the deleted target is absent from live responses. The queue must omit the message body. Only the resolver can mark one as Duplicate of the other pending report. Restart and verify the decision and frozen text. Check one write with report type 0 as a separate auditor.

Evidence includes up to 25 preceding and 25 following visible plain text messages. Treat this data and its backups as sensitive. Staff access is governed by report permissions independently of guild membership. The live response projection omits changed or deleted originals. The lab lacks the full upstream retention, deletion, holds, reporter restriction and delivery workflows. Do not use it for real moderation. Unsupported branches include DMs, rich or attached evidence, warning-marked channels, partial history, other reasons and other locales. The stock menu may display unavailable choices. No notification is sent. The pinned static message form comes from the same AGPL server as the profile form, GET `/api/v1/reports/flows/message?surface=in_app&locale=en-US`, compact JSON plus newline SHA-256 `1a968fdbc1aa16ba368556fe4712709d24b04a200aebed4461b5020d304873d4`.

## Find report decisions in Audit Logs

Use an account with Audit Log View. In **Audit Logs**, enter `resolve_report`, `Resolve report` or `resolve`, select **Created at** and **Writes only**, then **Search**. Both time directions apply to these terms. Reads only should return an empty list. Clear restores the general list. Reports access alone does not grant audit access.

This is a bounded action filter. Other terms and relevance ranking with text are unsupported and return HTTP 400. A failed search does not establish that there are no records. The search never inspects report bodies, comments or metadata. Migration 032 records the search action, direction, filters and counts without storing the query. Back up the database before applying the migration. To return to the earlier binary, restore its matching pre-upgrade backup separately and reconcile later decisions before switching.
