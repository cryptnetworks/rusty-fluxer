# Private admin review matrix

The reference is [Fluxer 59c8ccd2](https://github.com/fluxerapp/fluxer/blob/59c8ccd2b5ea59df175581c3d1a70713b4d854fc/fluxer_admin/src/templates/layout_sidebar_nav.rs). Paths below are relative to /admin. The [existing acceptance inventory](../../docs/parity/ADMIN.md) covers control names, keyboard and pointer steps. The [test manifest](../../docs/parity/tests/admin.json) has 1297 specifications. Every complete case remains open. Partial reads do not establish full visual, focus, keyboard, error, pagination or write parity. Payment Disputes (ADM-067) is a deployment variant outside this sidebar.

| Case | Page | Required ACLs (any) | Rust API under /api/v1/admin and remaining scope |
|---|---|---|---|
| ADM-035 | Users /users | USER_LOOKUP | GET users, users/{id}. Username, numeric search, empty results, Peek and Overview profile text on the audited exact read. Search summaries omit bio and pronouns. Guilds tab additionally requires USER_LIST_GUILDS for GET users/{id}/guilds. Guild details require GUILD_LOOKUP. Additional selectors, remaining tabs and mutations open. |
| ADM-036 | Guilds /guilds | GUILD_LOOKUP | GET guilds, guilds/{id}. Search by ID, name and vanity. Offset beyond zero, complete detail and editing open. |
| ADM-037 | Applications /applications | APPLICATION_LOOKUP, APPLICATION_LIST_BY_OWNER | No dedicated adapter. Keep access disabled. |
| ADM-038 | Reports /reports | REPORT_VIEW, REPORT_RESOLVE | GET reports, report-groups, report-reasons. Filtered and grouped reads support category, reporter, reported user, webhook, guild, channel and resolving admin IDs. Guild context remains unavailable. GET reports/{id} supports Peek and Details for stored text-only account snapshots, ordered notes and scoped guild message evidence. PATCH requires REPORT_RESOLVE and supported account evidence. See README for notice limits. Opt-in English in-app text profile reports for Spam and Fake or deceptive account, plus plain guild message Spam. Richer context is open. |
| ADM-039 | Decisions /decisions | ENFORCEMENT_VIEW | No dedicated adapter. Keep access disabled. |
| ADM-040 | Explore review /discovery | DISCOVERY_REVIEW | No dedicated adapter. Keep access disabled. |
| ADM-041 | Pending Registrations /pending-registrations | REGISTRATION_REVIEW | No dedicated adapter. Keep access disabled. |
| ADM-042 | Bulk Actions /bulk-actions | BULK_UPDATE_USER_FLAGS, BULK_UPDATE_GUILD_FEATURES, BULK_ADD_GUILD_MEMBERS, BULK_DELETE_USERS, BULK_DELETE_USER_MESSAGES | No dedicated adapter. Keep access disabled. |
| ADM-043 | Message Tools /messages | MESSAGE_LOOKUP, MESSAGE_DELETE, MESSAGE_SHRED, MESSAGE_DELETE_ALL | No dedicated adapter. Keep access disabled. |
| ADM-044 | System DMs /system-dms | SYSTEM_DM_SEND | No dedicated adapter. Keep access disabled. |
| ADM-045 | Archives /archives | ARCHIVE_VIEW_ALL, ARCHIVE_TRIGGER_USER, ARCHIVE_TRIGGER_GUILD | No dedicated adapter. Keep access disabled. |
| ADM-046 | IP Bans /ip-bans | BAN_IP_CHECK, BAN_IP_ADD, BAN_IP_REMOVE | No dedicated adapter. Keep access disabled. |
| ADM-047 | Email Bans /email-bans | BAN_EMAIL_CHECK, BAN_EMAIL_ADD, BAN_EMAIL_REMOVE | No dedicated adapter. Keep access disabled. |
| ADM-048 | Phrase Bans /phrase-bans | BAN_PHRASE_CHECK, BAN_PHRASE_ADD, BAN_PHRASE_REMOVE | No dedicated adapter. Keep access disabled. |
| ADM-049 | IP Block Exemptions /ip-block-exemptions | BAN_IP_CHECK, BAN_IP_ADD, BAN_IP_REMOVE | No dedicated adapter. Keep access disabled. |
| ADM-050 | URL Blocklist /url-bans | BAN_URL_CHECK, BAN_URL_ADD, BAN_URL_REMOVE | No dedicated adapter. Keep access disabled. |
| ADM-051 | URL Domain Blocklist /url-domain-bans | BAN_URL_DOMAIN_CHECK, BAN_URL_DOMAIN_ADD, BAN_URL_DOMAIN_REMOVE | No dedicated adapter. Keep access disabled. |
| ADM-052 | File SHA Blocklist /file-sha-bans | BAN_FILE_SHA_CHECK, BAN_FILE_SHA_ADD, BAN_FILE_SHA_REMOVE | No dedicated adapter. Keep access disabled. |
| ADM-053 | Avatar Hash Blocklist /avatar-hash-bans | BAN_AVATAR_HASH_CHECK, BAN_AVATAR_HASH_ADD, BAN_AVATAR_HASH_REMOVE | No dedicated adapter. Keep access disabled. |
| ADM-054 | Profile Substring Blocklist /profile-substring-bans | BAN_PROFILE_SUBSTRING_CHECK, BAN_PROFILE_SUBSTRING_ADD, BAN_PROFILE_SUBSTRING_REMOVE | No dedicated adapter. Keep access disabled. |
| ADM-055 | Gateway /gateway | GATEWAY_MEMORY_STATS, GATEWAY_RELOAD_ALL | No dedicated adapter. Keep access disabled. |
| ADM-056 | Audit Logs /audit-logs | AUDIT_LOG_VIEW | GET audit-logs, audit-logs/{id}. Typed reads and report resolutions. With blank search, stock sort selections retain newest-first order. Resolution action search supports three explicit terms and Created at ordering. General indexed search, relevance and other event kinds remain open. |
| ADM-057 | Jobs /jobs | JOBS_VIEW | No dedicated adapter. Keep access disabled. |
| ADM-058 | Search Index /search-index | GUILD_LOOKUP | No dedicated adapter. Keep access disabled. |
| ADM-059 | Voice Regions /voice-regions | VOICE_REGION_LIST | No dedicated adapter. Keep access disabled. |
| ADM-060 | Voice Servers /voice-servers | VOICE_SERVER_LIST | No dedicated adapter. Keep access disabled. |
| ADM-061 | Updates /updates | INSTANCE_CONFIG_VIEW | No dedicated adapter. Keep access disabled. |
| ADM-062 | Instance Config /instance-config | INSTANCE_CONFIG_VIEW, INSTANCE_CONFIG_UPDATE | No dedicated adapter. Keep access disabled. |
| ADM-063 | Limit Config /limit-config | INSTANCE_LIMIT_CONFIG_VIEW, INSTANCE_LIMIT_CONFIG_UPDATE | No dedicated adapter. Keep access disabled. |
| ADM-064 | Badges /badges | BADGE_LIST | No dedicated adapter. Keep access disabled. |
| ADM-065 | Admin API Keys /admin-api-keys | ADMIN_API_KEY_MANAGE | No dedicated adapter. Keep access disabled. |
| ADM-066 | Gift Codes /gift-codes | GIFT_CODES_GENERATE | No dedicated adapter. Keep access disabled. |

The local operator status page is separate from stock Instance Config. Stock landing, sign-in and consent do not imply access to any pane. Updates is also self-hosted only.

## Review evidence

An isolated AMD64 test with the upstream native admin, web renderer 2026.1211.2433 and Chromium 156 exercised the following slices. The native stylesheet was verified against its own build. Pixel equivalence to the older monolith remains unverified.

- 8455ccdc — private sign-in, consent, Users name and numeric queries, no match, logout, and separate Guilds searches. The two synthetic communities used seeded vanity codes. Restricted and anonymous reads disclosed no rows. Read audits recorded the expected actors.
- d53d4cef — opening a user through Peek generated the event viewed through a separate Audit Logs role. Details, read/user and write-only filters, Clear, refresh and denial were exercised. The canonical viewer excludes legacy quota records.
- d53d4cef — the Audit Logs view recovered the actual read after an app and database restart. In a separate clean database the Reports role saw 58 options and three seeded reports across two groups. Spam narrowed the groups to one match each. Clear, flat mode, reload and lower-role denial were exercised. No report was submitted or moderated.

## Reports review and database compatibility

Open Reports with REPORT_VIEW. Use Category and Reporter user ID together, then Search & Filter.
Clear restores the unfiltered view. Reported user ID is the target, distinct from the reporter.
Exact filters apply before grouping and paging. The queue can include imported rows and opt-in profile and message reports.
Profile intake checks an hourly allowance and previous filings, and captures a text snapshot.
Limited accounts, urgent paths, richer evidence, note creation and reporter delivery remain open. Keep the profile isolated.

The migration array in rust-port/src/pg_storage.rs defines the version by position and checks
each SQL digest. This review chain includes Connections at 016 and stock admin at 017–018,
followed by 019–025. Verify a matching prefix before upgrading a disposable copy. A profile
database with 018_user_profile_text.sql in position 016, or community name in 016 or 017,
can use the exact prefix selected by the migration runner. The missing migrations append in dependency order. Preserve the original ledger on each copy.
Restore a verified pre-upgrade backup into a separate database with its matching earlier
binary for rollback. Never renumber applied SQL, edit the ledger or start an older binary on a newer schema.
