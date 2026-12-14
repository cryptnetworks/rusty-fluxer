# Stock admin Users lookup

The private PostgreSQL profile can serve the pinned stock admin's Users list, username search, and exact decimal User ID lookup. An existing operator maintenance connection must assign each stock admin role. The browser signs in with the account's normal app credentials and consents through its stock OAuth page. Both app and admin use one explicitly configured private origin.

## Configure

Run the normal PostgreSQL migration command with the migration connection before starting the binary. Mount a generated 32-byte base64url client secret (without padding) in the Rust process through `FLUXER_STOCK_ADMIN_SECRET_FILE`. Provide the same credential to the stock admin via its normal secret configuration. Set the stock admin session TTL to one hour. The client ID is the pinned built-in `1234567890123456789`, and the registered callback is `/admin/oauth2_callback` at `FLUXER_OPERATOR_ORIGIN`.

Use the scoped PostgreSQL maintenance connection for role assignment.

```sh
rusty-fluxer --stock-admin-role grant-lookup example_operator
rusty-fluxer --stock-admin-role grant-authenticate example_restricted
rusty-fluxer --stock-admin-role revoke example_restricted
```

`grant-lookup` grants `admin:authenticate` and `user:lookup`. `grant-authenticate` grants panel sign-in without the lookup scope. Revocation removes the account's stock admin role and active grants. The runtime database role has read-only access to role assignments.

Serve the unmodified admin at `/admin` on the private edge. Preserve the exact Host and route the following stock API paths to the private Rust operator listener with only the `/api` prefix stripped.

- `/api/v1/oauth2/applications/1234567890123456789/public`
- `/api/v1/oauth2/authorize/consent`
- `/api/v1/oauth2/token` and `/api/v1/oauth2/token/revoke`
- `/api/v1/admin/users` and `/api/v1/admin/users/@me`
- `/api/v1/users/@me` from the stock admin's server-side OAuth client, or requests bearing the stock admin token at a private common edge

Keep regular app authentication, user reads and discovery on the normal listener. The private admin's OAuth consent uses the same-origin app page `/oauth2/authorize`. Allow stock OAuth traffic and the admin UI only on the private edge. Disable access logging of authorization headers and callback queries.

## Search and audit

The selected profile supports case-insensitive literal username search, first-page exact decimal User ID lookup, bounded pagination, and an unfiltered list in account creation order for the same authorized role. Canonical decimal ID searches match equal-width account IDs with up to one substitution for 5–8 digits and two for 9–19 digits. A change in the first digit costs two. ID results rank by substitution cost, then by account ID. Decimal prefixes, transpositions as a single edit, and insertions or deletions are outside this profile. Each successful Users read appends an actor-attributed `search_users` audit event before the response. It records the selector type, presence of a query, page bounds and counts. The event omits raw search text. The scoped result omits email, IP and birth date. The database audit is available to the maintenance role.

This profile covers the Users list. The stock audit viewer and admin mutations require separate implementation. Full-text relevance and multi-term tokenization remain open. Email, IP, external billing ID and other search selectors require separate scopes and contracts. Disable the adapter by removing `FLUXER_STOCK_ADMIN_SECRET_FILE` and restarting Rust. Leave the migration and audit table in place.

This additive profile follows the Connections migration at version 016 and appends stock admin at version 017. The runtime role can read roles, read/insert/update its OAuth grants, and append redacted read audit records. Role changes and grant deletion use the operator maintenance connection. Existing migration SQL must retain its original checksum.
