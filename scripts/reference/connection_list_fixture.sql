-- SPDX-License-Identifier: AGPL-3.0-or-later
-- Seed only the disposable deployment used by check_connections.py.
INSERT INTO rusty.rusty_fluxer_user_connections (
    account_id, connection_id, connection_type, name, verified, visibility_flags, sort_order, identifier
)
SELECT account.account_id, fixture.id, fixture.kind, fixture.name, fixture.verified, fixture.visibility, fixture.position, fixture.identifier
FROM rusty.rusty_fluxer_ordinary_accounts AS account
JOIN (VALUES
    ('list_owner', 'owner-private', 'domain', 'owner.example.invalid', TRUE, 0, 2, 'owner.example.invalid'),
    ('list_owner', 'owner-domain', 'domain', 'team.example.invalid', TRUE, 1, 1, 'team.example.invalid'),
    ('list_owner', 'owner-bsky', 'bsky', 'owner.example.invalid', TRUE, 3, 1, 'did:plc:syntheticowner'),
    ('list_owner', 'owner-oauth', 'oauth', 'Synthetic account', TRUE, 0, 3, NULL),
    ('list_peer', 'peer-domain', 'domain', 'peer.example.invalid', FALSE, 0, 0, 'peer.example.invalid')
) AS fixture(username, id, kind, name, verified, visibility, position, identifier)
USING (username);
