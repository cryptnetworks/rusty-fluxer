# SPDX-License-Identifier: AGPL-3.0-or-later
"""Check owner-scoped Connections lists in a disposable PostgreSQL deployment."""

import argparse
from contextlib import ExitStack
from pathlib import Path

from check_provisioned_guild import check, login
from compare_guild_messaging import local_url, request


PATH = "/users/@me/connections"


def connection(id, kind, name, verified, visibility, order, url):
    return {
        "id": id,
        "type": kind,
        "name": name,
        "verified": verified,
        "visibility_flags": visibility,
        "sort_order": order,
        "provider_id": None,
        "url": url,
    }


OWNER_ROWS = [
    connection("owner-bsky", "bsky", "owner.example.invalid", True, 3, 1,
               "https://bsky.app/profile/did:plc:syntheticowner"),
    connection("owner-domain", "domain", "team.example.invalid", True, 1, 1,
               "https://team.example.invalid"),
    connection("owner-private", "domain", "owner.example.invalid", True, 0, 2,
               "https://owner.example.invalid"),
    connection("owner-oauth", "oauth", "Synthetic account", True, 0, 3, None),
]
PEER_ROWS = [
    connection("peer-domain", "domain", "peer.example.invalid", False, 0, 0,
               "https://peer.example.invalid"),
]


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("phase", choices=("empty", "populated"))
    parser.add_argument("--api", required=True)
    parser.add_argument("--owner-password-file", required=True, type=Path)
    parser.add_argument("--peer-password-file", required=True, type=Path)
    args = parser.parse_args()
    local_url(args.api, "http")
    base = args.api.rstrip("/")

    denied = request(base, "GET", PATH)
    check(denied == {"status": 401, "body": {"code": "UNAUTHORIZED", "message": "Unauthorized."}},
          "Anonymous Connections request did not return the expected session error")

    expected_owner, expected_peer = (OWNER_ROWS, PEER_ROWS) if args.phase == "populated" else ([], [])
    with ExitStack() as stack:
        owner, owner_id = login(stack, base, "list_owner", args.owner_password_file)
        peer, peer_id = login(stack, base, "list_peer", args.peer_password_file)
        check(owner_id != peer_id, "The disposable accounts must be independent")
        check(request(base, "GET", PATH, owner) == {"status": 200, "body": expected_owner},
              "Owner Connection ordering, privacy, projection, or scope differed")
        check(request(base, "GET", PATH, peer) == {"status": 200, "body": expected_peer},
              "Peer Connection projection or scope differed")
        check(request(base, "POST", "/auth/logout", owner)["status"] == 204,
              "Owner session could not sign out")
        check(request(base, "GET", PATH, owner) == denied,
              "A revoked session obtained the Connections list")
    print(f"Connections {args.phase} lists, owner and peer isolation, and session denial passed.")


if __name__ == "__main__":
    main()
