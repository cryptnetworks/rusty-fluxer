# SPDX-License-Identifier: AGPL-3.0-or-later
"""Add a distinct, newer synthetic DM to an already-read stock DM fixture."""

import argparse
import json
import os
from pathlib import Path
import sys

from check_direct_messages import FRIEND, PRIVATE_CHANNELS, RELATIONSHIPS, direct_channel, message, relationship
from compare_attachments import CheckFailed, check
from compare_guild_messaging import local_url
from prepare_chat_shell_fixture import private_account, snowflake
from prepare_open_chat_fixture import ACCOUNT_SCOPE, MESSAGE, call, establish_friendship, read_reopen_fixture, seed_history, signed_in


def prepare(base, gateway, fixture, comparison):
    target_id = snowflake(fixture.get("channel"))
    saved = snowflake(fixture.get("message"))
    check(fixture.get("actorUnread") is False, "Use the already-read stock DM fixture.")
    check(comparison["login"].lower() not in {fixture[role]["login"].lower() for role in ("actor", "peer")},
          "Use a separate synthetic peer for the second conversation.")
    with signed_in(base, "actor", fixture["actor"]) as (actor, actor_id, _), \
            signed_in(base, "comparison peer", comparison) as (peer, peer_id, account):
        rooms = call(base, "actor directory", "GET", PRIVATE_CHANNELS, actor)
        direct = [room for room in rooms if room.get("type") in (1, 3)]
        check(len(direct) == 1 and direct[0].get("id") == target_id and direct[0].get("type") == 1,
              "Use an actor with only the prepared open conversation.")
        old_peer = direct[0]["recipients"][0]
        old_peer_id = snowflake(old_peer.get("id"))
        check(old_peer_id not in {actor_id, peer_id} and
              old_peer.get("username", "").lower() == fixture["peer"]["login"].lower(),
              "The original conversation did not identify the prepared peer.")
        direct_channel(direct[0], old_peer_id, target_id)
        old_history = call(base, "target history", "GET", f"/channels/{target_id}/messages", actor)
        check(len(old_history) == 1 and message(old_history[0], target_id, old_peer_id, MESSAGE)["id"] == saved,
              "The original prepared history did not match its marker.")
        contacts = call(base, "actor relationships", "GET", RELATIONSHIPS, actor)
        check(len(contacts) == 1, "Use the actor with its one prepared synthetic friend.")
        relationship(contacts[0], old_peer_id, FRIEND)
        peer_channels = call(base, "comparison directory", "GET", PRIVATE_CHANNELS, peer)
        check(not any(room.get("type") in (1, 3) for room in peer_channels) and
              call(base, "comparison relationships", "GET", RELATIONSHIPS, peer) == [],
              "Use a synthetic comparison peer without private conversations or relationships.")
        establish_friendship(base, actor, actor_id, peer, peer_id, account["username"])
        extra = direct_channel(call(base, "actor comparison open", "POST", PRIVATE_CHANNELS, actor,
                                    {"recipient_id": peer_id}), peer_id)
        direct_channel(call(base, "peer comparison open", "POST", PRIVATE_CHANNELS, peer,
                            {"recipient_id": actor_id}), actor_id, extra)
        marker = seed_history(base, gateway, actor, actor_id, peer, peer_id, extra, "Synthetic narrow DM comparison history")
        check(int(marker) > int(saved), "The comparison message must sort ahead of the original.")
        return {**fixture, "comparison": {"name": account.get("name", account["username"]), "channel": extra, "message": marker}}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--base", required=True)
    parser.add_argument("--fixture", required=True, type=Path)
    parser.add_argument("--comparison", required=True, type=Path)
    parser.add_argument("--output", required=True, type=Path)
    args = parser.parse_args()
    try:
        target = local_url(args.base, "http")
        check(target.hostname == "127.0.0.1" and 18300 <= target.port <= 18399 and target.path in ("", "/"),
              "Use only one disposable numeric loopback origin on ports 18300 to 18399.")
        fixture = read_reopen_fixture(args.fixture)
        comparison = private_account(args.comparison, ACCOUNT_SCOPE)
        gateway = f"ws://{target.netloc}/gateway?v=1&encoding=json"
        with os.fdopen(os.open(args.output, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600), "w", encoding="utf-8") as output:
            json.dump(prepare(args.base.rstrip("/") + "/api/v1", gateway, fixture, comparison), output)
    except CheckFailed as error:
        print(str(error), file=sys.stderr)
        return 1
    except (OSError, RuntimeError, ValueError, AttributeError, IndexError, KeyError, TypeError):
        print("Disposable narrow DM fixture preparation failed. Check private inputs and the loopback service.", file=sys.stderr)
        return 1
    print("Prepared two distinct read DMs with a newer comparison row.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
