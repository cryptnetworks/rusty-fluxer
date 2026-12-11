# SPDX-License-Identifier: AGPL-3.0-or-later
"""Check closed one-to-one DM read state using an isolated synthetic fixture."""

import argparse
from contextlib import ExitStack
from pathlib import Path
import re
import sys

from check_direct_messages import direct_channel, message, socket_for
from compare_attachments import CheckFailed, check
from compare_guild_messaging import local_url, request
from prepare_chat_shell_fixture import private_account, snowflake
from prepare_open_chat_fixture import ACCOUNT_SCOPE, MESSAGE, call, read_reopen_fixture, signed_in


def matching(rows, channel, description):
    check(isinstance(rows, list) and all(isinstance(row, dict) for row in rows),
          f"Expected a valid {description} list in READY.")
    return [row for row in rows if row.get("id") == channel]


def verify(base, gateway, fixture, outsider):
    channel = snowflake(fixture.get("channel"))
    marker = snowflake(fixture.get("message"))
    check(fixture.get("actorUnread") is False, "Use the stock DM fixture with its saved actor read marker.")
    accounts = {role: fixture[role] for role in ("actor", "peer")} | {"outsider": outsider}
    check(len({value["login"].lower() for value in accounts.values()}) == len(accounts),
          "Use three distinct disposable accounts.")
    history_path = f"/channels/{channel}/messages"

    with ExitStack() as stack:
        identities = {
            role: stack.enter_context(signed_in(base, role, account))[:2]
            for role, account in accounts.items()
        }
        check(len({user_id for _, user_id in identities.values()}) == len(accounts),
              "The three ordinary sessions must belong to different accounts.")
        ready = {
            role: socket_for(stack, gateway, identity, role)[1]
            for role, identity in identities.items()
        }
        actor, peer, outside = (ready[role] for role in accounts)
        check(not matching(actor.get("private_channels"), channel, "actor private channel"),
              "Close the DM from the actor's directory before testing READY.")
        peer_rows = matching(peer.get("private_channels"), channel, "peer private channel")
        check(len(peer_rows) == 1, "The peer did not retain its open conversation.")
        direct_channel(peer_rows[0], identities["actor"][1], channel)
        check(not matching(outside.get("private_channels"), channel, "outsider private channel") and
              not matching(outside.get("read_states"), channel, "outsider read state"),
              "The unrelated account's READY exposed the closed DM or its read marker.")
        actor_read = matching(actor.get("read_states"), channel, "actor read state")

        for role in ("actor", "peer"):
            rows = call(base, f"{role} saved history", "GET", history_path, identities[role][0])
            check(isinstance(rows, list) and len(rows) == 1 and
                  message(rows[0], channel, identities["peer"][1], MESSAGE)["id"] == marker,
                  f"The {role} history did not retain the exact synthetic message.")
        denied = request(base, "GET", history_path, identities["outsider"][0])
        check(denied["status"] == 404 and isinstance(denied["body"], dict) and
              denied["body"].get("code") == "UNKNOWN_CHANNEL",
              "The unrelated account did not get the ordinary hidden-channel denial.")

    for token, _ in identities.values():
        check(request(base, "GET", "/users/@me", token)["status"] == 401,
              "A disposable session still authenticated after logout.")
    check(len(actor_read) == 1 and actor_read[0].get("last_message_id") == marker and
          actor_read[0].get("mention_count") == 0,
          "The actor retained authorized history and isolation, but closed-DM READY lost its exact saved read marker.")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--base", required=True, help="Disposable same-origin loopback service on ports 18300 to 18399")
    parser.add_argument("--fixture", required=True, type=Path, help="Private stock DM fixture after caller-only close")
    parser.add_argument("--outsider", required=True, type=Path, help="Private scoped unrelated ordinary account JSON")
    args = parser.parse_args()
    try:
        url = local_url(args.base, "http")
        check(url.hostname == "127.0.0.1" and 18300 <= url.port <= 18399 and url.path in ("", "/"),
              "Use only the disposable numeric loopback origin on ports 18300 to 18399.")
        fixture = read_reopen_fixture(args.fixture)
        outsider = private_account(args.outsider, ACCOUNT_SCOPE)
        check(bool(re.fullmatch(r"[A-Za-z0-9_.-]{1,32}", outsider["login"])) and
              len(outsider["password"]) <= 1024 and not outsider.get("tagged"),
              "Use an ordinary username-mode outsider from the disposable fixture.")
        verify(f"http://{url.netloc}/api/v1", f"ws://{url.netloc}/gateway?v=1&encoding=json", fixture, outsider)
    except CheckFailed as error:
        print(str(error), file=sys.stderr)
        return 1
    except (AttributeError, KeyError, OSError, RuntimeError, TypeError, ValueError):
        print("Closed-DM READY verification failed. Check the disposable service and private fixture.", file=sys.stderr)
        return 1
    print("Closed-DM READY retained the actor's exact marker without listing the DM. Peer history and directory, outsider denial, and test-session revocation passed.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
