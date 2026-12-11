# SPDX-License-Identifier: AGPL-3.0-or-later
"""Prepare two fresh ordinary accounts for the stock direct-message click journey."""

import argparse
from contextlib import ExitStack, contextmanager
import json
import os
from pathlib import Path
import re
import stat
import sys

from check_direct_messages import FRIEND, OUTGOING, PRIVATE_CHANNELS, RELATIONSHIPS, SETTINGS, direct_channel, message, relationship, socket_for
from compare_attachments import CheckFailed, check
from compare_guild_messaging import local_url, request
from prepare_chat_shell_fixture import private_account, snowflake


ACCOUNT_SCOPE = "disposable-stock-open-chat-account"
FIXTURE_SCOPE = "disposable-stock-dm"
MESSAGE = "Synthetic stock open-chat history"


def call(base, stage, method, path, token=None, body=None):
    result = request(base, method, path, token, body)
    check(result["status"] == 200, f"{stage} returned HTTP {result['status']}; expected 200.")
    return result["body"]


@contextmanager
def signed_in(base, name, account):
    login = call(base, f"{name} sign-in", "POST", "/auth/login", body={"login": account["login"], "password": account["password"]})
    token = login.get("token") if isinstance(login, dict) else None
    check(isinstance(token, str) and bool(token), f"{name} sign-in did not return a session.")
    try:
        user_id = snowflake(login.get("user_id"))
        profile = call(base, f"{name} self profile", "GET", "/users/@me", token)
        check(profile.get("id") == user_id and profile.get("username", "").lower() == account["login"].lower() and
              profile.get("discriminator") == "0000" and profile.get("bot") is not True,
              f"{name} did not authenticate as the disposable username-mode ordinary account.")
        rendered = {"login": account["login"], "password": account["password"], "username": profile["username"]}
        display = profile.get("global_name")
        if display:
            check(isinstance(display, str) and bool(re.fullmatch(r"[\w. -]{1,64}", display)),
                  f"{name} display name is unsuitable for the stock browser fixture.")
            rendered["name"] = display
        yield token, user_id, rendered
    finally:
        failed = sys.exc_info()[0] is not None
        try:
            result = request(base, "POST", "/auth/logout", token)
            check(result["status"] in (200, 204), f"{name} fixture session cleanup failed.")
        except (OSError, CheckFailed):
            if not failed:
                raise
            print(f"{name} fixture session cleanup also failed.", file=sys.stderr)


def establish_friendship(base, actor, actor_id, peer, peer_id, username):
    settings = call(base, "peer request preferences", "GET", SETTINGS, peer)
    initial_flags = settings.get("friend_source_flags")
    check(type(initial_flags) is int and 0 <= initial_flags <= 7, "Peer friend-request preference is unknown.")
    changed = initial_flags != 7
    try:
        if changed:
            chosen = call(base, "peer opt-in", "PATCH", SETTINGS, peer, {"friend_source_flags": 7})
            check(chosen.get("friend_source_flags") == 7, "Peer friend-request opt-in was not saved.")
        sent = call(base, "send friend request", "POST", RELATIONSHIPS, actor, {"username": username, "discriminator": "0000"})
        relationship(sent, peer_id, OUTGOING)
        accepted = call(base, "accept friend request", "PUT", f"{RELATIONSHIPS}/{actor_id}", peer, {})
        relationship(accepted, actor_id, FRIEND)
    finally:
        failed = sys.exc_info()[0] is not None
        if changed:
            try:
                restored = call(base, "restore peer preference", "PATCH", SETTINGS, peer, {"friend_source_flags": initial_flags})
                check(restored.get("friend_source_flags") == initial_flags, "Peer friend-request preference was not restored.")
            except (OSError, CheckFailed):
                if not failed:
                    raise
                print("Peer friend-request preference cleanup also failed.", file=sys.stderr)


def seed_history(base, gateway, actor, actor_id, peer, peer_id, channel, content=MESSAGE):
    path = f"/channels/{channel}/messages"
    # Pinned Fluxer requires a first authenticated Gateway session before a new account sends.
    with ExitStack() as stack:
        socket_for(stack, gateway, (peer, peer_id), "synthetic history author")
        created = call(base, "seed ordinary peer message", "POST", path, peer, {"content": content})
    message_id = message(created, channel, peer_id, content)["id"]
    for role, token, other in (("actor", actor, peer_id), ("peer", peer, actor_id)):
        directory = call(base, f"{role} private channel reload", "GET", PRIVATE_CHANNELS, token)
        row = next((row for row in directory if row.get("id") == channel), None)
        direct_channel(row, other, channel)
        history = call(base, f"{role} saved history", "GET", path, token)
        check(isinstance(history, list) and [row.get("id") for row in history] == [message_id],
              "The prepared conversation does not contain exactly the seeded message.")
    ack = call(base, "mark fixture history read", "POST", "/read-states/ack", actor,
               {"read_states": [{"channel_id": channel, "message_id": message_id}]})
    check(any(row.get("id") == channel and row.get("last_message_id") == message_id for row in ack.get("read_states", [])),
          "The actor's pre-read position was not acknowledged.")
    return message_id


def prepare(base, gateway, actor_info, peer_info):
    with signed_in(base, "actor", actor_info) as (actor, actor_id, actor_account), \
            signed_in(base, "peer", peer_info) as (peer, peer_id, peer_account):
        check(actor_id != peer_id, "Use distinct ordinary fixture accounts.")
        for role, token in (("actor", actor), ("peer", peer)):
            friends = call(base, f"{role} relationship preflight", "GET", RELATIONSHIPS, token)
            rooms = call(base, f"{role} private channels preflight", "GET", PRIVATE_CHANNELS, token)
            check(friends == [] and isinstance(rooms, list) and not any(room.get("type") in (1, 3) for room in rooms),
                  "Use fresh disposable accounts without relationships or existing conversations.")
        establish_friendship(base, actor, actor_id, peer, peer_id, peer_account["username"])
        opened = call(base, "actor open conversation", "POST", PRIVATE_CHANNELS, actor, {"recipient_id": peer_id})
        channel = direct_channel(opened, peer_id)
        reopened = call(base, "peer open conversation", "POST", PRIVATE_CHANNELS, peer, {"recipient_id": actor_id})
        direct_channel(reopened, actor_id, channel)
        message_id = seed_history(base, gateway, actor, actor_id, peer, peer_id, channel)
        return {"scope": FIXTURE_SCOPE, "channel": channel, "message": message_id, "actorUnread": False,
                "actor": actor_account, "peer": peer_account}


def read_reopen_fixture(path):
    metadata = path.lstat()
    check(stat.S_ISREG(metadata.st_mode) and metadata.st_size <= 4096 and
          (os.name == "nt" or metadata.st_mode & 0o077 == 0), "Use an owner-only private stock DM fixture.")
    fixture = json.loads(path.read_text(encoding="utf-8-sig"))
    check(fixture.get("scope") == FIXTURE_SCOPE, "Use the generated disposable stock DM fixture.")
    for role in ("actor", "peer"):
        credentials = fixture.get(role, {})
        check(bool(re.fullmatch(r"[A-Za-z0-9_.-]{1,32}", credentials.get("login", ""))) and
              0 < len(credentials.get("password", "")) <= 1024 and not credentials.get("tagged"),
              "Use short synthetic username-mode accounts in the private fixture.")
    check(fixture["actor"]["login"].lower() != fixture["peer"]["login"].lower(), "Use two distinct synthetic accounts.")
    return fixture


def close_for_reopen(base, fixture):
    channel = snowflake(fixture.get("channel"))
    marker = snowflake(fixture.get("message"))
    path = f"/channels/{channel}"
    with signed_in(base, "actor", fixture["actor"]) as (actor, actor_id, _), \
            signed_in(base, "peer", fixture["peer"]) as (peer, peer_id, _):
        check(actor_id != peer_id, "Use distinct ordinary fixture accounts.")

        def directory_entry(role, token):
            rooms = call(base, f"{role} directory", "GET", PRIVATE_CHANNELS, token)
            check(isinstance(rooms, list), "The fixture did not have a valid private directory.")
            return next((room for room in rooms if room.get("id") == channel), None)

        for role, token in (("actor", actor), ("peer", peer)):
            history = call(base, f"{role} history", "GET", f"{path}/messages", token)
            check(isinstance(history, list) and len(history) == 1 and history[0].get("id") == marker,
                  "Close only the prepared conversation with its exact synthetic history.")
            message(history[0], channel, peer_id, MESSAGE)
        direct_channel(directory_entry("peer", peer), actor_id, channel)
        current = directory_entry("actor", actor)
        if current is not None:
            direct_channel(current, peer_id, channel)
            closed = request(base, "DELETE", path, actor)
            check(closed["status"] == 204, f"Caller-only close returned HTTP {closed['status']}.")
        check(directory_entry("actor", actor) is None, "The actor's directory still contained the conversation.")
        direct_channel(directory_entry("peer", peer), actor_id, channel)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--base", required=True, help="Disposable stock origin at 127.0.0.1 on ports 18300 to 18399")
    parser.add_argument("--actor", type=Path, help="Private JSON for the fresh ordinary actor")
    parser.add_argument("--peer", type=Path, help="Private JSON for the fresh ordinary peer")
    parser.add_argument("--output", type=Path, help="New private browser fixture JSON")
    parser.add_argument("--close-for-reopen", type=Path, metavar="FIXTURE", help="Close the given generated fixture for its caller")
    args = parser.parse_args()
    if args.close_for_reopen and any((args.actor, args.peer, args.output)):
        parser.error("Use only --close-for-reopen to reset an existing fixture.")
    if not args.close_for_reopen and not all((args.actor, args.peer, args.output)):
        parser.error("Preparing a fresh fixture requires --actor, --peer and --output.")
    try:
        target = local_url(args.base, "http")
        check(target.hostname == "127.0.0.1" and 18300 <= target.port <= 18399 and target.path in ("", "/"),
              "Use only one disposable numeric loopback origin on ports 18300 to 18399.")
        base = args.base.rstrip("/") + "/api/v1"
        if args.close_for_reopen:
            close_for_reopen(base, read_reopen_fixture(args.close_for_reopen))
            print("Verified the actor's directory is closed and the peer retains the synthetic conversation.")
            return 0
        actor, peer = (private_account(file, ACCOUNT_SCOPE) for file in (args.actor, args.peer))
        for account in (actor, peer):
            check(bool(re.fullmatch(r"[A-Za-z0-9_.-]{1,32}", account["login"])) and len(account["password"]) <= 1024 and
                  not account.get("tagged"), "Use short distinct synthetic username-mode accounts.")
        check(actor["login"].lower() != peer["login"].lower(), "Use distinct ordinary fixture accounts.")
        gateway = f"ws://{target.netloc}/gateway?v=1&encoding=json"
        with os.fdopen(os.open(args.output, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600), "w", encoding="utf-8") as output:
            json.dump(prepare(base, gateway, actor, peer), output)
    except CheckFailed as error:
        print(str(error), file=sys.stderr)
        return 1
    except (OSError, RuntimeError, ValueError, AttributeError, TypeError):
        print("Disposable fixture preparation failed. Check the loopback service and private files.", file=sys.stderr)
        return 1
    print("Prepared an ordinary direct conversation with a read message in both private directories.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
