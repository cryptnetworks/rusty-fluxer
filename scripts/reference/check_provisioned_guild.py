# SPDX-License-Identifier: AGPL-3.0-or-later
"""Observe first-guild creation, delivery and restart on a disposable Rust instance."""

import argparse
from contextlib import ExitStack
import json
from pathlib import Path
import secrets

from compare_guild_messaging import Socket, event, local_url, request


def check(condition, label):
    if not condition:
        raise RuntimeError(label)


def login(stack, base, name, password_file):
    password = password_file.read_text(encoding="utf-8").rstrip("\r\n")
    response = request(base, "POST", "/auth/login", body={"login": name, "password": password})
    check(response["status"] == 200, "Disposable ordinary sign-in failed")
    result = response["body"]
    token = result["token"]
    stack.callback(request, base, "POST", "/auth/logout", token)
    return token, result["user_id"]


def connect(stack, gateway):
    socket = Socket(gateway)
    stack.callback(socket.close)
    return socket


def assert_access(base, member, nonmember, guild, channel):
    profile = request(base, "GET", "/guilds/" + guild, member)
    check(profile["status"] == 200 and profile["body"]["system_channel_id"] == channel,
          "Owner could not read the created guild")
    for method, body in [("GET", None), ("POST", {"content": "Disposable denied message"})]:
        denied = request(base, method, f"/channels/{channel}/messages", nonmember, body)
        check(denied["status"] == 403, "Nonmember obtained guild channel message access")
    check(request(base, "GET", "/users/@me/guilds", nonmember) == {"status": 200, "body": []},
          "The new guild appeared in the nonmember directory")


def create(args, base, member, member_id, nonmember, nonmember_id, stack):
    check(not args.report.exists(), "Use a new first-guild report path")
    owner = connect(stack, args.gateway)
    detached = connect(stack, args.gateway)
    outsider = connect(stack, args.gateway)
    check(owner.identify(member)["d"]["user"]["id"] == member_id, "Owner READY identity differed")
    ready = detached.identify(member)
    check(outsider.identify(nonmember)["d"]["user"]["id"] == nonmember_id, "Nonmember READY identity differed")
    last_acknowledged = detached.heartbeat()
    detached.abort()

    name = "Disposable community " + secrets.token_hex(3)
    payload = {"name": name, "icon": None}
    check(request(base, "POST", "/guilds", body=payload)["status"] == 401,
          "Anonymous guild creation was accepted")
    created = request(base, "POST", "/guilds", member, payload)
    check(created["status"] == 200, "Ordinary guild creation did not return 200")
    guild = created["body"]
    guild_id, channel_id = guild["id"], guild["system_channel_id"]
    check(guild["name"] == name and guild["owner_id"] == member_id, "Unexpected first-guild response")
    announcement = owner.take(event("GUILD_CREATE", guild_id), "live guild creation")["d"]
    check(any(role["id"] == guild_id for role in announcement["roles"]), "The everyone role was missing")
    check(sorted(channel["type"] for channel in announcement["channels"]) == [0, 2, 4, 4],
          "Unexpected starter channel types")
    check(any(channel["id"] == channel_id and channel["type"] == 0 for channel in announcement["channels"]),
          "The system channel was missing from the live guild")
    check(outsider.take(event("GUILD_CREATE", guild_id), "nonmember guild delivery", 0.5, True) is None,
          "Guild metadata reached a nonmember")
    assert_access(base, member, nonmember, guild_id, channel_id)

    resumed = connect(stack, args.gateway)
    resumed.command(6, {"token": member, "session_id": ready["d"]["session_id"], "seq": last_acknowledged})
    replay = resumed.take(lambda frame: frame.get("t") in {"GUILD_CREATE", "RESUMED"}, "guild replay")
    check(event("GUILD_CREATE", guild_id)(replay), "The missing guild was not replayed before RESUMED")
    resumed.take(lambda frame: frame.get("t") == "RESUMED", "RESUMED")

    path = f"/channels/{channel_id}/messages"
    check(request(base, "GET", path, member) == {"status": 200, "body": []}, "New channel history was not empty")
    sent = request(base, "POST", path, member, {"content": "Disposable first guild message"})
    check(sent["status"] == 200, "Owner could not send to the new text channel")
    message_id = sent["body"]["id"]
    owner.take(event("MESSAGE_CREATE", message_id), "live message")
    resumed.take(event("MESSAGE_CREATE", message_id), "live message on resumed socket")
    check(outsider.take(event("MESSAGE_CREATE", message_id), "nonmember message delivery", 0.5, True) is None,
          "Message reached a nonmember")
    with args.report.open("x", encoding="utf-8") as report:
        json.dump({"guild": guild_id, "channel": channel_id, "message": message_id}, report)
    print("Guild creation, starter channels, owner delivery, replay, messaging, and nonmember denial passed.")


def verify(args, base, member, member_id, nonmember, stack):
    report = json.loads(args.report.read_text(encoding="utf-8"))
    assert_access(base, member, nonmember, report["guild"], report["channel"])
    socket = connect(stack, args.gateway)
    ready = socket.identify(member)["d"]
    check(ready["user"]["id"] == member_id and any(row["id"] == report["guild"] for row in ready["guilds"]),
          "The existing guild was missing from READY after restart")
    path = f"/channels/{report['channel']}/messages"
    history = request(base, "GET", path, member)
    check(history["status"] == 200 and any(row["id"] == report["message"] for row in history["body"]),
          "History did not retain the message after restart")
    check(request(base, "DELETE", f"{path}/{report['message']}", member)["status"] == 204,
          "Disposable message cleanup failed")
    print("Guild, READY membership, message history and permission boundaries survived restart.")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("phase", choices=("create", "verify"))
    parser.add_argument("--api", required=True)
    parser.add_argument("--gateway", required=True)
    parser.add_argument("--owner", required=True)
    parser.add_argument("--owner-password-file", required=True, type=Path)
    parser.add_argument("--nonmember", required=True)
    parser.add_argument("--nonmember-password-file", required=True, type=Path)
    parser.add_argument("--report", required=True, type=Path)
    args = parser.parse_args()
    local_url(args.api, "http")
    local_url(args.gateway, "ws")
    base = args.api.rstrip("/")
    with ExitStack() as stack:
        member, member_id = login(stack, base, args.owner, args.owner_password_file)
        nonmember, nonmember_id = login(stack, base, args.nonmember, args.nonmember_password_file)
        check(member_id != nonmember_id, "Use two distinct disposable chat accounts")
        if args.phase == "create":
            create(args, base, member, member_id, nonmember, nonmember_id, stack)
        else:
            verify(args, base, member, member_id, nonmember, stack)


if __name__ == "__main__":
    main()
