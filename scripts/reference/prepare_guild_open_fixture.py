# SPDX-License-Identifier: AGPL-3.0-or-later
"""Prepare two ordinary text channels for a stock sidebar-opening comparison."""

import argparse
from contextlib import closing
import json
import os
from pathlib import Path
import re
import sys

from compare_guild_messaging import Socket, local_url, request
from prepare_chat_shell_fixture import private_account, response, snowflake


TARGET_NAME = "parity-row-target"
TARGET_MARKER = "Synthetic exact guild row history"
SOURCE_MARKER = "Synthetic chat shell history"


def expect(condition, meaning):
    if not condition:
        raise ValueError(meaning)


def prepare(origin, private_fixture):
    account = private_account(private_fixture, "disposable-stock-chat-shell")
    shell = json.loads(private_fixture.read_text(encoding="utf-8-sig"))
    guild, source, source_message = (snowflake(shell[field]) for field in ("guild", "channel", "message"))
    base = origin + "/api/v1"
    session = response(base, "POST", "/auth/login", payload={"login": account["login"], "password": account["password"]})
    token = session.get("token")
    expect(isinstance(token, str) and bool(token), "The dedicated fixture login did not return a session")
    try:
        user = snowflake(session.get("user_id"))
        gateway = origin.replace("http:", "ws:", 1) + "/gateway?v=1&encoding=json"
        with closing(Socket(gateway)) as socket:
            ordinary = socket.identify(token)["d"]["user"]
            expect(ordinary["id"] == user and ordinary["username"].lower() == account["login"].lower(),
                   "Gateway READY did not match the fixture account")
            catalog = response(base, "GET", f"/guilds/{guild}", token)
            expect(catalog.get("owner_id") == user, "The dedicated synthetic shell account does not own the fixture guild")
            channels = response(base, "GET", f"/guilds/{guild}/channels", token)
            source_channel = next((row for row in channels if row.get("id") == source and row.get("type") == 0), {})
            source_name = source_channel.get("name", "")
            expect(isinstance(source_name, str) and bool(re.fullmatch(r"[a-z0-9][a-z0-9-]{0,63}", source_name)),
                   "The dedicated synthetic source text channel had no supported name")
            expect(not any(row.get("name") == TARGET_NAME for row in channels),
                   "The target text channel already exists, refusing to create a duplicate")
            history = response(base, "GET", f"/channels/{source}/messages", token)
            expect(any(row.get("id") == source_message and row.get("content") == SOURCE_MARKER for row in history),
                   "Authorized source history did not contain the dedicated shell fixture marker")

            created = response(base, "POST", f"/guilds/{guild}/channels", token, {"type": 0, "name": TARGET_NAME})
            target = snowflake(created.get("id"))
            expect(target != source and created.get("type") == 0 and created.get("name") == TARGET_NAME,
                   "The fixture did not create a distinct ordinary text channel")
            path = f"/channels/{target}/messages"
            sent = response(base, "POST", path, token, {"content": TARGET_MARKER})
            target_message = snowflake(sent.get("id"))
            expect(target_message != source_message and sent.get("content") == TARGET_MARKER and sent.get("channel_id") == target,
                   "The fixture target marker was not stored under the expected text channel")
            history = response(base, "GET", path, token)
            expect(len(history) == 1 and history[0].get("id") == target_message,
                   "Authorized target history did not contain its stored marker")
            positions = {(source, source_message), (target, target_message)}
            read = response(base, "POST", "/read-states/ack", token, {
                "read_states": [{"channel_id": channel, "message_id": message} for channel, message in sorted(positions)],
            })
            markers = {(row["id"], row["last_message_id"]) for row in read["read_states"]}
            expect(positions <= markers, "Both authorized fixture marker positions were not recorded")

        return {
            "scope": "disposable-stock-guild-open", "account": account, "guild": guild,
            "start": {"channel": source, "name": source_name, "message": source_message},
            "target": {"channel": target, "name": TARGET_NAME, "message": target_message},
        }
    finally:
        failed = sys.exc_info()[0] is not None
        try:
            result = request(base, "POST", "/auth/logout", token)
            expect(result["status"] == 204, "The dedicated fixture setup session did not log out")
        except (OSError, ValueError):
            if not failed:
                raise
            print("The dedicated fixture session cleanup also failed.", file=sys.stderr)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--base", required=True, help="Dedicated numeric loopback stock origin on ports 18300 to 18399")
    parser.add_argument("--shell-fixture", required=True, type=Path, help="Existing private synthetic stock chat shell fixture")
    parser.add_argument("--output", required=True, type=Path, help="New private guild row browser fixture")
    args = parser.parse_args()
    try:
        origin = local_url(args.base, "http")
        expect(origin.hostname == "127.0.0.1" and 18300 <= origin.port <= 18399 and origin.path in ("", "/"),
               "Use only a dedicated local stock parity fixture")
        with os.fdopen(os.open(args.output, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600), "w", encoding="utf-8") as output:
            json.dump(prepare(args.base.rstrip("/"), args.shell_fixture), output)
    except (AttributeError, KeyError, OSError, RuntimeError, TypeError, ValueError) as error:
        print(str(error) if type(error) is ValueError else "Dedicated guild row fixture could not be prepared.", file=sys.stderr)
        return 1
    print("Versioned Gateway READY, ordinary text channel and distinct authorized history verified.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
