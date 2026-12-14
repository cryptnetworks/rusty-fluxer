# SPDX-License-Identifier: AGPL-3.0-or-later
"""Prepare one fresh synthetic ordinary account for the stock chat shell journey."""

import argparse
from contextlib import closing
import json
import os
from pathlib import Path
import re
import stat
import sys

from compare_guild_messaging import Socket, local_url, request


def private_account(path, scope="disposable-stock-chat-shell-account"):
    metadata = path.lstat()
    if not stat.S_ISREG(metadata.st_mode) or metadata.st_size > 4096 or (
        os.name != "nt" and metadata.st_mode & 0o077
    ):
        raise ValueError("Use a private ordinary test-account file with no group or other access.")
    config = json.loads(path.read_text(encoding="utf-8-sig"))
    if not isinstance(config, dict) or config.get("scope") != scope:
        raise ValueError("Use an explicitly scoped synthetic account file.")
    account = config.get("account")
    names = {"login", "password", "username", "name"}
    if not isinstance(account, dict) or set(account) - names - {"tagged"} or any(
        not isinstance(account.get(key), str) or not account[key] for key in {"login", "password"}
    ) or any(not isinstance(account[key], str) or not account[key] for key in names & account.keys()):
        raise ValueError("Provide only the synthetic account login, password and optional stock names/tagged flag.")
    if "tagged" in account and type(account["tagged"]) is not bool:
        raise ValueError("The optional tagged flag must be boolean.")
    return account


def response(base, method, path, token=None, payload=None):
    result = request(base, method, path, token, payload)
    if result["status"] != 200:
        # The path can contain test IDs. Avoid printing it or any returned body.
        raise ValueError(f"Fixture {method} returned HTTP {result['status']}; expected 200.")
    return result["body"]


def snowflake(value):
    if not isinstance(value, str) or not re.fullmatch(r"[1-9][0-9]{0,19}", value):
        raise ValueError("Fixture setup did not return a valid object identifier.")
    return value


def prepare(base, gateway, account):
    body = response(base, "POST", "/auth/login", payload={"login": account["login"], "password": account["password"]})
    token = body.get("token") if isinstance(body, dict) else None
    if not isinstance(token, str) or not token:
        raise ValueError("Fixture login did not return a session.")
    try:
        for path in ("/users/@me/guilds", "/users/@me/relationships", "/users/@me/channels"):
            if response(base, "GET", path, token) != []:
                raise ValueError("Use a new disposable account with no guilds, relationships or private channels.")
        with closing(Socket(gateway)) as socket:
            ready = socket.identify(token)
            if ready["d"]["user"]["id"] != snowflake(body.get("user_id")):
                raise ValueError("Fixture READY belonged to a different account.")
            guild = response(base, "POST", "/guilds", token, {"name": "Disposable Chat Shell", "icon": None})
            guild_id = snowflake(guild.get("id"))
            channel = snowflake(guild.get("system_channel_id"))
            message = response(base, "POST", f"/channels/{channel}/messages", token, {"content": "Synthetic chat shell history"})
            message_id = snowflake(message.get("id"))
            result = response(base, "POST", "/read-states/ack", token, {"read_states": [{"channel_id": channel, "message_id": message_id}]})
            if not any(state.get("id") == channel and state.get("last_message_id") == message_id for state in result.get("read_states", [])):
                raise ValueError("The fixture's guild message was not acknowledged.")
        return {"scope": "disposable-stock-chat-shell", "account": account, "guild": guild_id, "channel": channel, "message": message_id}
    finally:
        failed = sys.exc_info()[0] is not None
        try:
            result = request(base, "POST", "/auth/logout", token)
            if result["status"] not in (200, 204):
                raise ValueError("Fixture account setup session did not sign out.")
        except (OSError, ValueError):
            if not failed:
                raise
            print("Fixture account setup session cleanup also failed.", file=sys.stderr)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--base", required=True, help="Disposable same-origin stock app at 127.0.0.1 on ports 18300 to 18399")
    parser.add_argument("--account", required=True, type=Path, help="Private, scoped new synthetic account JSON")
    parser.add_argument("--output", required=True, type=Path, help="New private browser fixture JSON")
    args = parser.parse_args()
    try:
        target = local_url(args.base, "http")
        if target.hostname != "127.0.0.1" or not 18300 <= target.port <= 18399 or target.path not in ("", "/"):
            raise ValueError("Use only one disposable numeric loopback origin on ports 18300 to 18399.")
        account = private_account(args.account)
        with os.fdopen(os.open(args.output, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600), "w", encoding="utf-8") as output:
            fixture = prepare(args.base.rstrip("/") + "/api/v1", f"ws://{target.netloc}/gateway?v=1&encoding=json", account)
            json.dump(fixture, output)
    except (OSError, ValueError, AttributeError, TypeError) as error:
        print(str(error) if type(error) is ValueError else "Disposable fixture preparation failed. Check the loopback service and private files.", file=sys.stderr)
        return 1
    print("Prepared an ordinary synthetic guild with one already-read message.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
