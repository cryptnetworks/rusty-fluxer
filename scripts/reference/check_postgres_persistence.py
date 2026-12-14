# SPDX-License-Identifier: AGPL-3.0-or-later
"""Check disposable Rust API durability before and after a process or database restart."""

import argparse
import json
import os
from pathlib import Path
import secrets

from compare_guild_messaging import Socket, local_url, request


def expect_status(result, status, label):
    if result["status"] != status:
        raise RuntimeError(f"{label}: expected HTTP {status}, received {result['status']}.")
    return result["body"]


def write_private(path, data):
    flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL
    with os.fdopen(os.open(path, flags, 0o600), "w", encoding="utf-8") as stream:
        json.dump(data, stream)


def login(base, fixture, role):
    account = fixture[role]
    result = request(base, "POST", "/auth/login", body={
        "login": account["username"], "password": account["password"],
    })
    return expect_status(result, 200, f"{role} login")["token"]


def prepare(args, base):
    seed = json.loads(args.credentials.read_text(encoding="utf-8"))
    path = "/channels/" + seed["channelId"] + "/messages"
    owner = login(base, seed, "owner")
    member = login(base, seed, "member")
    outsider = login(base, seed, "outsider")
    with_owner = Socket(args.gateway)
    try:
        with_owner.identify(owner)
    finally:
        with_owner.close()
    channel_token = {"content": "Disposable PostgreSQL persistence check", "nonce": secrets.token_hex(12)}
    first = expect_status(request(base, "POST", path, owner, channel_token), 200, "send")
    duplicate = expect_status(request(base, "POST", path, owner, channel_token), 200, "duplicate nonce")
    if duplicate["id"] != first["id"]:
        raise RuntimeError("A retry allocated a different message.")
    message = path + "/" + first["id"]
    expect_status(request(base, "GET", path, outsider), 403, "outsider history denial")
    expect_status(request(base, "GET", path), 401, "anonymous history denial")
    edited_content = "Disposable PostgreSQL message after edit"
    edit = expect_status(request(base, "PATCH", message, owner, {"content": edited_content}), 200, "owner edit")
    if edit["content"] != edited_content:
        raise RuntimeError("The edit response did not preserve content.")
    expect_status(request(base, "PATCH", message, member, {"content": "Denied ordinary edit"}), 403, "non-author edit denial")
    expect_status(request(base, "POST", "/auth/logout", outsider), 204, "outsider logout")
    write_private(args.state, {"owner": owner, "member": member, "revoked": outsider, "path": path,
                              "message": message, "id": first["id"], "content": edited_content})
    print("Verified send, idempotent nonce, edit, logout and permission checks before restart.")


def verify(args, base):
    seed = json.loads(args.state.read_text(encoding="utf-8"))
    owner, member, path, message = (seed[key] for key in ("owner", "member", "path", "message"))
    row = expect_status(request(base, "GET", message, member), 200, "persisted individual read")
    history = expect_status(request(base, "GET", path + "?limit=3&around=" + seed["id"], member),
                            200, "persisted history")
    if row["content"] != seed["content"] or sum(item["id"] == seed["id"] for item in history) != 1:
        raise RuntimeError("Restarted API did not read the exact edited message once.")
    expect_status(request(base, "GET", path, seed["revoked"]), 401, "persisted revocation")
    if args.cleanup:
        expect_status(request(base, "DELETE", message, owner), 204, "authorized deletion")
        expect_status(request(base, "GET", message, member), 404, "deleted message read")
        for token in (owner, member):
            expect_status(request(base, "POST", "/auth/logout", token), 204, "fixture logout")
        args.state.unlink()
    print("Verified stored content, session continuity and revoked-session denial after restart.")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("phase", choices=("prepare", "verify"))
    parser.add_argument("--api", required=True)
    parser.add_argument("--state", required=True, type=Path)
    parser.add_argument("--credentials", type=Path)
    parser.add_argument("--gateway")
    parser.add_argument("--cleanup", action="store_true")
    args = parser.parse_args()
    try:
        local_url(args.api, "http")
        if args.phase == "prepare":
            if not args.credentials or not args.gateway or args.state.exists():
                parser.error("Preparation requires disposable credentials, a Gateway and a new private state file.")
            local_url(args.gateway, "ws")
            prepare(args, args.api.rstrip("/"))
        else:
            verify(args, args.api.rstrip("/"))
    except (OSError, RuntimeError, ValueError, KeyError) as error:
        print("Disposable persistence check failed.", str(error) if type(error) is RuntimeError else type(error).__name__)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
