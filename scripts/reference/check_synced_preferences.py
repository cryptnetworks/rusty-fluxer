# SPDX-License-Identifier: AGPL-3.0-or-later
"""Compare ordinary settings snapshots, account isolation and restart on a disposable Fluxer service."""

import argparse
import base64
from contextlib import ExitStack, closing
import hashlib
import json
import os
from pathlib import Path
import struct
import sys

from compare_attachments import CheckFailed, check
from compare_guild_messaging import Socket, local_url, request
from prepare_chat_shell_fixture import private_account
from prepare_open_chat_fixture import ACCOUNT_SCOPE, call, signed_in


SETTINGS = "/users/@me/settings"
EVENT = "USER_SETTINGS_UPDATE"


def font_size(value):
    # SyncedPreferences.accessibility is field 1, and AccessibilitySettings.font_size is field 12 (double).
    return base64.b64encode(bytes((0x0A, 9, 0x61)) + struct.pack("<d", value)).decode("ascii")


def snapshot_hash(snapshot):
    return hashlib.sha256(base64.b64decode(snapshot, validate=True)).hexdigest()


def read_settings(base, token):
    data = call(base, "ordinary settings read", "GET", SETTINGS, token)
    snapshot, flags = data.get("synced_preferences"), data.get("friend_source_flags")
    check(isinstance(snapshot, str) and type(flags) is int and 0 <= flags <= 7, "Unexpected ordinary settings projection.")
    return snapshot, flags


def replace(base, token, snapshot, previous):
    payload = {"synced_preferences": snapshot, "synced_preferences_base_hash": snapshot_hash(previous)}
    wire = call(base, "ordinary snapshot save", "PATCH", SETTINGS, token, payload)
    check(wire.get("synced_preferences") == (snapshot or ""), "Settings did not return the saved canonical snapshot.")


def ready(stack, gateway, token, user):
    socket = stack.enter_context(closing(Socket(gateway)))
    frame = socket.identify(token)
    check(frame["d"]["user"]["id"] == user, "Settings READY was for a different identity.")
    return socket, frame["d"]["user_settings"]


def dispatch(socket, snapshot):
    frame = socket.take(lambda frame: frame.get("t") == EVENT and frame.get("d", {}).get("synced_preferences") == snapshot,
                        "the caller-only settings update")
    check(frame["d"]["synced_preferences"] == snapshot, "Live settings did not match the saved snapshot.")


def stage(args, base, gateway, stack, actor):
    token, user, _ = actor
    second, _, _ = stack.enter_context(signed_in(base, "second session", private_account(args.actor, ACCOUNT_SCOPE)))
    peer_token, peer_user, _ = stack.enter_context(signed_in(base, "unrelated account", private_account(args.peer, ACCOUNT_SCOPE)))
    check(user != peer_user and token != second, "Use two distinct synthetic accounts and independent ordinary sessions.")
    original, flags = read_settings(base, token)
    peer_original, peer_flags = read_settings(base, peer_token)
    stream, visible = ready(stack, gateway, token, user)
    stream_two, visible_two = ready(stack, gateway, second, user)
    peer, peer_visible = ready(stack, gateway, peer_token, peer_user)
    check(visible["synced_preferences"] == visible_two["synced_preferences"] == original and
          peer_visible["synced_preferences"] == peer_original, "Existing READY and ordinary GET settings differed.")

    unauthorized = request(base, "PATCH", SETTINGS, body={"synced_preferences": font_size(14)})
    check(unauthorized["status"] == 401, "Anonymous settings write was accepted.")
    changed = False
    try:
        first, second_value = font_size(14), font_size(16)
        replace(base, token, first, original)
        changed = True
        dispatch(stream, first)
        dispatch(stream_two, first)
        replace(base, second, second_value, first)
        dispatch(stream, second_value)
        dispatch(stream_two, second_value)
        event = peer.take(lambda frame: frame.get("t") == EVENT, "unrelated settings event", 0.5, allow_missing=True)
        check(event is None and read_settings(base, peer_token) == (peer_original, peer_flags),
              "The actor's snapshot reached the unrelated ordinary account.")
        stale = request(base, "PATCH", SETTINGS, token, {"synced_preferences": font_size(18),
                        "synced_preferences_base_hash": snapshot_hash(first), "friend_source_flags": flags ^ 1})
        check(stale["status"] == 409 and stale["body"].get("code") == "SYNCED_PREFERENCES_CONFLICT" and
              read_settings(base, token) == (second_value, flags), "A stale save changed the snapshot or friend request preference.")
        replace(base, token, None, second_value)
        check(read_settings(base, token) == ("", flags), "Clearing did not persist the empty snapshot.")
        replace(base, token, second_value, "")
        checkpoint = {"version": 1, "origin": args.base.rstrip("/"), "actor": user,
                      "original": original, "saved": second_value}
        with os.fdopen(os.open(args.state, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600), "w", encoding="utf-8") as out:
            json.dump(checkpoint, out)
        changed = False
    finally:
        if changed:
            # Restore the synthetic account after an interrupted verification where possible.
            current, _ = read_settings(base, token)
            replace(base, token, original or None, current)
    print("Ordinary saves, independent caller delivery, peer isolation, 401, 409 CAS and clear passed. Saved a private restart checkpoint.")


def recover(args, base, gateway, stack, actor):
    token, user, _ = actor
    record = json.loads(args.state.read_text(encoding="utf-8"))
    check(record.get("version") == 1 and record.get("origin") == args.base.rstrip("/") and record.get("actor") == user,
          "The private checkpoint does not belong to this disposable instance and ordinary account.")
    checkpoint, original = record.get("saved"), record.get("original")
    actual, _ = read_settings(base, token)
    _, visible = ready(stack, gateway, token, user)
    check(isinstance(original, str) and actual == checkpoint and visible.get("synced_preferences") == checkpoint,
          "The recorded ordinary snapshot did not survive in GET and a fresh Gateway READY.")
    replace(base, token, original or None, checkpoint)
    check(read_settings(base, token)[0] == original, "Could not restore the original synthetic preferences.")
    print("GET and new Gateway READY retained the saved snapshot. Restored the original synthetic preferences.")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("phase", choices=("stage", "recover"))
    parser.add_argument("--base", required=True, help="Disposable same-origin stock host at 127.0.0.1 on ports 18300 to 18399")
    parser.add_argument("--actor", required=True, type=Path, help="Private scoped ordinary account JSON")
    parser.add_argument("--peer", type=Path, help="Second private scoped ordinary account JSON, required for stage")
    parser.add_argument("--state", required=True, type=Path, help="Private restart checkpoint")
    args = parser.parse_args()
    try:
        url = local_url(args.base, "http")
        check(url.hostname == "127.0.0.1" and 18300 <= url.port <= 18399 and url.path in ("", "/"),
              "Use an isolated loopback verification origin.")
        if args.phase == "stage":
            check(args.peer and not args.state.exists(), "Provide an unrelated test account and a new private checkpoint.")
        else:
            metadata = args.state.lstat()
            check(args.state.is_file() and not args.state.is_symlink() and metadata.st_size <= 1024 * 1024 and
                  (os.name == "nt" or not metadata.st_mode & 0o077), "Use the private ordinary settings checkpoint.")
        base = args.base.rstrip("/") + "/api/v1"
        gateway = f"ws://{url.netloc}/gateway?v=1&encoding=json"
        with ExitStack() as stack:
            actor = stack.enter_context(signed_in(base, "actor", private_account(args.actor, ACCOUNT_SCOPE)))
            (stage if args.phase == "stage" else recover)(args, base, gateway, stack, actor)
    except CheckFailed as error:
        print(str(error), file=sys.stderr)
        return 1
    except (AttributeError, KeyError, OSError, RuntimeError, TypeError, ValueError):
        print("Disposable preferences verification failed. Check local services and private fixture inputs.", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
