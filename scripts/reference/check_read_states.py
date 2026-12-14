#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-or-later
"""Verify durable private read positions over disposable loopback HTTP and Gateway."""

import argparse
from contextlib import ExitStack
import json
import math
from pathlib import Path
import secrets
import sys
import time

import check_direct_messages as dm
from compare_attachments import Api, CheckFailed, check, load_json, login, snowflake
from compare_guild_messaging import Socket, local_url


ACK = "/read-states/ack"
BULK = "/read-states/ack-bulk"
UNKNOWN = "320000000000001"
BUCKET = 1 << 22
READ_MESSAGE_HISTORY = 1 << 16
ROLES = ("owner", "reader", "outsider")
EMPTY_BATCH_ERROR = {
    "code": "INVALID_FORM_BODY", "message": "Invalid form body.",
    "errors": [{
        "path": "read_states", "message": "The provided value is in an invalid format.", "code": "INVALID_FORMAT",
    }],
}


def save(path, document):
    with path.open("x", encoding="utf-8") as stream:
        json.dump(document, stream, indent=2)
        stream.write("\n")


def single(channel, message):
    return f"/channels/{channel}/messages/{message}/ack"


def entry(channel, message, **fields):
    return {"channel_id": channel, "message_id": message, **fields}


def position(channel, message, mentions=0):
    return {"id": channel, "last_message_id": message, "mention_count": mentions,
            "last_pin_timestamp": None, "version": "0"}


def notice(channel, message, mentions=0, *, manual=None):
    return {**entry(channel, message, mention_count=mentions, version="0"),
            **({"manual": manual} if manual is not None else {})}


def ack_frame(frame):
    return frame.get("t") == "MESSAGE_ACK"


def exact_event(socket, expected, label):
    try:
        frame = socket.take(ack_frame, label)
    except RuntimeError as error:
        raise CheckFailed(f"No usable ACK arrived for {label}") from error
    check(frame["d"] == expected, f"{label} returned an unexpected ACK payload")
    return frame["d"]


def no_ack(socket, label):
    check(socket.take(ack_frame, label, seconds=0.5, allow_missing=True) is None,
          f"An unexpected ACK reached {label}")


def open_socket(stack, gateway, account):
    channel = Socket(gateway)
    stack.callback(channel.close)
    ready = channel.identify(account[0])["d"]
    check(ready.get("user", {}).get("id") == account[1], "READY returned the wrong account")
    check(isinstance(ready.get("read_states"), list), "READY omitted read_states")
    return channel, ready


def ready_row(ready, channel, expected, label):
    target = [row for row in ready["read_states"] if row.get("id") == channel]
    check(target == ([] if expected is None else [expected]), f"Unexpected {label} read state in READY")


def fixture_channels(config):
    fixture = {}
    for key in ("guild", "channel", "adjacent_channel"):
        fixture[key] = snowflake(config.get(key + "_id"))
    if config.get("hidden_channel_id"):
        fixture["hidden_channel"] = snowflake(config["hidden_channel_id"])
    return fixture


def seed_messages(api, config, accounts):
    fixture = fixture_channels(config)
    author = accounts["owner"][0]
    for key, channel in (
        ("before", fixture["channel"]), ("message", fixture["channel"]),
        ("adjacent_message", fixture["adjacent_channel"]),
        *([("hidden_message", fixture["hidden_channel"])] if "hidden_channel" in fixture else []),
    ):
        status, result = api.json("POST", f"/channels/{channel}/messages", author,
                                  body={"content": "Disposable read position " + secrets.token_hex(6)})
        check(status == 200 and result.get("channel_id") == channel, "Could not seed fixture channel history")
        fixture[key] = snowflake(result.get("id"))
    return fixture


def confirm_fixture(api, fixture, accounts):
    for name in ("guild", "channel", "before", "message", "adjacent_channel", "adjacent_message"):
        snowflake(fixture.get(name))
    check(len({fixture["channel"], fixture["adjacent_channel"], fixture.get("hidden_channel")}) == 3,
          "The fixture requires distinct channel IDs")
    check(int(fixture["before"]) < int(fixture["message"]), "Use ordered message IDs for the primary channel")
    owner, owner_id = accounts["owner"]
    reader, reader_id = accounts["reader"]
    identity_keys = {"author_id": "owner", "reader_id": "reader", "outsider_id": "outsider"}
    for key, role in identity_keys.items():
        check(key not in fixture or fixture[key] == accounts[role][1], "The fixture identity differs")
    for channel, targets in (
        (fixture["channel"], (fixture["before"], fixture["message"])),
        (fixture["adjacent_channel"], (fixture["adjacent_message"],)),
    ):
        for auth in (owner, reader):
            status, record = api.json("GET", f"/channels/{channel}", auth)
            check(status == 200 and record.get("guild_id") == fixture["guild"] and record.get("type") == 0,
                  "The fixture requires two visible ordinary guild text channels")
        for message in targets:
            status, body = api.json("GET", f"/channels/{channel}/messages/{message}", reader)
            check(status == 200 and body.get("id") == message and body.get("author", {}).get("id") == owner_id,
                  "The fixture message must be ordinary visible history authored by the owner")
    if "hidden_channel" in fixture:
        channel, message = (snowflake(fixture[key]) for key in ("hidden_channel", "hidden_message"))
        status, record = api.json("GET", f"/channels/{channel}", owner)
        check(status == 200 and record.get("guild_id") == fixture["guild"] and record.get("type") == 0,
              "The owner must be able to see the fixture's private text channel")
        status, record = api.json("GET", f"/channels/{channel}/messages/{message}", owner)
        check(status == 200 and record.get("author", {}).get("id") == owner_id, "Private fixture message is missing")
        status, _ = api.json("GET", f"/channels/{channel}", reader)
        check(status in {403, 404}, "The fixture's private channel is visible to the reader")
    check(reader_id != owner_id, "The fixture reader must differ from the history author")


def observe(api, report, label, path, account, body, status, expected=None, *, code=None, sample=False):
    start = time.perf_counter()
    actual, result = api.json("POST", path, account, body=body)
    elapsed = (time.perf_counter() - start) * 1000
    check(actual == status, f"{label} returned HTTP {actual} instead of {status}")
    if code:
        check(isinstance(result, dict) and result.get("code") == code, f"{label} returned an unexpected API error")
        result = {key: result.get(key) for key in ("code", "message")}
    else:
        check(result == expected, f"{label} returned an unexpected HTTP body")
    report["http"][label] = {"status": actual, "body": result}
    if sample:
        report["samples"].append(elapsed)


def capture(api, args, stack, accounts, fixture, report):
    reader, _ = accounts["reader"]
    outsider, _ = accounts["outsider"]
    second, _ = accounts["reader-second"]
    c, old, new = (fixture[key] for key in ("channel", "before", "message"))
    adjacent = fixture["adjacent_channel"]
    adjacent_message = fixture["adjacent_message"]
    first_boundary = str((int(old) // BUCKET - 1) * BUCKET)
    sockets, sessions = {}, {}
    for role, identity in accounts.items():
        sockets[role], ready = open_socket(stack, args.gateway, identity)
        sessions[role] = ready["session_id"]

    def apply(label, path, payload, event, *, status=204, response=None):
        observe(api, report, label, path, reader, payload, status, response, sample=True)
        primary = exact_event(sockets["reader"], event, label + " on the initiating session")
        exact_event(sockets["reader-second"], event, label + " on the other reader session")
        report["gateway"][label] = {"readerSessions": 2, "event": primary}

    apply("advanceSingle", single(c, new), {}, notice(c, new))
    apply("olderSingle", single(c, old), {"mention_count": 2}, notice(c, new))
    apply("olderAutomatic", ACK, {"read_states": [entry(c, old)]}, notice(c, new),
          status=200, response={"read_states": [position(c, new)]})
    for label, target, mentions in (
        ("manualRewind", old, 1), ("manualClear", "0", 0), ("manualChannelBaseline", c, 0),
        ("manualFirstPageBoundary", first_boundary, 0),
    ):
        apply(label, ACK, {"read_states": [entry(c, target, manual=True, mention_count=mentions)]},
              notice(c, target, mentions, manual=True), status=200,
              response={"read_states": [position(c, target, mentions)]})
    apply("advanceBulk", BULK, {"read_states": [entry(c, new)]}, notice(c, new))
    apply("olderBulk", BULK, {"read_states": [entry(c, old)]}, notice(c, new))

    seq = sockets["reader-second"].heartbeat()
    ready_session = sockets.pop("reader-second")
    session_id = sessions["reader-second"]
    ready_session.abort()
    observe(api, report, "anonymousSingle", single(c, new), None, {}, 401, code="UNAUTHORIZED")
    observe(api, report, "outsiderSingle", single(c, new), outsider, {}, 404, code="UNKNOWN_CHANNEL")
    observe(api, report, "unknownChannelSingle", single(UNKNOWN, new), reader, {}, 404, code="UNKNOWN_CHANNEL")
    observe(api, report, "wrongChannelMessage", single(c, adjacent_message), reader, {}, 404, code="UNKNOWN_MESSAGE")
    observe(api, report, "emptyBatch", ACK, reader, {"read_states": []}, 400, EMPTY_BATCH_ERROR)
    observe(api, report, "missingChannelBatch", ACK, reader, {"read_states": [entry(UNKNOWN, new)]}, 200, {"read_states": []})
    rejected = [entry(UNKNOWN, new), entry(c, adjacent_message)]
    if "hidden_channel" in fixture:
        hidden, message = fixture["hidden_channel"], fixture["hidden_message"]
        observe(api, report, "privateChannelSingle", single(hidden, message), reader, {}, 404, code="UNKNOWN_CHANNEL")
        rejected.append(entry(hidden, message))
    observe(api, report, "mixedBatch", ACK, reader,
            {"read_states": [*rejected, entry(adjacent, adjacent_message)]}, 200,
            {"read_states": [position(adjacent, adjacent_message)]}, sample=True)
    result = notice(adjacent, adjacent_message)
    exact_event(sockets["reader"], result, "valid row of the mixed batch")
    observe(api, report, "restoreBrowserBefore", ACK, second,
            {"read_states": [entry(c, old, manual=True)]}, 200, {"read_states": [position(c, old)]},
            sample=True)
    restored = notice(c, old, manual=True)
    exact_event(sockets["reader"], restored, "reader rebase")

    resumed = Socket(args.gateway)
    stack.callback(resumed.close)
    resumed.command(6, {"token": second, "session_id": session_id, "seq": seq})
    for expected in (result, restored):
        frame = resumed.take(lambda frame: ack_frame(frame) or frame.get("t") == "RESUMED", "missed ACK before RESUMED")
        check(ack_frame(frame) and frame["d"] == expected, "Unexpected ACK replay, order or scope")
    next_frame = resumed.take(lambda frame: ack_frame(frame) or frame.get("t") == "RESUMED", "RESUMED after authorized ACK only")
    check(next_frame.get("t") == "RESUMED", "Gateway replayed an unexpected extra ACK")
    for socket, label in ((resumed, "resumed reader"), (sockets["reader"], "primary reader"),
                          (sockets["owner"], "owner"), (sockets["outsider"], "nonmember")):
        no_ack(socket, label)
    report["recoveredAfterReconnect"] = True
    return {**fixture, "reader_id": accounts["reader"][1], "author_id": accounts["owner"][1],
            "outsider_id": accounts["outsider"][1]}


def capture_dm(api, args, stack, credentials, accounts, report):
    owner, owner_id = accounts["owner"]
    reader, reader_id = accounts["reader"]
    outsider, _ = accounts["outsider"]
    observed = report["http"]
    sockets = {}
    for role, identity in accounts.items():
        sockets[role], ready = open_socket(stack, args.gateway, identity)
        check(not dm.private_rows(ready.get("private_channels")) and ready.get("relationships") == [],
              "The DM capture requires fresh, unrelated test accounts")
    settings = dm.expect(api, observed, "dmFriendSource", "GET", dm.SETTINGS, reader)
    original = settings.get("friend_source_flags")
    check(original == dm.DEFAULT_FRIEND_SOURCES, "The reader must start with ordinary friend privacy defaults")
    friend = {"username": credentials["reader"]["username"], "discriminator": "0000"}
    dm.expect(api, observed, "dmOpenBeforeConsent", "POST", dm.PRIVATE_CHANNELS, owner,
              body={"recipient_id": reader_id}, status=400, code="CANNOT_SEND_MESSAGES_TO_USER")
    try:
        # These two accounts already share the guild used by the earlier tests.
        # Disable all sources explicitly before testing the refusal and opt-in.
        opted_out = dm.expect(api, observed, "dmReaderOptOut", "PATCH", dm.SETTINGS, reader,
                              body={"friend_source_flags": 0})
        check(opted_out.get("friend_source_flags") == 0, "The reader's friend-source opt-out failed")
        dm.expect(api, observed, "dmRequestBeforeOptIn", "POST", dm.RELATIONSHIPS, owner,
                  body=friend, status=400, code="FRIEND_REQUEST_BLOCKED")
        opted_in = dm.expect(api, observed, "dmReaderOptIn", "PATCH", dm.SETTINGS, reader,
                             body={"friend_source_flags": dm.EVERY_FRIEND_SOURCE})
        check(opted_in.get("friend_source_flags") == dm.EVERY_FRIEND_SOURCE, "The reader's friend-source opt-in failed")
        queued = dm.expect(api, observed, "dmFriendRequest", "POST", dm.RELATIONSHIPS, owner, body=friend)
        dm.relationship(queued, reader_id, dm.OUTGOING)
        dm.relationship_state(api, observed, "dmReaderPending", reader, owner_id, dm.INCOMING)
        accepted = dm.expect(api, observed, "dmFriendAccepted", "PUT", f"{dm.RELATIONSHIPS}/{owner_id}", reader)
        dm.relationship(accepted, owner_id, dm.FRIEND)
    finally:
        restored = dm.expect(api, observed, "dmFriendSourceRestored", "PATCH", dm.SETTINGS, reader,
                             body={"friend_source_flags": original})
        check(restored.get("friend_source_flags") == original, "The reader's original friend-source setting was not restored")

    channel = dm.direct_channel(dm.expect(api, observed, "dmOwnerOpen", "POST", dm.PRIVATE_CHANNELS, owner,
                                          body={"recipient_id": reader_id}), reader_id)
    dm.direct_channel(dm.expect(api, observed, "dmReaderOpen", "POST", dm.PRIVATE_CHANNELS, reader,
                                body={"recipient_id": owner_id}), owner_id, channel)
    first = dm.send(api, observed, "dmFirstMessage", accounts["owner"], channel)
    last = dm.send(api, observed, "dmSecondMessage", accounts["owner"], channel)
    check(int(first["id"]) < int(last["id"]), "The direct messages are out of order")
    for role in ("owner", "reader", "reader-second"):
        for sent in (first, last):
            dispatch = dm.wait_event(sockets[role], "MESSAGE_CREATE", sent["id"], role + " DM message")
            dm.check_dispatch(dispatch, channel, sent)
        no_ack(sockets[role], role + " before an explicit DM ACK")

    for role, expected in (("owner", position(channel, last["id"])), ("reader", None)):
        fresh, ready = open_socket(stack, args.gateway, accounts[role])
        ready_row(ready, channel, expected, role + " after the author sent DMs")
        fresh.close()
    report["dmImplicitAuthorAck"] = True
    observe(api, report, "dmExplicitAck", ACK, reader, {"read_states": [entry(channel, first["id"])]}, 200,
            {"read_states": [position(channel, first["id"])]}, sample=True)
    event = notice(channel, first["id"])
    for role in ("reader", "reader-second"):
        exact_event(sockets[role], event, role + " explicit DM ACK")
    report["gateway"]["dmExplicitAck"] = {"readerSessions": 2, "event": event}
    observe(api, report, "dmOutsiderAck", single(channel, last["id"]), outsider, {}, 404, code="UNKNOWN_CHANNEL")
    observe(api, report, "dmOutsiderBatch", ACK, outsider, {"read_states": [entry(channel, last["id"])]},
            200, {"read_states": []})
    no_ack(sockets["owner"], "DM author after reader ACK")
    dm.no_channel_event(sockets["outsider"], channel, "nonparticipant DM session")
    for role in ("reader", "reader-second"):
        no_ack(sockets[role], role + " after nonparticipant ACK attempts")
    return {"channel": channel, "reader_message": first["id"], "author_message": last["id"]}


def history_overwrite(api, args, stack, accounts, fixture, report):
    owner, owner_id = accounts["owner"]
    reader, reader_id = accounts["reader"]
    second = accounts["reader-second"]
    channel, old = fixture["channel"], fixture["before"]
    endpoint = f"/channels/{channel}"
    target = f"{endpoint}/permissions/{reader_id}"
    status, guild = api.json("GET", f"/guilds/{fixture['guild']}", owner)
    check(status == 200 and guild.get("owner_id") == owner_id and guild.get("message_history_cutoff") is None,
          "History overwrite requires an owned disposable guild without a history cutoff")

    def member_overwrite():
        status, current = api.json("GET", endpoint, owner)
        check(status == 200 and current.get("guild_id") == fixture["guild"], "Could not inspect the test overwrite")
        selected = [row for row in current.get("permission_overwrites", [])
                    if row.get("id") == reader_id and row.get("type") == 1]
        check(len(selected) <= 1, "The fixture has duplicate member overwrites")
        return {key: selected[0][key] for key in ("type", "allow", "deny")} if selected else None

    previous = member_overwrite()
    allow, deny = (int(previous[key]) for key in ("allow", "deny")) if previous else (0, 0)
    override = {"type": 1, "allow": str(allow & ~READ_MESSAGE_HISTORY), "deny": str(deny | READ_MESSAGE_HISTORY)}
    active, ready = open_socket(stack, args.gateway, accounts["reader"])
    ready_row(ready, channel, position(channel, old), "reader before history overwrite")
    detached, detached_ready = open_socket(stack, args.gateway, second)
    seq = detached.heartbeat()
    detached.abort()
    observe(api, report, "historyBeforeDeny", single(channel, old), reader, {}, 204)
    exact_event(active, notice(channel, old), "history ACK queued before overwrite")
    try:
        status, _ = api.json("PUT", target, owner, body=override)
        check(status == 204, "Could not deny history permission in the test channel")
        status, visible_channel = api.json("GET", endpoint, reader)
        check(status == 200 and visible_channel.get("id") == channel, "History-only overwrite hid the channel")
        status, _ = api.json("GET", f"{endpoint}/messages/{old}", reader)
        check(status == 404, "Restricted earlier history remained available")
        observe(api, report, "historyDeniedSingle", single(channel, old), reader, {}, 404, code="UNKNOWN_CHANNEL")
        observe(api, report, "historyDeniedBatch", ACK, reader, {"read_states": [entry(channel, old)]},
                200, {"read_states": []})
        no_ack(active, "reader without history")
        resume = Socket(args.gateway)
        stack.callback(resume.close)
        resume.command(6, {"token": second[0], "session_id": detached_ready["session_id"], "seq": seq})
        frame = resume.take(lambda item: item.get("op") == 9 or
                            item.get("t") in {"MESSAGE_ACK", "RESUMED"}, "deny replay of the earlier read position")
        check(frame.get("op") == 9 and frame.get("d") is False, "History ACK replay was not invalidated")
        _, denied_ready = open_socket(stack, args.gateway, second)
        ready_row(denied_ready, channel, None, "reader without history")
        adjacent, message = fixture["adjacent_channel"], fixture["adjacent_message"]
        ready_row(denied_ready, adjacent, position(adjacent, message), "reader in the unaffected adjacent channel")
    finally:
        if previous is None:
            status, _ = api.json("DELETE", target, owner)
        else:
            status, _ = api.json("PUT", target, owner, body=previous)
        check(status == 204 and member_overwrite() == previous, "The original member overwrite was not restored")
    status, history = api.json("GET", f"{endpoint}/messages/{old}", reader)
    check(status == 200 and history.get("id") == old, "Restoring the overwrite did not recover message history")
    _, restored = open_socket(stack, args.gateway, accounts["reader"])
    ready_row(restored, channel, position(channel, old), "reader after restoring history")
    report["historyOverwrite"] = {"channelStillVisible": True, "oldReplayDenied": True,
                                  "readyFiltered": True, "originalOverwriteRestored": True}


def verify(api, args, stack, accounts, fixture, report):
    direct = fixture.get("dm")
    for role, identity in accounts.items():
        _, ready = open_socket(stack, args.gateway, identity)
        member = role in {"reader", "reader-second"}
        main = fixture["before"] if member else fixture["message"] if role == "owner" else None
        for kind, message in (("channel", main), (
            "adjacent_channel", fixture["adjacent_message"] if member or role == "owner" else None,
        )):
            channel = fixture[kind]
            ready_row(ready, channel, position(channel, message) if message else None, role)
        if "hidden_channel" in fixture:
            channel = fixture["hidden_channel"]
            ready_row(ready, channel, position(channel, fixture["hidden_message"]) if role == "owner" else None, role)
        if direct:
            channel = snowflake(direct["channel"])
            first, last = (snowflake(direct[key]) for key in ("reader_message", "author_message"))
            message = first if member else last if role == "owner" else None
            ready_row(ready, channel, position(channel, message) if message else None, role + " DM")
            if role == "outsider":
                check(all(row.get("id") != channel for row in ready["private_channels"]), "Outsider READY included the DM")
                observe(api, report, "dmOutsiderAckAfterRestart", single(channel, last), identity[0], {},
                        404, code="UNKNOWN_CHANNEL")
            else:
                peer = accounts["owner" if member else "reader"][1]
                selected = [row for row in dm.private_rows(ready["private_channels"]) if row.get("id") == channel]
                check(len(selected) == 1, "The persisted direct channel is missing from participant READY")
                dm.direct_channel(selected[0], peer, channel)
                status, history = api.json("GET", f"/channels/{channel}/messages?limit=10", identity[0])
                check(status == 200 and [row.get("id") for row in history] == [last, first],
                      "The exact direct message history was not recovered")
    report["freshReady"] = {"author": True, "readerSessions": 2, "outsider": True}
    if direct:
        report["freshReady"]["directMessagePositions"] = True


def compare(report, path, fixture):
    reference = load_json(path, "Pinned read-state reference")
    values = reference["results"]
    channel, before, after = (fixture[key] for key in ("channel", "before", "message"))
    aliases = {channel: "CHANNEL", before: "FIRST", after: "LAST",
               str((int(before) // BUCKET - 1) * BUCKET): "BEFORE_FIRST_MILLISECOND"}

    def normalize(value):
        if isinstance(value, str):
            return aliases.get(value, value)
        if isinstance(value, dict):
            return {key: normalize(item) for key, item in value.items()}
        if isinstance(value, list):
            return [normalize(item) for item in value]
        return value

    http, events = [], []
    for label, candidate in report["http"].items():
        if label not in values:
            continue
        pinned = values[label]
        check(normalize(candidate) == {key: pinned[key] for key in ("status", "body")},
              f"HTTP differs from the pinned oracle for {label}")
        http.append(label)
        if label in report["gateway"]:
            check(len(pinned["dispatches"]) == 1 and pinned["dispatches"][0]["user"] == "OWNER" and
                  pinned["dispatches"][0]["event"] == "MESSAGE_ACK" and
                  normalize(report["gateway"][label]["event"]) == pinned["dispatches"][0]["data"],
                  f"ACK audience or payload differs from the pinned oracle for {label}")
            events.append(label)
    return {"sameHttp": http, "sameAccountAckPayload": events, "referenceScope": reference["scope"]}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("phase", choices=("capture", "verify"))
    parser.add_argument("--api", required=True)
    parser.add_argument("--gateway", required=True)
    parser.add_argument("--credentials", required=True, type=Path)
    parser.add_argument("--fixture", required=True, type=Path, help="Capture output and verify input")
    parser.add_argument("--report", required=True, type=Path)
    parser.add_argument("--seed", type=Path, help="Optional prepared fixture with guild, channel and message IDs")
    parser.add_argument("--reference", type=Path, help="Optional sanitized pinned capture for comparison")
    parser.add_argument("--dm", action="store_true", help="Capture a new consented DM using the same disposable accounts")
    parser.add_argument("--history-overwrite", action="store_true",
                        help="Capture a temporary history-only permission denial and restore the exact overwrite")
    args = parser.parse_args()
    try:
        http, gateway = local_url(args.api, "http"), local_url(args.gateway, "ws")
        check(http.hostname == gateway.hostname == "127.0.0.1" and http.port == gateway.port and
              gateway.path == "/gateway" and gateway.query == "v=1&encoding=json",
              "Use one disposable numeric loopback HTTP and plain JSON v1 Gateway origin")
        check(args.fixture.resolve() != args.report.resolve(), "Use distinct fixture and report paths")
        for path in [args.report, *([args.fixture] if args.phase == "capture" else [])]:
            check(not path.exists() and path.parent.is_dir(), "Use fresh output files in an existing directory")
        credentials = load_json(args.credentials, "Private credential input")
        report = {"phase": args.phase, "http": {}, "gateway": {}, "samples": []}
        api = Api(args.api)
        with ExitStack() as stack:
            accounts = {role: login(api, stack, credentials, args.credentials.parent, role) for role in ROLES}
            check(len({identity[1] for identity in accounts.values()}) == 3, "Use three independent fixture accounts")
            accounts["reader-second"] = login(api, stack, credentials, args.credentials.parent, "reader")
            check(accounts["reader-second"][1] == accounts["reader"][1] and
                  accounts["reader-second"][0] != accounts["reader"][0], "Expected two tokens for the same reader account")
            if args.phase == "capture":
                fixture = load_json(args.seed, "Prepared fixture") if args.seed else seed_messages(api, credentials, accounts)
                confirm_fixture(api, fixture, accounts)
                with ExitStack() as sockets:
                    fixture = capture(api, args, sockets, accounts, fixture, report)
                if args.history_overwrite:
                    with ExitStack() as sockets:
                        history_overwrite(api, args, sockets, accounts, fixture, report)
                if args.dm:
                    with ExitStack() as sockets:
                        fixture["dm"] = capture_dm(api, args, sockets, credentials, accounts, report)
                if args.reference:
                    report["pinnedComparison"] = compare(report, args.reference, fixture)
                save(args.fixture, fixture)
            else:
                fixture = load_json(args.fixture, "Capture fixture")
                confirm_fixture(api, fixture, accounts)
                verify(api, args, stack, accounts, fixture, report)
        samples = sorted(report.pop("samples"))
        if samples:
            report["serialLocalAck"] = {"observations": len(samples), "p95Ms": round(samples[math.ceil(.95 * len(samples)) - 1], 3)}
        save(args.report, report)
        print(json.dumps({"phase": args.phase, "httpChecks": len(report["http"]), "liveAckChecks": len(report["gateway"]),
                          **({"freshReady": report["freshReady"]} if "freshReady" in report else {})}))
        return 0
    except CheckFailed as error:
        print("Read-state check failed: " + str(error), file=sys.stderr)
    except (OSError, RuntimeError, ValueError, TypeError, KeyError, AttributeError) as error:
        print("Read-state check failed with " + type(error).__name__ + ".", file=sys.stderr)
    return 1


if __name__ == "__main__":
    raise SystemExit(main())
