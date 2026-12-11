#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-or-later

"""Check ordinary guild Unicode reactions on an isolated Rust HTTP/Gateway pair."""

import argparse
from contextlib import ExitStack, contextmanager
import json
from pathlib import Path
import re
import sys
import time
from urllib.parse import quote, urlencode

from check_read_states import confirm_fixture, open_socket, save
from compare_attachments import Api, CheckFailed, check, load_json, login, snowflake
from compare_guild_messaging import Socket, local_url


PINNED = "59c8ccd2b5ea59df175581c3d1a70713b4d854fc"
THUMBS = "\U0001f44d"
TONE = "\U0001f44d\U0001f3fd"
TEXT_HEART = "\u2764"
EMOJI_HEART = TEXT_HEART + "\ufe0f"
ADD = "MESSAGE_REACTION_ADD"
REMOVE = "MESSAGE_REACTION_REMOVE"
ADD_REACTIONS = 1 << 6
READ_MESSAGE_HISTORY = 1 << 16
CHANNEL_DENIAL = {"ACCESS_DENIED", "MISSING_PERMISSIONS", "UNKNOWN_CHANNEL", "UNKNOWN_GUILD"}
ROLES = ("owner", "reader", "outsider")


def message_path(channel, message):
    return f"/channels/{channel}/messages/{message}"


def reaction_path(channel, message, emoji, session=None, *, lower_escape=False):
    encoded = quote(emoji, safe="")
    if lower_escape:
        encoded = re.sub(r"%[0-9A-F]{2}", lambda match: match[0].lower(), encoded)
    base = f"{message_path(channel, message)}/reactions/{encoded}/@me"
    return base + ("?" + urlencode({"session_id": session}) if session else "")


def request(api, report, label, method, path, token, status, *, code=None, body=None):
    actual, headers, raw = api.request(method, path, token, body=body)
    statuses = status if isinstance(status, tuple) else (status,)
    check(actual in statuses, f"{label}: expected HTTP {status}, received {actual}")
    if actual == 204:
        check(not raw, f"{label}: 204 response included a body")
    response = json.loads(raw) if raw and "json" in headers.get_content_type() else None
    if code is not None:
        codes = (code,) if isinstance(code, str) else code
        check(isinstance(response, dict) and response.get("code") in codes,
              f"{label}: unexpected API error shape or code")
    report["http"][label] = {"status": actual, "body": response}
    return response


def reaction_rows(message, expected):
    raw = message.get("reactions")
    check(raw is None or isinstance(raw, list), "Message reactions must be null or a list")
    observed = {}
    for reaction in raw or ():
        emoji = reaction.get("emoji", {})
        check(emoji.get("id") is None and emoji.get("animated") in (None, False),
              "An ordinary Unicode reaction was projected as a custom emoji")
        name, count, mine = emoji.get("name"), reaction.get("count"), reaction.get("me")
        check(isinstance(name, str) and name not in observed and type(count) is int
              and count > 0 and type(mine) is bool, "Malformed or duplicate reaction summary")
        observed[name] = (count, mine)
    check(observed == expected, "Unexpected reaction counts or authenticated viewer state")
    return {"reactions": raw} if "reactions" in message else {}


def history(api, report, label, token, channel, message, expected, original=None):
    status, single = api.json("GET", message_path(channel, message), token)
    check(status == 200 and single.get("id") == message and single.get("channel_id") == channel,
          f"{label}: individual message missing")
    status, rows = api.json("GET", f"/channels/{channel}/messages?limit=10", token)
    check(status == 200 and isinstance(rows, list), f"{label}: channel history returned HTTP {status}")
    listed = [row for row in rows if row.get("id") == message]
    check(len(listed) == 1, f"{label}: expected exactly one matching history item")
    check(reaction_rows(single, expected) == reaction_rows(listed[0], expected),
          f"{label}: history and detail reaction summaries differ")
    if original is not None:
        for field in ("id", "channel_id", "author", "content", "attachments", "edited_timestamp"):
            check(single.get(field) == original.get(field), f"{label}: reaction changed original message {field}")
    report["http"][label] = {"status": 200, "body": reaction_rows(single, expected)}
    return single


def addressed(frame, channel, message, user=None):
    if frame.get("t") not in {ADD, REMOVE, "MESSAGE_REACTION_ADD_MANY"}:
        return False
    data = frame.get("d", {})
    return data.get("channel_id") == channel and data.get("message_id") == message and (
        user is None or data.get("user_id") == user
    )


def receive(socket, label, guild, channel, message, user, emoji, event):
    try:
        frame = socket.take(lambda item: addressed(item, channel, message, user), label)
    except (OSError, RuntimeError) as error:
        raise CheckFailed(f"{label}: expected reaction event did not arrive") from error
    check(frame.get("t") == event, f"{label}: unexpected reaction event name")
    data = frame["d"]
    wire_emoji = data.get("emoji")
    check(wire_emoji == {"name": emoji}, f"{label}: Unicode reaction event has unexpected emoji fields")
    check(data.get("guild_id") == guild, f"{label}: event guild differs")
    check(data.get("member", {}).get("user", {}).get("id") == user, f"{label}: event member differs")
    check("session_id" not in data, f"{label}: event exposed the initiating Gateway session ID")
    canonical = {key: data[key] for key in ("channel_id", "message_id", "user_id", "emoji")}
    return {"event": event, "guild": guild, "data": canonical,
            "memberUser": data["member"]["user"]["id"]}


def no_reaction(socket, label, channel, message, user=None):
    unexpected = socket.take(lambda item: addressed(item, channel, message, user), label,
                             seconds=0.55, allow_missing=True)
    check(unexpected is None, f"{label}: unexpected reaction dispatch")


@contextmanager
def deny_permission(api, account, guild, channel, target, bit):
    token, owner = account
    status, guild_body = api.json("GET", f"/guilds/{guild}", token)
    check(status == 200 and guild_body.get("owner_id") == owner,
          "Permission probe requires the owner of the disposable guild")
    if bit == READ_MESSAGE_HISTORY:
        check(guild_body.get("message_history_cutoff") is None,
              "History denial probe requires a guild without a history cutoff")
    route = f"/channels/{channel}/permissions/{target}"

    def member_overwrite():
        status, current = api.json("GET", f"/channels/{channel}", token)
        check(status == 200 and current.get("guild_id") == guild, "Could not inspect the test channel overwrite")
        rows = [row for row in current.get("permission_overwrites", [])
                if row.get("id") == target and row.get("type") == 1]
        check(len(rows) <= 1, "Duplicate member overwrites in the fixture")
        return {key: rows[0][key] for key in ("type", "allow", "deny")} if rows else None

    previous = member_overwrite()
    allow, deny = (int(previous[key]) for key in ("allow", "deny")) if previous else (0, 0)
    override = {"type": 1, "allow": str(allow & ~bit), "deny": str(deny | bit)}
    try:
        status, _ = api.json("PUT", route, token, body=override)
        check(status == 204 and member_overwrite() == override, "Could not apply the temporary test overwrite")
        yield
    finally:
        status, _ = api.json("PUT", route, token, body=previous) if previous else api.json("DELETE", route, token)
        check(status == 204 and member_overwrite() == previous, "Could not restore the exact disposable overwrite")


def capture(api, args, stack, accounts, seed, report):
    guild, channel, message = (seed[key] for key in ("guild", "channel", "before"))
    hidden, hidden_message = (snowflake(seed.get(key)) for key in ("hidden_channel", "hidden_message"))
    adjacent_message = seed["adjacent_message"]
    owner, owner_id = accounts["owner"]
    reader, reader_id = accounts["reader"]
    outsider, _ = accounts["outsider"]
    sockets, sessions = {}, {}
    for role, account in {**accounts, "owner-other-session": accounts["owner"]}.items():
        sockets[role], ready = open_socket(stack, args.gateway, account)
        sessions[role] = ready["session_id"]
        if role != "outsider":
            sockets[role].subscribe("member" if role == "reader" else "owner",
                                    guild, hidden if role == "owner-other-session" else channel)
        sockets[role].heartbeat()

    original = history(api, report, "initialHistory", owner, channel, message, {})
    history(api, report, "freshStockTarget", owner, channel, seed["message"], {})

    def summaries(owner_label, reader_label, count, owner_me, reader_me):
        for label, token, mine in ((owner_label, owner, owner_me), (reader_label, reader, reader_me)):
            rows = {THUMBS: (count, mine)} if count else {}
            history(api, report, label, token, channel, message, rows, original)

    def mutate(label, method, actor, observer, *, emoji=THUMBS, target_channel=channel,
               target_message=message, use_session=True, lower_escape=False, status=204, code=None):
        token, user = accounts[actor]
        session = sessions[actor] if use_session else None
        path = reaction_path(target_channel, target_message, emoji, session, lower_escape=lower_escape)
        request(api, report, label, method, path, token, status, code=code)
        if observer is not None:
            event = ADD if method == "PUT" else REMOVE
            report["gateway"][label] = receive(sockets[observer], label, guild, target_channel,
                                                target_message, user, emoji, event)

    mutate("addFirst", "PUT", "owner", "reader")
    no_reaction(sockets["owner"], "suppressed add on the initiating session", channel, message, owner_id)
    mutate("repeatAdd", "PUT", "owner", None, lower_escape=True)
    no_reaction(sockets["reader"], "duplicate add with lower-case percent escapes", channel, message, owner_id)
    summaries("ownerAfterFirst", "memberAfterFirst", 1, True, False)
    mutate("addSecond", "PUT", "reader", "owner", use_session=False)
    receive(sockets["reader"], "self event without a session selector",
            guild, channel, message, reader_id, THUMBS, ADD)
    summaries("ownerAfterSecond", "memberAfterSecond", 2, True, True)
    mutate("removeFirst", "DELETE", "owner", "reader")
    no_reaction(sockets["owner"], "suppressed remove on the initiating session", channel, message, owner_id)
    mutate("repeatRemove", "DELETE", "owner", None)
    no_reaction(sockets["reader"], "duplicate remove", channel, message, owner_id)
    summaries("ownerAfterRemoval", "memberAfterRemoval", 1, False, True)
    mutate("removeLast", "DELETE", "reader", "owner", use_session=False)
    receive(sockets["reader"], "self removal without a session selector",
            guild, channel, message, reader_id, THUMBS, REMOVE)
    history(api, report, "afterLastRemoval", owner, channel, message, {}, original)

    with deny_permission(api, accounts["owner"], guild, channel, reader_id, ADD_REACTIONS):
        mutate("denyNewKind", "PUT", "reader", None, emoji=EMOJI_HEART,
               use_session=False, status=403, code="MISSING_PERMISSIONS")
        no_reaction(sockets["owner"], "no existing reaction when ADD_REACTIONS is denied", channel, message, reader_id)
        mutate("introduceKind", "PUT", "owner", "reader", emoji=EMOJI_HEART, use_session=False)
        mutate("joinExistingKind", "PUT", "reader", "owner", emoji=EMOJI_HEART, use_session=False)
        receive(sockets["reader"], "own add to an existing group during ADD_REACTIONS deny",
                guild, channel, message, reader_id, EMOJI_HEART, ADD)
        history(api, report, "ownerJoinedExisting", owner, channel, message, {EMOJI_HEART: (2, True)}, original)
        history(api, report, "memberJoinedExisting", reader, channel, message, {EMOJI_HEART: (2, True)}, original)
        mutate("removeWithoutAdd", "DELETE", "reader", "owner", emoji=EMOJI_HEART, use_session=False)
        receive(sockets["reader"], "own removal during ADD_REACTIONS deny",
                guild, channel, message, reader_id, EMOJI_HEART, REMOVE)

    # Upstream stores these presentations as distinct keys even though equivalent
    # hex escape casing in one path denotes the same decoded emoji.
    mutate("addTextPresentationHeart", "PUT", "owner", "reader", emoji=TEXT_HEART, use_session=False)
    history(api, report, "distinctHeartVariants", owner, channel, message,
            {TEXT_HEART: (1, True), EMOJI_HEART: (1, True)}, original)
    mutate("removeEmojiHeart", "DELETE", "owner", "reader", emoji=EMOJI_HEART, use_session=False)
    mutate("removeTextHeart", "DELETE", "owner", "reader", emoji=TEXT_HEART, use_session=False)
    mutate("invalidUnicode", "PUT", "owner", None, emoji=THUMBS * 2, use_session=False,
           status=400, code="INVALID_FORM_BODY")
    no_reaction(sockets["reader"], "invalid multiple Unicode emoji", channel, message, owner_id)

    mutate("baseAgain", "PUT", "owner", "reader", use_session=False)
    mutate("addTone", "PUT", "owner", "reader", emoji=TONE, use_session=False)
    history(api, report, "differentUnicodeSequence", reader, channel, message,
            {THUMBS: (1, False), TONE: (1, False)}, original)
    mutate("removeTone", "DELETE", "owner", "reader", emoji=TONE, use_session=False)
    summaries("ownerRestoredOverwrite", "memberRestoredOverwrite", 1, True, False)

    # Missing history and missing channel visibility are distinct permission checks.
    detached, detached_ready = open_socket(stack, args.gateway, accounts["reader"])
    before_overwrite = detached.heartbeat()
    detached.abort()
    mutate("addBeforeHistoryDenied", "PUT", "owner", "reader", emoji=TONE)
    with deny_permission(api, accounts["owner"], guild, channel, reader_id, READ_MESSAGE_HISTORY):
        status, visible = api.json("GET", f"/channels/{channel}", reader)
        check(status == 200 and visible.get("id") == channel, "History overwrite unexpectedly hid the channel")
        mutate("historyDeniedAdd", "PUT", "reader", None, status=404, code="UNKNOWN_MESSAGE")
        mutate("historyDeniedRemove", "DELETE", "reader", None, status=404, code="UNKNOWN_MESSAGE")
        resume = Socket(args.gateway)
        stack.callback(resume.close)
        resume.command(6, {"token": reader, "session_id": detached_ready["session_id"], "seq": before_overwrite})
        refused = resume.take(lambda frame: frame.get("op") == 9 or frame.get("t") == "RESUMED"
                              or addressed(frame, channel, message), "old reaction replay after revocation")
        check(refused.get("op") == 9 and refused.get("d") is False,
              "A history-revoked resume disclosed the earlier reaction")
        report["historyRevokedReplay"] = True
        mutate("ownerClearsBufferedReaction", "DELETE", "owner", None, emoji=TONE)
        no_reaction(sockets["reader"], "pre-overwrite reaction removal after history revocation", channel, message)
        mutate("ownerWhileHistoryDenied", "PUT", "owner", None, emoji=TONE)
        no_reaction(sockets["reader"], "old message with history revoked", channel, message)
        mutate("ownerClearsWhileHistoryDenied", "DELETE", "owner", None, emoji=TONE)
        no_reaction(sockets["reader"], "old reaction removal with history revoked", channel, message)
    history(api, report, "memberHistoryRestored", reader, channel, message, {THUMBS: (1, False)}, original)

    request(api, report, "anonymousAdd", "PUT", reaction_path(channel, message, THUMBS),
            None, 401, code="UNAUTHORIZED")
    request(api, report, "outsiderAdd", "PUT", reaction_path(channel, message, THUMBS),
            outsider, (403, 404), code=CHANNEL_DENIAL)
    request(api, report, "privateMemberAdd", "PUT", reaction_path(hidden, hidden_message, THUMBS),
            reader, (403, 404), code=CHANNEL_DENIAL)
    request(api, report, "privateMemberRemove", "DELETE", reaction_path(hidden, hidden_message, THUMBS),
            reader, (403, 404), code=CHANNEL_DENIAL)
    request(api, report, "wrongChannelMessage", "PUT", reaction_path(channel, adjacent_message, THUMBS),
            owner, 404, code="UNKNOWN_MESSAGE")
    mutate("missingAdd", "PUT", "owner", None, target_message="100", use_session=False,
           status=404, code="UNKNOWN_MESSAGE")
    mutate("missingRemove", "DELETE", "owner", None, target_message="100", use_session=False)
    mutate("privateOwnerAdd", "PUT", "owner", "owner-other-session",
           target_channel=hidden, target_message=hidden_message)
    no_reaction(sockets["owner"], "suppressed add on the originating private session", hidden, hidden_message)
    history(api, report, "privateOwnerHistory", owner, hidden, hidden_message, {THUMBS: (1, True)})
    no_reaction(sockets["reader"], "private guild reaction on an ordinary member socket", hidden, hidden_message)
    no_reaction(sockets["outsider"], "private guild reaction on the nonmember socket", hidden, hidden_message)
    no_reaction(sockets["outsider"], "public guild reaction on the nonmember socket", channel, message)
    report["liveDelivery"] = {
        "publicAdd": {"originatingSocketExcluded": True, "outsiderExcluded": True},
        "publicRemove": {"originatingSocketExcluded": True, "outsiderExcluded": True},
        "privateAdd": {"hiddenFromOrdinaryMember": True, "outsiderExcluded": True},
    }

    # The browser's newest seeded message is left untouched. This independent
    # message exercises deleting a reacted-to parent and durable absence.
    status, created = api.json("POST", f"/channels/{channel}/messages", owner,
                               body={"content": "Disposable message for reaction deletion"})
    check(status == 200 and created.get("channel_id") == channel, "Could not create the deletion fixture")
    deleted = snowflake(created.get("id"))
    mutate("addBeforeDelete", "PUT", "owner", "reader", target_message=deleted)
    request(api, report, "deleteMessage", "DELETE", message_path(channel, deleted), owner, 204)
    sockets["reader"].take(lambda frame: frame.get("t") == "MESSAGE_DELETE"
                           and frame.get("d", {}).get("id") == deleted, "ordinary live message deletion")
    mutate("addDeleted", "PUT", "owner", None, target_message=deleted, status=404, code="UNKNOWN_MESSAGE")
    mutate("removeDeleted", "DELETE", "owner", None, target_message=deleted)
    status, rows = api.json("GET", f"/channels/{channel}/messages?limit=10", owner)
    check(status == 200 and isinstance(rows, list) and all(row.get("id") != deleted for row in rows),
          "The deleted reaction parent remained in history")
    report["http"]["historyAfterDelete"] = {"status": status, "body": {"target_present": False}}
    no_reaction(sockets["reader"], "deleted message reaction replay", channel, deleted)
    no_reaction(sockets["outsider"], "delete fixture on nonmember socket", channel, deleted)

    # The REST edit response is personalized. A shared MESSAGE_UPDATE cannot
    # carry one viewer's "me" value into another viewer's reaction state.
    edited_content = "Disposable author edit with a retained reaction"
    edited = request(api, report, "editWhileReacted", "PATCH", message_path(channel, message),
                     owner, 200, body={"content": edited_content})
    check(edited.get("id") == message and edited.get("content") == edited_content
          and isinstance(edited.get("edited_timestamp"), str), "The ordinary author edit was not persisted")
    reaction_rows(edited, {THUMBS: (1, True)})
    for role in ("reader", "owner-other-session"):
        updated = sockets[role].take(lambda frame: frame.get("t") == "MESSAGE_UPDATE"
                                     and frame.get("d", {}).get("id") == message, "live edited message")
        check(updated["d"].get("content") == edited_content and "reactions" not in updated["d"],
              "A shared MESSAGE_UPDATE exposed viewer-specific reaction state")
    report["gateway"]["sharedEdit"] = {"event": "MESSAGE_UPDATE", "reactionsOmitted": True, "receivers": 2}
    history(api, report, "ownerAfterEdit", owner, channel, message, {THUMBS: (1, True)}, edited)
    history(api, report, "memberAfterEdit", reader, channel, message, {THUMBS: (1, False)}, edited)

    confirm_reconnect(api, args, stack, sockets, sessions, accounts, guild, channel, message, report)
    return {"guild": guild, "channel": channel, "message": message, "hidden_channel": hidden,
            "hidden_message": hidden_message, "deleted_message": deleted, "edited_content": edited_content}


def confirm_reconnect(api, args, stack, sockets, sessions, accounts, guild, channel, message, report):
    owner, owner_id = accounts["owner"]
    reader, reader_id = accounts["reader"]
    detached = sockets["reader"]
    sequence = detached.heartbeat()
    detached.abort()
    path = reaction_path(channel, message, TONE, sessions["owner"])
    request(api, report, "addWhileMemberDisconnected", "PUT", path, owner, 204)
    resumed = Socket(args.gateway)
    stack.callback(resumed.close)
    resumed.command(6, {"token": reader, "session_id": sessions["reader"], "seq": sequence})
    # Read in actual arrival order so an event after RESUMED cannot pass.
    first = resumed.take(lambda frame: addressed(frame, channel, message, owner_id)
                         or frame.get("t") == "RESUMED", "missed reaction before RESUMED")
    check(first.get("t") == ADD, "The missed reaction did not replay before RESUMED")
    resumed.frames.insert(0, first)
    report["gateway"]["addWhileMemberDisconnected"] = receive(
        resumed, "replayed reaction", guild, channel, message, owner_id, TONE, ADD)
    resumed.take(lambda frame: frame.get("t") == "RESUMED", "RESUMED after missed reaction")
    no_reaction(resumed, "duplicate replayed reaction", channel, message, owner_id)
    request(api, report, "removeAfterResume", "DELETE", path, owner, 204)
    receive(resumed, "live removal after reconnect", guild, channel, message, owner_id, TONE, REMOVE)
    check(reader_id != owner_id, "Replay verifier unexpectedly used one account")
    report["memberResume"] = True


def verify(api, args, stack, accounts, seed, state, report):
    for key in ("guild", "channel", "hidden_channel", "hidden_message"):
        check(state.get(key) == seed.get(key), "Restart state refers to a different disposable fixture")
    channel, message, hidden, hidden_message, deleted = (
        snowflake(state.get(key)) for key in ("channel", "message", "hidden_channel", "hidden_message", "deleted_message"))
    check(message == seed.get("before") and deleted not in {message, seed.get("message"), hidden_message},
          "Restart state does not identify the expected fixture messages")
    for account in accounts.values():
        open_socket(stack, args.gateway, account)
    owner, _ = accounts["owner"]
    reader, _ = accounts["reader"]
    outsider, _ = accounts["outsider"]
    recovered_owner = history(api, report, "ownerRecovered", owner, channel, message, {THUMBS: (1, True)})
    recovered_member = history(api, report, "memberRecovered", reader, channel, message, {THUMBS: (1, False)})
    check(isinstance(state.get("edited_content"), str)
          and recovered_owner.get("content") == recovered_member.get("content") == state["edited_content"],
          "Edited content or its reactions did not recover on restart")
    history(api, report, "privateOwnerRecovered", owner, hidden, hidden_message, {THUMBS: (1, True)})
    request(api, report, "privateMemberStillDenied", "GET", message_path(hidden, hidden_message),
            reader, (403, 404), code=CHANNEL_DENIAL)
    request(api, report, "outsiderStillDenied", "PUT", reaction_path(channel, message, THUMBS),
            outsider, (403, 404), code=CHANNEL_DENIAL)
    request(api, report, "deletedMessageStillMissing", "GET", message_path(channel, deleted), owner, 404,
            code="UNKNOWN_MESSAGE")
    request(api, report, "deletedReactionStillUnavailable", "PUT", reaction_path(channel, deleted, THUMBS),
            owner, 404, code="UNKNOWN_MESSAGE")


def reference_comparison(path, report, state, accounts):
    reference = load_json(path, "Pinned reaction oracle")
    check(reference.get("pinned") == PINNED and isinstance(reference.get("results"), dict)
          and isinstance(reference.get("scope"), str), "Reaction oracle provenance is missing or differs")
    aliases = {
        state["guild"]: "GUILD", state["channel"]: "CHANNEL", state["message"]: "MESSAGE",
        state["hidden_channel"]: "HIDDEN", state["hidden_message"]: "HIDDEN_MESSAGE",
        state["deleted_message"]: "DELETED_MESSAGE", accounts["owner"][1]: "OWNER",
        accounts["reader"][1]: "MEMBER", accounts["outsider"][1]: "OUTSIDER",
    }

    def normalize(value):
        if isinstance(value, str):
            return aliases.get(value, value)
        if isinstance(value, list):
            return [normalize(item) for item in value]
        if isinstance(value, dict):
            return {key: normalize(item) for key, item in value.items()}
        return value

    def comparable(response):
        body = response["body"]
        if isinstance(body, dict) and isinstance(body.get("reactions"), list):
            body = {**body, "reactions": sorted(body["reactions"], key=lambda row: row["emoji"]["name"])}
        return {**response, "body": body}

    scope = {"sameHttp": [], "sameDispatch": [], "upstreamScope": reference["scope"]}
    for label, upstream in reference["results"].items():
        if label not in report["http"]:
            continue
        candidate = normalize(report["http"][label])
        expected = {key: upstream[key] for key in ("status", "body")}
        # Compare each set of reactions by emoji identity. Preserve actual wire
        # order in the raw HTTP evidence for clients that care about presentation.
        check(comparable(candidate) == comparable(expected), f"{label}: HTTP differs from the pinned reaction oracle")
        scope["sameHttp"].append(label)
        actual = report["gateway"].get(label)
        if actual is not None:
            wire = normalize({key: actual[key] for key in ("event", "guild", "data")})
            # The API adapter sees a routing selector. The pinned live Gateway strips
            # that selector and enriches the member before the client receives it.
            oracle_events = [{**item, "data": {key: value for key, value in item["data"].items()
                                              if key != "session_id"}}
                             for item in upstream["dispatches"]]
            check([wire] == oracle_events, f"{label}: canonical reaction event differs from the pinned oracle")
            scope["sameDispatch"].append(label)
    check(len(scope["sameHttp"]) >= 10 and len(scope["sameDispatch"]) >= 4,
          "The pinned report and candidate did not exercise enough corresponding reaction cases")
    return scope


def live_reference_comparison(path, report, state, owner):
    reference = load_json(path, "Pinned live Gateway reaction report")
    check(reference.get("pinned") == PINNED and isinstance(reference.get("scope"), str),
          "Pinned live Gateway report has unexpected provenance")
    cases = (
        ("publicAdd", "addFirst", "authorizedMember", "CHANNEL", "MESSAGE"),
        ("privateAdd", "privateOwnerAdd", "owner", "HIDDEN", "HIDDEN_MESSAGE"),
        ("publicRemove", "removeFirst", "authorizedMember", "CHANNEL", "MESSAGE"),
    )
    aliases = {state["guild"]: "GUILD", owner: "OWNER", state["channel"]: "CHANNEL",
               state["message"]: "MESSAGE", state["hidden_channel"]: "HIDDEN",
               state["hidden_message"]: "HIDDEN_MESSAGE"}
    matches = []
    for label, candidate, peer, channel, message in cases:
        frame = report["gateway"][candidate]
        data = frame["data"]
        payload = {
            key: aliases.get(data[key], data[key])
            for key in ("channel_id", "message_id", "user_id")
        }
        check(payload["channel_id"] == channel and payload["message_id"] == message,
              f"{label}: candidate reaction did not reference the expected fixture")
        payload.update({"guild_id": aliases[frame["guild"]], "emoji": data["emoji"],
                        "member_user": aliases[frame["memberUser"]]})
        actual = {"status": report["http"][candidate]["status"],
                  peer: {"event": frame["event"], "data": payload},
                  **report["liveDelivery"][label]}
        check(reference.get(label) == actual, f"{label}: pinned live Gateway wire or audience differs")
        matches.append(label)
    return {"sameLiveGateway": matches, "upstreamScope": reference["scope"]}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("phase", choices=("capture", "verify"))
    parser.add_argument("--api", required=True)
    parser.add_argument("--gateway", required=True)
    parser.add_argument("--credentials", required=True, type=Path)
    parser.add_argument("--seed", required=True, type=Path, help="Synthetic prepare_read_state_fixture.ps1 seed")
    parser.add_argument("--state", required=True, type=Path, help="Capture output or restart verification input")
    parser.add_argument("--report", required=True, type=Path, help="New non-secret result report")
    parser.add_argument("--reference", type=Path, help="Optional sanitized pinned oracle result")
    parser.add_argument("--live-reference", type=Path, help="Optional sanitized pinned live Gateway result")
    args = parser.parse_args()
    try:
        http, gateway = local_url(args.api, "http"), local_url(args.gateway, "ws")
        check(http.hostname == gateway.hostname == "127.0.0.1" and http.port == gateway.port
              and 18300 <= http.port <= 18999 and http.path.rstrip("/") == "/api/v1" and not http.query
              and gateway.path == "/gateway" and gateway.query == "v=1&encoding=json",
              "Use a disposable numeric loopback origin and plain JSON v1 Gateway")
        references = [path for path in (args.reference, args.live_reference) if path is not None]
        inputs = [args.credentials, args.seed, args.state, args.report, *references]
        check(len({item.resolve() for item in inputs}) == len(inputs), "Fixture, report and credentials paths must differ")
        for path in [args.report, *([args.state] if args.phase == "capture" else [])]:
            check(not path.exists() and path.parent.is_dir(), "Use new output files in an existing directory")
        check(args.phase == "capture" or not references, "Use the pinned references only in capture")
        credentials = load_json(args.credentials, "Private disposable credentials")
        seed = load_json(args.seed, "Disposable reaction fixture")
        report = {"phase": args.phase, "http": {}, "gateway": {}}
        api = Api(args.api)
        started = time.perf_counter()
        with ExitStack() as stack:
            accounts = {role: login(api, stack, credentials, args.credentials.parent, role) for role in ROLES}
            check(len({account[1] for account in accounts.values()}) == 3, "Use three separate disposable users")
            confirm_fixture(api, seed, accounts)
            if args.phase == "capture":
                state = capture(api, args, stack, accounts, seed, report)
                if references:
                    try:
                        if args.reference:
                            report["pinnedComparison"] = reference_comparison(args.reference, report, state, accounts)
                        if args.live_reference:
                            report["pinnedLiveComparison"] = live_reference_comparison(
                                args.live_reference, report, state, accounts["owner"][1])
                    except CheckFailed as error:
                        report["comparisonFailed"] = str(error)
                        save(args.report, report)
                        raise
                save(args.state, state)
            else:
                verify(api, args, stack, accounts, seed, load_json(args.state, "Restart probe state"), report)
        report["elapsedSeconds"] = round(time.perf_counter() - started, 3)
        save(args.report, report)
        print(f"Reaction {args.phase} passed {len(report['http'])} HTTP and {len(report['gateway'])} Gateway checks.")
        return 0
    except CheckFailed as error:
        print("Unicode reaction check failed: " + str(error), file=sys.stderr)
    except (OSError, RuntimeError, ValueError, TypeError, KeyError, AttributeError) as error:
        print("Unicode reaction check failed with " + type(error).__name__ + ".", file=sys.stderr)
    return 1


if __name__ == "__main__":
    raise SystemExit(main())
