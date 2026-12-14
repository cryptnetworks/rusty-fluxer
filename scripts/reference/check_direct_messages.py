#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-or-later
"""Exercise private one-to-one messaging on a disposable loopback Rust stack."""

import argparse
from collections import Counter
from concurrent.futures import ThreadPoolExecutor
from contextlib import ExitStack
import json
from pathlib import Path
import re
import secrets
import sys

from compare_attachments import Api, CheckFailed, check, load_json, login, snowflake
from compare_guild_messaging import Socket, local_url


ROLES = ("sender", "recipient", "outsider")
ME = "/users/@me"
RELATIONSHIPS = ME + "/relationships"
PRIVATE_CHANNELS = ME + "/channels"
SETTINGS = ME + "/settings"
FRIEND, BLOCKED, INCOMING, OUTGOING = 1, 2, 3, 4
DEFAULT_FRIEND_SOURCES, EVERY_FRIEND_SOURCE = 3, 7
DENIAL_MESSAGES = {
    "UNAUTHORIZED": "Unauthorized.",
    "UNKNOWN_CHANNEL": "Channel wasn't found.",
    "CANNOT_SEND_MESSAGES_TO_USER": "You can't send messages to this user.",
    "FRIEND_REQUEST_BLOCKED": "User does not accept friend requests at this time.",
    "NO_USERS_WITH_FLUXERTAG_EXIST": "There are too many users with this username.",
    "UNKNOWN_USER": "User wasn't found.",
    "DIRECT_MESSAGES_DISABLED": "Direct messages are disabled on this instance.",
}
REFERENCE_CASES = {
    "default-stranger-request-denied": "friendRequestPrivacyDenied",
    "unknown-recipient": "unknownRecipient",
    "friend-request": "sendFriendByTag",
    "recipient-pending-relationship": "pendingRecipient",
    "sender-cannot-accept-own-request": "cannotAcceptOutgoing",
    "recipient-accepts": "acceptFriend",
    "sender-friendship": "senderFriend",
    "sender-private-list": "acceptedSenderChannels",
    "recipient-private-list": "acceptedRecipientChannels",
    "sender-reopen": "reopenSender",
    "recipient-reopen": "reopenRecipient",
    "recipient-get-channel": "participantGetChannel",
    "outside-private-list": "outsiderList",
    "outside-channel": "outsiderGetChannel",
    "outside-history": "outsiderHistory",
    "outside-send": "outsiderSend",
    "anonymous-history": "anonymousHistory",
    "first-send": "sendFirst",
    "reply-while-sender-disconnected": "sendSecond",
    "populated-history-sender": "historyAlice",
    "populated-history-recipient": "historyBob",
    "recovered-history-sender": "historyAlice",
    "recovered-history-recipient": "historyBob",
    "recipient-blocks-sender": "recipientBlocksSender",
    "blocked-sender-send": "blockedIncomingSend",
    "blocked-recipient-send": "blockedOutgoingSend",
    "history-retained-after-block-sender": "historyAfterBlock",
    "reopen-existing-after-block": "reopenAfterBlock",
    "instance-disabled-open": "instanceDisabledOpen",
    "instance-disabled-send": "instanceDisabledSend",
    "outsider-close": "outsiderClose",
    "anonymous-close": "anonymousClose",
    "close-sender": "closeSender",
    "repeat-close-sender": "repeatCloseSender",
    "peer-list-after-close": "peerListAfterClose",
    "caller-detail-while-closed": "callerDetailWhileClosed",
    "closed-history-sender": "callerHistoryWhileClosed",
    "reopen-closed-sender": "callerReopensClosed",
}


def save(path, value):
    with path.open("x", encoding="utf-8") as stream:
        json.dump(value, stream, indent=2)
        stream.write("\n")


def shape(data):
    """Summarize compatibility without retaining payload values or runtime IDs."""
    if isinstance(data, list):
        return {"rows": len(data), "shapes": [shape(row) for row in data[:25]]}
    if isinstance(data, dict):
        fields = sorted(key for key in data if re.fullmatch(r"[a-z][a-z_]{0,63}", key))
        result = {"fields": fields}
        if type(data.get("type")) is int:
            result["type"] = data["type"]
        return result
    return {"jsonType": type(data).__name__}


def expect(api, observed, label, method, path, token=None, *, body=None, status=200, code=None):
    actual, data = api.json(method, path, token, body=body)
    received_code = data.get("code") if isinstance(data, dict) else None
    safe_code = received_code if isinstance(received_code, str) and re.fullmatch(r"[A-Z0-9_]{1,80}", received_code) else None
    check(actual == status and (code is None or safe_code == code),
          f"{label} returned HTTP {actual}" + (f" {safe_code}" if safe_code else ""))
    if code:
        check(data == {"code": code, "message": DENIAL_MESSAGES[code]}, f"{label} returned an unexpected denial body")
    observed[label] = {"status": actual, **({"code": safe_code} if safe_code else {})}
    if label in REFERENCE_CASES and code is None:
        observed[label]["wire"] = shape(data)
    return data


def compare_reference(observed, path, gateway_observed=None):
    reference = load_json(path, "Pinned DM reference")
    outcomes = reference.get("outcomes")
    check(isinstance(outcomes, dict), "Pinned report did not contain API observations")
    matched, different = [], {}
    for case, target in REFERENCE_CASES.items():
        if case not in observed:
            continue
        expected = outcomes[target]
        native_status, native_body = expected["status"], expected["body"]
        if target == "acceptedSenderChannels":
            # The pinned scenario also left a different caller-only nonfriend
            # channel open. The narrower nonfriend behavior is compared below.
            native_body = [row for row in native_body if row.get("id") == "CONSENTED_DM"]
            check(len(native_body) == 1, "Pinned report did not contain one consented sender channel")
        candidate = observed[case]
        check(native_status == candidate["status"], f"HTTP status differs from the pinned oracle for {case}")
        if native_status >= 400:
            code = candidate.get("code")
            check(native_body == {"code": code, "message": DENIAL_MESSAGES[code]},
                  f"Error body differs from the pinned oracle for {case}")
            matched.append(case)
        else:
            upstream, current = shape(native_body), candidate["wire"]
            if upstream == current:
                matched.append(case)
            else:
                different[case] = {"pinned": upstream, "candidate": current}
    narrower = {}
    if "needs-friend-consent" in observed:
        native = outcomes["nonfriendOpen"]
        check(native["status"] == 200 and native["body"].get("type") == 1,
              "Pinned reference no longer opens an empty caller-only nonfriend channel")
        narrower = {"nonfriend-open": {"pinned": 200, "candidate": observed["needs-friend-consent"]["status"]}}
    gateway_groups = {}
    if gateway_observed:
        native_events = reference.get("events")
        check(isinstance(native_events, dict), "Pinned report did not contain its Gateway dispatch captures")
        for name, current in gateway_observed.items():
            pinned = [{"user": row["user"], "event": row["event"], "wire": shape(row["data"])}
                      for row in native_events[name]]
            pinned_audience = Counter((row["user"], row["event"]) for row in pinned)
            current_audience = Counter((row["user"], row["event"]) for row in current)
            check(pinned_audience == current_audience, f"The pinned Gateway event audience differs for {name}")
            pinned_payloads = Counter(json.dumps(row, sort_keys=True) for row in pinned)
            current_payloads = Counter(json.dumps(row, sort_keys=True) for row in current)
            match = pinned_payloads == current_payloads
            gateway_groups[name] = {"audienceMatched": True, "payloadShapesMatched": match,
                                    **({"pinned": pinned, "candidate": current} if not match else {})}
    return {"sameStatuses": len(matched) + len(different), "matchedWireShapeOrError": matched,
            "wireShapeDifferences": different, "narrowerPolicy": narrower, "gatewayGroups": gateway_groups}


def socket_for(stack, gateway, identity, role):
    socket = Socket(gateway)
    stack.callback(socket.close)
    payload = socket.identify(identity[0])["d"]
    check(payload["user"]["id"] == identity[1], f"Gateway signed in the wrong {role} identity")
    socket.heartbeat()
    return socket, payload


def wait_event(socket, kind, event_id, label):
    return socket.take(lambda frame: frame.get("t") == kind and frame.get("d", {}).get("id") == event_id,
                       label)["d"]


def record_event(groups, group, user, event, data):
    groups.setdefault(group, []).append({"user": user, "event": event, "wire": shape(data)})


def check_public_profile(profile, identity):
    check(isinstance(profile, dict) and profile.get("id") == identity and
          isinstance(profile.get("username"), str), "The private flow returned the wrong public profile")
    private = {"email", "phone", "password", "password_hash", "token", "mfa_enabled", "authenticator_types"}
    check(private.isdisjoint(profile), "The public profile included private identity fields")


def relationship(row, other, kind, *, ready=False):
    check(isinstance(row, dict) and row.get("type") == kind and row.get("id") == other,
          "Unexpected relationship identity or type")
    if ready:
        check("user" not in row, "READY duplicated a partial user inside a relationship row")
    else:
        check_public_profile(row.get("user"), other)


def direct_channel(row, other, known_id=None):
    check(isinstance(row, dict) and row.get("type") == 1 and row.get("guild_id") is None,
          "Expected an ordinary one-to-one private channel")
    channel = snowflake(row.get("id"))
    check(known_id is None or channel == known_id, "Opening the same pair returned a different channel")
    recipients = row.get("recipients")
    check(isinstance(recipients, list) and len(recipients) == 1, "The private channel returned unexpected recipients")
    check_public_profile(recipients[0], other)
    return channel


def private_rows(rows):
    check(isinstance(rows, list), "Private channel listing did not return an array")
    return [row for row in rows if isinstance(row, dict) and row.get("type") == 1]


def no_channel_event(socket, channel, label):
    frame = socket.take(lambda item: isinstance(item.get("d"), dict) and
                        (item["d"].get("channel_id") == channel or
                         (item.get("t", "").startswith("CHANNEL_") and item["d"].get("id") == channel)),
                        label, seconds=0.75, allow_missing=True)
    check(frame is None, f"{label} received a private channel or message dispatch")


def message(row, channel, author, content, nonce=None):
    check(isinstance(row, dict) and row.get("channel_id") == channel and row.get("content") == content and
          (row.get("author") or {}).get("id") == author and row.get("type") == 0 and row.get("guild_id") is None,
          "Private message identity, channel or body differs")
    if nonce is not None:
        check(row.get("nonce") == nonce, "The private send did not echo the client nonce")
    return {"id": snowflake(row.get("id")), "author": author, "content": content}


def send(api, observed, label, sender, channel, *, content=None, nonce=None):
    token, author = sender
    content = content or "Rusty Fluxer private " + secrets.token_hex(6)
    nonce = nonce or secrets.token_hex(10)
    path = f"/channels/{channel}/messages"
    row = expect(api, observed, label, "POST", path, token, body={"content": content, "nonce": nonce})
    return message(row, channel, author, content, nonce)


def check_dispatch(data, channel, expected):
    check(data.get("channel_type") == 1, "The Gateway DM message omitted channel_type 1")
    check(message(data, channel, expected["author"], expected["content"]) == expected,
          "The private Gateway dispatch did not match the HTTP message")


def histories(api, observed, accounts, channel, messages, label):
    path = f"/channels/{channel}/messages?limit=10"
    for role in ("sender", "recipient"):
        rows = expect(api, observed, f"{label}-{role}", "GET", path, accounts[role][0])
        check(isinstance(rows, list) and len(rows) == len(messages), "The participant got unexpected message history")
        for row, expected in zip(rows, reversed(messages), strict=True):
            check(message(row, channel, expected["author"], expected["content"]) == expected,
                  "The participant history returned the wrong message")


def relationship_state(api, observed, label, token, peer, kind=None):
    rows = expect(api, observed, label, "GET", RELATIONSHIPS, token)
    check(isinstance(rows, list), "Relationship listing did not return an array")
    matches = [row for row in rows if isinstance(row, dict) and row.get("id") == peer]
    check(len(matches) == (0 if kind is None else 1), "Relationship listing did not contain the expected peer state")
    if kind is not None:
        relationship(matches[0], peer, kind)


def outsider_denial(api, observed, outsider, channel):
    path = f"/channels/{channel}"
    for label, method, suffix in (("outside-channel", "GET", ""),
                                  ("outside-history", "GET", "/messages"),
                                  ("outside-send", "POST", "/messages")):
        body = {"content": "Synthetic denial check"} if method == "POST" else None
        expect(api, observed, label, method, path + suffix, outsider, body=body, status=404, code="UNKNOWN_CHANNEL")
    expect(api, observed, "anonymous-history", "GET", path + "/messages", status=401, code="UNAUTHORIZED")
    outside = expect(api, observed, "outside-preload", "POST", ME + "/preload-messages", outsider,
                     body={"channels": [channel]})
    check(outside == {channel: None}, "The nonparticipant private preload exposed a channel")


def capture(api, stack, args, credentials, accounts, observed, gateway_observed):
    sender, sender_id = accounts["sender"]
    recipient, recipient_id = accounts["recipient"]
    outsider, outsider_id = accounts["outsider"]
    sender_socket, sender_ready = socket_for(stack, args.gateway, accounts["sender"], "sender")
    recipient_socket, recipient_ready = socket_for(stack, args.gateway, accounts["recipient"], "recipient")
    outsider_socket, outsider_ready = socket_for(stack, args.gateway, accounts["outsider"], "outsider")
    for ready in (sender_ready, recipient_ready, outsider_ready):
        check(not private_rows(ready.get("private_channels")) and ready.get("relationships") == [],
              "Capture requires three fresh, unrelated disposable accounts")

    request = {"username": credentials["recipient"]["username"], "discriminator": "0000"}
    settings = expect(api, observed, "initial-recipient-settings", "GET", SETTINGS, recipient)
    check(settings.get("friend_source_flags") == DEFAULT_FRIEND_SOURCES, "Fresh account friend-source defaults changed")
    expect(api, observed, "unknown-recipient", "POST", RELATIONSHIPS, sender,
           body={"username": "dm_missing_" + secrets.token_hex(6), "discriminator": "0000"},
           status=400, code="NO_USERS_WITH_FLUXERTAG_EXIST")
    expect(api, observed, "needs-friend-consent", "POST", PRIVATE_CHANNELS, sender,
           body={"recipient_id": recipient_id}, status=400, code="CANNOT_SEND_MESSAGES_TO_USER")
    expect(api, observed, "default-stranger-request-denied", "POST", RELATIONSHIPS, sender, body=request,
           status=400, code="FRIEND_REQUEST_BLOCKED")
    check(expect(api, observed, "denied-request-created-no-relationship", "GET", RELATIONSHIPS, recipient) == [],
          "The failed friend request created recipient relationship state")
    chosen = expect(api, observed, "recipient-opts-in", "PATCH", SETTINGS, recipient,
                    body={"friend_source_flags": EVERY_FRIEND_SOURCE})
    check(chosen.get("friend_source_flags") == EVERY_FRIEND_SOURCE, "The recipient's friend-source opt-in did not persist")

    request_row = expect(api, observed, "friend-request", "POST", RELATIONSHIPS, sender, body=request)
    relationship(request_row, recipient_id, OUTGOING)
    invites = (("ALICE", sender_socket, recipient_id), ("BOB", recipient_socket, sender_id))
    for (user, socket, other), pending_kind in zip(invites, (OUTGOING, INCOMING), strict=True):
        event = wait_event(socket, "RELATIONSHIP_ADD", other, "pending friend request")
        relationship(event, other, pending_kind)
        record_event(gateway_observed, "friendRequest", user, "RELATIONSHIP_ADD", event)
    pending = expect(api, observed, "recipient-pending-relationship", "GET", RELATIONSHIPS, recipient)
    check(isinstance(pending, list) and len(pending) == 1, "Expected only the sender's pending relationship")
    relationship(pending[0], sender_id, INCOMING)
    expect(api, observed, "sender-cannot-accept-own-request", "PUT", f"{RELATIONSHIPS}/{recipient_id}", sender,
           status=404, code="UNKNOWN_USER")
    expect(api, observed, "pending-is-not-consent", "POST", PRIVATE_CHANNELS, sender,
           body={"recipient_id": recipient_id}, status=400, code="CANNOT_SEND_MESSAGES_TO_USER")
    check(not private_rows(expect(api, observed, "pending-request-created-no-channel", "GET", PRIVATE_CHANNELS, sender)),
          "A pending request created a private channel without acceptance")

    accepted = expect(api, observed, "recipient-accepts", "PUT", f"{RELATIONSHIPS}/{sender_id}", recipient)
    relationship(accepted, sender_id, FRIEND)
    views = []
    for user, socket, other in invites:
        accepted_event = wait_event(socket, "RELATIONSHIP_UPDATE", other, "accepted friendship")
        relationship(accepted_event, other, FRIEND)
        record_event(gateway_observed, "friendAcceptance", user, "RELATIONSHIP_UPDATE", accepted_event)
        created = socket.take(lambda item: item.get("t") == "CHANNEL_CREATE" and item.get("d", {}).get("type") == 1,
                              "accepted private channel")["d"]
        views.append(direct_channel(created, other))
        record_event(gateway_observed, "friendAcceptance", user, "CHANNEL_CREATE", created)
    channel = views[0]
    check(views[1] == channel, "Friend acceptance allocated separate private channels")
    owner_friends = expect(api, observed, "sender-friendship", "GET", RELATIONSHIPS, sender)
    check(isinstance(owner_friends, list) and len(owner_friends) == 1, "Expected only the mutually accepted friendship")
    relationship(owner_friends[0], recipient_id, FRIEND)

    # Both ordinary owners may open the same pair concurrently without allocating another channel.
    def open_again(me, other):
        return api.json("POST", PRIVATE_CHANNELS, me, body={"recipient_id": other})

    with ThreadPoolExecutor(max_workers=2) as pool:
        repeats = [pool.submit(open_again, me, other) for me, other in ((sender, recipient_id), (recipient, sender_id))]
        for operation, role, other in zip(repeats, ("sender", "recipient"), (recipient_id, sender_id), strict=True):
            status, row = operation.result()
            check(status == 200, f"Duplicate open returned HTTP {status}")
            direct_channel(row, other, channel)
            observed[f"{role}-reopen"] = {"status": status, "wire": shape(row)}
    observed["concurrent-open-collapsed-to-one"] = {"status": 200, "requests": 2}
    for user, socket, other in invites:
        opened = wait_event(socket, "CHANNEL_CREATE", channel, "participant reopen")
        direct_channel(opened, other, channel)
        record_event(gateway_observed, "reopen", user, "CHANNEL_CREATE", opened)
    for _, socket, _ in invites:
        surplus = socket.take(lambda item: item.get("t") == "CHANNEL_CREATE" and item.get("d", {}).get("id") == channel,
                              "extra private reopen", seconds=0.4, allow_missing=True)
        check(surplus is None, "A participant received the other caller's duplicate-open event")
    for role, other in (("sender", recipient_id), ("recipient", sender_id)):
        mine = private_rows(expect(api, observed, f"{role}-private-list", "GET", PRIVATE_CHANNELS, accounts[role][0]))
        check(len(mine) == 1, "Private listing contained a missing or duplicate channel")
        direct_channel(mine[0], other, channel)
    detail = expect(api, observed, "recipient-get-channel", "GET", f"/channels/{channel}", recipient)
    direct_channel(detail, sender_id, channel)
    outside = expect(api, observed, "outside-private-list", "GET", PRIVATE_CHANNELS, outsider)
    check(not private_rows(outside), "The private channel leaked into a nonparticipant listing")
    outsider_denial(api, observed, outsider, channel)
    histories(api, observed, accounts, channel, [], "initial-history")

    nonce = secrets.token_hex(10)
    first = send(api, observed, "first-send", accounts["sender"], channel, nonce=nonce)
    for user, socket, _ in invites:
        sent = wait_event(socket, "MESSAGE_CREATE", first["id"], "participant live message")
        check_dispatch(sent, channel, first)
        record_event(gateway_observed, "messages", user, "MESSAGE_CREATE", sent)
    recovered = send(api, observed, "first-send-retry", accounts["sender"], channel, content=first["content"], nonce=nonce)
    check(recovered == first, "Repeating the same private send allocated another message")
    for _, socket, _ in invites:
        surplus = socket.take(lambda item: item.get("t") == "MESSAGE_CREATE" and item.get("d", {}).get("channel_id") == channel,
                              "extra message after nonce retry", seconds=0.4, allow_missing=True)
        check(surplus is None, "A nonce retry emitted a duplicate private message")
    no_channel_event(outsider_socket, channel, "unrelated live session")
    expect(api, observed, "direct-content-is-outside-guild-search", "POST", "/search/messages", sender,
           body={"context_channel_id": channel, "content": "Fluxer"}, status=404, code="UNKNOWN_CHANNEL")

    session_id, sequence = sender_ready["session_id"], sender_socket.heartbeat()
    check(isinstance(sequence, int), "Unable to capture the original sender's acknowledged Gateway sequence")
    sender_socket.abort()
    second = send(api, observed, "reply-while-sender-disconnected", accounts["recipient"], channel)
    live_reply = wait_event(recipient_socket, "MESSAGE_CREATE", second["id"], "live reply")
    check_dispatch(live_reply, channel, second)
    record_event(gateway_observed, "messages", "BOB", "MESSAGE_CREATE", live_reply)
    resumed = Socket(args.gateway)
    stack.callback(resumed.close)
    resumed.command(6, {"token": sender, "session_id": session_id, "seq": sequence})
    first_replay = resumed.take(lambda item: item.get("t") in {"MESSAGE_CREATE", "RESUMED"}, "private missed-event replay")
    check(first_replay.get("t") == "MESSAGE_CREATE", "The session resumed before delivering its missed private message")
    check_dispatch(first_replay["d"], channel, second)
    record_event(gateway_observed, "messages", "ALICE", "MESSAGE_CREATE", first_replay["d"])
    resumed.take(lambda item: item.get("t") == "RESUMED", "Gateway RESUMED")
    resumed.heartbeat()
    no_channel_event(outsider_socket, channel, "unrelated session during participant reconnect")

    stored = [first, second]
    histories(api, observed, accounts, channel, stored, "populated-history")
    latest = expect(api, observed, "recipient-preload", "POST", ME + "/preload-messages", recipient,
                    body={"channels": [channel]})
    check(isinstance(latest, dict) and set(latest) == {channel}, "Authorized private preload had the wrong shape")
    check(message(latest[channel], channel, recipient_id, second["content"]) == second,
          "Authorized private preload did not return the persisted latest message")
    return {"version": 1, "accounts": {"sender": sender_id, "recipient": recipient_id, "outsider": outsider_id},
            "channel": channel, "messages": stored}


def captured_conversation(accounts, fixture):
    check(fixture.get("version") == 1 and fixture.get("accounts") == {k: v[1] for k, v in accounts.items()},
          "The restart fixture does not match the three signed-in accounts")
    channel = snowflake(fixture["channel"])
    messages = fixture["messages"]
    authors = (accounts["sender"][1], accounts["recipient"][1])
    check(isinstance(messages, list) and len(messages) == 2 and
          all(row.get("author") == author and isinstance(row.get("content"), str) and
              re.fullmatch(r"Rusty Fluxer private [0-9a-f]{12}", row["content"])
              for row, author in zip(messages, authors, strict=True)),
          "The restart fixture must contain two messages from the capture phase")
    check(snowflake(messages[0]["id"]) != snowflake(messages[1]["id"]), "The restart fixture repeated a message")
    return channel, messages


def close_and_reopen(api, stack, args, accounts, fixture, observed, gateway_observed):
    channel, stored = captured_conversation(accounts, fixture)
    sender, _ = accounts["sender"]
    recipient, recipient_id = accounts["recipient"]
    outsider, _ = accounts["outsider"]
    sender_socket, sender_ready = socket_for(stack, args.gateway, accounts["sender"], "sender")
    peer_socket, peer_ready = socket_for(stack, args.gateway, accounts["recipient"], "recipient")
    outsider_socket, _ = socket_for(stack, args.gateway, accounts["outsider"], "outsider")
    path = f"/channels/{channel}"

    def listed(rows):
        return sum(row.get("id") == channel for row in private_rows(rows))

    check(listed(peer_ready.get("private_channels")) == 1, "Peer READY did not retain its chat")
    if args.phase == "close":
        check(listed(sender_ready.get("private_channels")) == 1, "Close requires an open disposable chat")
        expect(api, observed, "outsider-close", "DELETE", path, outsider, status=404, code="UNKNOWN_CHANNEL")
        expect(api, observed, "anonymous-close", "DELETE", path, status=401, code="UNAUTHORIZED")
        second, _ = socket_for(stack, args.gateway, accounts["sender"], "another sender session")
        for label, group in (("close-sender", "closeCaller"), ("repeat-close-sender", "repeatCloseCaller")):
            check(expect(api, observed, label, "DELETE", path, sender, status=204) is None,
                  "Closing a DM unexpectedly returned a body")
            expected = {"id": channel, "type": 1, "last_message_id": stored[-1]["id"], "last_pin_timestamp": None}
            first = wait_event(sender_socket, "CHANNEL_DELETE", channel, label)
            check(first == expected and wait_event(second, "CHANNEL_DELETE", channel, label) == expected,
                  "Closing a DM changed the pinned wire shape or missed another caller session")
            record_event(gateway_observed, group, "ALICE", "CHANNEL_DELETE", first)
    else:
        check(listed(sender_ready.get("private_channels")) == 0, "Caller READY restored the closed directory entry")

    check(listed(expect(api, observed, "closed-sender-list", "GET", PRIVATE_CHANNELS, sender)) == 0,
          "Caller directory retained the closed chat")
    check(listed(expect(api, observed, "peer-list-after-close", "GET", PRIVATE_CHANNELS, recipient)) == 1,
          "Closing a chat removed the peer's directory entry")
    direct_channel(expect(api, observed, "caller-detail-while-closed", "GET", path, sender), recipient_id, channel)
    histories(api, observed, accounts, channel, stored, "closed-history")

    if args.phase == "reopen":
        data = expect(api, observed, "reopen-closed-sender", "POST", PRIVATE_CHANNELS, sender,
                      body={"recipient_id": recipient_id})
        direct_channel(data, recipient_id, channel)
        created = wait_event(sender_socket, "CHANNEL_CREATE", channel, "reopened private channel")
        check(created == data, "Reopen returned wire state different from the caller event")
        record_event(gateway_observed, "callerReopenAfterClose", "ALICE", "CHANNEL_CREATE", created)
        check(listed(expect(api, observed, "reopened-sender-list", "GET", PRIVATE_CHANNELS, sender)) == 1,
              "Reopen did not restore the caller's existing directory entry")
    no_channel_event(peer_socket, channel, "peer session during caller close or reopen")
    no_channel_event(outsider_socket, channel, "outsider session during caller close or reopen")


def verify_disabled(api, accounts, fixture, observed):
    sender = accounts["sender"][0]
    recipient_id = accounts["recipient"][1]
    channel, messages = captured_conversation(accounts, fixture)
    expect(api, observed, "instance-disabled-open", "POST", PRIVATE_CHANNELS, sender,
           body={"recipient_id": recipient_id}, status=400, code="DIRECT_MESSAGES_DISABLED")
    expect(api, observed, "instance-disabled-send", "POST", f"/channels/{channel}/messages", sender,
           body={"content": "Synthetic disabled-instance check", "nonce": secrets.token_hex(10)},
           status=400, code="DIRECT_MESSAGES_DISABLED")
    histories(api, observed, accounts, channel, messages, "instance-disabled-history")


def verify(api, stack, args, accounts, fixture, observed, gateway_observed):
    sender, sender_id = accounts["sender"]
    recipient, recipient_id = accounts["recipient"]
    outsider, outsider_id = accounts["outsider"]
    channel, messages = captured_conversation(accounts, fixture)

    sockets = {}
    for role, other in (("sender", recipient_id), ("recipient", sender_id)):
        socket, ready = socket_for(stack, args.gateway, accounts[role], role)
        sockets[role] = socket
        own_channels = private_rows(ready.get("private_channels"))
        check(len(own_channels) == 1, "Fresh READY did not recover the private channel")
        direct_channel(own_channels[0], other, channel)
        check(own_channels[0].get("last_message_id") == messages[-1]["id"], "READY omitted the latest persisted message ID")
        check(len(ready["relationships"]) == 1, "Fresh READY did not recover the friendship")
        relationship(ready["relationships"][0], other, FRIEND, ready=True)
        counterpart = [user for user in ready["users"] if user.get("id") == other]
        check(len(counterpart) == 1, "Fresh READY did not include the counterpart's profile exactly once")
        check_public_profile(counterpart[0], other)
        if role == "recipient":
            check(ready["user_settings"]["friend_source_flags"] == EVERY_FRIEND_SOURCE,
                  "Fresh READY lost the recipient's friend-source opt-in")
    outsider_socket, outsider_ready = socket_for(stack, args.gateway, accounts["outsider"], "outsider")
    check(private_rows(outsider_ready.get("private_channels")) == [] and not outsider_ready["relationships"] and
          all(user.get("id") not in {sender_id, recipient_id} for user in outsider_ready["users"]) and
          outsider_ready["user"]["id"] == outsider_id, "Fresh nonparticipant READY exposed private state")
    outsider_denial(api, observed, outsider, channel)
    histories(api, observed, accounts, channel, messages, "recovered-history")

    block = expect(api, observed, "recipient-blocks-sender", "PUT", f"{RELATIONSHIPS}/{sender_id}", recipient,
                   body={"type": BLOCKED})
    relationship(block, sender_id, BLOCKED)
    blocked = wait_event(sockets["recipient"], "RELATIONSHIP_ADD", sender_id, "owner's block")
    relationship(blocked, sender_id, BLOCKED)
    record_event(gateway_observed, "block", "BOB", "RELATIONSHIP_ADD", blocked)
    removed = wait_event(sockets["sender"], "RELATIONSHIP_REMOVE", recipient_id, "friendship removal")
    check(removed == {"id": recipient_id}, "Friendship removal included unexpected fields")
    record_event(gateway_observed, "block", "ALICE", "RELATIONSHIP_REMOVE", removed)
    path = f"/channels/{channel}/messages"
    for role, token in (("sender", sender), ("recipient", recipient)):
        expect(api, observed, f"blocked-{role}-send", "POST", path, token,
               body={"content": "Synthetic blocked send"}, status=400, code="CANNOT_SEND_MESSAGES_TO_USER")
    histories(api, observed, accounts, channel, messages, "history-retained-after-block")
    reopen = expect(api, observed, "reopen-existing-after-block", "POST", PRIVATE_CHANNELS, sender,
                    body={"recipient_id": recipient_id})
    direct_channel(reopen, recipient_id, channel)
    opened = wait_event(sockets["sender"], "CHANNEL_CREATE", channel, "reopen existing private history")
    direct_channel(opened, recipient_id, channel)
    record_event(gateway_observed, "block", "ALICE", "CHANNEL_CREATE", opened)
    for socket in sockets.values():
        unexpected = socket.take(lambda item: item.get("t") == "MESSAGE_CREATE" and
                                 item.get("d", {}).get("channel_id") == channel,
                                 "denied message dispatch", seconds=0.4, allow_missing=True)
        check(unexpected is None, "A blocked message was dispatched to a participant")
    no_channel_event(outsider_socket, channel, "unrelated session after block")
    pending_block_lifecycle(api, observed, accounts, sockets["recipient"], outsider_socket)


def pending_block_lifecycle(api, observed, accounts, recipient_socket, requester_socket):
    recipient, recipient_id = accounts["recipient"]
    requester, requester_id = accounts["outsider"]
    request_path = f"{RELATIONSHIPS}/{recipient_id}"
    recipient_path = f"{RELATIONSHIPS}/{requester_id}"
    pending = expect(api, observed, "other-account-request", "POST", request_path, requester, body={})
    relationship(pending, recipient_id, OUTGOING)
    relationship(wait_event(requester_socket, "RELATIONSHIP_ADD", recipient_id, "outgoing request"), recipient_id, OUTGOING)
    relationship(wait_event(recipient_socket, "RELATIONSHIP_ADD", requester_id, "incoming request"), requester_id, INCOMING)

    blocked = expect(api, observed, "block-while-incoming", "PUT", recipient_path, recipient, body={"type": BLOCKED})
    relationship(blocked, requester_id, BLOCKED)
    relationship(wait_event(recipient_socket, "RELATIONSHIP_ADD", requester_id, "incoming-request block"), requester_id, BLOCKED)
    relationship_state(api, observed, "requester-outgoing-retained-during-block", requester, recipient_id, OUTGOING)
    relationship_state(api, observed, "recipient-owns-block", recipient, requester_id, BLOCKED)

    expect(api, observed, "remove-incoming-request-block", "DELETE", recipient_path, recipient, status=204)
    wait_event(recipient_socket, "RELATIONSHIP_REMOVE", requester_id, "recipient unblock")
    relationship_state(api, observed, "unblock-cleans-stale-outgoing", requester, recipient_id)
    silent = requester_socket.take(lambda item: item.get("t") == "RELATIONSHIP_REMOVE" and
                                   item.get("d", {}).get("id") == recipient_id,
                                   "stale request cleanup remains silent", seconds=0.4, allow_missing=True)
    check(silent is None, "Unblock dispatched the stale inverse request cleanup to the requester")

    fresh = expect(api, observed, "request-again-after-unblock", "POST", request_path, requester, body={})
    relationship(fresh, recipient_id, OUTGOING)
    relationship(wait_event(recipient_socket, "RELATIONSHIP_ADD", requester_id, "fresh incoming request"), requester_id, INCOMING)
    expect(api, observed, "cancel-fresh-request", "DELETE", request_path, requester, status=204)
    relationship_state(api, observed, "cancel-clears-recipient-pending", recipient, requester_id)
    relationship_state(api, observed, "cancel-clears-requester-pending", requester, recipient_id)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("phase", choices=("capture", "verify", "disabled", "close", "reopen"))
    parser.add_argument("--api", required=True, help="Numeric loopback HTTP API base, including /v1 when used")
    parser.add_argument("--gateway", help="Same numeric loopback origin, plain JSON v1 Gateway (except disabled)")
    parser.add_argument("--credentials", required=True, type=Path, help="Private credentials for sender, recipient and outsider")
    parser.add_argument("--fixture", required=True, type=Path, help="Disposable fixture report, created during capture")
    parser.add_argument("--report", type=Path, help="Optional new token-free observations report")
    parser.add_argument("--reference", type=Path, help="Optional sanitized native pinned API capture to compare")
    args = parser.parse_args()
    try:
        http = local_url(args.api, "http")
        check(http.hostname == "127.0.0.1", "Use the numeric 127.0.0.1 HTTP origin")
        if args.gateway or args.phase != "disabled":
            check(bool(args.gateway), "Capture and verify require --gateway")
            gateway = local_url(args.gateway, "ws")
            check(http.hostname == gateway.hostname and http.port == gateway.port and
                  gateway.path == "/gateway" and gateway.query == "v=1&encoding=json",
                  "Use one numeric loopback origin and plain JSON v1 Gateway")
        for output in (args.report, args.fixture if args.phase == "capture" else None):
            check(output is None or not output.exists() and output.parent.is_dir(),
                  "Choose a new report file within an existing directory")
        check(args.report is None or args.report.resolve() != args.fixture.resolve(), "Use different report and fixture paths")
        credentials = load_json(args.credentials, "Credentials fixture")
        api = Api(args.api)
        observed, gateway_observed = {}, {}
        with ExitStack() as stack:
            accounts = {role: login(api, stack, credentials, args.credentials.parent, role) for role in ROLES}
            check(len({entry[1] for entry in accounts.values()}) == len(ROLES), "Use three distinct disposable accounts")
            if args.phase == "capture":
                fixture = capture(api, stack, args, credentials, accounts, observed, gateway_observed)
                save(args.fixture, fixture)
                gateway_checks = ["three-identities", "viewer-specific-channel-create", "participant-live-delivery",
                                  "participant-missed-message-replay", "nonparticipant-no-delivery",
                                  "duplicate-open-targets-each-caller", "nonce-retry-no-duplicate-delivery"]
            elif args.phase == "verify":
                fixture = load_json(args.fixture, "Capture fixture")
                verify(api, stack, args, accounts, fixture, observed, gateway_observed)
                gateway_checks = ["participant-ready-recovery", "nonparticipant-ready-isolation",
                                  "relationship-block-and-removal-dispatch", "unblock-silent-stale-request-cleanup"]
            elif args.phase == "disabled":
                fixture = load_json(args.fixture, "Capture fixture")
                verify_disabled(api, accounts, fixture, observed)
                gateway_checks = []
            else:
                fixture = load_json(args.fixture, "Capture fixture")
                close_and_reopen(api, stack, args, accounts, fixture, observed, gateway_observed)
                gateway_checks = ["caller-close-only", "repeat-close"] if args.phase == "close" else ["closed-ready-after-restart", "caller-same-id-reopen"]
        report = {"phase": args.phase, "http": observed, "gateway": gateway_checks, "persistedMessages": 2}
        if args.reference:
            report["nativeComparison"] = compare_reference(observed, args.reference, gateway_observed)
        if args.report:
            save(args.report, report)
        print(json.dumps(report, indent=2))
        return 0
    except CheckFailed as error:
        print("Direct-message probe failed: " + str(error), file=sys.stderr)
    except (OSError, RuntimeError, ValueError, TypeError, KeyError, AttributeError) as error:
        print("Direct-message probe failed with " + type(error).__name__ + ".", file=sys.stderr)
    return 1


if __name__ == "__main__":
    raise SystemExit(main())
