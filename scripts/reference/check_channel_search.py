#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-or-later
"""Seed and verify ordinary single-channel search on a disposable loopback Fluxer."""

import argparse
from contextlib import ExitStack, contextmanager
import json
import math
from pathlib import Path
import re
import secrets
import sys
import time

from compare_attachments import (
    Api, CheckFailed, DESCRIPTION, FILENAME, TEXT, attachment_from, attachment_route,
    check, cleanup_message, connect, load_json, login, sha256, snowflake, target_channel,
)
from compare_guild_messaging import local_url


PAGE_SIZE = 25
MATCHES = 26
CONJUNCTION = "pairedprobe"
VIEW_CHANNEL = 1 << 10
READ_MESSAGE_HISTORY = 1 << 16
MARKER = re.compile(r"[A-Za-z0-9][A-Za-z0-9 ._-]{2,148}")
ERROR_CODES = {"UNAUTHORIZED", "UNKNOWN_GUILD", "UNKNOWN_CHANNEL", "MISSING_PERMISSIONS", "NOT_IMPLEMENTED"}
REFERENCE_ROWS = ("winter lantern old", "winter bright lantern middle", "winter lantern new")
REFERENCE_SIBLING = "winter lantern elsewhere"


def save(path, value):
    with path.open("x", encoding="utf-8") as stream:
        json.dump(value, stream, indent=2)
        stream.write("\n")


def create_channel(api, token, guild, name):
    status, result = api.json("POST", f"/guilds/{guild}/channels", token, body={"name": name, "type": 0})
    check(status == 200 and isinstance(result, dict) and result.get("guild_id") == guild
          and result.get("name") == name and result.get("type") == 0,
          f"Creating an adjacent text channel returned HTTP {status}")
    return snowflake(result.get("id"))


def send(api, token, owner, channel, content, *, attach=False):
    nonce = secrets.token_hex(12)
    body = {"content": content, "nonce": nonce}
    mime = None
    if attach:
        boundary = "search-probe-" + secrets.token_hex(12)
        body["attachments"] = [{"id": 0, "filename": FILENAME, "description": DESCRIPTION}]
        metadata = json.dumps(body, separators=(",", ":"))
        body = b"".join((
            f"--{boundary}\r\nContent-Disposition: form-data; name=\"payload_json\"\r\n\r\n{metadata}\r\n".encode(),
            (f"--{boundary}\r\nContent-Disposition: form-data; name=\"files[0]\"; "
             f"filename=\"{FILENAME}\"\r\nContent-Type: text/plain\r\n\r\n").encode(),
            TEXT, f"\r\n--{boundary}--\r\n".encode(),
        ))
        mime = "multipart/form-data; boundary=" + boundary
    status, row = api.json("POST", f"/channels/{channel}/messages", token, body=body, content_type=mime)
    check(status == 200 and isinstance(row, dict) and row.get("channel_id") == channel
          and row.get("content") == content and row.get("nonce") == nonce
          and (row.get("author") or {}).get("id") == owner, f"Posting a disposable message returned HTTP {status}")
    snowflake(row.get("id"))
    return row


def edit(api, token, channel, message, content):
    status, row = api.json("PATCH", f"/channels/{channel}/messages/{message}", token, body={"content": content})
    check(status == 200 and isinstance(row, dict) and row.get("id") == message
          and row.get("channel_id") == channel and row.get("content") == content,
          f"Editing a disposable message returned HTTP {status}")
    return row


def remove(api, token, channel, message):
    status, _, _ = api.request("DELETE", f"/channels/{channel}/messages/{message}", token)
    check(status == 204, f"Deleting a disposable message returned HTTP {status}")


def marker(row):
    return {"id": row["id"], "content": row["content"]}


def require_owner(api, token, guild, owner):
    status, body = api.json("GET", f"/guilds/{guild}", token)
    check(status == 200 and isinstance(body, dict) and body.get("owner_id") == owner,
          "The selected disposable community must belong to the seed owner")


def seed_target(api, args, credentials, token, owner, suffix):
    if args.guild_id:
        args.create_guild = False
        guild, channel = target_channel(args, api, token, owner, credentials)
        require_owner(api, token, guild, owner)
    else:
        name = "Search Probe " + suffix
        status, result = api.json("POST", "/guilds", token, body={"name": name, "icon": None})
        check(status == 200 and isinstance(result, dict) and result.get("name") == name
              and result.get("owner_id") == owner, f"Creating a disposable community returned HTTP {status}")
        guild = snowflake(result.get("id"))
        channel = snowflake(result.get("system_channel_id"))

    status, channel_wire = api.json("GET", f"/channels/{channel}", token)
    check(status == 200 and isinstance(channel_wire, dict) and channel_wire.get("guild_id") == guild
          and re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_-]{0,62}", channel_wire.get("name", "")),
          "The disposable target channel must use a simple stock-renderer name")
    channel_name = channel_wire["name"]
    adjacent = create_channel(api, token, guild, "search-adjacent-" + suffix)
    return guild, channel, channel_name, adjacent


def seed(api, stack, args, credentials, token, owner):
    suffix = secrets.token_hex(5)
    term = "rustysearch" + suffix
    guild, channel, channel_name, adjacent = seed_target(api, args, credentials, token, owner, suffix)
    socket = connect(stack, args.gateway, (token, owner), "owner", guild, channel)

    matches = []
    for index in range(MATCHES):
        text = f"{term} matching row {index:02d}"
        if index % 5 == 0:
            text += " " + CONJUNCTION
        matches.append(marker(send(api, token, owner, channel, text)))
        if index == MATCHES // 2:
            socket.heartbeat()
    adjacent_row = marker(send(api, token, owner, adjacent, f"{term} adjacent control"))
    control = marker(send(api, token, owner, channel, f"ordinary unrelated control {suffix}"))
    whole = marker(send(api, token, owner, channel, f"{term}suffix whole token control"))
    deleted = marker(send(api, token, owner, channel, f"{term} deleted control"))
    remove(api, token, channel, deleted["id"])
    removed = marker(send(api, token, owner, channel, f"{term} removed by edit"))
    remove_replacement = f"edit replaced the old search term {suffix}"
    edit(api, token, channel, removed["id"], remove_replacement)
    added_before = marker(send(api, token, owner, channel, f"edit before adding the search term {suffix}"))
    added = marker(edit(api, token, channel, added_before["id"], f"{term} added by edit"))
    matches.append(added)
    attachment = None
    if args.with_attachment:
        row = send(api, token, owner, channel, f"{term} attachment caption", attach=True)
        item = attachment_from(row)
        check(item.get("filename") == FILENAME and item.get("size") == len(TEXT), "Seed attachment metadata differs")
        attachment_route(item, channel, row["id"])
        attachment = {"messageId": row["id"], "id": snowflake(item.get("id")), "filename": FILENAME}
        matches.append(marker(row))
    socket.heartbeat()

    newest = sorted(matches, key=lambda row: int(row["id"]), reverse=True)
    browser = {
        "guild": guild, "channel": channel, "channelName": channel_name, "query": term,
        "expect": [newest[0]["content"]], "page2Expect": [row["content"] for row in newest[PAGE_SIZE:]],
        "adjacent": adjacent_row["content"], "control": control["content"], "deleted": deleted["content"],
        "total": len(matches),
    }
    return {
        "fixtureVersion": 1, "ownerId": owner, "guildId": guild, "channelId": channel,
        "adjacentChannelId": adjacent, "query": term, "matches": matches, "browser": browser,
        "adjacent": adjacent_row, "control": control, "wholeTokenControl": whole, "deleted": deleted,
        "removedEdit": removed, "removedEditReplacement": remove_replacement, "addedEdit": added,
        "attachment": attachment,
    }


def seed_reference(api, stack, args, credentials, token, owner):
    guild, channel, _, adjacent = seed_target(api, args, credentials, token, owner, secrets.token_hex(5))
    history_status, history = api.json("GET", f"/channels/{channel}/messages?limit=1", token)
    check(history_status == 200 and history == [], "The native comparison needs an empty selected channel")
    socket = connect(stack, args.gateway, (token, owner), "owner", guild, channel)
    matches = [marker(send(api, token, owner, channel, text)) for text in REFERENCE_ROWS]
    sibling = marker(send(api, token, owner, adjacent, REFERENCE_SIBLING))
    socket.heartbeat()
    return {"fixtureVersion": 2, "ownerId": owner, "guildId": guild, "channelId": channel,
            "adjacentChannelId": adjacent, "query": "lantern", "matches": matches, "adjacent": sibling}


def validate_fixture(fixture, owner):
    check(fixture.get("fixtureVersion") == 1 and fixture.get("ownerId") == owner,
          "The search fixture belongs to a different disposable account or schema")
    check(re.fullmatch(r"rustysearch[0-9a-f]{10}", fixture.get("query", "")), "Expected a disposable search term")
    guild, channel, adjacent = (snowflake(fixture.get(field)) for field in ("guildId", "channelId", "adjacentChannelId"))
    check(channel != adjacent, "Expected distinct disposable text channels")
    matches = fixture.get("matches")
    check(isinstance(matches, list) and MATCHES + 1 <= len(matches) <= MATCHES + 2,
          "The fixture must contain one bounded second search page")
    controls = [fixture.get(key) for key in ("adjacent", "control", "wholeTokenControl", "deleted", "removedEdit")]
    rows = [*matches, *controls]
    check(all(isinstance(row, dict) and MARKER.fullmatch(row.get("content", "")) for row in rows),
          "Expected bounded synthetic search rows")
    check(len({snowflake(row.get("id")) for row in rows}) == len(rows), "Search fixture message IDs must be unique")
    return guild, channel


def search_body(fixture, *, page=1, oldest=False, content=None):
    return {
        "context_guild_id": fixture["guildId"], "context_channel_id": fixture["channelId"],
        "channel_ids": [fixture["channelId"]], "channel_id": [fixture["channelId"]],
        "scope": "current", "content": fixture["query"] if content is None else content,
        "sort_by": "timestamp", "sort_order": "asc" if oldest else "desc",
        "page": page, "hits_per_page": PAGE_SIZE,
    }


def channel_context(fixture):
    return {"context_channel_id": fixture["channelId"], "content": fixture["query"],
            "hits_per_page": PAGE_SIZE, "page": 1}


def search(api, token, payload, evidence, name):
    start = time.perf_counter()
    status, body = api.json("POST", "/search/messages", token, body=payload)
    duration = round((time.perf_counter() - start) * 1000, 3)
    evidence.append({"case": name, "status": status, "elapsed_ms": duration})
    return status, body


def negative(api, token, payload, evidence, name, status, code):
    actual, body = search(api, token, payload, evidence, name)
    check(code in ERROR_CODES and actual == status and isinstance(body, dict) and body.get("code") == code,
          f"Search rejection for {name} returned HTTP {actual}, expected {status} {code}")
    check("messages" not in body and "channels" not in body and "total" not in body, "Denied search leaked results")


def page(api, token, payload, evidence, name, expected, total):
    status, body = search(api, token, payload, evidence, name)
    check(status == 200 and isinstance(body, dict) and set(body) == {"messages", "channels", "total", "page", "hits_per_page"},
          f"Search {name} returned an unexpected response, HTTP {status}")
    expected_channel = payload["context_channel_id"]
    check(body["page"] == payload["page"] and body["hits_per_page"] == PAGE_SIZE and body["total"] == total,
          f"Search paging metadata differs for {name}")
    messages, channels = body["messages"], body["channels"]
    check(isinstance(messages, list) and isinstance(channels, list)
          and all(isinstance(row, dict) and row.get("channel_id") == expected_channel for row in messages),
          f"Search returned an incorrect result channel for {name}")
    check([marker(row) for row in messages] == expected, f"Search order or membership differs for {name}")
    check(len(channels) == bool(expected) and (not expected or isinstance(channels[0], dict)
          and channels[0].get("id") == expected_channel
          and ("context_guild_id" not in payload or channels[0].get("guild_id") == payload["context_guild_id"])),
          f"Search result channel projection differs for {name}")
    return messages


def verify(api, stack, args, credentials, token, owner, fixture, evidence):
    guild, channel = validate_fixture(fixture, owner)
    outsider, outsider_id = login(api, stack, credentials, args.credentials.parent, "outsider")
    check(outsider_id != owner, "Search verification requires a distinct nonmember")
    selected = search_body(fixture)
    negative(api, None, selected, evidence, "anonymous", 401, "UNAUTHORIZED")
    negative(api, outsider, selected, evidence, "nonmember", 404, "UNKNOWN_GUILD")
    newest = sorted(fixture["matches"], key=lambda row: int(row["id"]), reverse=True)
    oldest = list(reversed(newest))
    pairs = (
        (selected, "newest_first_page", newest[:PAGE_SIZE]),
        (search_body(fixture, page=2), "newest_second_page", newest[PAGE_SIZE:]),
        (search_body(fixture, oldest=True), "oldest_first_page", oldest[:PAGE_SIZE]),
        (search_body(fixture, oldest=True, page=2), "oldest_second_page", oldest[PAGE_SIZE:]),
        (search_body(fixture, content=fixture["query"].upper()), "case_insensitive", newest[:PAGE_SIZE]),
    )
    first_page = None
    for payload, label, expected in pairs:
        result = page(api, token, payload, evidence, label, expected, len(newest))
        if first_page is None:
            first_page = result
    subset = [row for row in newest if CONJUNCTION in row["content"].split()]
    page(api, token, search_body(fixture, content=f"{fixture['query']} {CONJUNCTION}"), evidence,
         "positive_conjunction", subset, len(subset))
    page(api, token, search_body(fixture, content=fixture["query"] + "suffix"), evidence,
         "whole_token_control", [fixture["wholeTokenControl"]], 1)
    page(api, token, search_body(fixture, content=fixture["query"] + " absentprobe"), evidence,
         "negative_conjunction", [], 0)
    page(api, token, channel_context(fixture), evidence, "standalone_channel_context", newest[:PAGE_SIZE], len(newest))
    broad = {key: value for key, value in selected.items() if key not in {"channel_id", "channel_ids"}}
    negative(api, token, broad, evidence, "community_scope", 501, "NOT_IMPLEMENTED")
    negative(api, token, {**selected, "sort_by": "relevance"}, evidence, "relevance", 501, "NOT_IMPLEMENTED")
    negative(api, token, {**selected, "author_id": [owner]}, evidence, "author_filter", 501, "NOT_IMPLEMENTED")

    if fixture.get("attachment"):
        record = fixture["attachment"]
        message = next((row for row in first_page if row["id"] == record["messageId"]), None)
        item = attachment_from(message)
        check(item.get("id") == record["id"] and item.get("filename") == FILENAME
              and item.get("content_type") == "text/plain" and item.get("size") == len(TEXT),
              "Search omitted or changed the visible attachment")
        status, _, body = api.request("GET", attachment_route(item, channel, message["id"]), token)
        check(status == 200 and sha256(body) == sha256(TEXT), "Search attachment download checksum differs")

    socket = connect(stack, args.gateway, (token, owner), "owner", guild, channel)
    fresh = "freshsearch" + secrets.token_hex(5)
    inserted = send(api, token, owner, channel, fresh + " before edit")
    message = inserted["id"]
    stack.callback(cleanup_message, api, f"/channels/{channel}/messages/{message}", token)
    before, after = (search_body(fixture, content=fresh + " " + word) for word in ("before", "after"))
    page(api, token, before, evidence, "live_insert", [marker(inserted)], 1)
    updated = edit(api, token, channel, message, fresh + " after edit")
    page(api, token, before, evidence, "edit_removes_old_terms", [], 0)
    page(api, token, after, evidence, "edit_indexes_new_terms", [marker(updated)], 1)
    remove(api, token, channel, message)
    page(api, token, after, evidence, "delete_removes_terms", [], 0)
    socket.heartbeat()


def verify_rollback(api, stack, args, credentials, token, owner, fixture):
    _, channel = validate_fixture(fixture, owner)
    record = fixture.get("attachment")
    check(isinstance(record, dict), "Rollback verification requires the paired attachment fixture")
    item_id, message_id = (snowflake(record.get(field)) for field in ("id", "messageId"))
    status, history = api.json("GET", f"/channels/{channel}/messages?limit=50", token)
    check(status == 200 and isinstance(history, list), "Restored channel history was unavailable")
    restored = {row.get("id"): row for row in history if isinstance(row, dict)}
    check(all(row["id"] in restored and restored[row["id"]].get("content") == row["content"] for row in fixture["matches"]),
          "Restored channel history differed from the pre-migration fixture")
    item = attachment_from(restored.get(message_id))
    check(item.get("id") == item_id, "Restored original has a different attachment ID")
    route = attachment_route(item, channel, message_id)
    status, _, data = api.request("GET", route, token)
    check(status == 200 and sha256(data) == sha256(TEXT), "Restored original checksum differs")
    outsider, outsider_id = login(api, stack, credentials, args.credentials.parent, "outsider")
    check(outsider_id != owner, "Rollback requires a distinct nonmember")
    status, _, _ = api.request("GET", route, outsider)
    check(status == 404, "Rollback allowed the nonmember to retrieve the original")
    status, _ = api.json("POST", "/search/messages", token, body=search_body(fixture))
    check(status == 404, "Expected search to be absent on the pre-migration binary")
    return {"historyMatches": len(fixture["matches"]), "downloadChecksumMatched": True,
            "outsiderDownloadStatus": 404, "searchStatus": 404}


def permission_check(api, stack, args, credentials, token, owner, fixture, evidence):
    guild, channel = validate_fixture(fixture, owner)
    require_owner(api, token, guild, owner)
    member, member_id = login(api, stack, credentials, args.credentials.parent, "member")
    check(member_id != owner, "Permission verification requires a distinct existing guild member")
    status, membership = api.json("GET", f"/guilds/{guild}/members/@me", member)
    check(status == 200 and isinstance(membership, dict) and (membership.get("user") or {}).get("id") == member_id,
          "The permission fixture account is not a member of this disposable guild")
    path = f"/channels/{channel}"

    def member_overwrite():
        status, current = api.json("GET", path, token)
        check(status == 200 and isinstance(current, dict) and current.get("guild_id") == guild,
              "Could not inspect the disposable channel overwrite")
        rows = [row for row in current.get("permission_overwrites", [])
                if row.get("id") == member_id and row.get("type") == 1]
        check(len(rows) <= 1, "Duplicate member permission overwrites in the fixture")
        return {key: rows[0][key] for key in ("type", "allow", "deny")} if rows else None

    previous = member_overwrite()
    allow, deny = (int(previous[key]) for key in ("allow", "deny")) if previous else (0, 0)
    newest = sorted(fixture["matches"], key=lambda row: int(row["id"]), reverse=True)
    selected = search_body(fixture)
    direct = channel_context(fixture)
    overwrite = f"{path}/permissions/{member_id}"

    def history(allowed):
        status, result = api.json("GET", path + "/messages?limit=50", member)
        check(status == 200 and isinstance(result, list)
              and (any(isinstance(row, dict) and row.get("id") == newest[0]["id"] for row in result)
                   if allowed else not result), "Member history differs from the current search permission")

    @contextmanager
    def deny_permission(bit, label):
        body = {"type": 1, "allow": str(allow & ~bit), "deny": str(deny | bit)}
        try:
            status, _, _ = api.request("PUT", overwrite, token, body=body)
            check(status == 204, f"{label} denial overwrite returned HTTP {status}")
            yield
        finally:
            if previous is not None:
                status, _, _ = api.request("PUT", overwrite, token, body=previous)
            else:
                status, _, _ = api.request("DELETE", overwrite, token)
            check(status == 204, f"Restoring the member overwrite returned HTTP {status}")
            check(member_overwrite() == previous, "The exact original member overwrite was not restored")

    history(True)
    page(api, member, selected, evidence, "member_granted", newest[:PAGE_SIZE], len(newest))
    with deny_permission(READ_MESSAGE_HISTORY, "History"):
        history(False)
        negative(api, member, selected, evidence, "member_denied", 403, "MISSING_PERMISSIONS")
        page(api, member, direct, evidence, "member_context_without_history", [], 0)
    history(True)
    with deny_permission(VIEW_CHANNEL, "View channel"):
        negative(api, member, direct, evidence, "member_context_channel_hidden", 404, "UNKNOWN_CHANNEL")
        negative(api, member, selected, evidence, "member_explicit_channel_hidden", 403, "MISSING_PERMISSIONS")
    history(True)
    page(api, member, selected, evidence, "member_regranted", newest[:PAGE_SIZE], len(newest))


def membership_loss(api, stack, args, credentials, token, owner, fixture, evidence):
    guild, _ = validate_fixture(fixture, owner)
    require_owner(api, token, guild, owner)
    reader, reader_id = login(api, stack, credentials, args.credentials.parent, "member")
    check(reader_id != owner, "Membership-loss verification needs a distinct reader")
    if args.member_id:
        check(reader_id == snowflake(args.member_id), "The authenticated reader differs from the removed member")
    status, profile = api.json("GET", "/users/@me", reader)
    check(status == 200 and isinstance(profile, dict) and profile.get("id") == reader_id,
          f"The removed member could not read their authenticated profile, HTTP {status}")

    selected = search_body(fixture)
    for payload, label, expected, code, message in (
        (selected, "removed_member_guild_scope", 404, "UNKNOWN_GUILD", "Community wasn't found."),
        (channel_context(fixture), "removed_member_channel_context", 403, "ACCESS_DENIED",
         "You don't have access to this resource or feature."),
    ):
        status, denied = search(api, reader, payload, evidence, label)
        check(status == expected and denied == {"code": code, "message": message},
              f"Removed member should receive only {code} for {label}, HTTP {status}")
    newest = sorted(fixture["matches"], key=lambda row: int(row["id"]), reverse=True)
    page(api, token, selected, evidence, "owner_still_authorized", newest[:PAGE_SIZE], len(newest))
    return {"readerProfileStatus": 200, "ordinaryIdentityRetained": True}


def normalized_reference(status, body):
    check(isinstance(body, dict), "Expected a JSON object from the search endpoint")
    if status != 200:
        return {"status": status, "code": body.get("code") if body.get("code") in ERROR_CODES else None}
    check(isinstance(body.get("messages"), list) and isinstance(body.get("channels"), list),
          "Expected serialized message and channel rows from the search endpoint")
    rows = [row.get("content") for row in body["messages"] if isinstance(row, dict)]
    check(len(rows) == len(body["messages"]) and all(text in (*REFERENCE_ROWS, REFERENCE_SIBLING) for text in rows),
          "The native comparison returned unexpected message content")
    check(all(type(body.get(key)) is int for key in ("total", "hits_per_page", "page")),
          "Native search pagination metadata is missing")
    return {"status": status, "rows": rows, "channels": len(body["channels"]),
            **{key: body[key] for key in ("total", "hits_per_page", "page")}}


def compare_reference(api, args, token, owner, fixture, evidence):
    check(fixture.get("fixtureVersion") == 2 and fixture.get("ownerId") == owner
          and tuple(row.get("content") for row in fixture.get("matches", [])) == REFERENCE_ROWS
          and fixture.get("adjacent", {}).get("content") == REFERENCE_SIBLING
          and fixture.get("query") == "lantern", "The selected fixture lacks the native search swatches")
    guild, channel, adjacent = (snowflake(fixture.get(field)) for field in ("guildId", "channelId", "adjacentChannelId"))
    ids = [snowflake(row.get("id")) for row in (*fixture["matches"], fixture["adjacent"])]
    check(len(set(ids)) == 4 and channel != adjacent, "The native swatches must be distinct messages in two channels")
    require_owner(api, token, guild, owner)
    reference = load_json(args.reference, "Native pinned search capture")
    check(re.fullmatch(r"pinned Meilisearch [0-9]+\.[0-9]+\.[0-9]+", reference.get("backend", "")),
          "Use a sanitized pinned Meilisearch capture")
    stock = search_body(fixture)
    direct = {"context_channel_id": channel, "content": "lantern"}
    broad = {**direct, "context_guild_id": guild, "scope": "current"}
    requests = {
        "plainNewest": stock,
        "plainOldest": {**stock, "sort_order": "asc"},
        "pageTwo": {**stock, "hits_per_page": 1, "page": 2},
        "pastLastPage": {**stock, "hits_per_page": 1, "page": 4},
        "channelOnly": direct,
        "noMatch": {**stock, "content": "octagon"},
        "allTerms": {**stock, "content": "winter lantern"},
        "guildCurrent": broad,
    }
    matched = []
    differences = {}
    for label, payload in requests.items():
        expected = reference["outcomes"][label]
        oracle = normalized_reference(expected["status"], expected["body"])
        status, body = search(api, token, payload, evidence, label)
        actual = normalized_reference(status, body)
        if status == 200:
            check(all(row.get("channel_id") == channel for row in body["messages"])
                  and all(row.get("id") == channel for row in body["channels"]),
                  f"Native comparison returned the wrong candidate channel for {label}")
        if label == "allTerms":
            check(actual.get("rows") == list(reversed(REFERENCE_ROWS))
                  and sorted(oracle.get("rows", [])) == sorted(actual["rows"])
                  and {**actual, "rows": oracle["rows"]} == oracle,
                  "Multi-term search changed the result set or candidate timestamp ordering")
        elif label == "guildCurrent":
            check(actual == {"status": 501, "code": "NOT_IMPLEMENTED"}
                  and oracle.get("status") == 200 and oracle.get("channels") == 2
                  and oracle.get("rows") == [REFERENCE_SIBLING, *reversed(REFERENCE_ROWS)],
                  "Unscoped community search differs from the expected explicit unsupported response")
        else:
            check(actual == oracle, f"Native pinned comparison differs for {label}")
        if actual == oracle:
            matched.append(label)
        else:
            differences[label] = {"pinned": oracle, "candidate": actual}
    return {"matched": matched, "differences": differences}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("phase", choices=("seed", "verify", "roles", "membership-loss", "rollback", "seed-reference", "compare-reference"))
    parser.add_argument("--api", required=True, help="Numeric loopback HTTP API base including /v1 when used")
    parser.add_argument("--gateway", help="Numeric loopback v1 plain JSON Gateway URL, optional for membership-loss and rollback")
    parser.add_argument("--credentials", required=True, type=Path, help="Private JSON with disposable account credentials")
    parser.add_argument("--fixture", required=True, type=Path, help="Sanitized fixture path, written only in seed mode")
    parser.add_argument("--report", type=Path, help="New sanitized HTTP observation report")
    parser.add_argument("--reference", type=Path, help="Sanitized pinned Meilisearch capture for compare-reference")
    parser.add_argument("--guild-id", help="Use an existing disposable guild when seeding")
    parser.add_argument("--channel-id", help="Use an existing disposable channel when seeding")
    parser.add_argument("--member-id", help="Expected reader ID after the operator removes the disposable membership")
    parser.add_argument("--with-attachment", action="store_true", help="Add one plain text multipart attachment when seeding")
    args = parser.parse_args()
    evidence = []
    try:
        api_url = local_url(args.api, "http")
        check(api_url.hostname == "127.0.0.1", "Use an explicit 127.0.0.1 HTTP origin")
        if args.gateway or args.phase not in {"membership-loss", "rollback"}:
            check(bool(args.gateway), "The selected mode requires --gateway")
            gateway = local_url(args.gateway, "ws")
            check(api_url.hostname == gateway.hostname and api_url.port == gateway.port
                  and gateway.query == "v=1&encoding=json", "Use one numeric loopback origin and the v1 plain JSON Gateway")
        check(bool(args.guild_id) == bool(args.channel_id), "Supply both existing guild and channel IDs together")
        check(args.phase == "membership-loss" or not args.member_id, "Use --member-id only for membership-loss")
        is_seed = args.phase in {"seed", "seed-reference"}
        check(is_seed or not args.guild_id, "Existing guild and channel options require a seed mode")
        check(args.phase == "seed" or not args.with_attachment, "The attachment option requires the ordinary seed mode")
        check(bool(args.reference) == (args.phase == "compare-reference"), "Use --reference only for compare-reference")
        for output in [args.report, args.fixture if is_seed else None]:
            check(output is None or not output.exists() and output.parent.is_dir(), "Choose a new output within an existing directory")
        check(args.report is None or args.report.resolve() != args.fixture.resolve(), "Use distinct output paths")
        credentials = load_json(args.credentials, "Credentials fixture")
        api = Api(args.api)
        comparison = None
        membership = None
        rollback = None
        with ExitStack() as stack:
            token, owner = login(api, stack, credentials, args.credentials.parent, "owner")
            if is_seed:
                if args.guild_id:
                    snowflake(args.guild_id)
                    snowflake(args.channel_id)
                operation = seed if args.phase == "seed" else seed_reference
                fixture = operation(api, stack, args, credentials, token, owner)
                save(args.fixture, fixture)
            else:
                fixture = load_json(args.fixture, "Search fixture")
                if args.phase == "compare-reference":
                    comparison = compare_reference(api, args, token, owner, fixture, evidence)
                elif args.phase == "membership-loss":
                    membership = membership_loss(api, stack, args, credentials, token, owner, fixture, evidence)
                elif args.phase == "rollback":
                    rollback = verify_rollback(api, stack, args, credentials, token, owner, fixture)
                else:
                    operation = verify if args.phase == "verify" else permission_check
                    operation(api, stack, args, credentials, token, owner, fixture, evidence)
        durations = sorted(row["elapsed_ms"] for row in evidence if row["status"] == 200)
        report = {"phase": args.phase, "fixtureMatches": len(fixture["matches"]), "searchRequests": len(evidence),
                  "p95SuccessfulSearchMs": durations[math.ceil(0.95 * len(durations)) - 1] if durations else None,
                  "observations": evidence}
        if comparison is not None:
            report["nativeComparison"] = comparison
        if membership is not None:
            report["membershipLoss"] = membership
        if rollback is not None:
            report["rollback"] = rollback
        if args.report:
            save(args.report, report)
        print(json.dumps(report, indent=2))
        return 0
    except CheckFailed as error:
        print("Channel search probe failed: " + str(error), file=sys.stderr)
    except (OSError, RuntimeError, ValueError, TypeError, KeyError, AttributeError) as error:
        # Transport errors can contain request paths and fixture filenames.
        print("Channel search probe failed with " + type(error).__name__ + ".", file=sys.stderr)
    return 1


if __name__ == "__main__":
    raise SystemExit(main())
