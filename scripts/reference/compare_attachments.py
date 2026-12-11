# SPDX-License-Identifier: AGPL-3.0-or-later
"""Exercise ordinary attachment upload, Gateway fanout, and downloads on a disposable loopback instance."""

import argparse
from contextlib import ExitStack
from datetime import datetime, timezone
from email.utils import parsedate_to_datetime
import hashlib
from http.client import HTTPException
import json
from pathlib import Path
import re
import secrets
import sys
import urllib.error
import urllib.parse
import urllib.request


# Share the no-proxy opener and plain JSON Gateway transport with the other probes.
from compare_guild_messaging import FEATURES, OPENER, Socket, difference_paths, event, local_url


FILENAME = "harmless.txt"
TEXT = b"Rusty Fluxer attachment contract.\nOnly plain text.\n"
DESCRIPTION = "Plain text fixture"
WIRE_FIELDS = ("filename", "title", "description", "content_type", "size", "width", "height",
               "flags", "nsfw", "duration", "waveform", "expired")
ERROR_CODES = {"ACCESS_DENIED", "MISSING_PERMISSIONS", "UNKNOWN_CHANNEL", "UNAUTHORIZED"}
RESPONSE_LIMIT = 2 * 1024 * 1024


class CheckFailed(Exception):
    pass


def check(condition, description):
    if not condition:
        raise CheckFailed(description)


def load_json(path, description):
    check(path.stat().st_size <= 128 * 1024, description + " is too large")
    with path.open(encoding="utf-8-sig") as source:
        value = json.load(source)
    check(isinstance(value, dict), description + " must be an object")
    return value


def snowflake(value):
    check(isinstance(value, str) and re.fullmatch(r"[1-9][0-9]{0,19}", value)
          and int(value) < 2**64, "Expected a positive decimal snowflake")
    return value


def sha256(data):
    return hashlib.sha256(data).hexdigest()


def multipart(nonce, files=((FILENAME, TEXT, DESCRIPTION),)):
    boundary = "fluxer-smoke-" + secrets.token_hex(16)
    metadata = json.dumps({
        "nonce": nonce,
        "attachments": [{"id": index, "filename": filename, "description": description}
                        for index, (filename, _, description) in enumerate(files)],
    }, separators=(",", ":")).encode("utf-8")
    fields = [
        f"--{boundary}\r\nContent-Disposition: form-data; name=\"payload_json\"\r\n\r\n".encode(),
        metadata,
    ]
    for index, (filename, data, _) in enumerate(files):
        fields.extend([
            (f"\r\n--{boundary}\r\nContent-Disposition: form-data; name=\"files[{index}]\"; "
             f"filename=\"{filename}\"\r\nContent-Type: text/plain\r\n\r\n").encode(),
            data,
        ])
    fields.append(f"\r\n--{boundary}--\r\n".encode())
    return b"".join(fields), "multipart/form-data; boundary=" + boundary


class Api:
    def __init__(self, base):
        local_url(base, "http")
        self.base = base.rstrip("/")

    def request(self, method, path, token=None, *, body=None, content_type=None, headers=None):
        check(path.startswith("/") and not path.startswith("//"), "Expected a relative API route")
        send = {"Accept-Language": "en-US", "X-Fluxer-Features": FEATURES, **(headers or {})}
        if token is not None:
            send["Authorization"] = token
        if body is not None and not isinstance(body, bytes):
            body = json.dumps(body, separators=(",", ":")).encode("utf-8")
            content_type = "application/json"
        if content_type:
            send["Content-Type"] = content_type
        req = urllib.request.Request(self.base + path, data=body, headers=send, method=method)
        try:
            response = OPENER.open(req, timeout=7)
        except urllib.error.HTTPError as response_error:
            response = response_error
        with response:
            raw = response.read(RESPONSE_LIMIT + 1)
            check(len(raw) <= RESPONSE_LIMIT, "HTTP response exceeded the probe limit")
            return response.status, response.headers, raw

    def json(self, method, path, token=None, **kwargs):
        status, headers, raw = self.request(method, path, token, **kwargs)
        body = json.loads(raw) if raw and "json" in headers.get_content_type() else None
        return status, body


def login(api, stack, credentials, directory, role):
    entry = credentials.get(role)
    check(isinstance(entry, dict), "Missing credentials for " + role)
    username = entry.get("username")
    password = entry.get("password")
    password_path = entry.get("password_file")
    check(isinstance(username, str) and username and bool(password) != bool(password_path),
          "Supply username and exactly one password source for " + role)
    if password_path:
        pref = directory / password_path
        check(pref.stat().st_size <= 4096, "Password file is too large for " + role)
        password = pref.read_text(encoding="utf-8-sig").rstrip("\r\n")
    check(isinstance(password, str) and password, "Missing password for " + role)
    status, body = api.json("POST", "/auth/login", body={"login": username, "password": password})
    check(status == 200 and isinstance(body, dict) and isinstance(body.get("token"), str),
          f"Disposable {role} sign-in returned HTTP {status}")
    token = body["token"]
    stack.callback(api.request, "POST", "/auth/logout", token)
    user = snowflake(body.get("user_id"))
    check(entry.get("id", user) == user, "Login returned an unexpected identity for " + role)
    return token, user


def target_channel(args, api, owner, owner_id, credentials):
    if args.create_guild:
        check(not args.channel_id and not args.guild_id and "member" not in credentials,
              "New guild mode uses a separate owner session and does not take target IDs")
        name = "Attachment smoke " + secrets.token_hex(4)
        status, body = api.json("POST", "/guilds", owner, body={"name": name, "icon": None})
        check(status == 200 and isinstance(body, dict) and body.get("name") == name
              and body.get("owner_id") == owner_id, f"Disposable guild creation returned HTTP {status}")
        return snowflake(body.get("id")), snowflake(body.get("system_channel_id"))

    channel = snowflake(args.channel_id or credentials.get("channelId"))
    status, body = api.json("GET", "/channels/" + channel, owner)
    check(status == 200 and isinstance(body, dict) and body.get("type") == 0,
          f"Authorized target guild text channel returned HTTP {status}")
    guild = snowflake(body.get("guild_id"))
    expected_guild = args.guild_id or credentials.get("guildId")
    check(expected_guild is None or guild == expected_guild, "Target channel belongs to a different guild")
    return guild, channel


def connect(stack, gateway, credentials, role, guild=None, channel=None):
    token, identity = credentials
    try:
        socket = Socket(gateway)
        stack.callback(socket.close)
        ready = socket.identify(token)["d"]
        check(ready["user"]["id"] == identity, "Unexpected Gateway READY identity for " + role)
        if guild:
            socket.subscribe(role, guild, channel)
        socket.heartbeat()
    except (OSError, RuntimeError, ValueError, KeyError) as error:
        raise CheckFailed("Gateway HELLO, IDENTIFY, READY or heartbeat failed for " + role) from error
    return socket


def error_result(status, body):
    code = body.get("code") if isinstance(body, dict) else None
    return {"status": status, "code": code if code in ERROR_CODES else None}


def attachment_from(message):
    attachments = message.get("attachments") if isinstance(message, dict) else None
    check(isinstance(attachments, list) and len(attachments) == 1 and isinstance(attachments[0], dict),
          "Expected exactly one message attachment")
    return attachments[0]


def attachment_route(item, channel, message_id):
    attachment = snowflake(item.get("id"))
    path = f"/channels/{channel}/attachments/{attachment}/{FILENAME}"
    url = urllib.parse.urlsplit(item.get("url", ""))
    check(url.scheme == "http" and not url.username and not url.password and not url.fragment
          and url.path.endswith(path) and urllib.parse.parse_qs(url.query) == {"mid": [message_id]},
          "Unexpected attachment URL path, query or origin syntax")
    if url.hostname != "localhost":
        local_url(urllib.parse.urlunsplit((url.scheme, url.netloc, "", "", "")), "http")
    else:
        check(url.port is not None, "Expected an explicit attachment URL port")
    check(item.get("proxy_url") == item.get("url"), "Attachment URL and proxy URL differ")
    return path + "?mid=" + message_id


def put_message(api, path, token, nonce):
    body, mime = multipart(nonce)
    return api.json("POST", path, token, body=body, content_type=mime)


def sent_by(message, channel, author, nonce):
    return (isinstance(message, dict) and message.get("channel_id") == channel
            and message.get("nonce") == nonce and isinstance(message.get("author"), dict)
            and message["author"].get("id") == author)


def take_message(socket, message_id, description, *, absent=False):
    try:
        frame = socket.take(event("MESSAGE_CREATE", message_id), description, 0.7 if absent else 5,
                            allow_missing=absent)
    except (OSError, RuntimeError, ValueError, KeyError) as error:
        raise CheckFailed("Gateway observation failed for " + description) from error
    return frame["d"] if frame else None


def snapshot(response):
    status, headers, data = response
    return {"status": status, "headers": headers, "bytes": len(data), "sha256": sha256(data)}


def expect_response(response, status, expected, label):
    received, _, data = response
    check(received == status, f"{label} returned HTTP {received}, expected {status}")
    check(data == expected, label + " returned unexpected bytes")
    return snapshot(response)


def header(snapshot, key, expected):
    check(snapshot["headers"].get(key) == expected, "Unexpected attachment header " + key)


def file_checks(api, path, owner):
    def get(*, extra=None, method="GET", query=""):
        return api.request(method, path + query, owner, headers=extra)

    inline = expect_response(get(), 200, TEXT, "Authenticated file")
    download = expect_response(get(query="&download=1"), 200, TEXT, "Authenticated download")
    head = expect_response(get(method="HEAD"), 200, b"", "HEAD")
    partial = expect_response(get(extra={"Range": "bytes=0-9"}), 206, TEXT[:10], "Byte range")
    unsatisfiable = expect_response(get(extra={"Range": "bytes=999-1000"}), 416, b"", "Unsatisfiable range")
    headers = inline["headers"]
    etag, modified = headers.get("ETag"), headers.get("Last-Modified")
    check(etag and modified and parsedate_to_datetime(modified), "The authenticated file needs validators")
    not_modified = expect_response(get(extra={"If-None-Match": etag}), 304, b"", "ETag condition")
    expect_response(get(extra={"If-Modified-Since": modified}), 304, b"", "Last-Modified condition")
    expect_response(get(extra={"If-Range": etag, "Range": "bytes=0-9"}), 206, TEXT[:10], "Matching If-Range")
    expect_response(get(extra={"If-Range": '"obsolete-validator"', "Range": "bytes=0-9"}),
                    200, TEXT, "Stale If-Range")
    for observations in (inline, download, head, partial, unsatisfiable, not_modified):
        assert_cache(observations, "private, max-age=3600")
    header(head, "Content-Length", str(len(TEXT)))
    header(partial, "Content-Range", f"bytes 0-9/{len(TEXT)}")
    header(unsatisfiable, "Content-Range", f"bytes */{len(TEXT)}")
    for observations in (inline, download, head, partial):
        # The native pinned media service forces text/plain to download, even without download=1.
        header(observations, "Content-Disposition", f'attachment; filename="{FILENAME}"')
        header(observations, "Accept-Ranges", "bytes")
        check(observations["headers"].get_content_type() == "text/plain", "Expected text/plain file MIME type")
    return dict(inline=inline, download=download, head=head, range=partial,
                unsatisfiable=unsatisfiable, notModified=not_modified)


def assert_cache(observation, expected):
    header(observation, "Cache-Control", expected)
    header(observation, "CDN-Cache-Control", "no-store")
    header(observation, "Referrer-Policy", "no-referrer")
    header(observation, "X-Content-Type-Options", "nosniff")
    header(observation, "Content-Security-Policy", "default-src 'none'; sandbox")
    vary = observation["headers"].get("Vary", "").lower().split(",")
    check("authorization" in {name.strip() for name in vary}, "File cache must vary by Authorization")


def file_token_checks(api, url, path, receiver, outsider, owner):
    mint_path = "/users/@me/attachment-token"
    denied = expect_response(api.request("POST", mint_path, outsider, body={"url": url}),
                             404, b"", "Nonmember file token mint")
    header(denied, "Cache-Control", "no-store")
    started = datetime.now(timezone.utc)
    status, payload = api.json("POST", mint_path, receiver, body={"url": url})
    check(status == 200 and isinstance(payload, dict) and set(payload) == {"token", "expires_at"}
          and isinstance(payload["token"], str) and payload["token"], f"Attachment token mint returned HTTP {status}")
    expires = datetime.fromisoformat(payload["expires_at"].replace("Z", "+00:00"))
    ttl = (expires - started).total_seconds()
    check(295 <= ttl <= 305, "File token lifetime was outside five minutes")
    signed = path + "&" + urllib.parse.urlencode({"mt": payload["token"]})
    inline = expect_response(api.request("GET", signed), 200, TEXT, "Headerless file token fetch")
    download = expect_response(api.request("GET", signed + "&download=1"), 200, TEXT, "Headerless download")
    assert_cache(inline, "private, no-store")
    assert_cache(download, "private, no-store")
    header(inline, "Content-Disposition", f'attachment; filename="{FILENAME}"')
    header(download, "Content-Disposition", f'attachment; filename="{FILENAME}"')
    logout = expect_response(api.request("POST", "/auth/logout", receiver), 204, b"", "File session logout")
    revoked = expect_response(api.request("GET", signed), 401, b"", "Revoked file token")
    header(revoked, "Cache-Control", "no-store")
    check(api.request("GET", path, receiver)[0] == 401, "Logged-out session still opened an attachment")
    expect_response(api.request("GET", path, owner), 200, TEXT, "Independent session after token revocation")
    return {"mintStatus": status, "approximateTtlSeconds": 300, "mintDenied": denied,
            "inline": inline, "download": download, "logout": logout["status"], "revoked": revoked}


def cleanup_message(api, path, token):
    status, _, _ = api.request("DELETE", path, token)
    check(status in {204, 404}, f"Disposable message cleanup returned HTTP {status}")


def bounded_upload_checks(api, messages, owner, channel, stack):
    status, before = api.json("GET", messages + "?limit=10", owner[0])
    check(status == 200 and isinstance(before, list), "Could not read history before rejected uploads")
    for expected, files in [
        (400, ((FILENAME, TEXT, DESCRIPTION), ("ordinary.md", b"Ordinary notes.\n", None))),
        (413, ((FILENAME, b"x" * (4 * 1024 * 1024 + 1), DESCRIPTION),)),
    ]:
        nonce = secrets.token_hex(12)
        body, mime = multipart(nonce, files)
        status, result = api.json("POST", messages, owner[0], body=body, content_type=mime)
        if status == 200 and sent_by(result, channel, owner[1], nonce):
            stack.callback(cleanup_message, api, messages + "/" + snowflake(result.get("id")), owner[0])
        check(status == expected, f"Rejected upload returned HTTP {status}, expected {expected}")
    status, after = api.json("GET", messages + "?limit=10", owner[0])
    check(status == 200 and before == after, "A rejected multipart request changed channel history")
    return {"mixedSupportedAndUnsupported": 400, "overFourMiB": 413, "historyUnchanged": True}


def run_smoke(args, api, stack, credentials):
    directory = args.credentials.parent
    owner = login(api, stack, credentials, directory, "owner")
    outsider = login(api, stack, credentials, directory, "outsider")
    check(owner[1] != outsider[1], "Owner and nonmember must use distinct accounts")
    guild, channel = target_channel(args, api, owner[0], owner[1], credentials)
    member = "member" in credentials
    receiver = login(api, stack, credentials, directory, "member" if member else "owner")
    check(receiver[0] != owner[0] and receiver[1] != outsider[1]
          and (not member or receiver[1] != owner[1]), "Expected a separate authorized receiver session")
    connect(stack, args.gateway, owner, "owner", guild, channel)
    receiving = connect(stack, args.gateway, receiver, "member", guild, channel)
    excluded = connect(stack, args.gateway, outsider, "outsider")
    messages = f"/channels/{channel}/messages"

    denied_nonce = secrets.token_hex(12)
    denied_status, denied_body = put_message(api, messages, outsider[0], denied_nonce)
    if denied_status == 200 and sent_by(denied_body, channel, outsider[1], denied_nonce):
        unexpected_id = snowflake(denied_body.get("id"))
        stack.callback(cleanup_message, api, messages + "/" + unexpected_id, outsider[0])
    check(denied_status == 403, f"Nonmember multipart send returned HTTP {denied_status}")
    nonce = secrets.token_hex(12)
    upload_status, message = put_message(api, messages, owner[0], nonce)
    check(upload_status == 200 and sent_by(message, channel, owner[1], nonce),
          f"Multipart upload returned HTTP {upload_status}")
    message_id = snowflake(message.get("id"))
    message_path = messages + "/" + message_id
    stack.callback(cleanup_message, api, message_path, owner[0])
    item = attachment_from(message)
    check(message.get("content") == "" and message.get("type") == 0 and message.get("flags") == 0,
          "Unexpected ordinary attachment-only message response")
    check(item.get("filename") == FILENAME and item.get("description") == DESCRIPTION
          and item.get("content_type") == "text/plain" and item.get("size") == len(TEXT),
          "Unexpected attachment filename, description, media type or byte length")
    path = attachment_route(item, channel, message_id)
    announcement = take_message(receiving, message_id, "authorized attachment message")
    check(announcement.get("channel_id") == channel and attachment_from(announcement) == item,
          "Authorized Gateway attachment differs from HTTP")
    check(take_message(excluded, message_id, "nonmember attachment message", absent=True) is None,
          "Gateway exposed the attachment message to a nonmember")

    retry_status, retry = put_message(api, messages, owner[0], nonce)
    if retry_status == 200 and sent_by(retry, channel, owner[1], nonce) and retry.get("id") != message_id:
        duplicate_id = snowflake(retry.get("id"))
        stack.callback(cleanup_message, api, messages + "/" + duplicate_id, owner[0])
    check(retry_status == 200 and sent_by(retry, channel, owner[1], nonce) and retry.get("id") == message_id
          and attachment_from(retry) == item,
          f"Multipart nonce retry did not return the original attachment, HTTP {retry_status}")
    check(take_message(receiving, message_id, "duplicate attachment event", absent=True) is None,
          "Nonce retry dispatched MESSAGE_CREATE again")
    reread_status, reread = api.json("GET", message_path, receiver[0])
    check(reread_status == 200 and attachment_from(reread) == item, "Authorized message reread did not retain the attachment")
    missing_status, missing = api.json("GET", path)
    check(missing_status == 401, f"Anonymous attachment fetch returned HTTP {missing_status}")
    nonmember = expect_response(api.request("GET", path, outsider[0]), 404, b"", "Nonmember attachment fetch")
    header(nonmember, "Cache-Control", "no-store")
    files = file_checks(api, path, receiver[0])
    token = file_token_checks(api, item["url"], path, receiver[0], outsider[0], owner[0])
    bounds = bounded_upload_checks(api, messages, owner, channel, stack) if args.check_bounds else None
    return {
        "source": {"bytes": len(TEXT), "sha256": sha256(TEXT), "firstTenSha256": sha256(TEXT[:10])},
        "upload": {"status": upload_status, "content": message["content"], "type": message["type"],
                   "flags": message.get("flags"), "reread": reread_status, "rereadMatches": True,
                   "proxyUrlMatches": True, "attachment": {key: item.get(key) for key in WIRE_FIELDS}},
        "deniedSend": error_result(denied_status, denied_body), "missingAuth": error_result(missing_status, missing),
        "nonmember": nonmember, **files, "token": token,
        "gateway": {"receiver": "distinct member" if member else "second owner session",
                    "messageCreate": True, "nonmemberDelivery": False, "duplicateDelivery": False},
        "retryStatus": retry_status, "createdDisposableGuild": args.create_guild,
        "candidateBounds": bounds,
        "fixture": {"guildId": guild, "channelId": channel},
    }


def normalized_file(record, label):
    # Record only stable values. The API-proxy adapter used its own object ETag and disposition.
    headers = {key.lower(): value for key, value in record["headers"].items()}
    permitted = ("cache-control", "cdn-cache-control", "content-range", "referrer-policy",
                 "x-content-type-options", "content-security-policy", "vary")
    public = {key: headers[key] for key in permitted if key in headers}
    if "vary" in public:
        values = public["vary"].split(",") if isinstance(public["vary"], str) else public["vary"]
        public["vary"] = sorted(name.strip().lower() for name in values)
    if label in {"inline", "download", "head", "range"} and "content-type" in headers:
        public["content-type"] = headers["content-type"].split(";", 1)[0].strip().lower()
    if label == "download":
        public["content-disposition"] = headers.get("content-disposition")
    return {"status": record["status"], "bytes": record["bytes"], "sha256": record["sha256"], "headers": public}


def comparable(record):
    upload = record["upload"]
    fields = ("status", "content", "type", "flags", "proxyUrlMatches", "reread", "rereadMatches")
    token = record["token"]
    result = {
        "source": {key: record["source"][key] for key in ("bytes", "sha256", "firstTenSha256")},
        "upload": {**{key: upload[key] for key in fields},
                   "attachment": {key: upload["attachment"].get(key) for key in WIRE_FIELDS}},
        "deniedSend": {key: record["deniedSend"][key] for key in ("status", "code")},
        "missingAuth": {key: record["missingAuth"][key] for key in ("status", "code")},
        "token": {**{key: token[key] for key in ("mintStatus", "approximateTtlSeconds", "logout")},
                  **{label: normalized_file(token[label], label)
                     for label in ("mintDenied", "inline", "download", "revoked")}},
    }
    for label in ("nonmember", "inline", "download", "head", "range", "unsatisfiable", "notModified"):
        result[label] = normalized_file(record[label], label)
    return result


def media_representation(record):
    observations = {}
    for label, result in {"file": record["inline"], "download": record["download"],
                          "unsatisfiable": record["unsatisfiable"], "tokenFile": record["token"]["inline"]}.items():
        headers = {key.lower(): value for key, value in result["headers"].items()}
        observations[label] = {
            key: headers.get(key) for key in ("content-type", "content-disposition", "accept-ranges")
        }
    return observations


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--api", required=True, help="Numeric loopback HTTP API base, including /v1 if used")
    parser.add_argument("--gateway", required=True, help="Numeric loopback plain JSON Gateway URL")
    parser.add_argument("--credentials", type=Path, required=True,
                        help="Private JSON with owner, outsider, optional member, and existing IDs")
    parser.add_argument("--channel-id", help="Existing disposable guild text channel, or channelId in credentials")
    parser.add_argument("--guild-id", help="Optional existing guild ID to require for the text channel")
    parser.add_argument("--create-guild", action="store_true", help="Use a new guild and its starter text channel")
    parser.add_argument("--check-bounds", action="store_true", help="Exercise the candidate's 4 MiB limit and mixed-file rejection")
    parser.add_argument("--reference", type=Path, help="Optional sanitized JSON from the pinned API adapter")
    parser.add_argument("--report", type=Path, help="New path for the normalized candidate observations")
    args = parser.parse_args()
    try:
        if args.report:
            check(not args.report.exists(), "Choose a new report path")
        api = Api(args.api)
        local_url(args.gateway, "ws")
        credentials = load_json(args.credentials, "Credential fixture")
        adapter = load_json(args.reference, "Pinned reference") if args.reference else None
        with ExitStack() as stack:
            candidate = run_smoke(args, api, stack, credentials)
        observed = comparable(candidate)
        differences = difference_paths(comparable(adapter), observed) if adapter is not None else []
        summary = {"gateway": candidate["gateway"], "retryStatus": candidate["retryStatus"],
                   "createdDisposableGuild": candidate["createdDisposableGuild"],
                   "fixture": candidate["fixture"], "referenceCompared": adapter is not None,
                   "differences": differences}
        if candidate["candidateBounds"] is not None:
            summary["candidateBounds"] = candidate["candidateBounds"]
        if args.report:
            representation = {"candidate": media_representation(candidate)}
            if adapter is not None:
                representation["pinnedMediaAdapter"] = media_representation(adapter)
            with args.report.open("x", encoding="utf-8") as output:
                json.dump({**observed, **summary, "mediaRepresentation": representation}, output, indent=2)
                output.write("\n")
        print(json.dumps(summary, indent=2))
        return 1 if differences else 0
    except CheckFailed as error:
        print("Attachment smoke failed: " + str(error), file=sys.stderr)
    except (OSError, HTTPException, ValueError, KeyError, TypeError, AttributeError) as error:
        # Raw exception strings can include a token-bearing URL, login body, or fixture path.
        print("Attachment smoke failed with " + type(error).__name__ + ".", file=sys.stderr)
    return 1


if __name__ == "__main__":
    raise SystemExit(main())
