# SPDX-License-Identifier: AGPL-3.0-or-later
"""Capture and verify generated PNG/JPEG attachments on a disposable loopback Rust instance."""

import argparse
import base64
from concurrent.futures import ThreadPoolExecutor
from contextlib import ExitStack
from dataclasses import dataclass
from datetime import datetime, timezone
from http.client import HTTPException
import json
from pathlib import Path
import re
import secrets
import struct
import sys
import threading
from urllib.parse import parse_qs, urlencode, urlsplit

from compare_attachments import (
    Api, CheckFailed, assert_cache, check, cleanup_message, connect, expect_response,
    header, load_json, local_url, login, sent_by, sha256, snapshot, snowflake,
    take_message, target_channel,
)


DESCRIPTION = "Generated swatch"
MAX_FIXTURE_BYTES = 256 * 1024
PNG_MAGIC = b"\x89PNG\r\n\x1a\n"
SHA256_HEX = re.compile(r"[a-f0-9]{64}")
SAFE_NAME = re.compile(r"[a-zA-Z0-9][a-zA-Z0-9_.-]{0,61}\.(?:png|jpe?g)", re.IGNORECASE)
MAX_ORIGINAL_EDGE = 2048
MAX_ORIGINAL_PIXELS = 2097152
MAX_PREVIEW_EDGE = 1024


def png_dimensions(data):
    check(len(data) >= 33 and data.startswith(PNG_MAGIC + b"\x00\x00\x00\x0dIHDR"),
          "Use a generated PNG with an IHDR header")
    return struct.unpack_from(">II", data, 16)


def jpeg_dimensions(data):
    check(data.startswith(b"\xff\xd8"), "Use a generated baseline JPEG")
    cursor = 2
    for _ in range(512):
        if data[cursor:cursor + 1] != b"\xff":
            break
        while data[cursor:cursor + 1] == b"\xff":
            cursor += 1
        if cursor + 3 > len(data):
            break
        marker = data[cursor]
        length = int.from_bytes(data[cursor + 1:cursor + 3], "big")
        if length < 2 or cursor + 1 + length > len(data) or marker in {0xC2, 0xD9, 0xDA}:
            break
        if marker == 0xC0 and length >= 8:
            height, width = struct.unpack_from(">HH", data, cursor + 4)
            return width, height
        cursor += 1 + length
    raise CheckFailed("Generated JPEG has no bounded baseline geometry header")


def webp_dimensions(data):
    check(len(data) >= 26 and data[:4] == b"RIFF" and data[8:12] == b"WEBP"
          and int.from_bytes(data[4:8], "little") == len(data) - 8,
          "Preview does not contain a complete WebP RIFF container")
    cursor = 12
    while cursor + 8 <= len(data):
        kind, size = struct.unpack_from("<4sI", data, cursor)
        payload = cursor + 8
        end = payload + size
        check(end + (size & 1) <= len(data), "Invalid WebP chunk length")
        if kind == b"VP8L":
            check(size >= 6 and data[payload] == 0x2F, "Invalid lossless WebP frame")
            bits = int.from_bytes(data[payload + 1:payload + 5], "little")
            check(bits >> 29 == 0, "Unsupported lossless WebP bitstream version")
            return 1 + (bits & 0x3FFF), 1 + ((bits >> 14) & 0x3FFF)
        cursor = end + (size & 1)
    raise CheckFailed("Preview did not contain a lossless VP8L frame")


@dataclass(frozen=True)
class ImageFixture:
    name: str
    mime: str
    data: bytes
    width: int
    height: int

    @classmethod
    def load(cls, path, mime, *, oversized=False):
        check(SAFE_NAME.fullmatch(path.name) and suffix_mime(path.name) == mime,
              "Use a short ASCII fixture filename with the matching image extension")
        with path.open("rb") as handle:
            data = handle.read(MAX_FIXTURE_BYTES + 1)
        check(0 < len(data) <= MAX_FIXTURE_BYTES, "Each generated fixture must be at most 256 KiB")
        width, height = (png_dimensions if mime == "image/png" else jpeg_dimensions)(data)
        if oversized:
            check((width, height) == (MAX_ORIGINAL_EDGE + 1, 32),
                  "Use the generated 2049 by 32 PNG for the rejection check")
        else:
            check(4 <= min(width, height) and max(width, height) <= MAX_ORIGINAL_EDGE
                  and width * height <= MAX_ORIGINAL_PIXELS, "Generated image exceeds the fixture dimensions")
        return cls(path.name, mime, data, width, height)

    def facts(self):
        return {"filename": self.name, "mime": self.mime, "size": len(self.data),
                "sha256": sha256(self.data), "width": self.width, "height": self.height}


def suffix_mime(filename):
    return "image/png" if filename.lower().endswith(".png") else "image/jpeg"


def multipart(images, nonce):
    boundary = "fluxer-image-probe-" + secrets.token_hex(16)
    payload = {"nonce": nonce, "attachments": [
        {"id": index, "filename": image.name, "description": DESCRIPTION}
        for index, image in enumerate(images)
    ]}
    chunks = [f"--{boundary}\r\nContent-Disposition: form-data; name=\"payload_json\"\r\n\r\n".encode(),
              json.dumps(payload, separators=(",", ":")).encode()]
    for index, image in enumerate(images):
        chunks.extend([
            (f"\r\n--{boundary}\r\nContent-Disposition: form-data; name=\"files[{index}]\"; "
             f"filename=\"{image.name}\"\r\nContent-Type: {image.mime}\r\n\r\n").encode(),
            image.data,
        ])
    chunks.append(f"\r\n--{boundary}--\r\n".encode())
    return b"".join(chunks), "multipart/form-data; boundary=" + boundary


def images_from(message):
    items = message.get("attachments") if isinstance(message, dict) else None
    check(isinstance(items, list) and len(items) == 2 and all(isinstance(item, dict) for item in items),
          "Expected exactly two image attachments")
    return items


def local_attachment(item, name, channel, message):
    attachment = snowflake(item.get("id"))
    path = f"/channels/{channel}/attachments/{attachment}/{name}"
    url = urlsplit(item["url"])
    check(url.scheme == "http" and url.port is not None and not url.fragment
          and not url.username and not url.password and url.path.endswith(path)
          and parse_qs(url.query) == {"mid": [message]} and item["url"] == item["proxy_url"],
          "Unexpected loopback attachment URL or message link")
    if url.hostname != "localhost":
        local_url(f"http://{url.netloc}", "http")
    return attachment, path + "?mid=" + message


def fits(width, height, bound_width, bound_height):
    # Keep the aspect ratio and round a positive half-pixel upward like the server.
    bound_width = min(width, bound_width, MAX_PREVIEW_EDGE)
    bound_height = min(height, bound_height, MAX_PREVIEW_EDGE)
    if width * bound_height >= height * bound_width:
        return bound_width, max(1, (2 * height * bound_width + width) // (2 * width))
    return max(1, (2 * width * bound_height + height) // (2 * height)), bound_height


def check_variant(response, filename, expected):
    status, _, body = response
    check(status == 200, f"WebP preview returned HTTP {status}")
    result = snapshot(response)
    header(result, "Content-Type", "image/webp")
    header(result, "Content-Disposition", f'inline; filename="{filename}"')
    header(result, "Content-Length", str(len(body)))
    assert_cache(result, "private, max-age=3600")
    width, height = webp_dimensions(body)
    check((width, height) == expected, "WebP dimensions differ from the requested fit")
    return {"width": width, "height": height, "size": len(body), "sha256": sha256(body)}


def verify_image(api, item, source, channel, message, reader, outsider):
    name = source["filename"]
    mime = source["mime"]
    width, height = source["width"], source["height"]
    check(isinstance(name, str) and SAFE_NAME.fullmatch(name) and suffix_mime(name) == mime
          and SHA256_HEX.fullmatch(source["sha256"]) and 0 < source["size"] <= MAX_FIXTURE_BYTES
          and 4 <= min(width, height) and max(width, height) <= MAX_ORIGINAL_EDGE
          and width * height <= MAX_ORIGINAL_PIXELS, "Invalid generated image record")
    attachment_id, path = local_attachment(item, name, channel, message)
    check((item["filename"], item["content_type"], item["width"], item["height"], item["size"],
           item["content_hash"], item["description"]) ==
          (name, mime, width, height, source["size"], source["sha256"], DESCRIPTION),
          "Image attachment wire differs from the fixture geometry, MIME or checksum")
    check(item["flags"] == 0 and item["expired"] is False and (item["nsfw"] is None or item["nsfw"] is False)
          and item["duration"] is None and item["waveform"] is None, "Unexpected still-image flags or state")
    encoded = item["placeholder"]
    check(isinstance(encoded, str) and 8 <= len(encoded) <= 100, "Invalid image placeholder size")
    placeholder = base64.b64decode(encoded, validate=True)
    check(len(placeholder) >= 5 and base64.b64encode(placeholder).decode() == encoded,
          "Image placeholder is not canonical standard base64")

    response = api.request("GET", path, reader)
    status, _, data = response
    check(status == 200 and len(data) == source["size"] and sha256(data) == source["sha256"],
          f"Direct original did not preserve the fixture bytes, HTTP {status}")
    head = expect_response(api.request("HEAD", path, reader), 200, b"", "Original HEAD")
    for original in (snapshot(response), head):
        header(original, "Content-Type", mime)
        header(original, "Content-Disposition", f'inline; filename="{name}"')
        header(original, "Content-Length", str(len(data)))
        assert_cache(original, "private, max-age=3600")

    full = path + "&format=webp"
    target_width = 128
    target_height = min(MAX_PREVIEW_EDGE, max(1, (2 * height * target_width + width) // (2 * width)))
    fit = f"{full}&width={target_width}&height={target_height}"
    whole = check_variant(api.request("GET", full, reader), name, fits(width, height, width, height))
    resized = check_variant(api.request("GET", fit, reader), name, fits(width, height, target_width, target_height))
    invalid = expect_response(api.request("GET", full + "&width=8193", reader), 400, b"", "Invalid preview size")
    header(invalid, "Cache-Control", "no-store")
    for route in (path, full, fit):
        denied = expect_response(api.request("GET", route, outsider), 404, b"", "Nonmember image or preview")
        header(denied, "Cache-Control", "no-store")
        check(api.request("GET", route)[0] == 401, "Anonymous client could open an image or preview")

    token_path = "/users/@me/attachment-token"
    mint_body = {"url": item["url"]}
    denied = expect_response(api.request("POST", token_path, outsider, body=mint_body),
                             404, b"", "Nonmember image token mint")
    header(denied, "Cache-Control", "no-store")
    started = datetime.now(timezone.utc)
    token_status, token = api.json("POST", token_path, reader, body=mint_body)
    check(token_status == 200 and isinstance(token, dict) and isinstance(token.get("token"), str)
          and token["token"], f"Image file token mint returned HTTP {token_status}")
    expires = datetime.fromisoformat(token["expires_at"].replace("Z", "+00:00"))
    check(295 <= (expires - started).total_seconds() <= 305, "Image file token lifetime differs from five minutes")
    query = "&" + urlencode({"mt": token["token"]})
    downloaded = expect_response(api.request("GET", path + "&download=true" + query), 200, data, "Signed image download")
    header(downloaded, "Content-Type", mime)
    header(downloaded, "Content-Disposition", f'attachment; filename="{name}"')
    assert_cache(downloaded, "private, no-store")
    record = {"attachmentId": attachment_id, "source": source, "placeholderSha256": sha256(placeholder),
              "nsfw": item["nsfw"], "webpFull": whole, "webpFit": resized,
              "requestedFit": {"width": target_width, "height": target_height}}
    return record, path, query


def probe_images(api, message, sources, channel, owner, reader, outsider):
    message_id = snowflake(message["id"])
    items = {item["filename"]: item for item in images_from(message)}
    check(len(items) == 2 and set(items) == {source["filename"] for source in sources},
          "The message did not retain both image filenames")
    results = [verify_image(api, items[source["filename"]], source, channel, message_id, reader, outsider)
               for source in sources]
    (first, first_path, first_query), (second, second_path, second_query) = results
    check(first["attachmentId"] != second["attachmentId"], "Distinct images share an attachment ID")

    start = threading.Barrier(2, timeout=3)

    def load_preview(record, path):
        start.wait()
        source = record["source"]
        expected = record["webpFull"]
        result = check_variant(
            api.request("GET", path + "&format=webp", reader), source["filename"],
            (expected["width"], expected["height"]),
        )
        check(result == expected, "Concurrent history preview changed or exceeded the waiting budget")

    with ThreadPoolExecutor(max_workers=2) as workers:
        previews = [workers.submit(load_preview, record, path) for record, path in
                    [(first, first_path), (second, second_path)]]
        for preview in previews:
            preview.result()

    expect_response(api.request("GET", second_path + first_query), 401, b"", "Image file token scope")
    expect_response(api.request("POST", "/auth/logout", reader), 204, b"", "Image reader logout")
    for path, query in [(first_path, first_query), (second_path, second_query)]:
        revoked = expect_response(api.request("GET", path + query), 401, b"", "Revoked image file token")
        header(revoked, "Cache-Control", "no-store")
        check(api.request("HEAD", path, owner)[0] == 200, "Reader logout affected an independent session")
    return [first, second]


def logins(api, stack, args, credentials):
    owner = login(api, stack, credentials, args.credentials.parent, "owner")
    outsider = login(api, stack, credentials, args.credentials.parent, "outsider")
    member = "member" in credentials
    reader = login(api, stack, credentials, args.credentials.parent, "member" if member else "owner")
    check(len({owner[0], outsider[0], reader[0]}) == 3 and reader[1] != outsider[1]
          and owner[1] != outsider[1] and (not member or reader[1] != owner[1]),
          "Use authorized receiver and distinct outsider sessions")
    return owner, reader, outsider


def verify_rejected_images(api, path, owner, png, oversized):
    status, before = api.json("GET", path + "?limit=10", owner)
    check(status == 200, "Could not read history before testing rejected images")
    wrong_type = ImageFixture("misnamed.jpg", "image/jpeg", png.data, png.width, png.height)
    checks = {"formatMismatch": [wrong_type]}
    if oversized is not None:
        checks["geometryLimit"] = [png, oversized]
    results = {}
    for label, files in checks.items():
        body, mime = multipart(files, secrets.token_hex(12))
        code, payload = api.json("POST", path, owner, body=body, content_type=mime)
        check(code == 400 and isinstance(payload, dict), f"{label} returned HTTP {code}, expected 400")
        results[label] = code
    status, after = api.json("GET", path + "?limit=10", owner)
    check(status == 200 and before == after, "A rejected image changed message history")
    return results


def capture(args, api, stack, credentials, owner, reader, outsider):
    check(not args.report.exists(), "Choose a new raster capture report")
    images = [ImageFixture.load(args.png, "image/png"), ImageFixture.load(args.jpeg, "image/jpeg")]
    guild, channel = target_channel(args, api, owner[0], owner[1], credentials)
    connect(stack, args.gateway, owner, "owner", guild, channel)
    receiving = connect(stack, args.gateway, reader, "member", guild, channel)
    excluded = connect(stack, args.gateway, outsider, "outsider")
    path = f"/channels/{channel}/messages"

    def post(token, nonce):
        body, mime = multipart(images, nonce)
        return api.json("POST", path, token, body=body, content_type=mime)

    with ExitStack() as test_messages:
        denied_nonce = secrets.token_hex(12)
        status, denied = post(outsider[0], denied_nonce)
        if status == 200 and sent_by(denied, channel, outsider[1], denied_nonce):
            test_messages.callback(cleanup_message, api, path + "/" + snowflake(denied["id"]), outsider[0])
        check(status == 403, f"Nonmember image send returned HTTP {status}")
        nonce = secrets.token_hex(12)
        status, message = post(owner[0], nonce)
        check(status == 200 and sent_by(message, channel, owner[1], nonce), f"Image upload returned HTTP {status}")
        message_id = snowflake(message["id"])
        message_path = path + "/" + message_id
        test_messages.callback(cleanup_message, api, message_path, owner[0])
        items = images_from(message)
        announced = take_message(receiving, message_id, "raster message")
        check(announced["channel_id"] == channel and images_from(announced) == items,
              "Live raster attachments differ from the upload response")
        check(take_message(excluded, message_id, "nonmember raster delivery", absent=True) is None,
              "Gateway exposed the raster message to a nonmember")
        retry_status, retried = post(owner[0], nonce)
        if retry_status == 200 and sent_by(retried, channel, owner[1], nonce) and retried["id"] != message_id:
            test_messages.callback(cleanup_message, api, path + "/" + snowflake(retried["id"]), owner[0])
        check(retry_status == 200 and sent_by(retried, channel, owner[1], nonce)
              and retried["id"] == message_id and images_from(retried) == items,
              "Nonce retry changed the raster message or its attachment IDs")
        check(take_message(receiving, message_id, "raster retry delivery", absent=True) is None,
              "Nonce retry emitted a second raster MESSAGE_CREATE")
        read_status, reread = api.json("GET", message_path, reader[0])
        check(read_status == 200 and images_from(reread) == items, "Authorized reread changed the raster attachment wire")
        verified = probe_images(api, message, [image.facts() for image in images], channel, owner[0], reader[0], outsider[0])
        oversized = ImageFixture.load(args.over_edge, "image/png", oversized=True) if args.over_edge else None
        rejections = verify_rejected_images(api, path, owner[0], images[0], oversized)
        report = {"format": 1, "guildId": guild, "channelId": channel, "messageId": message_id,
                  "ownerId": owner[1], "images": verified, "gateway": True, "retry": True, "pairedPreviews": True,
                  "rejections": rejections}
        with args.report.open("x", encoding="utf-8") as output:
            print(json.dumps(report, indent=2), file=output)
        # Retain the confirmed synthetic message specifically for restart/restore verification.
        test_messages.pop_all()
    return report


def verify(args, api, stack, owner, reader, outsider):
    report = load_json(args.report, "Raster capture report")
    check(report.get("format") == 1 and report.get("ownerId") == owner[1], "Report has a different owner or format")
    guild, channel, message_id = [snowflake(report[key]) for key in ("guildId", "channelId", "messageId")]
    status, channel_wire = api.json("GET", f"/channels/{channel}", reader[0])
    check(status == 200 and channel_wire["guild_id"] == guild and channel_wire["type"] == 0,
          "Recorded text channel is missing after restart or restore")
    if args.gateway:
        connect(stack, args.gateway, reader, "member", guild, channel)
    path = f"/channels/{channel}/messages/{message_id}"
    status, message = api.json("GET", path, reader[0])
    check(status == 200 and isinstance(message, dict) and (message["id"], message["channel_id"], message["author"]["id"])
          == (message_id, channel, owner[1]), "Recorded raster message is missing after restart or restore")
    expected = report["images"]
    check(isinstance(expected, list) and len(expected) == 2, "Capture report must contain two image records")
    observed = probe_images(api, message, [item["source"] for item in expected], channel, owner[0], reader[0], outsider[0])
    check(observed == expected, "Recovered raster identity, placeholder or WebP representation changed")
    if args.delete_after_verify:
        cleanup_message(api, path, owner[0])
        check(api.json("GET", path, owner[0])[0] == 404, "Verified synthetic image message was not removed")
    return report


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("phase", choices=("capture", "verify"))
    parser.add_argument("--api", required=True, help="Numeric loopback HTTP API base")
    parser.add_argument("--gateway", help="Numeric loopback plain JSON Gateway URL, required for capture")
    parser.add_argument("--credentials", required=True, type=Path, help="Private owner/outsider credentials, optional member")
    parser.add_argument("--png", type=Path, help="Generated PNG up to 256 KiB within supported geometry")
    parser.add_argument("--jpeg", type=Path, help="Generated baseline JPEG within the same bounds")
    parser.add_argument("--over-edge", type=Path, help="Also check the generated 2049 by 32 PNG is rejected")
    parser.add_argument("--report", required=True, type=Path, help="New capture report or existing report to verify")
    parser.add_argument("--channel-id", help="Existing disposable guild text channel; aliases credentials.channelId")
    parser.add_argument("--guild-id", help="Require the supplied existing channel to belong to this guild")
    parser.add_argument("--create-guild", action="store_true", help="Use a new guild and starter text channel")
    parser.add_argument("--delete-after-verify", action="store_true", help="Remove only the proven synthetic message")
    args = parser.parse_args()
    if args.phase == "capture" and (not args.gateway or not args.png or not args.jpeg or args.delete_after_verify):
        parser.error("Capture requires --gateway, --png and --jpeg")
    if args.phase == "verify" and any(
        (args.create_guild, args.channel_id, args.guild_id, args.png, args.jpeg, args.over_edge)
    ):
        parser.error("Verify reads target and image facts from the existing report")
    try:
        api = Api(args.api)
        if args.gateway:
            local_url(args.gateway, "ws")
        credentials = load_json(args.credentials, "Credential fixture")
        with ExitStack() as stack:
            owner, reader, outsider = logins(api, stack, args, credentials)
            report = (capture(args, api, stack, credentials, owner, reader, outsider) if args.phase == "capture"
                      else verify(args, api, stack, owner, reader, outsider))
        print(json.dumps({"phase": args.phase, "verified": True, "guildId": report["guildId"],
                          "channelId": report["channelId"], "messageId": report["messageId"],
                          "attachmentIds": [image["attachmentId"] for image in report["images"]],
                          "messageDeleted": args.delete_after_verify}))
        return 0
    except CheckFailed as error:
        print("Raster attachment check failed: " + str(error), file=sys.stderr)
    except (OSError, HTTPException, ValueError, KeyError, TypeError, AttributeError, threading.BrokenBarrierError) as error:
        # Do not reflect an HTTP URL containing mt or another credential in a failure message.
        print("Raster attachment check failed with " + type(error).__name__ + ".", file=sys.stderr)
    return 1


if __name__ == "__main__":
    raise SystemExit(main())
