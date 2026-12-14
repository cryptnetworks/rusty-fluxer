# SPDX-License-Identifier: AGPL-3.0-or-later
"""Verify a browser-uploaded attachment before restart and from a restored loopback stack."""

import argparse
from contextlib import ExitStack
import json
from pathlib import Path
import sys
from urllib.parse import parse_qs, quote, urlsplit

from compare_attachments import Api, CheckFailed, check, load_json, login, sha256, snowflake


def verify(args):
    api = Api(args.api)
    channel = snowflake(args.channel)
    credentials = load_json(args.credentials, "Credential fixture")
    history_path = f"/channels/{channel}/messages"
    if args.phase == "capture":
        check(not args.report.exists(), "Choose a new capture report")
        check(0 < args.fixture.stat().st_size <= 256 * 1024, "Use a small synthetic fixture")
        content = args.fixture.read_bytes()
        expected = {"channel": channel, "filename": args.fixture.name,
                    "bytes": len(content), "sha256": sha256(content)}
    else:
        expected = load_json(args.report, "Capture report")
        check(expected.get("channel") == channel and isinstance(expected.get("filename"), str),
              "Capture report does not match the channel")
    filename = expected["filename"]
    with ExitStack() as stack:
        owner, _ = login(api, stack, credentials, args.credentials.parent, "owner")
        outsider, _ = login(api, stack, credentials, args.credentials.parent, "outsider")
        if args.phase == "capture":
            status, rows = api.json("GET", history_path + "?limit=50", owner)
            check(status == 200 and isinstance(rows, list), "Capture could not read channel history")
            matches = [
                (row, item)
                for row in rows
                for item in row.get("attachments", [])
                if item.get("filename") == filename
            ]
            check(len(matches) == 1, "Expected one browser-uploaded fixture in channel history")
            message, item = matches[0]
        else:
            original = snowflake(expected.get("message"))
            status, message = api.json("GET", f"{history_path}/{original}", owner)
            check(status == 200 and isinstance(message, dict) and message.get("id") == original,
                  "Recovered message is missing")
            items = [item for item in message.get("attachments", []) if item.get("filename") == filename]
            check(len(items) == 1 and items[0].get("id") == expected.get("attachment"),
                  "Recovered attachment identity changed")
            item = items[0]
        message_id = snowflake(message.get("id"))
        attachment_id = snowflake(item.get("id"))
        check(item.get("size") == expected["bytes"] and item.get("expired") is False,
              "Recovered attachment length or expiry changed")
        route = f"/channels/{channel}/attachments/{attachment_id}/{quote(filename)}"
        url = urlsplit(item["url"])
        base = urlsplit(args.api)
        check(url.scheme == base.scheme and url.netloc == base.netloc and not url.fragment
              and url.path.endswith(route) and parse_qs(url.query) == {"mid": [message_id]}
              and item["proxy_url"] == item["url"], "Attachment URL was not projected to this stack")
        route += "?mid=" + message_id
        status, _, content = api.request("GET", route, owner)
        check(status == 200 and len(content) == expected["bytes"] and sha256(content) == expected["sha256"],
              "Recovered attachment bytes or checksum changed")
        denied, _, body = api.request("GET", route, outsider)
        check(denied == 404 and not body, "Recovered content exposed a file to the nonmember")
        check(api.request("GET", route)[0] == 401, "Recovered content exposed a file without a session")
        result = {**expected, "message": message_id, "attachment": attachment_id}
    if args.phase == "capture":
        with args.report.open("x", encoding="utf-8") as stream:
            print(json.dumps(result, indent=2), file=stream)
    print(json.dumps({"phase": args.phase, "verified": True, "bytes": result["bytes"],
                      "sha256": result["sha256"], "outsider": 404, "anonymous": 401}))


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("phase", choices=["capture", "verify"])
    parser.add_argument("--api", required=True)
    parser.add_argument("--channel", required=True)
    parser.add_argument("--credentials", required=True, type=Path)
    parser.add_argument("--report", required=True, type=Path)
    parser.add_argument("--fixture", type=Path, help="Original synthetic file for capture")
    args = parser.parse_args()
    if args.phase == "capture" and args.fixture is None:
        parser.error("Capture requires --fixture")
    try:
        verify(args)
    except CheckFailed as error:
        print("Attachment recovery check failed. " + str(error), file=sys.stderr)
        return 1
    except (OSError, ValueError, KeyError, TypeError) as error:
        print("Attachment recovery check failed with " + type(error).__name__ + ".", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
