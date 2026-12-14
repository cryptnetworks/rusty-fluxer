# SPDX-License-Identifier: AGPL-3.0-or-later
"""Compare first-guild HTTP responses against the captured pinned-controller oracle."""

import argparse
from contextlib import ExitStack
import json
from pathlib import Path

from check_provisioned_guild import login
from compare_guild_messaging import difference_paths, local_url, request


def normalize(value, ids, username):
    if isinstance(value, list):
        return [normalize(item, ids, username) for item in value]
    if isinstance(value, dict):
        return {
            key: "JOINED_AT" if key == "joined_at" and isinstance(item, str)
            else username if key == "username"
            else normalize(item, ids, username)
            for key, item in value.items()
        }
    if isinstance(value, str):
        return ids.get(value, value)
    return value


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("mode", choices=("create", "denied", "single"))
    parser.add_argument("--api", required=True)
    parser.add_argument("--reference", required=True, type=Path)
    parser.add_argument("--owner", required=True)
    parser.add_argument("--owner-password-file", required=True, type=Path)
    parser.add_argument("--nonmember")
    parser.add_argument("--nonmember-password-file", type=Path)
    args = parser.parse_args()
    if args.mode == "create" and (not args.nonmember or not args.nonmember_password_file):
        parser.error("Creation comparison requires a provisioned nonmember and password file.")
    local_url(args.api, "http")
    base = args.api.rstrip("/")
    reference = json.loads(args.reference.read_text(encoding="utf-8"))
    payload = {"name": reference["created"]["data"]["name"], "icon": None}
    with ExitStack() as stack:
        token, owner = login(stack, base, args.owner, args.owner_password_file)

        def call(method, path, auth=None, body=None, features=None):
            response = request(base, method, path, auth, body, features=features)
            return {"status": response["status"], "data": response["body"]}

        created = call("POST", "/guilds", token, payload)
        ids = {owner: "OWNER"}
        if args.mode == "create":
            outsider, outsider_id = login(stack, base, args.nonmember, args.nonmember_password_file)
            if owner == outsider_id:
                parser.error("Use distinct disposable accounts.")
            if created["status"] != 200:
                raise SystemExit(f"Create returned HTTP {created['status']}.")
            guild = created["data"]["id"]
            ids[guild] = "GUILD"
            channels = call("GET", f"/guilds/{guild}/channels", token)
            if channels["status"] != 200:
                raise SystemExit(f"Channel discovery returned HTTP {channels['status']}.")
            for channel in channels["data"]:
                ids[channel["id"]] = f"CHANNEL_{channel['type']}_{channel['name'].replace(' ', '_')}"
            candidate = {
                "anonymous": call("POST", "/guilds", body=payload),
                "created": created,
                "channels": channels,
                "roles": call("GET", f"/guilds/{guild}/roles", token),
                "owner": call("GET", f"/guilds/{guild}/members/{owner}", token),
                "nonmemberChannelDiscovery": call("GET", f"/guilds/{guild}/channels", outsider),
            }
            if "capableRoles" in reference:
                candidate["capableRoles"] = call("GET", f"/guilds/{guild}/roles", token, features="channel_threads")
            if "emptyFeatures" in reference:
                empty = call("POST", "/guilds", token, {
                    "name": reference["emptyFeatures"]["data"]["name"],
                    "icon": None,
                    "empty_features": True,
                })
                if empty["status"] != 200:
                    raise SystemExit(f"Empty-features create returned HTTP {empty['status']}.")
                ids[empty["data"]["id"]] = "EMPTY_FEATURES_GUILD"
                ids[empty["data"]["system_channel_id"]] = "EMPTY_FEATURES_TEXT"
                candidate["emptyFeatures"] = empty
        else:
            candidate = {args.mode: created}
        username = reference["owner"]["data"]["user"]["username"]
        actual = normalize(candidate, ids, username)
        expected = {key: reference[key] for key in actual}
        differences = difference_paths(expected, actual)
        print(json.dumps({"observations": len(expected), "differences": differences}, indent=2))
        if differences:
            raise SystemExit(1)


if __name__ == "__main__":
    main()
