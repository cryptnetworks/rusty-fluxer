# SPDX-License-Identifier: AGPL-3.0-or-later
"""Normal synthetic owner toggle/readback regression; never use a live instance."""
import argparse
from contextlib import ExitStack
import json
from pathlib import Path
from check_provisioned_guild import check, login
from compare_guild_messaging import local_url, request


def api_url(raw):
    return local_url(raw, "http").geturl().rstrip("/")


def roundtrip(call):
    before = call("GET")
    check(before["status"] == 200 and before["body"]["system_channel_flags"] == 0,
          "Start with a readable synthetic guild whose flags are zero")
    original = before["body"]
    for flags in [1, 0]:
        expected = {**original, "system_channel_flags": flags}
        reply = call("PATCH", {"system_channel_flags": flags})
        check(reply == {"status": 200, "body": expected},
              "PATCH must return the complete guild with only flags changed")
        check(call("GET") == {"status": 200, "body": expected},
              "Subsequent guild readback differs")
    return {"flags": [0, 1, 0], "completeGuildReturned": True,
            "unrelatedFieldsUnchanged": True, "httpReadback": True,
            "browserAndRestartTested": False}


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--synthetic-fixture", action="store_true", required=True)
    p.add_argument("--api", required=True, type=api_url)
    p.add_argument("--guild", required=True)
    p.add_argument("--username", required=True)
    p.add_argument("--password-file", required=True, type=Path)
    p.add_argument("--report", required=True, type=Path)
    args = p.parse_args()
    check(args.guild.isdecimal(), "Use a synthetic numeric guild ID")
    check(not args.report.exists(), "Use a fresh private report path")
    with ExitStack() as stack:
        token, _ = login(stack, args.api, args.username, args.password_file)
        result = roundtrip(lambda method, body=None:
                           request(args.api, method, "/guilds/" + args.guild, token, body))
        with args.report.open("x") as output:
            json.dump(result, output, indent=2)
    print("Synthetic toggle and complete HTTP readback passed; no browser/restart claim.")


if __name__ == "__main__":
    main()
