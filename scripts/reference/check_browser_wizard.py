#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-or-later
"""Compare ordinary wizard boundaries against the pinned HTTP reference."""

import argparse
from contextlib import ExitStack
from pathlib import Path
from urllib.parse import urlsplit

from check_read_states import save
from compare_attachments import Api, check, load_json, snowflake
from compare_guild_messaging import Socket


SETUP = "/instance/setup/account-identity"
CONFIG = "/admin/instance/config"
BRAND = "Rusty Wizard Verification"


def normalized_error(status, body):
    result = {"status": status}
    if isinstance(body, dict) and "code" in body:
        result["code"] = body["code"]
        if "errors" in body:
            result["fields"] = [{"path": field["path"], "code": field["code"]} for field in body["errors"]]
    return result


def compare(cases, oracle):
    for name, candidate in cases.items():
        check(candidate == oracle.get(name), f"Pinned setup result differed for {name}")


def discovery(base, expected):
    status, document = Api(base).json("GET", "/.well-known/fluxer")
    check(status == 200 and isinstance(document, dict) and document["features"]["self_hosted"] is True,
          "Expected a loopback self-hosted discovery document")
    setup = document["app_public"]["setup"]
    projection = {key: setup[key] for key in expected if key in setup}
    projection.update({name: document["features"][name] for name in ("account_identity", "tag_style")})
    if "registration_mode" in expected:
        projection["registration_mode"] = document["registration"]["mode"]
    return document, projection


def fresh(base, api, oracle):
    document, shape = discovery(base, oracle["fresh"])
    check(document["app_public"]["branding"]["product_name"] == "Rusty Fluxer", "Expected an untouched fixture")
    cases = {"fresh": shape, "anonymousConfig": normalized_error(*api.json("GET", CONFIG))}
    headers = {"Origin": base}
    cases["missingToken"] = normalized_error(*api.json("PUT", SETUP, body={"mode": "username"}, headers=headers))
    cases["wrongToken"] = normalized_error(*api.json("POST", "/instance/setup/token-checks", headers=headers,
                                                      body={"setup_token": "synthetic-invalid-token"}))
    compare(cases, oracle)
    cross, _, _ = api.request("PUT", SETUP, body={"mode": "username"}, headers={"Origin": "http://preview.invalid"})
    check(cross == 403, "Foreign Origin reached identity setup")
    malformed, form = api.json("PUT", SETUP, body={}, headers=headers)
    check(malformed == 400 and form.get("code") == "INVALID_FORM_BODY", "Missing identity mode did not fail validation")
    _, unmodified = discovery(base, oracle["fresh"])
    check(unmodified == shape, "Rejected requests modified startup discovery")
    return {"pinnedComparisons": cases, "foreignOriginHttp": cross, "missingIdentityModeHttp": malformed}


def login(api, stack, credentials, branch):
    login_key = "email" if branch == "email" else "username"
    expected = credentials["username"]
    status, result = api.json("POST", "/auth/login", body={"login": credentials[login_key], "password": credentials["password"]})
    check(status == 200 and result.get("user", {}).get("username") == expected, "Synthetic account sign-in failed")
    token, user_id = result["token"], snowflake(result["user_id"])
    stack.callback(api.json, "POST", "/auth/logout", token)
    return token, user_id


def finished(base, api, oracle, args):
    document, projection = discovery(base, oracle["finished"])
    check(document["app_public"]["branding"]["product_name"] == BRAND, "Expected the named synthetic fixture")
    for key in ("account_identity_locked", "account_identity_lock_reason", "setup_token_required"):
        check(key not in document["app_public"]["setup"], "Finished discovery leaked wizard state")
    term = args.identity
    headers = {"Origin": base}
    cases = {"finished": projection,
             "identityLocked": normalized_error(*api.json("PUT", SETUP, body={"mode": term}, headers=headers))}
    credentials = load_json(args.credentials, "Synthetic first owner")
    gateway = f"ws://{urlsplit(base).netloc}/gateway?v=1&encoding=json"
    with ExitStack() as stack:
        owner, user = login(api, stack, credentials, term)
        socket = Socket(gateway)
        stack.callback(socket.close)
        check(socket.identify(owner)["d"]["user"]["id"] == user, "First owner did not receive correct READY")
        me_status, me = api.json("GET", "/users/@me", owner)
        cases["signIn"] = {"status": me_status, "sameAccount": me.get("id") == user}
        cfg_status, cfg = api.json("GET", CONFIG, owner)
        check(cfg_status == 200 and cfg["registration"]["mode"] == args.registration, "Owner did not read saved registration settings")
        check(cfg["app_public"]["setup"]["configured"] is True, "Owner configuration did not retain completion")
        code, body = api.json("PATCH", CONFIG, owner, headers=headers, body={"app_public": {"setup": {"configured": False}}})
        check(code == 409 and body["code"] == "ACCOUNT_IDENTITY_LOCKED", "Completed setup could be reopened")
        expected = dict(oracle)
        if "registration_mode" in projection:
            expected["finished"] = {**oracle["finished"], "registration_mode": args.registration}
        compare(cases, expected)
        report = {"pinnedComparisons": cases, "registration": args.registration, "reopenHttp": code}
        if args.registration == "closed":
            code, closed = api.json("POST", "/auth/register", headers=headers, body={
                "username": "synthetic_closed_member", "password": "closed portable fixture secret", "email": "closed@example.test",
            })
            check(code == 403, "Closed registration accepted a new account")
            if "closedRegistration" in oracle:
                compare({"closedRegistration": normalized_error(code, closed)}, oracle)
            report["closedRegistrationHttp"] = code
            return report
        ordinary = load_json(args.ordinary, "Synthetic ordinary member")
        if args.create_ordinary:
            status, body = api.json("POST", "/auth/register", headers=headers, body={**ordinary, "consent": True})
            check(status == 200 and body.get("user", {}).get("username") == ordinary["username"], "Open ordinary registration failed")
            stack.callback(api.json, "POST", "/auth/logout", body["token"])
            report["ordinaryRegistrationHttp"] = status
        member, member_id = login(api, stack, ordinary, term)
        check(member_id != user, "Fixture identities were not distinct")
        code, _, _ = api.request("GET", CONFIG, member)
        check(code == 403, "Ordinary member read setup configuration")
        report["ordinaryConfigurationHttp"] = code
        code, _, _ = api.request("PATCH", CONFIG, member, headers=headers, body={"registration": {"mode": "closed"}})
        check(code == 403, "Ordinary member changed configuration")
        report["ordinaryConfigurationPatchHttp"] = code
        code, _, _ = api.request("POST", "/auth/register", headers=headers, body={**ordinary, "consent": True})
        check(code == 400, "Duplicate ordinary registration unexpectedly succeeded")
        report["duplicateRegistrationHttp"] = code
        return report


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("phase", choices=("fresh", "finished"))
    parser.add_argument("--web", required=True)
    parser.add_argument("--oracle", type=Path, required=True)
    parser.add_argument("--identity", choices=("username", "email"), default="username")
    parser.add_argument("--credentials", type=Path)
    parser.add_argument("--ordinary", type=Path)
    parser.add_argument("--registration", choices=("closed", "open"), default="closed")
    parser.add_argument("--create-ordinary", action="store_true")
    parser.add_argument("--report", type=Path, required=True)
    args = parser.parse_args()
    web = urlsplit(args.web)
    check(web.scheme == "http" and web.hostname == "127.0.0.1" and web.port in range(18300, 19000)
          and web.path in ("", "/") and not (web.username or web.password or web.query or web.fragment), "Use a fixture loopback URL")
    base = args.web.rstrip("/")
    api = Api(base + "/api/v1")
    oracle = load_json(args.oracle, "Sanitized pinned reference")[args.identity]
    if args.phase == "finished":
        check(args.credentials and (args.registration == "closed" or args.ordinary), "Supply fixture credentials")
        result = finished(base, api, oracle, args)
    else:
        result = fresh(base, api, oracle)
    save(args.report, result)
    print(f"Wizard {args.phase} checks passed for {args.identity}.")


if __name__ == "__main__":
    main()
