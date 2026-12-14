"""Compare disposable upstream and candidate messaging on real loopback HTTP and WebSocket."""
import argparse
import base64
import contextlib
import hashlib
import ipaddress
import json
import os
import re
import secrets
import socket
import struct
import time
import urllib.error
import urllib.parse
import urllib.request
from dataclasses import dataclass
from pathlib import Path


ROLES = ("owner", "member", "outsider")
FEATURES = "view_channel_members_permission,channel_threads,stage_channels"
TOKEN = re.compile(r"flx_[A-Za-z0-9]{36}")


@dataclass
class Fixture:
    credentials: dict
    oracle: dict

    @classmethod
    def load(cls, credentials_path, oracle_path):
        credentials = json.loads(credentials_path.read_text(encoding="utf-8"))
        oracle = json.loads(oracle_path.read_text(encoding="utf-8"))
        for id_value in (credentials["guildId"], credentials["channelId"],
                         *(credentials[role]["id"] for role in ROLES)):
            if not isinstance(id_value, str) or not re.fullmatch(r"[0-9]{1,20}", id_value):
                raise ValueError("IDs must be decimal snowflake strings.")
        for role in ROLES:
            for key in ("username", "password"):
                value = credentials[role][key]
                if not isinstance(value, str) or not value:
                    raise ValueError("Each account requires a username and password.")
        if len({credentials[role]["id"] for role in ROLES}) != len(ROLES):
            raise ValueError("The fixture requires three distinct accounts.")
        for group, labels in {
            "reads": [*(role + "-guild-list" for role in ROLES), "owner-history", "member-history"],
            "denies": ["outsider-history", "outsider-channel", "outsider-send", "anonymous-history"],
        }.items():
            for label in labels:
                expected = oracle[group][label]
                if not isinstance(expected["status"], int) or "data" not in expected:
                    raise ValueError("Each oracle record requires an integer status and data.")
        return cls(credentials, oracle)


class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


OPENER = urllib.request.build_opener(urllib.request.ProxyHandler({}), NoRedirect())


def local_url(raw, scheme):
    url = urllib.parse.urlsplit(raw)
    if url.scheme != scheme or not url.hostname or not url.port or url.username or url.password or url.fragment:
        raise ValueError("Use an explicit loopback URL with scheme and port.")
    if not ipaddress.ip_address(url.hostname).is_loopback:
        raise ValueError("Use a numeric loopback address.")
    if scheme == "http" and url.query:
        raise ValueError("The HTTP API base cannot include a query.")
    return url


def request(base, method, path, token=None, body=None, *, features=FEATURES):
    headers = {"Accept": "application/json"}
    if features is not None:
        headers["X-Fluxer-Features"] = features
    if token is not None:
        headers["Authorization"] = token
    payload = None if body is None else json.dumps(body, separators=(",", ":")).encode()
    if payload is not None:
        headers["Content-Type"] = "application/json"
    call = urllib.request.Request(base + path, data=payload, headers=headers, method=method)
    try:
        response = OPENER.open(call, timeout=7)
    except urllib.error.HTTPError as error:
        response = error
    with response:
        status = response.status
        raw = response.read(2 * 1024 * 1024)
        if not raw:
            return {"status": status, "body": None}
        try:
            body = json.loads(raw)
        except (ValueError, UnicodeError):
            body = {"invalid_json_response": True}
        return {"status": status, "body": body}


class Socket:
    def __init__(self, raw_url):
        url = local_url(raw_url, "ws")
        host = url.netloc
        uri = urllib.parse.urlunsplit(("", "", url.path or "/", url.query, ""))
        self.conn = socket.create_connection((url.hostname, url.port), timeout=5)
        self.pending = bytearray()
        self.last_seq = None
        self.frames = []
        self.closed = False
        key = base64.b64encode(secrets.token_bytes(16)).decode()
        line = (
            f"GET {uri} HTTP/1.1\r\nHost: {host}\r\n"
            "Connection: Upgrade\r\nUpgrade: websocket\r\nSec-WebSocket-Version: 13\r\n"
            f"Sec-WebSocket-Key: {key}\r\n\r\n"
        )
        self.conn.sendall(line.encode())
        end = time.monotonic() + 7
        try:
            while b"\r\n\r\n" not in self.pending:
                if len(self.pending) > 16384:
                    raise RuntimeError("WebSocket handshake was too large.")
                self.recv(end)
            header, rest = bytes(self.pending).split(b"\r\n\r\n", 1)
            self.pending = bytearray(rest)
            headers = header.decode("iso8859-1").split("\r\n")
            if not headers[0].startswith("HTTP/1.1 101 "):
                raise RuntimeError(f"WebSocket upgrade failed: {headers[0]}.")
            accept = base64.b64encode(hashlib.sha1(
                (key + "258EAFA5-E914-47DA-95CA-C5AB0DC85B11").encode()
            ).digest()).decode()
            if not any(row.lower().startswith("sec-websocket-accept:") and row.split(":", 1)[1].strip() == accept for row in headers):
                raise RuntimeError("WebSocket upgrade did not authenticate its handshake.")
            self.hello = self.take(lambda frame: frame.get("op") == 10, "HELLO", 7)
        except BaseException:
            self.abort()
            raise

    def recv(self, deadline):
        if time.monotonic() >= deadline:
            raise TimeoutError()
        self.conn.settimeout(deadline - time.monotonic())
        data = self.conn.recv(65536)
        if not data:
            self.closed = True
            raise RuntimeError("Unexpected WebSocket EOF.")
        self.pending.extend(data)

    def send_frame(self, opcode, raw):
        length = len(raw)
        if length < 126:
            header = bytes((0x80 | opcode, 0x80 | length))
        else:
            header = bytes((0x80 | opcode, 0x80 | 126)) + struct.pack(">H", length)
        mask = secrets.token_bytes(4)
        masked = bytes(byte ^ mask[index & 3] for index, byte in enumerate(raw))
        self.conn.sendall(header + mask + masked)

    def command(self, opcode, data):
        self.send_frame(1, json.dumps({"op": opcode, "d": data}, separators=(",", ":")).encode())

    def receive(self, deadline):
        while True:
            while len(self.pending) < 2:
                self.recv(deadline)
            first, last = self.pending[:2]
            if not first & 0x80 or last & 0x80:
                raise RuntimeError("Expected unmasked, unfragmented WebSocket server frames.")
            size = last & 127
            head = 2
            if size in (126, 127):
                extra = 2 if size == 126 else 8
                while len(self.pending) < head + extra:
                    self.recv(deadline)
                size = int.from_bytes(self.pending[head:head + extra], "big")
                head += extra
            if size > 2 * 1024 * 1024:
                raise RuntimeError("WebSocket response was too large.")
            while len(self.pending) < head + size:
                self.recv(deadline)
            opcode = first & 15
            raw = bytes(self.pending[head:head + size])
            del self.pending[:head + size]
            if opcode == 9:
                self.send_frame(10, raw)
                continue
            if opcode == 10:
                continue
            if opcode == 8:
                self.closed = True
                code = int.from_bytes(raw[:2], "big") if len(raw) >= 2 else 1005
                raise RuntimeError(f"Gateway closed with {code}.")
            if opcode != 1:
                raise RuntimeError(f"Expected plain JSON, got WebSocket opcode {opcode}.")
            frame = json.loads(raw)
            if isinstance(frame.get("s"), int):
                if self.last_seq is not None and frame["s"] < self.last_seq:
                    raise RuntimeError("Gateway dispatch sequence moved backwards.")
                self.last_seq = frame["s"]
            return frame

    def take(self, match, label, seconds=5, allow_missing=False):
        deadline = time.monotonic() + seconds
        while True:
            for index, frame in enumerate(self.frames):
                if match(frame):
                    return self.frames.pop(index)
            try:
                self.frames.append(self.receive(deadline))
            except TimeoutError:
                if allow_missing:
                    return None
                raise RuntimeError(f"Timed out waiting for {label}.") from None

    def identify(self, token):
        self.command(2, {
            "token": token, "flags": 28,
            "properties": {"os": "windows", "browser": "Chrome", "device": "Chrome"},
        })
        return self.take(lambda frame: frame.get("t") == "READY", "READY", 9)

    def subscribe(self, role, guild, channel):
        nonce = 701 + ROLES.index(role)
        self.command(14, {"subscriptions": {
            guild: {"active": True, "sync": True, "sync_nonce": nonce, "focused_channel_id": channel},
        }})
        return self.take(
            lambda frame: frame.get("t") == "GUILD_SYNC" and
            (frame["d"].get("guild_id") == guild or frame["d"].get("id") == guild),
            "GUILD_SYNC", 1.5, allow_missing=True,
        )

    def heartbeat(self):
        acknowledged = self.last_seq
        self.command(1, acknowledged)
        self.take(lambda frame: frame.get("op") == 11, "HEARTBEAT_ACK")
        return acknowledged

    def close(self):
        if not self.closed:
            with contextlib.suppress(OSError):
                self.send_frame(8, struct.pack(">H", 1000))
        self.abort()

    def abort(self):
        self.closed = True
        with contextlib.suppress(OSError):
            self.conn.shutdown(socket.SHUT_RDWR)
        self.conn.close()


def event(name, message_id):
    return lambda frame: frame.get("t") == name and frame["d"].get("id") == message_id


def normalize(value, aliases, runtime_message=False, identity_rows=False):
    if isinstance(value, list):
        return [normalize(item, aliases, runtime_message, identity_rows) for item in value]
    if isinstance(value, dict):
        generated = runtime_message or value.get("id") in aliases["messages"]
        normalized = {}
        for key, child in value.items():
            if isinstance(child, str) and key in ("token", "device_proof", "session_id", "auth_session_id_hash"):
                marker = next((label for runtime, label in aliases["session"].items() if child == runtime), None)
                normalized[key] = marker or "[generated:" + key + "]"
            elif isinstance(child, str) and identity_rows and key == "id" and child in aliases["session"]:
                normalized[key] = aliases["session"][child]
            elif generated and key in ("timestamp", "edited_timestamp") and isinstance(child, str):
                normalized[key] = "[generated:" + key + "]"
            else:
                normalized[key] = normalize(child, aliases, False, identity_rows)
        return normalized
    if isinstance(value, str):
        return aliases["messages"].get(value, value)
    return value


def exercise(base, gateway_url, fixture, nonce):
    credentials = fixture.credentials
    oracle = fixture.oracle
    guild = credentials["guildId"]
    channel = credentials["channelId"]
    guild_path = "/guilds/" + guild
    channel_path = "/channels/" + channel
    messages_path = channel_path + "/messages"
    tokens = {}
    sockets = {}
    created = {}
    deleted = set()
    results = {
        "http": {}, "websocket": {}, "invariants": {}, "issues": [],
    }
    aliases = {"messages": {}, "session": {}}
    keep = results["http"]
    ws = results["websocket"]
    checks = results["invariants"]

    def check(label, condition):
        checks[label] = bool(condition)

    def call(label, method, path, token=None, body=None):
        result = request(base, method, path, token, body)
        keep[label] = normalize(result, aliases)
        return result

    def attempt(label, run):
        try:
            return run()
        except (OSError, RuntimeError, ValueError, KeyError, TypeError) as error:
            results["issues"].append({"step": label, "error": type(error).__name__})
            return None

    def login(role):
        result = call(role + "-login", "POST", "/auth/login", body={
            "login": credentials[role]["username"], "password": credentials[role]["password"],
        })
        token = result.get("body", {}).get("token")
        if result["status"] != 200 or not isinstance(token, str) or not token.startswith("flx_"):
            raise RuntimeError(f"Login did not return a session (HTTP {result['status']}).")
        tokens[role] = token
        aliases["session"][token] = "[token:" + role + "]"
        keep[role + "-login"] = normalize(result, aliases)

    def connect(role):
        client = Socket(gateway_url)
        sockets[role] = client
        ws[role + "-hello"] = client.hello
        ready = client.identify(tokens[role])
        data = ready["d"]
        session_id = data["session_id"]
        aliases["session"][session_id] = "[session:" + role + "]"
        digest = base64.urlsafe_b64encode(hashlib.sha256(tokens[role].encode()).digest()).decode().rstrip("=")
        aliases["session"][digest] = "[auth-digest:" + role + "]"
        check(role + "-ready-identity", data["user"]["id"] == credentials[role]["id"])
        check(role + "-ready-token-digest", data.get("auth_session_id_hash") == digest)
        check(role + "-ready-membership", any(item["id"] == guild and not item.get("unavailable", False)
              for item in data["guilds"]) == (role != "outsider"))
        ws[role + "-ready-guilds"] = normalize(data["guilds"], aliases, identity_rows=True)
        return session_id

    def record_event(role, label, dispatch, message_id, seconds=5):
        client = sockets.get(role)
        if not client or client.closed:
            check(role + "-" + label, False)
            return
        frame = client.take(event(dispatch, message_id), dispatch, seconds, allow_missing=True)
        check(role + "-" + label, (frame is None) if role == "outsider" else (frame is not None))
        ws[role + "-" + label] = None if frame is None else {"op": frame["op"], "t": frame["t"],
            "d": normalize(frame["d"], aliases)}

    def send(label, role, content, nonce):
        result = request(base, "POST", messages_path, tokens[role], {
            "content": content, "nonce": str(nonce), "allowed_mentions": {"parse": []},
        })
        data = result.get("body") or {}
        if result["status"] != 200 or "id" not in data:
            keep[label] = normalize(result, aliases)
            raise RuntimeError(f"Message send returned HTTP {result['status']}.")
        generated_id = data["id"]
        created[label] = generated_id
        aliases["messages"][generated_id] = "[" + label + "-snowflake]"
        keep[label] = normalize(result, aliases)
        check(label + "-canonical-identity", data["channel_id"] == channel and data["author"]["id"] == credentials[role]["id"])
        return generated_id

    def delete(label, message_id):
        result = call(label, "DELETE", messages_path + "/" + message_id, tokens["owner"])
        if result["status"] != 204:
            raise RuntimeError(f"Message deletion returned HTTP {result['status']}.")
        deleted.add(message_id)
        for role in ROLES:
            attempt(role + "-" + label,
                    lambda role=role: record_event(role, label, "MESSAGE_DELETE", message_id, 0.6 if role == "outsider" else 5))
        call(label + "-get", "GET", messages_path + "/" + message_id, tokens["member"])

    try:
        for role in ROLES:
            attempt(role + "-login", lambda role=role: login(role))
        if len(tokens) != len(ROLES):
            return results
        for role in ROLES:
            listing = call(role + "-guild-list", "GET", "/users/@me/guilds", tokens[role])
            expected_listing = oracle["reads"][role + "-guild-list"]
            check(role + "-guild-list-matches-capture", listing == {
                "status": expected_listing["status"], "body": expected_listing["data"],
            })
            history = call(role + "-initial-history", "GET", messages_path, tokens[role])
            fallback = oracle["denies"] if role == "outsider" else oracle["reads"]
            expected_history = fallback[role + "-history"]
            check(role + "-initial-history-matches-capture", history == {
                "status": expected_history["status"], "body": expected_history["data"],
            })
        call("outsider-channel", "GET", channel_path, tokens["outsider"])
        call("outsider-send", "POST", messages_path, tokens["outsider"], {"content": "Denied outsider message"})
        call("anonymous-history", "GET", messages_path)
        for label in ("outsider-channel", "outsider-send", "anonymous-history"):
            expected_error = oracle["denies"][label]
            check(label + "-matches-capture", keep[label] == {
                "status": expected_error["status"], "body": expected_error["data"],
            })

        session_ids = {role: attempt(role + "-connect", lambda role=role: connect(role)) for role in ROLES}
        for role in ROLES:
            if not session_ids[role]:
                continue
            sync = attempt(role + "-subscribe", lambda role=role: sockets[role].subscribe(role, guild, channel))
            check(role + "-subscribe", (sync is None) if role == "outsider" else (sync is not None))
            ws[role + "-subscribe"] = None if sync is None else {
                "op": sync["op"], "t": sync["t"], "d": normalize(sync["d"], aliases, identity_rows=True),
            }

        first = attempt("send-first", lambda: send("send-first", "owner", "Disposable differential message", nonce))
        if first:
            for role in ROLES:
                attempt(role + "-create", lambda role=role: record_event(role, "create", "MESSAGE_CREATE", first, 0.7 if role == "outsider" else 5))
            call("member-read-first", "GET", messages_path + "/" + first, tokens["member"])
            call("member-history-after-first", "GET", messages_path + "?limit=3", tokens["member"])
            call("member-edit-owner", "PATCH", messages_path + "/" + first, tokens["member"], {"content": "Denied edit"})
            edit = call("owner-edit", "PATCH", messages_path + "/" + first, tokens["owner"], {"content": "Disposable differential message edited"})
            if edit["status"] == 200:
                for role in ROLES:
                    attempt(role + "-edit", lambda role=role: record_event(role, "edit", "MESSAGE_UPDATE", first, 0.7 if role == "outsider" else 5))

        member_socket = sockets.get("member")
        if session_ids["member"] and member_socket and not member_socket.closed:
            acknowledged = attempt("member-heartbeat", member_socket.heartbeat)
            if acknowledged is not None:
                member_socket.abort()
                replay = attempt("send-detached", lambda: send("send-detached", "owner", "Disposable replay message", nonce + 1))
                if replay:
                    attempt("owner-create-detached", lambda: record_event("owner", "create-detached", "MESSAGE_CREATE", replay))
                    attempt("outsider-create-detached", lambda: record_event("outsider", "create-detached", "MESSAGE_CREATE", replay, 0.7))

                    def resume():
                        client = Socket(gateway_url)
                        sockets["member"] = client
                        client.command(6, {"token": tokens["member"], "session_id": session_ids["member"], "seq": acknowledged})
                        delivered = client.take(lambda frame: event("MESSAGE_CREATE", replay)(frame) or
                                                frame.get("t") == "RESUMED" or frame.get("op") == 9,
                                                "resume or replay")
                        if not event("MESSAGE_CREATE", replay)(delivered):
                            ws["member-resume"] = normalize({"op": delivered["op"], "t": delivered.get("t"),
                                                             "d": delivered.get("d")}, aliases)
                            raise RuntimeError("Expected replay before RESUMED.")
                        resumed = client.take(lambda frame: frame.get("t") == "RESUMED", "RESUMED")
                        check("member-replay-then-resumed", resumed["s"] == delivered["s"])
                        ws["member-replayed"] = {"op": delivered["op"], "t": delivered["t"],
                                                  "d": normalize(delivered["d"], aliases)}
                        ws["member-resume"] = {"op": resumed["op"], "t": resumed["t"],
                                                "d": normalize(resumed["d"], aliases)}
                    attempt("member-resume", resume)

        for label, message_id in tuple(created.items()):
            attempt("delete-" + label, lambda message_id=message_id, label=label: delete("delete-" + label, message_id))
        if first:
            final = call("member-final-history", "GET", messages_path + "?limit=3", tokens["member"])
            check("member-history-restored", final == {
                "status": 200, "body": oracle["reads"]["member-history"]["data"][:3],
            })
            final_channel = call("member-final-channel", "GET", channel_path, tokens["member"])
            check("member-channel-keeps-message-high-watermark",
                  final_channel["status"] == 200 and final_channel["body"].get("last_message_id") ==
                  created.get("send-detached", first))
        return results
    finally:
        if tokens.get("owner"):
            for message_id in created.values():
                if message_id in deleted:
                    continue
                with contextlib.suppress(OSError, ValueError):
                    request(base, "DELETE", messages_path + "/" + message_id, tokens["owner"])
        for client in sockets.values():
            client.close()
        for role, token in tokens.items():
            label = role + "-logout"
            logout = attempt(label, lambda: call(label, "POST", "/auth/logout", token))
            if logout and logout["status"] != 204:
                results["issues"].append({"step": label, "error": "UnexpectedLogoutStatus"})


def difference_paths(reference, candidate, at=""):
    if type(reference) is not type(candidate):
        return [at]
    if isinstance(reference, dict):
        paths = []
        for key in sorted(reference.keys() | candidate.keys()):
            path = at + "/" + key
            if key not in reference or key not in candidate:
                paths.append(path)
            else:
                paths.extend(difference_paths(reference[key], candidate[key], path))
        return paths
    if isinstance(reference, list):
        if len(reference) != len(candidate):
            return [at + "/length"]
        return [path for index, (a, b) in enumerate(zip(reference, candidate))
                for path in difference_paths(a, b, at + "/" + str(index))]
    return [at] if reference != candidate else []


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--credentials", type=Path, required=True)
    parser.add_argument("--oracle", type=Path, required=True)
    parser.add_argument("--upstream-http", required=True)
    parser.add_argument("--upstream-gateway", required=True)
    parser.add_argument("--candidate-http")
    parser.add_argument("--candidate-gateway")
    parser.add_argument("--upstream-only", action="store_true")
    parser.add_argument("--output", type=Path, required=True, help="A new JSON report path")
    args = parser.parse_args()
    if args.upstream_only and (args.candidate_http or args.candidate_gateway):
        parser.error("Do not provide candidate endpoints with --upstream-only.")
    if not args.upstream_only and not (args.candidate_http and args.candidate_gateway):
        parser.error("Specify both loopback candidate endpoints.")
    try:
        upstream_http = local_url(args.upstream_http, "http")
        upstream_gateway = local_url(args.upstream_gateway, "ws")
        if not args.upstream_only:
            candidate_http = local_url(args.candidate_http, "http")
            candidate_gateway = local_url(args.candidate_gateway, "ws")
            if (upstream_http.port == candidate_http.port or
                    upstream_gateway.port == candidate_gateway.port):
                parser.error("Upstream and candidate ports must differ.")
    except ValueError:
        parser.error("Use explicit numeric loopback endpoint URLs and ports.")
    report_path = args.output
    if report_path.exists() or not report_path.parent.is_dir():
        parser.error("Select a new report path within an existing directory.")
    try:
        fixture = Fixture.load(args.credentials, args.oracle)
    except (ValueError, KeyError, TypeError, OSError) as error:
        parser.error(f"Invalid disposable fixture ({type(error).__name__}).")

    # Both stacks are seeded from the same fixture, and each request pair uses
    # the same nonce. A fresh run gets a new nonce to avoid hitting deduplication.
    nonce = int(time.time() * 1000)
    report = {"upstream": exercise(args.upstream_http.rstrip("/"), args.upstream_gateway, fixture, nonce)}
    if not args.upstream_only:
        report["candidate"] = exercise(args.candidate_http.rstrip("/"), args.candidate_gateway, fixture, nonce)
        report["differences"] = difference_paths(report["upstream"], report["candidate"])

    serial = json.dumps(report, ensure_ascii=False, indent=2)
    if any(json.dumps(fixture.credentials[role]["password"], ensure_ascii=False)[1:-1] in serial
           for role in ROLES) or TOKEN.search(serial):
        raise RuntimeError("Refusing to persist credential material.")
    private_flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL
    with os.fdopen(os.open(report_path, private_flags, 0o600), "w", encoding="utf-8") as stream:
        stream.write(serial + "\n")

    # On an incomplete flow, a skipped branch can leave no false invariant.
    # Require the full set measured by the pinned fixture as well as each value.
    expected_checks = 40
    passed = not report.get("differences")
    for target in ("upstream", "candidate"):
        if target in report:
            result = report[target]
            passing = sum(result["invariants"].values())
            total = len(result["invariants"])
            print(f"{target}: {passing}/{total} asserted invariants; {len(result['issues'])} issue(s).")
            passed = passed and passing == total == expected_checks and not result["issues"]
    if "differences" in report:
        print(f"{len(report['differences'])} normalized differences; see {report_path.name}.")
    return 0 if passed else 1


if __name__ == "__main__":
    raise SystemExit(main())
