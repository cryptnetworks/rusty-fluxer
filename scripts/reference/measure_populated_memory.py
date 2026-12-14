#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-or-later
"""Compare two disposable, equally capped Fluxer servers under the same populated guild reads."""

import argparse
import contextlib
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass
from hashlib import sha256
import json
import math
from pathlib import Path
import re
import subprocess
import threading
import time

from compare_guild_messaging import Socket, TOKEN, local_url, request
from measure_preview_memory import LocalDocker


ROLES = ("owner", "member")
COMPOSE_PROJECT = "com.docker.compose.project"
COMPOSE_SERVICE = "com.docker.compose.service"
CANDIDATE_LABEL = "org.fluxer.test.populated-owner"
CPU_LIMIT = 1_000_000_000
MEMORY_LIMIT = 1536 * 1024 * 1024
MAX_IN_FLIGHT = 4
SAMPLE_INTERVAL = 5
HEARTBEAT_INTERVAL = 12
PHASES = (("idle", 15, 0), ("normal", 30, 4), ("burst", 15, 8), ("sustained", 60, 4), ("recovery", 15, 0))

PROBE_FILES = (
    "/sys/fs/cgroup/memory.current", "/sys/fs/cgroup/memory.peak",
    "/sys/fs/cgroup/memory.stat", "/sys/fs/cgroup/memory.events",
    "/sys/fs/cgroup/memory.swap.current", "/sys/fs/cgroup/cpu.stat", "/proc/1/status",
)
MEMORY_PROBE = r"""
FILENAME ~ /memory.current$/ { print "current_bytes", $1 }
FILENAME ~ /memory.peak$/ { print "lifetime_peak_bytes", $1 }
FILENAME ~ /memory.swap.current$/ { print "swap_bytes", $1 }
FILENAME ~ /memory.stat$/ && ($1 == "anon" || $1 == "file" || $1 == "inactive_file" || $1 == "kernel") {
    print $1 "_bytes", $2
}
FILENAME ~ /memory.events$/ { print "events_" $1, $2 }
FILENAME ~ /cpu.stat$/ && ($1 == "usage_usec" || $1 == "nr_throttled" || $1 == "throttled_usec") {
    print "cpu_" $1, $2
}
FILENAME ~ /status$/ && ($1 == "VmRSS:" || $1 == "RssAnon:" || $1 == "RssFile:") {
    sub(/:$/, "", $1)
    printf "pid1_%s_bytes %.0f\n", $1, $2 * 1024
}
"""
REQUIRED_METRICS = {
    "current_bytes", "lifetime_peak_bytes", "swap_bytes", "anon_bytes", "file_bytes",
    "inactive_file_bytes", "events_oom", "events_oom_kill", "pid1_VmRSS_bytes",
}


@dataclass(frozen=True)
class Fixture:
    guild: str
    channel: str
    credentials: dict
    history_size: int

    @classmethod
    def load(cls, path, history_size):
        data = json.loads(path.read_text(encoding="utf-8"))
        ids = [data["guildId"], data["channelId"], *(data[role]["id"] for role in ROLES)]
        if any(not isinstance(i, str) or not re.fullmatch(r"[0-9]{1,20}", i) for i in ids):
            raise ValueError("Fixture IDs must be decimal strings.")
        if ids[2] == ids[3]:
            raise ValueError("Fixture must use distinct owner and member accounts.")
        for role in ROLES:
            if any(not isinstance(data[role][field], str) or not data[role][field]
                   for field in ("username", "password")):
                raise ValueError("Both fixture accounts require a username and password.")
        return cls(ids[0], ids[1], {role: data[role] for role in ROLES}, history_size)

    def path(self, kind):
        channel = "/channels/" + self.channel
        if kind == "history":
            return f"{channel}/messages?limit={self.history_size}"
        if kind == "channel":
            return channel
        return f"/guilds/{self.guild}/members/@me"

    def valid(self, kind, role, body):
        if kind == "history":
            return isinstance(body, list) and len(body) == self.history_size and all(
                isinstance(row, dict) and row.get("channel_id") == self.channel for row in body
            )
        if not isinstance(body, dict):
            return False
        if kind == "channel":
            return body.get("id") == self.channel and body.get("guild_id") == self.guild
        return (body.get("user") or {}).get("id") == self.credentials[role]["id"]


@dataclass(frozen=True)
class Target:
    label: str
    http_base: str
    gateway: str
    containers: dict
    revision: str


def inspect_container(docker, name):
    info = docker.json("container", "inspect", name)[0]
    if not info["State"]["Running"]:
        raise ValueError("Benchmark containers must be running before sampling.")
    if info["HostConfig"]["Privileged"]:
        raise ValueError("Benchmark containers must be unprivileged.")
    return info


def limits(info):
    config = info["HostConfig"]
    return config["NanoCpus"], config["Memory"], config["MemorySwap"]


def bindings(info):
    ports = info["NetworkSettings"].get("Ports") or {}
    return [bound for group in ports.values() if group for bound in group]


def inspect_target(docker, args, label):
    base = getattr(args, f"{label}_http").rstrip("/")
    gateway = getattr(args, f"{label}_gateway")
    api_url = local_url(base, "http")
    socket_url = local_url(gateway, "ws")
    if (api_url.hostname, api_url.port) != (socket_url.hostname, socket_url.port):
        raise ValueError("Each target must use the same loopback publication for HTTP and Gateway.")
    if api_url.hostname != "127.0.0.1" or socket_url.query != "v=1&encoding=json":
        raise ValueError("This workload requires 127.0.0.1 and the v1 plain JSON Gateway.")

    service = inspect_container(docker, getattr(args, f"{label}_container"))
    relay = inspect_container(docker, getattr(args, f"{label}_relay"))
    if service["Id"] == relay["Id"]:
        raise ValueError("Declare separate service and relay containers.")
    if label == "reference":
        for info, name in ((service, "upstream"), (relay, "loopback-edge")):
            labels = info["Config"].get("Labels") or {}
            if labels.get(COMPOSE_PROJECT) != args.reference_project or labels.get(COMPOSE_SERVICE) != name:
                raise ValueError("Reference containers do not match the disposable Compose project and services.")
    elif any((info["Config"].get("Labels") or {}).get(CANDIDATE_LABEL) != args.candidate_owner
             for info in (service, relay)):
        raise ValueError("Candidate containers do not match the disposable run ownership label.")

    if limits(service) != (CPU_LIMIT, MEMORY_LIMIT, MEMORY_LIMIT):
        raise ValueError("Each service must have exactly one CPU, 1536 MiB RAM and no additional swap.")
    relay_cpu, relay_ram, relay_swap = limits(relay)
    if not 0 < relay_cpu <= CPU_LIMIT or not 0 < relay_ram <= MEMORY_LIMIT or relay_swap != relay_ram:
        raise ValueError("Each relay must have a bounded CPU, memory and swap limit.")
    published = bindings(service) + bindings(relay)
    if published != [{"HostIp": "127.0.0.1", "HostPort": str(api_url.port)}]:
        raise ValueError("Expected exactly one network binding on the configured IPv4 loopback port.")

    image = docker.json("image", "inspect", service["Image"])[0]
    revision = (image["Config"].get("Labels") or {}).get("org.opencontainers.image.revision")
    if revision != getattr(args, f"{label}_revision"):
        raise ValueError("The running image must have the expected OCI revision.")
    if (image["Os"], image["Architecture"]) != ("linux", "amd64"):
        raise ValueError("This comparison requires two native Linux AMD64 images.")
    return Target(label, base, gateway, {"service": service, "relay": relay}, revision)


def sample(docker, info):
    output = docker.run("exec", info["Id"], "awk", MEMORY_PROBE, *PROBE_FILES, timeout=5)
    values = {}
    for line in output.splitlines():
        key, value = line.split()
        values[key] = int(value)
    if REQUIRED_METRICS.difference(values):
        raise RuntimeError("Container needs cgroup v2 memory accounting and PID 1 RSS.")
    values["working_set_bytes"] = max(0, values["current_bytes"] - values["inactive_file_bytes"])
    return values


def login(target, account):
    result = request(target.http_base, "POST", "/auth/login", body={
        "login": account["username"], "password": account["password"],
    })
    token = (result["body"] or {}).get("token")
    if result["status"] != 200 or not isinstance(token, str) or not TOKEN.fullmatch(token):
        raise RuntimeError(f"{target.label} returned HTTP {result['status']} during login.")
    return token


@contextlib.contextmanager
def sessions(target, fixture):
    tokens = {}
    try:
        for role in ROLES:
            tokens[role] = login(target, fixture.credentials[role])
        yield tokens
    finally:
        for token in tokens.values():
            with contextlib.suppress(OSError, RuntimeError, ValueError):
                request(target.http_base, "POST", "/auth/logout", token)


def fixture_digest(target, fixture):
    snapshots = []
    with sessions(target, fixture) as tokens:
        for role in ROLES:
            for kind in ("history", "channel", "member"):
                result = request(target.http_base, "GET", fixture.path(kind), tokens[role])
                if result["status"] != 200 or not fixture.valid(kind, role, result["body"]):
                    raise RuntimeError(f"{target.label} {kind} fixture returned unexpected HTTP {result['status']} data.")
                if kind == "history":
                    rows = result["body"]
                    snapshots.append([[row["id"], row["author"]["id"], row["content"]] for row in rows])
    return sha256(json.dumps(snapshots, separators=(",", ":"), ensure_ascii=False).encode()).hexdigest()


def open_gateway(target, fixture, role, token):
    socket = Socket(target.gateway)
    try:
        ready = socket.identify(token)["d"]
        if ready["user"]["id"] != fixture.credentials[role]["id"] or not any(
            guild["id"] == fixture.guild and not guild.get("unavailable") for guild in ready["guilds"]
        ):
            raise RuntimeError(f"{target.label} READY did not include the populated account and guild.")
        if socket.subscribe(role, fixture.guild, fixture.channel) is None:
            raise RuntimeError(f"{target.label} did not acknowledge the populated guild subscription.")
        socket.frames.clear()
        return socket
    except BaseException:
        socket.close()
        raise


def observe_gateway(socket, start, stop, metrics):
    deadline = start + HEARTBEAT_INTERVAL
    try:
        while not stop.is_set():
            if time.monotonic() >= deadline:
                before = time.monotonic()
                metrics["heartbeats_sent"] += 1
                socket.heartbeat()
                metrics["heartbeat_ack_ms"].append(round((time.monotonic() - before) * 1000, 3))
                socket.frames.clear()
                deadline += HEARTBEAT_INTERVAL
            try:
                frame = socket.receive(min(deadline, time.monotonic() + 0.25))
            except TimeoutError:
                continue
            if frame.get("op") in (7, 9):
                raise RuntimeError("Gateway requested a reconnect or invalidated the session.")
            metrics["other_gateway_frames"] += 1
    except (OSError, RuntimeError, ValueError) as error:
        metrics["error"] = type(error).__name__


def measure_request(target, fixture, tokens, index):
    kind = {6: "channel", 7: "member"}.get(index % 8, "history")
    role = ROLES[index % len(ROLES)]
    begin = time.monotonic()
    result = {"role": role, "request": kind, "http_status": None, "error": None}
    try:
        response = request(target.http_base, "GET", fixture.path(kind), tokens[role])
        result["http_status"] = response["status"]
        if response["status"] != 200 or not fixture.valid(kind, role, response["body"]):
            result["error"] = "unexpected_response"
    except (OSError, RuntimeError, ValueError, KeyError, TypeError, AttributeError) as error:
        result["error"] = type(error).__name__
        result["errno"] = getattr(error, "errno", None)
        result["winerror"] = getattr(error, "winerror", None)
    result["elapsed_ms"] = round((time.monotonic() - begin) * 1000, 3)
    return result


def percentile(values, n):
    return values[math.ceil(len(values) * n / 100) - 1] if values else None


def workload(target, fixture, tokens, duration, rate):
    started = time.monotonic()
    submitted = []
    active = set()
    skipped = 0
    with ThreadPoolExecutor(max_workers=MAX_IN_FLIGHT) as workers:
        for index in range(duration * rate):
            wait = started + index / rate - time.monotonic()
            if wait > 0:
                time.sleep(wait)
            active = {future for future in active if not future.done()}
            if len(active) == MAX_IN_FLIGHT:
                skipped += 1
                continue
            future = workers.submit(measure_request, target, fixture, tokens, index)
            active.add(future)
            submitted.append(future)
        requests = [future.result() for future in submitted]
    remaining = started + duration - time.monotonic()
    if remaining > 0:
        time.sleep(remaining)
    elapsed = time.monotonic() - started
    latency = sorted(item["elapsed_ms"] for item in requests if not item["error"])
    return {
        "offered": duration * rate, "offered_rps": rate, "seconds": round(elapsed, 3),
        "successful": len(latency), "skipped": skipped, "errors": len(requests) - len(latency),
        "successful_rps": round(len(latency) / elapsed, 3),
        "p50_ms": percentile(latency, 50), "p95_ms": percentile(latency, 95),
        "p99_ms": percentile(latency, 99), "requests": requests,
    }


def read_samples(docker, target, started, phase, data):
    for name, info in target.containers.items():
        try:
            data["samples"][name].append({
                "phase": phase, "seconds_since_start": round(time.monotonic() - started, 3),
                **sample(docker, info),
            })
        except (RuntimeError, OSError, ValueError, subprocess.TimeoutExpired) as error:
            data["errors"].append(f"{name} cgroup sample failed ({type(error).__name__}).")


def observe_memory(docker, target, started, phase, stop, data):
    while not stop.wait(SAMPLE_INTERVAL):
        read_samples(docker, target, started, phase[0], data)


def summarize_sample_series(samples):
    if not samples:
        return {}
    result = {}
    for name in ("current_bytes", "lifetime_peak_bytes", "working_set_bytes", "anon_bytes",
                 "file_bytes", "inactive_file_bytes", "pid1_VmRSS_bytes", "swap_bytes"):
        result[name] = {"first": samples[0][name], "last": samples[-1][name],
                        "sampled_peak": max(value[name] for value in samples)}
    return result


def verify_end_state(docker, target, data):
    data["end_state"] = {}
    for name, info in target.containers.items():
        final = docker.json("container", "inspect", info["Id"])[0]
        final_state = final["State"]
        start_state = info["State"]
        data["end_state"][name] = {
            "running": final_state["Running"], "oom_killed": final_state["OOMKilled"],
            "restart_count_start": info["RestartCount"], "restart_count_end": final["RestartCount"],
            "started_at_unchanged": start_state["StartedAt"] == final_state["StartedAt"],
            "health": (final_state.get("Health") or {}).get("Status"),
        }
        if (not final_state["Running"] or final_state["OOMKilled"]
                or start_state["StartedAt"] != final_state["StartedAt"]
                or info["RestartCount"] != final["RestartCount"]):
            data["errors"].append(f"{name} exited, was OOM-killed, or restarted.")
        samples = data["samples"][name]
        if samples and any(value["events_oom"] or value["events_oom_kill"] for value in samples):
            data["errors"].append(f"{name} reported cgroup OOM activity.")


def measure(docker, target, fixture, data):
    data.update({
        "revision": target.revision, "limits": {name: dict(zip(("cpu_nanos", "memory_bytes", "memory_swap_bytes"),
                                                               limits(info)))
                                                  for name, info in target.containers.items()},
        "phases": {}, "samples": {"service": [], "relay": []}, "errors": [],
        "gateway": {role: {"heartbeats_sent": 0, "heartbeat_ack_ms": [], "other_gateway_frames": 0}
                    for role in ROLES},
    })
    stop = threading.Event()
    phase = ["idle"]
    observers = []
    with sessions(target, fixture) as tokens, contextlib.ExitStack() as closing:
        sockets = {}
        for role in ROLES:
            sockets[role] = open_gateway(target, fixture, role, tokens[role])
            closing.callback(sockets[role].close)

        started = time.monotonic()
        read_samples(docker, target, started, phase[0], data)
        observers.append(threading.Thread(target=observe_memory, args=(docker, target, started, phase, stop, data)))
        for role in ROLES:
            observers.append(threading.Thread(target=observe_gateway,
                                              args=(sockets[role], started, stop, data["gateway"][role])))
        for observer in observers:
            observer.start()
        try:
            for name, seconds, rate in PHASES:
                phase[0] = name
                data["phases"][name] = workload(target, fixture, tokens, seconds, rate)
            data["recovery_requests"] = [measure_request(target, fixture, tokens, index) for index in range(2)]
        finally:
            stop.set()
            for observer in observers:
                observer.join()
            read_samples(docker, target, started, "recovery", data)

        for role in ROLES:
            try:
                proof = time.monotonic()
                sockets[role].heartbeat()
                data["gateway"][role]["recovery_ack_ms"] = round((time.monotonic() - proof) * 1000, 3)
            except (RuntimeError, ValueError, OSError) as error:
                data["gateway"][role]["recovery_error"] = type(error).__name__

    data["memory"] = {name: summarize_sample_series(samples) for name, samples in data["samples"].items()}
    if any(result["offered"] != result["successful"] for result in data["phases"].values()):
        data["errors"].append("One or more scheduled requests failed or were dropped.")
    if any(result["error"] for result in data["recovery_requests"]):
        data["errors"].append("Authenticated history recovery probe failed.")
    for role, result in data["gateway"].items():
        if (result.get("error") or result.get("recovery_error") or not result["heartbeat_ack_ms"]
                or len(result["heartbeat_ack_ms"]) != result["heartbeats_sent"]):
            data["errors"].append(f"{role} Gateway did not stay connected and acknowledge heartbeats.")
    verify_end_state(docker, target, data)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--context", required=True, help="Local Docker context")
    parser.add_argument("--credentials", required=True, type=Path, help="Disposable populated guild credential JSON")
    parser.add_argument("--history-size", type=int, default=3, choices=range(1, 11), help="Stable history window for both services")
    parser.add_argument("--reference-project", required=True, help="Uniquely named disposable Compose project")
    parser.add_argument("--candidate-owner", required=True, help=f"Value of the candidate {CANDIDATE_LABEL} label")
    for label in ("reference", "candidate"):
        parser.add_argument(f"--{label}-http", required=True, help="Numeric loopback API base")
        parser.add_argument(f"--{label}-gateway", required=True, help="Numeric loopback v1 JSON WebSocket URL")
        parser.add_argument(f"--{label}-container", required=True, help="Owned primary container name or ID")
        parser.add_argument(f"--{label}-relay", required=True, help="Owned loopback relay container name or ID")
        parser.add_argument(f"--{label}-revision", required=True, help="Full Git revision from the OCI image label")
    parser.add_argument("--output", required=True, type=Path, help="New output report path")
    args = parser.parse_args()
    if args.output.exists() or not args.output.parent.is_dir():
        parser.error("Use a new report filename within an existing directory.")
    if not re.fullmatch(r"forge-[a-z0-9-]{10,62}", args.reference_project):
        parser.error("Supply the unique disposable reference project name (forge-*).")
    if not re.fullmatch(r"[0-9a-f]{24,64}", args.candidate_owner):
        parser.error("The candidate ownership label must contain 24–64 lowercase hex characters.")
    if any(not re.fullmatch(r"[0-9a-f]{40}", revision) for revision in (args.reference_revision, args.candidate_revision)):
        parser.error("Supply both exact OCI source revisions as 40-character lowercase Git hashes.")

    report = {
        "fixture_matches": False, "history_size": args.history_size,
        "load": "6 history, 1 channel detail, 1 current member read per 8 HTTP requests, alternating accounts",
        "gateway_connections": len(ROLES), "max_http_in_flight": MAX_IN_FLIGHT,
        "sample_interval_seconds": SAMPLE_INTERVAL,
        "sampler": "One short-lived awk process inside each observed cgroup, including relay cgroups",
        "peak_scope": "memory.peak covers container lifetime; sampled current peak only covers timed workload",
        "errors": [],
    }
    try:
        docker = LocalDocker(args.context)
        engine = docker.json("version", "--format", "{{json .Server}}")
        cgroup_version = docker.run("info", "--format", "{{.CgroupVersion}}")
        if engine["Arch"] not in ("amd64", "x86_64") or cgroup_version != "2":
            raise ValueError("Native AMD64 Docker Linux and cgroup v2 are required for this comparison.")
        report["runtime"] = {"docker_engine_version": engine["Version"], "architecture": "amd64",
                             "cgroup_version": cgroup_version}
        reference = inspect_target(docker, args, "reference")
        candidate = inspect_target(docker, args, "candidate")
        if local_url(reference.http_base, "http").port == local_url(candidate.http_base, "http").port:
            raise ValueError("The reference and candidate must have distinct loopback publications.")
        if limits(reference.containers["relay"]) != limits(candidate.containers["relay"]):
            raise ValueError("Both relay containers must use the same resource caps.")
        fixture = Fixture.load(args.credentials, args.history_size)
        report["fixture_matches"] = fixture_digest(reference, fixture) == fixture_digest(candidate, fixture)
        if not report["fixture_matches"]:
            raise ValueError("The populated history differs between the two services.")
        for target in (reference, candidate):
            print(f"{target.label}: starting timed workload", flush=True)
            result = report[target.label] = {}
            try:
                measure(docker, target, fixture, result)
            except (OSError, RuntimeError, ValueError, KeyError, TypeError, AttributeError, subprocess.TimeoutExpired) as error:
                result.setdefault("errors", []).append(f"Workload setup or evidence capture failed ({type(error).__name__}).")
            print(f"{target.label}: timed workload finished", flush=True)
    except KeyboardInterrupt:
        report["errors"].append("Benchmark interrupted.")
    except (OSError, RuntimeError, ValueError, KeyError, TypeError, AttributeError, subprocess.TimeoutExpired) as error:
        suffix = f": {error}" if type(error) in (ValueError, RuntimeError) else ""
        report["errors"].append(f"Benchmark preflight failed ({type(error).__name__}){suffix}.")

    with args.output.open("x", encoding="utf-8") as stream:
        json.dump(report, stream, indent=2)
        stream.write("\n")
    passed = not report["errors"] and all(label in report and not report[label]["errors"]
                                          for label in ("reference", "candidate"))
    for error in report["errors"]:
        print(error)
    for label in ("reference", "candidate"):
        if label in report:
            for error in report[label]["errors"]:
                print(f"{label}: {error}")
            for name in ("normal", "burst", "sustained"):
                if name in report[label]["phases"]:
                    result = report[label]["phases"][name]
                    print(f"{label} {name}: {result['successful']}/{result['offered']} requests, p95 {result['p95_ms']} ms")
    return 0 if passed else 1


if __name__ == "__main__":
    raise SystemExit(main())
