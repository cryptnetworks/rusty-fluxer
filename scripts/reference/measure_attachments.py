#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-or-later
"""Measure bounded plain-text attachment traffic on an existing disposable Compose project."""

import argparse
from concurrent.futures import ThreadPoolExecutor
from contextlib import ExitStack
from dataclasses import dataclass
import json
import math
from pathlib import Path
import re
import secrets
import subprocess
import sys
import threading
import time

from compare_attachments import (
    Api, CheckFailed, FILENAME, attachment_from, attachment_route, check,
    cleanup_message, connect, load_json, login, sha256, snowflake, target_channel,
)
from compare_guild_messaging import local_url
from measure_preview_memory import LocalDocker


SERVICES = {"rust": "rusty-fluxer", "postgres": "postgres", "edge": "web"}
PROJECT = "com.docker.compose.project"
SERVICE = "com.docker.compose.service"
SIZES = (256 * 1024, 1024 * 1024)
LOAD_SECONDS = 30
QUIET_SECONDS = 10
SAMPLE_SECONDS = 5
BURST_SLOT = 15
MAX_IN_FLIGHT = 2
PROBE_FILES = tuple("/sys/fs/cgroup/" + name for name in (
    "memory.current", "memory.peak", "memory.stat", "memory.events",
))
MEMORY_PROBE = r"""
FILENAME ~ /memory.current$/ { print "current_bytes", $1 }
FILENAME ~ /memory.peak$/ { print "lifetime_peak_bytes", $1 }
FILENAME ~ /memory.stat$/ && ($1 == "anon" || $1 == "file" || $1 == "inactive_file") { print $1 "_bytes", $2 }
FILENAME ~ /memory.events$/ && ($1 == "oom" || $1 == "oom_kill" || $1 == "oom_group_kill") { print $1, $2 }
"""
SAMPLE_FIELDS = (
    "current_bytes", "lifetime_peak_bytes", "anon_bytes", "file_bytes", "inactive_file_bytes",
    "working_set_bytes",
)
ERRORS = (CheckFailed, OSError, RuntimeError, ValueError, KeyError, TypeError,
          AttributeError, subprocess.TimeoutExpired)


@dataclass(frozen=True)
class FixtureFile:
    payload: bytes
    digest: str

    @classmethod
    def make(cls, size):
        line = f"Rusty Fluxer attachment benchmark synthetic text for a {size} byte file.\n".encode()
        payload = (line * (size // len(line) + 1))[:size]
        return cls(payload, sha256(payload))


def inspect(docker, container):
    rows = json.loads(docker.run("container", "inspect", container, timeout=7))
    check(len(rows) == 1 and rows[0]["Id"] == container, "Expected the same immutable container ID")
    return rows[0]


def state(info):
    process = info["State"]
    limits = info["HostConfig"]
    return {
        "running": process["Running"],
        "oom_killed": process["OOMKilled"],
        "started_at": process["StartedAt"],
        "restart_count": info["RestartCount"],
        "cpu_limit_nanos": limits["NanoCpus"],
        "memory_limit_bytes": limits["Memory"],
        "memory_and_swap_limit_bytes": limits["MemorySwap"],
    }


def inspect_project(docker, project, api_port):
    check(docker.run("info", "--format", "{{.CgroupVersion}}", timeout=7) == "2",
          "This measurement requires cgroup v2")
    containers = {}
    bindings = []
    for role, service in SERVICES.items():
        ids = docker.run(
            "container", "ls", "--all", "--quiet", "--no-trunc",
            "--filter", f"label={PROJECT}={project}", "--filter", f"label={SERVICE}={service}",
            timeout=7,
        ).splitlines()
        check(len(ids) == 1 and re.fullmatch(r"[a-f0-9]{64}", ids[0]),
              "Expected one immutable container for each of the three exact Compose services")
        info = inspect(docker, ids[0])
        labels = info["Config"].get("Labels") or {}
        check(labels.get(PROJECT) == project and labels.get(SERVICE) == service,
              "Container ownership differs from the selected Compose project")
        host = info["HostConfig"]
        check(info["State"]["Running"] and not host["Privileged"] and host["NetworkMode"] != "host",
              "The selected containers must run unprivileged on an isolated network")
        config = state(info)
        check(config["cpu_limit_nanos"] > 0 and config["memory_limit_bytes"] > 0,
              "The selected containers need explicit CPU and memory limits")
        containers[role] = (ids[0], config)
        ports = info["NetworkSettings"].get("Ports") or {}
        published = [binding for group in ports.values() if group for binding in group]
        check(role != "postgres" or not published, "The benchmark database must have no host publication")
        bindings.extend(published)
    check(len({entry[0] for entry in containers.values()}) == len(SERVICES),
          "Expected three distinct Compose containers")
    check(all(binding["HostIp"] == "127.0.0.1" for binding in bindings)
          and sum(binding["HostPort"] == str(api_port) for binding in bindings) == 1,
          "Match the API port to the Compose publication and bind all ports to 127.0.0.1")
    return containers


def sample(docker, container):
    fields = {}
    output = docker.run("exec", container, "awk", MEMORY_PROBE, *PROBE_FILES, timeout=5)
    for row in output.splitlines():
        key, value = row.split()
        fields[key] = int(value)
    required = {*SAMPLE_FIELDS, "oom", "oom_kill"} - {"working_set_bytes"}
    check(required <= fields.keys() and all(value >= 0 for value in fields.values()),
          "The container did not return complete cgroup v2 memory statistics")
    fields["working_set_bytes"] = max(0, fields["current_bytes"] - fields["inactive_file_bytes"])
    return fields


def record_memory(docker, containers, started, phase, stop, samples, failures):
    with ThreadPoolExecutor(max_workers=len(containers)) as workers:
        while not stop.is_set():
            label = phase[0]
            elapsed = round(time.monotonic() - started, 3)
            results = {role: workers.submit(sample, docker, item[0]) for role, item in containers.items()}
            for role, future in results.items():
                try:
                    values = future.result()
                except ERRORS as error:
                    failures.append({"phase": label, "service": role, "error": type(error).__name__})
                else:
                    samples[role].append({"phase": label, "elapsed_s": elapsed, **values})
            stop.wait(SAMPLE_SECONDS)


def multipart(payload, nonce):
    boundary = "attachment-benchmark-" + secrets.token_hex(16)
    metadata = json.dumps({"nonce": nonce, "attachments": [{"id": 0, "filename": FILENAME}]},
                          separators=(",", ":"))
    body = b"".join((
        f"--{boundary}\r\nContent-Disposition: form-data; name=\"payload_json\"\r\n\r\n{metadata}\r\n".encode(),
        (f"--{boundary}\r\nContent-Disposition: form-data; name=\"files[0]\"; "
         f"filename=\"{FILENAME}\"\r\nContent-Type: text/plain\r\n\r\n").encode(),
        payload, f"\r\n--{boundary}--\r\n".encode(),
    ))
    return body, "multipart/form-data; boundary=" + boundary


def upload(api, stack, token, owner, channel, fixture):
    started = time.monotonic()
    size = len(fixture.payload)
    result = {"operation": "upload", "payload_bytes": size, "status": None, "error": None}
    path = None
    try:
        nonce = secrets.token_hex(12)
        body, content_type = multipart(fixture.payload, nonce)
        messages = f"/channels/{channel}/messages"
        status, message = api.json("POST", messages, token, body=body, content_type=content_type)
        result["status"] = status
        if status != 200:
            result["error"] = "unexpected_status"
        else:
            check(isinstance(message, dict) and message.get("channel_id") == channel
                  and message.get("nonce") == nonce and (message.get("author") or {}).get("id") == owner,
                  "Upload returned an unexpected message identity")
            message_id = snowflake(message.get("id"))
            stack.callback(cleanup_message, api, messages + "/" + message_id, token)
            attachment = attachment_from(message)
            check(attachment.get("size") == size and attachment.get("filename") == FILENAME
                  and attachment.get("content_type") == "text/plain", "Upload returned incorrect attachment metadata")
            path = attachment_route(attachment, channel, message_id)
    except ERRORS as error:
        result["error"] = type(error).__name__
    result["elapsed_ms"] = round((time.monotonic() - started) * 1000, 3)
    return result, path


def read(api, token, fixture, path):
    started = time.monotonic()
    size = len(fixture.payload)
    result = {"operation": "download", "payload_bytes": size, "status": None, "error": None}
    try:
        status, _, body = api.request("GET", path, token)
        result["status"] = status
        result["downloaded_bytes"] = len(body)
        if status != 200:
            result["error"] = "unexpected_status"
        elif len(body) != size or sha256(body) != fixture.digest:
            result["error"] = "bytes_or_checksum_mismatch"
    except ERRORS as error:
        result["error"] = type(error).__name__
    result["elapsed_ms"] = round((time.monotonic() - started) * 1000, 3)
    return result


def paired_read(barrier, api, token, fixture, path):
    barrier.wait(timeout=2)
    return {**read(api, token, fixture, path), "burst": True}


def workload(api, stack, token, owner, channel, socket, fixtures, paths, results, seconds):
    started = time.monotonic()
    missed = 0
    pending_check = None
    with ThreadPoolExecutor(max_workers=MAX_IN_FLIGHT) as workers:
        for slot in range(seconds):
            due = started + slot
            delay = due - time.monotonic()
            if delay > 0:
                time.sleep(delay)
            elif time.monotonic() >= due + 1 and slot != BURST_SLOT:
                missed += 1
                continue
            if slot and slot % 20 == 0:
                socket.heartbeat()
            size = SIZES[slot % len(SIZES)]
            if slot == BURST_SLOT:
                barrier = threading.Barrier(MAX_IN_FLIGHT)
                pair = [workers.submit(paired_read, barrier, api, token, fixtures[amount], paths[amount])
                        for amount in SIZES]
                results.extend(future.result() for future in pair)
                pending_check = None
                socket.heartbeat()
            elif slot % LOAD_SECONDS in (6, 21):
                record, path = upload(api, stack, token, owner, channel, fixtures[size])
                results.append(record)
                if path:
                    paths[size] = path
                    pending_check = size
            else:
                # Verify the latest timed upload on the next available read slot.
                size = pending_check or size
                results.append(read(api, token, fixtures[size], paths[size]))
                pending_check = None
    time.sleep(max(0, started + seconds - time.monotonic()))
    check(pending_check is None, "A timed upload missed its checksum read")
    return round(time.monotonic() - started, 3), missed


def latency(records, elapsed):
    good = sorted(row["elapsed_ms"] for row in records if row["error"] is None)
    return {
        "requests": len(records), "successful": len(good), "errors": len(records) - len(good),
        "successful_rps": round(len(good) / elapsed, 3),
        "p95_ms": good[math.ceil(len(good) * 0.95) - 1] if good else None,
    }


def summarize_services(docker, containers, samples, errors):
    services = {}
    for role, (container, initial) in containers.items():
        observed = samples[role]
        check(observed, "Expected at least one memory sample per container")
        final = state(inspect(docker, container))
        events = {name: observed[-1][name] - observed[0][name] for name in ("oom", "oom_kill")}
        if "oom_group_kill" in observed[0] and "oom_group_kill" in observed[-1]:
            events["oom_group_kill"] = observed[-1]["oom_group_kill"] - observed[0]["oom_group_kill"]
        if any(events.values()) or initial["oom_killed"] or final["oom_killed"]:
            errors.append(f"OOM evidence changed for {role}")
        if not final["running"] or final["restart_count"] != initial["restart_count"] \
                or final["started_at"] != initial["started_at"]:
            errors.append(f"The {role} container stopped or restarted")
        memory = {}
        for phase in ("idle", "load", "recovery"):
            rows = [item for item in observed if item["phase"] == phase]
            if rows:
                memory[phase] = {field: max(row[field] for row in rows) for field in SAMPLE_FIELDS}
            else:
                errors.append(f"Missing {role} memory samples for {phase}")
        services[role] = {"initial_state": initial, "final_state": final, "oom_event_delta": events,
                          "sampled_phase_max": memory}
    return services


def measure(args, report):
    api_url, gateway_url = local_url(args.api, "http"), local_url(args.gateway, "ws")
    check(api_url.hostname == gateway_url.hostname == "127.0.0.1" and api_url.port == gateway_url.port,
          "The API and Gateway must share one explicit IPv4 loopback publication")
    check(gateway_url.query == "v=1&encoding=json", "Use the v1 plain JSON Gateway")
    docker = LocalDocker(args.context)
    containers = inspect_project(docker, args.project, api_url.port)
    credentials = load_json(args.credentials, "Credential fixture")
    api = Api(args.api)
    fixtures = {size: FixtureFile.make(size) for size in SIZES}
    paths = {}
    with ExitStack() as stack:
        token, owner = login(api, stack, credentials, args.credentials.parent, "owner")
        guild, channel = target_channel(args, api, token, owner, credentials)
        socket = connect(stack, args.gateway, (token, owner), "owner", guild, channel)
        for size, fixture in fixtures.items():
            result, path = upload(api, stack, token, owner, channel, fixture)
            check(path is not None, f"Preparing the {size}-byte fixture failed, HTTP {result['status']}")
            check(read(api, token, fixture, path)["error"] is None, "Prepared fixture failed checksum verification")
            paths[size] = path
        phase = ["idle"]
        stop = threading.Event()
        sample_failures = report["sampling_errors"]
        samples = {role: [] for role in containers}
        observer = threading.Thread(target=record_memory, args=(
            docker, containers, time.monotonic(), phase, stop, samples, sample_failures,
        ))
        observer.start()
        requests = report["requests"]
        try:
            time.sleep(QUIET_SECONDS)
            socket.heartbeat()
            phase[0] = "load"
            elapsed, missed = workload(
                api, stack, token, owner, channel, socket, fixtures, paths, requests, args.seconds,
            )
            phase[0] = "recovery"
            time.sleep(QUIET_SECONDS)
            socket.heartbeat()
        finally:
            stop.set()
            observer.join()
            report["raw_memory_samples"] = samples

        report["workload"] = {
            "elapsed_seconds": elapsed, "planned_requests": args.seconds + 1, "skipped_slots": missed,
            **latency(requests, elapsed),
            "by_operation_and_payload": {
                f"{kind}_{size}": latency([row for row in requests
                                           if row["operation"] == kind and row["payload_bytes"] == size], elapsed)
                for kind in ("upload", "download") for size in SIZES
            },
        }
        errors = report["errors"]
        report["services"] = summarize_services(docker, containers, samples, errors)
        if missed or len(requests) != args.seconds + 1 or any(row["error"] for row in requests):
            errors.append("An attachment request failed or missed its scheduled load slot")
        if sample_failures:
            errors.append("A cgroup memory sample failed")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--context", default="desktop-linux", help="Local Docker context")
    parser.add_argument("--project", required=True, help="Exact disposable Compose project label")
    parser.add_argument("--api", required=True, help="Numeric loopback HTTP API base including /v1 when used")
    parser.add_argument("--gateway", required=True, help="Numeric loopback plain JSON Gateway URL")
    parser.add_argument("--credentials", type=Path, required=True, help="Private JSON with owner credentials")
    parser.add_argument("--guild-id", required=True, help="Existing disposable guild ID")
    parser.add_argument("--channel-id", required=True, help="Existing disposable text channel ID")
    parser.add_argument("--report", type=Path, required=True, help="New sanitized JSON report path")
    parser.add_argument("--seconds", type=int, choices=(30, 120), default=LOAD_SECONDS,
                        help="Use the 30-second smoke or 120-second sustained run")
    parser.set_defaults(create_guild=False)
    args = parser.parse_args()
    if not re.fullmatch(r"[a-z0-9][a-z0-9_-]{0,62}", args.project):
        parser.error("Supply an exact lowercase Compose project label")
    if args.report.exists() or not args.report.parent.is_dir():
        parser.error("Choose a new report file in an existing directory")
    report = {
        "idle_seconds": QUIET_SECONDS, "planned_load_seconds": args.seconds, "recovery_seconds": QUIET_SECONDS,
        "max_in_flight": MAX_IN_FLIGHT, "sample_interval_seconds": SAMPLE_SECONDS,
        "sampler": "One short-lived awk process inside each observed cgroup per sample",
        "peak_scope": "memory.peak includes container lifetime; other phase peaks are sampled values",
        "setup": "Two known-size uploads and checksum reads before the timed idle phase",
        "sampling_errors": [], "errors": [], "requests": [],
    }
    try:
        measure(args, report)
    except KeyboardInterrupt:
        report["errors"].append("Measurement interrupted")
    except CheckFailed as error:
        report["errors"].append(str(error))
    except ERRORS as error:
        report["errors"].append(f"Measurement failed ({type(error).__name__})")
    with args.report.open("x", encoding="utf-8") as output:
        json.dump(report, output, indent=2)
        output.write("\n")
    summary = {"workload": report.get("workload"), "errors": report["errors"]}
    print(json.dumps(summary, indent=2), file=sys.stderr if report["errors"] else sys.stdout)
    return int(bool(report["errors"]))


if __name__ == "__main__":
    raise SystemExit(main())
