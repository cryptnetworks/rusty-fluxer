# SPDX-License-Identifier: AGPL-3.0-or-later
"""Measure a local discovery-only preview image with a bounded loopback workload."""

import argparse
from concurrent.futures import ThreadPoolExecutor
import http.client
import json
import math
import os
from pathlib import Path
import re
import secrets
import signal
import subprocess
import threading
import time
from urllib.parse import urlsplit


CONTAINER_PORT = "8088/tcp"
OWNER_LABEL = "org.fluxer.test.owner"
MEMORY_LIMIT_BYTES = 256 * 1024 * 1024
MAX_CONCURRENT = 4
SAMPLE_INTERVAL = 5
PHASES = (("idle", 15, 0), ("normal", 45, 8), ("burst", 15, 16), ("sustained", 90, 8), ("recovery", 15, 0))
DISCOVERY = "/.well-known/fluxer"
OPENAPI = "/openapi.json"
ARCHITECTURES = {"x86_64": "amd64", "aarch64": "arm64"}

# On cgroup v2 the usual Docker working-set approximation is memory.current
# minus inactive_file. Report anon usage and process RSS independently.
MEMORY_PROBE = r"""
FILENAME ~ /memory.current$/ { print "cgroup_current_bytes", $1 }
FILENAME ~ /memory.peak$/ { print "cgroup_peak_bytes", $1 }
FILENAME ~ /memory.stat$/ && ($1 == "anon" || $1 == "inactive_file") { print "cgroup_" $1 "_bytes", $2 }
FILENAME ~ /memory.events$/ { print "cgroup_events_" $1, $2 }
FILENAME ~ /cpu.stat$/ && ($1 == "usage_usec" || $1 == "nr_throttled" || $1 == "throttled_usec") { print "cgroup_cpu_" $1, $2 }
FILENAME ~ /status$/ && ($1 == "VmRSS:" || $1 == "RssAnon:" || $1 == "RssFile:") {
  sub(/:$/, "", $1)
  printf "process_%s_bytes %.0f\n", $1, $2 * 1024
}
"""
PROBE_FILES = (
    "/sys/fs/cgroup/memory.current",
    "/sys/fs/cgroup/memory.peak",
    "/sys/fs/cgroup/memory.stat",
    "/sys/fs/cgroup/memory.events",
    "/sys/fs/cgroup/cpu.stat",
    "/proc/1/status",
)
REQUIRED_METRICS = {
    "cgroup_current_bytes", "cgroup_peak_bytes", "cgroup_anon_bytes", "cgroup_inactive_file_bytes",
    "cgroup_events_oom", "cgroup_events_oom_kill", "process_VmRSS_bytes",
}


class LocalDocker:
    def __init__(self, context):
        self.command = ["docker", "--context", context]
        data = self.json("context", "inspect", context)[0]
        connection = urlsplit(data["Endpoints"]["docker"]["Host"])
        local_socket = (
            (connection.scheme == "npipe" and connection.path.startswith("//./pipe/"))
            or (connection.scheme == "unix" and not connection.netloc and connection.path.startswith("/"))
        )
        if not local_socket:
            raise ValueError("Select a local Docker context backed by a Unix socket or Windows named pipe.")

    def run(self, *args, timeout=20):
        result = subprocess.run(
            [*self.command, *args], capture_output=True, text=True, encoding="utf-8", timeout=timeout,
        )
        if result.returncode:
            raise RuntimeError(result.stderr.strip() or f"Docker command failed with code {result.returncode}.")
        return result.stdout.strip()

    def json(self, *args):
        return json.loads(self.run(*args))


def request(port, path):
    started = time.monotonic()
    conn = http.client.HTTPConnection("127.0.0.1", port, timeout=3)
    response = None
    error = None
    errno = None
    windows_error = None
    size = 0
    try:
        conn.request("GET", path)
        response = conn.getresponse()
        size = len(response.read())
    except (OSError, http.client.HTTPException) as failure:
        error = type(failure).__name__
        errno = getattr(failure, "errno", None)
        windows_error = getattr(failure, "winerror", None)
    finally:
        conn.close()
    return {
        "path": path,
        "status": response.status if response else None,
        "error": error,
        "errno": errno,
        "windows_error": windows_error,
        "bytes": size,
        "elapsed_ms": round((time.monotonic() - started) * 1000, 3),
    }


def wait_for_preview(port):
    started = time.monotonic()
    while time.monotonic() - started < 25:
        result = request(port, DISCOVERY)
        if result["status"] == 200 and not result["error"] and result["bytes"]:
            spec = request(port, OPENAPI)
            if spec["status"] == 200 and not spec["error"] and spec["bytes"]:
                return round(time.monotonic() - started, 3)
        time.sleep(0.25)
    raise RuntimeError("The default preview did not serve discovery and OpenAPI within 25 seconds.")


def workload(port, seconds, rate):
    started = time.monotonic()
    submitted = []
    pending = set()
    missed = 0
    with ThreadPoolExecutor(max_workers=MAX_CONCURRENT) as workers:
        for index in range(seconds * rate):
            delay = started + index / rate - time.monotonic()
            if delay > 0:
                time.sleep(delay)
            pending = {future for future in pending if not future.done()}
            if len(pending) >= MAX_CONCURRENT:
                missed += 1
                continue
            path = OPENAPI if index % 8 == 7 else DISCOVERY
            future = workers.submit(request, port, path)
            pending.add(future)
            submitted.append(future)
        raw = [future.result() for future in submitted]
    remaining = started + seconds - time.monotonic()
    if remaining > 0:
        time.sleep(remaining)
    elapsed = time.monotonic() - started
    good = [item for item in raw if item["status"] == 200 and not item["error"] and item["bytes"]]
    ordered = sorted(item["elapsed_ms"] for item in good)
    return {
        "seconds": round(elapsed, 3),
        "target_rps": rate,
        "offered": seconds * rate,
        "skipped_inflight_limit": missed,
        "successful": len(good),
        "errors": len(raw) - len(good),
        "successful_rps": round(len(good) / elapsed, 3),
        "p95_ms": ordered[math.ceil(0.95 * len(ordered)) - 1] if ordered else None,
        "requests": raw,
    }


def sample_memory(docker, container):
    output = docker.run("exec", container, "/bin/busybox", "awk", MEMORY_PROBE, *PROBE_FILES, timeout=5)
    metrics = {}
    for line in output.splitlines():
        key, value = line.split()
        metrics[key] = int(value)
    if REQUIRED_METRICS.difference(metrics):
        raise RuntimeError("This benchmark needs cgroup v2 memory.peak, memory.stat, memory.events, and process RSS.")
    metrics["cgroup_working_set_bytes"] = max(
        0, metrics["cgroup_current_bytes"] - metrics["cgroup_inactive_file_bytes"],
    )
    return metrics


def record_memory(docker, container, context, started, stop, snapshots, failures):
    while not stop.is_set():
        phase = context["phase"]
        try:
            sample = sample_memory(docker, container)
        except (RuntimeError, subprocess.TimeoutExpired, ValueError) as error:
            failures.append({"phase": phase, "error": str(error)})
        else:
            snapshots.append({"phase": phase, "elapsed_s": round(time.monotonic() - started, 3), **sample})
        stop.wait(SAMPLE_INTERVAL)


def summarize_memory(samples):
    keys = (
        "process_VmRSS_bytes", "cgroup_anon_bytes", "cgroup_working_set_bytes",
        "cgroup_current_bytes", "cgroup_peak_bytes",
    )
    return {field: max(sample[field] for sample in samples) for field in keys}


def owned_container(docker, name, owner, retry):
    deadline = time.monotonic() + (3 if retry else 0)
    while True:
        ids = docker.run("container", "ls", "--all", "--quiet", "--no-trunc",
                         "--filter", f"label={OWNER_LABEL}={owner}", timeout=5).splitlines()
        if ids:
            if len(ids) != 1:
                raise RuntimeError("The benchmark container ownership label is ambiguous.")
            actual = docker.json("container", "inspect", ids[0])[0]
            if actual["Name"] != "/" + name or actual["Config"]["Labels"].get(OWNER_LABEL) != owner:
                raise RuntimeError("The container name and measurement ownership label do not match.")
            return actual["Id"]
        if time.monotonic() >= deadline:
            return None
        time.sleep(0.25)


def measure(docker, args, report, image_id):
    container = None
    owner = secrets.token_hex(16)
    name = "forge-rusty-fluxer-memory-" + args.platform + "-" + owner[:10]
    create_attempted = False
    observer = None
    stop = threading.Event()
    phases = report["phases"]
    samples = report["samples"]
    errors = report["errors"]
    try:
        create_attempted = True
        container = docker.run(
            "container", "create", "--pull", "never", "--platform", "linux/" + args.platform,
            "--name", name, "--label", "org.fluxer.test=preview-memory", "--label", f"{OWNER_LABEL}={owner}",
            "--cpus", args.cpus, "--memory", str(MEMORY_LIMIT_BYTES), "--memory-swap", str(MEMORY_LIMIT_BYTES),
            "--pids-limit", "64", "--cgroupns", "private", "--restart", "no",
            "--read-only", "--cap-drop", "ALL", "--security-opt", "no-new-privileges",
            "--publish", "127.0.0.1::" + CONTAINER_PORT, image_id,
            timeout=25,
        )
        if owned_container(docker, name, owner, retry=False) != container:
            raise RuntimeError("Docker did not create the expected owned benchmark container.")
        docker.run("container", "start", container, timeout=25)
        running = docker.json("container", "inspect", container)[0]
        if running["Image"] != image_id:
            raise RuntimeError("The running container does not use the inspected preview image ID.")
        published = running["NetworkSettings"]["Ports"]
        bindings = published.get(CONTAINER_PORT, [])
        if len(published) != 1 or len(bindings) != 1 or bindings[0]["HostIp"] != "127.0.0.1":
            raise RuntimeError("Expected exactly one ephemeral port on numeric loopback.")
        host = running["HostConfig"]
        if (
            host["NanoCpus"] != int(float(args.cpus) * 1_000_000_000)
            or host["Memory"] != MEMORY_LIMIT_BYTES or host["MemorySwap"] != MEMORY_LIMIT_BYTES
        ):
            raise RuntimeError("Docker did not apply the expected CPU and memory limits.")
        if running["Config"]["User"] != "65532:65532":
            raise RuntimeError("The preview container is not using the packaged nonroot identity.")
        port = int(bindings[0]["HostPort"])
        report["startup_seconds"] = wait_for_preview(port)
        context = {"phase": "idle"}
        started = time.monotonic()
        samples.append({"phase": "idle", "elapsed_s": 0, **sample_memory(docker, container)})
        observer = threading.Thread(
            target=record_memory, args=(docker, container, context, started, stop, samples, errors),
        )
        observer.start()
        for phase, seconds, rate in PHASES:
            context["phase"] = phase
            phases[phase] = workload(port, seconds, rate)
        stop.set()
        observer.join()
        observer = None
        samples.append({"phase": "recovery", "elapsed_s": round(time.monotonic() - started, 3),
                        **sample_memory(docker, container)})
        report["peak"] = summarize_memory(samples)
        budgets = {
            "cgroup_peak_bytes": args.max_cgroup_peak_mib,
            "cgroup_working_set_bytes": args.max_working_set_mib,
        }
        report["budget_checks"] = {}
        for metric, max_mib in budgets.items():
            if max_mib is None:
                continue
            limit = max_mib * 1024 * 1024
            passed = report["peak"][metric] <= limit
            report["budget_checks"][metric] = {"limit_bytes": limit, "passed": passed}
            if not passed:
                errors.append({"phase": "budget", "error": f"{metric} exceeded {max_mib} MiB."})
        report["recovery_probe"] = request(port, DISCOVERY)
        finished = docker.json("container", "inspect", container)[0]
        state = finished["State"]
        report["container_state_before_cleanup"] = {
            "running": state["Running"], "oom_killed": state["OOMKilled"],
            "restart_count": finished["RestartCount"], "health": state.get("Health", {}).get("Status"),
        }
        if not state["Running"] or state["OOMKilled"] or finished["RestartCount"]:
            errors.append({"phase": "recovery", "error": "The container exited, was OOM-killed, or restarted."})
        if any(sample["cgroup_events_oom"] or sample["cgroup_events_oom_kill"] for sample in samples):
            errors.append({"phase": "runtime", "error": "Cgroup memory events recorded OOM activity."})
        if report["recovery_probe"]["status"] != 200 or report["recovery_probe"]["error"]:
            errors.append({"phase": "recovery", "error": "Discovery failed after the recovery period."})
        if any(outcome["errors"] or outcome["skipped_inflight_limit"] for outcome in phases.values()):
            errors.append({"phase": "workload", "error": "Some requests failed or did not fit the concurrency bound."})
    finally:
        stop.set()
        if observer is not None:
            observer.join()
        if create_attempted:
            try:
                actual_id = owned_container(docker, name, owner, retry=container is None)
                if actual_id is not None:
                    if container is not None and actual_id != container:
                        raise RuntimeError("Refusing to remove an unexpected container ID.")
                    docker.run("container", "rm", "--force", actual_id, timeout=15)
                report["container_removed"] = True
            except (RuntimeError, subprocess.TimeoutExpired) as error:
                report["container_removed"] = False
                errors.append({"phase": "cleanup", "error": str(error)})


def interrupt(_signal_number, _frame):
    raise KeyboardInterrupt


def main():
    parser = argparse.ArgumentParser(
        description=__doc__,
        epilog="The Docker exec sampler runs one short-lived awk process inside the measured cgroup.",
    )
    parser.add_argument("--context", required=True, help="An explicit local Docker context")
    parser.add_argument("--image", required=True, help="A preloaded preview image tag or digest")
    parser.add_argument("--expected-revision", help="Require this exact OCI source revision")
    parser.add_argument("--platform", choices=("amd64", "arm64"), required=True)
    parser.add_argument("--cpus", choices=("0.5", "1"), default="1", help="Container CPU limit (default 1)")
    parser.add_argument("--max-cgroup-peak-mib", type=int, help="Fail if peak cgroup charge exceeds this budget")
    parser.add_argument("--max-working-set-mib", type=int, help="Fail if sampled working set exceeds this budget")
    parser.add_argument("--output", type=Path, required=True, help="New location for anonymized raw JSON")
    args = parser.parse_args()
    if args.output.exists():
        parser.error("Select a new report path to preserve prior results.")
    if not args.output.parent.is_dir():
        parser.error("The report parent directory must already exist.")
    if args.expected_revision and not re.fullmatch(r"[0-9a-f]{40}|[0-9a-f]{64}", args.expected_revision):
        parser.error("An expected revision must be the full lowercase Git hash.")
    for budget in (args.max_cgroup_peak_mib, args.max_working_set_mib):
        if budget is not None and not 0 < budget <= MEMORY_LIMIT_BYTES // (1024 * 1024):
            parser.error("A memory budget must be between 1 and 256 MiB.")
    report = {
        "limits": {"cpus": float(args.cpus), "memory_bytes": MEMORY_LIMIT_BYTES, "concurrency": MAX_CONCURRENT},
        "sample_interval_seconds": SAMPLE_INTERVAL,
        "workload": "7 discovery GETs followed by 1 OpenAPI GET; no accounts or persistent data",
        "measurement": "Docker exec runs one short-lived busybox awk process inside the measured cgroup",
        "phases": {}, "samples": [], "errors": [],
    }
    signal.signal(signal.SIGTERM, interrupt)
    try:
        docker = LocalDocker(args.context)
        engine = docker.json("version", "--format", "{{json .Server}}")
        host_arch = ARCHITECTURES.get(engine["Arch"], engine["Arch"])
        image = docker.json("image", "inspect", args.image)[0]
        if image["Architecture"] != args.platform or image["Os"] != "linux":
            raise ValueError("The local preview image architecture does not match the requested platform.")
        image_id = image["Id"]
        revision = (image["Config"].get("Labels") or {}).get("org.opencontainers.image.revision")
        if not re.fullmatch(r"sha256:[0-9a-f]{64}", image_id):
            raise ValueError("Docker did not return a content-addressed preview image ID.")
        if args.expected_revision and revision != args.expected_revision:
            raise ValueError("The local preview image does not have the expected source revision.")
        report["runtime"] = {
            "docker_engine_version": engine["Version"], "engine_architecture": host_arch,
            "image_architecture": args.platform, "emulated": host_arch != args.platform,
            "image_id": image_id, "image_revision": revision,
            "cgroup_version": docker.run("info", "--format", "{{.CgroupVersion}}"),
        }
        measure(docker, args, report, image_id)
    except KeyboardInterrupt:
        report["errors"].append({"phase": "runtime", "error": "Measurement interrupted."})
    except (RuntimeError, OSError, ValueError, KeyError, subprocess.TimeoutExpired) as error:
        report["errors"].append({"phase": "setup/runtime", "error": str(error)})
    with os.fdopen(os.open(args.output, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600), "w", encoding="utf-8") as stream:
        json.dump(report, stream, indent=2)
        stream.write("\n")
    print("Resource-bounded preview report written.")
    if report["errors"]:
        for error in report["errors"]:
            print(error["phase"] + " " + error["error"])
        return 1
    for name in ("normal", "burst", "sustained"):
        result = report["phases"][name]
        print(f"{name} {result['successful_rps']} successful requests/s, p95 {result['p95_ms']} ms")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
