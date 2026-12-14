#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-or-later
"""Smoke-test the default chart only in a new, disposable rootless Docker kind cluster."""

import argparse
from dataclasses import dataclass
import json
import os
from pathlib import Path
import re
import secrets
import shutil
import subprocess
import sys
from tempfile import TemporaryDirectory
from urllib.parse import urlsplit


CHART = Path(__file__).resolve().parent
RELEASE = "rusty-fluxer"
NAMESPACE = "installer-smoke"
IMAGE_ID = re.compile(r"sha256:[a-f0-9]{64}")
TAGGED_IMAGE = re.compile(r"[a-z0-9][a-z0-9._/-]*:[a-zA-Z0-9][a-zA-Z0-9._-]{0,127}")
KIND_CONFIG = {
    "kind": "Cluster", "apiVersion": "kind.x-k8s.io/v1alpha4",
    "networking": {"apiServerAddress": "127.0.0.1"},
    "nodes": [{"role": "control-plane"}],
}


def require(condition, message):
    if not condition:
        raise ValueError(message)


@dataclass(frozen=True)
class Image:
    ref: str
    id: str
    config_id: str | None = None

    def __post_init__(self):
        require(TAGGED_IMAGE.fullmatch(self.ref) and not self.ref.endswith(":latest"),
                "Expected an explicit non-latest local image tag.")
        require(IMAGE_ID.fullmatch(self.id), "Expected the full local image ID: sha256:<64 lowercase hex>.")
        if self.config_id is not None:
            require(IMAGE_ID.fullmatch(self.config_id), "Expected a full OCI image config digest.")

    def helm_values(self):
        repository, tag = self.ref.rsplit(":", 1)
        return ["--set-string", f"image.repository={repository}", "--set-string", f"image.tag={tag}",
                "--set", "image.pullPolicy=Never", "--set", "ingress.enabled=false"]


def isolated_env(kubeconfig):
    remove = {"KUBECONFIG", "KUBERNETES_MASTER", "DOCKER_HOST", "DOCKER_CONTEXT", "HELM_DRIVER"}
    prefixes = ("HELM_KUBE", "KIND_EXPERIMENTAL_")
    env = {k: v for k, v in os.environ.items() if k not in remove and not k.startswith(prefixes)}
    env.update(KUBECONFIG=str(kubeconfig), DOCKER_CONTEXT="rootless", KIND_EXPERIMENTAL_PROVIDER="docker")
    return env


def assert_disposable_context(config, context):
    clusters, contexts, users = (config.get(key, []) for key in ("clusters", "contexts", "users"))
    require(config.get("current-context") == context and all(len(x) == 1 for x in (clusters, contexts, users)),
            "Generated kubeconfig does not contain exactly the disposable context.")
    names = (clusters[0]["name"], contexts[0]["name"], users[0]["name"],
             contexts[0]["context"]["cluster"], contexts[0]["context"]["user"])
    require(all(name == context for name in names), "Generated kubeconfig refers to an unexpected cluster or user.")
    settings = clusters[0]["cluster"]
    server = urlsplit(settings["server"])
    require(server.scheme == "https" and server.hostname == "127.0.0.1" and server.port
            and not server.username and not server.password and not server.path and not server.query
            and not server.fragment and not settings.get("insecure-skip-tls-verify") and not settings.get("proxy-url")
            and settings.get("certificate-authority-data"), "Generated API endpoint must use TLS on local IPv4 loopback.")


def command_runner(env):
    def run(*args, timeout=180):
        result = subprocess.run(args, env=env, capture_output=True, text=True, check=False, timeout=timeout)
        if result.returncode != 0:
            raise RuntimeError(f"{args[0]} {args[1]} exited {result.returncode}: {result.stderr.strip()}")
        return result.stdout
    return run


def smoke(run, root, node, previous, candidate, name):
    require(re.fullmatch(r"rusty-smoke-[a-f0-9]{16}", name), "Expected a generated smoke cluster name.")
    kubeconfig = root / "kubeconfig"
    require(not kubeconfig.exists(), "Expected a fresh private kubeconfig path.")
    require(previous.ref != candidate.ref and previous.id != candidate.id and previous.config_id
            and candidate.config_id and previous.config_id != candidate.config_id,
            "Previous and candidate runtime tags and IDs must differ, with exact OCI config digests.")
    endpoint = run("docker", "context", "inspect", "rootless", "--format", "{{.Endpoints.docker.Host}}").strip()
    require(endpoint == f"unix:///run/user/{os.getuid()}/docker.sock", "Expected the local rootless Docker socket.")
    options = json.loads(run("docker", "info", "--format", "{{json .SecurityOptions}}"))
    require(any("name=rootless" in item.split(",") for item in options), "The Docker daemon is not rootless.")
    for image in (node, previous, candidate):
        actual = run("docker", "image", "inspect", "--format", "{{.Id}}", image.ref).strip()
        require(actual == image.id, f"Local image ID differs for {image.ref}. No images are pulled.")
    require(name not in run("kind", "get", "clusters").splitlines(), "Disposable cluster name already exists.")

    context = f"kind-{name}"
    kind_config = root / "kind.json"
    kind_config.write_text(json.dumps(KIND_CONFIG), encoding="utf-8")
    kubectl = ("kubectl", "--kubeconfig", str(kubeconfig), "--context", context, "--namespace", NAMESPACE)
    helm = ("helm", "--kubeconfig", str(kubeconfig), "--kube-context", context, "--namespace", NAMESPACE)
    control_plane = f"{name}-control-plane"
    wait = ("--wait", "--timeout", "120s")

    def check(image, old_uid=None):
        run(*kubectl, "rollout", "status", f"deployment/{RELEASE}", "--timeout=120s")
        service = json.loads(run(*kubectl, "get", "service", RELEASE, "-o", "json"))["spec"]
        require(service["type"] == "ClusterIP" and not service.get("externalIPs")
                and not any(port.get("nodePort") for port in service["ports"]),
                "The chart must provide only its internal ClusterIP Service.")
        pods = json.loads(run(*kubectl, "get", "pods", "-l", f"app.kubernetes.io/instance={RELEASE}", "-o", "json"))["items"]
        pods = [pod for pod in pods if not pod["metadata"].get("deletionTimestamp")]
        require(len(pods) == 1, "Expected exactly one active application pod.")
        pod = pods[0]
        container, = pod["spec"]["containers"]
        status, = pod["status"]["containerStatuses"]
        uid = pod["metadata"]["uid"]
        require(container["image"] == image.ref and container["imagePullPolicy"] == "Never"
                and not pod["spec"].get("hostNetwork") and status["ready"] and uid != old_uid
                and not any(port.get("hostPort") for port in container.get("ports", [])),
                "Release did not roll out the expected local image in a new, ready pod.")
        target = f"pod/{pod['metadata']['name']}"
        endpoints = ("/.well-known/fluxer", "/openapi.json")
        discovery, openapi = (json.loads(run(*kubectl, "exec", target, "-c", RELEASE, "--", "/bin/busybox",
                                            "wget", "-q", "-T", "5", "-O", "-", "http://127.0.0.1:8088" + path))
                              for path in endpoints)
        require(discovery["api_code_version"] == 1
                and openapi["openapi"].startswith("3.")
                and "/channels/{channel_id}/messages" in openapi["paths"]
                and openapi["servers"][0]["url"] == discovery["endpoints"]["api_client"] + "/v1",
                "Discovery and OpenAPI did not answer with the expected contract.")
        return uid

    print(f"Creating disposable cluster {name}.", flush=True)
    try:
        run("kind", "create", "cluster", "--name", name, "--image", node.ref, "--config", str(kind_config),
            "--kubeconfig", str(kubeconfig), "--wait", "120s", timeout=240)
        require(kubeconfig.is_file() and not kubeconfig.is_symlink(), "Disposable cluster did not generate a private kubeconfig.")
        assert_disposable_context(json.loads(run("kubectl", "--kubeconfig", str(kubeconfig), "config", "view", "-o", "json")),
                                  context)
        actual_node = run("docker", "container", "inspect", "--format", "{{.Image}}", control_plane).strip()
        require(actual_node == node.id, "The disposable node did not start from the checked local image.")
        run("kind", "load", "docker-image", "--name", name, previous.ref, candidate.ref)
        for image in (previous, candidate):
            info = json.loads(run("docker", "exec", control_plane, "crictl", "inspecti", image.ref))
            require(info["status"]["id"] == image.config_id, "Loaded application image ID differs from the expected OCI config.")

        run(*helm, "install", RELEASE, str(CHART), "--create-namespace", *wait, *previous.helm_values())
        installed = check(previous)
        run(*helm, "upgrade", RELEASE, str(CHART), *wait, *candidate.helm_values())
        upgraded = check(candidate, installed)
        run(*helm, "rollback", RELEASE, "1", *wait)
        check(previous, upgraded)
    finally:
        run("kind", "delete", "cluster", "--name", name)
    print("PASS: default chart clean install, image upgrade, and rollback in a disposable kind cluster.")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--create-disposable-kind", action="store_true",
                        help="Explicitly authorize creating and deleting one new loopback-only kind cluster.")
    for role in ("node", "previous", "candidate"):
        parser.add_argument(f"--{role}-image", required=True, help=f"Already present local tag for the {role} image.")
        parser.add_argument(f"--{role}-id", required=True, help=f"Expected full local Docker image ID for {role}.")
        if role != "node":
            parser.add_argument(f"--{role}-config-id", required=True, help=f"Exact OCI config digest for {role}.")
    args = parser.parse_args()
    if not args.create_disposable_kind:
        parser.error("--create-disposable-kind is required; the active cluster must never be used.")
    missing = [tool for tool in ("docker", "kind", "kubectl", "helm") if not shutil.which(tool)]
    if missing:
        parser.error("missing existing tools: " + ", ".join(missing))
    if not sys.platform.startswith("linux"):
        parser.error("this smoke runner requires a Linux host and its local rootless Docker context.")
    try:
        images = [Image(getattr(args, f"{role}_image"), getattr(args, f"{role}_id"), getattr(args, f"{role}_config_id", None))
                  for role in ("node", "previous", "candidate")]
        with TemporaryDirectory(prefix="rusty-fluxer-kind-") as directory:
            root = Path(directory)
            name = f"rusty-smoke-{secrets.token_hex(8)}"
            smoke(command_runner(isolated_env(root / "kubeconfig")), root, *images, name)
    except (OSError, ValueError, RuntimeError, KeyError, subprocess.TimeoutExpired) as error:
        print(f"Kubernetes lifecycle smoke failed: {error}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
