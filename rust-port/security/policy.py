#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-or-later
"""Enforce the scoped release policies without printing scanner match data."""

import argparse
from datetime import datetime, timedelta, timezone
from decimal import Decimal, DecimalException
import hashlib
import json
from pathlib import Path
import re
import sys
import tarfile


DIGEST = re.compile(r"sha256:[0-9a-f]{64}\Z")
SAFE_ADVISORY = re.compile(r"[A-Z][A-Z0-9]*(?:-[A-Za-z0-9]+)+\Z")
SOURCE = "https://github.com/cryptnetworks/rusty-fluxer"
IMAGE = "ghcr.io/cryptnetworks/rusty-fluxer"
HELM_KINDS = {
    "default": {"Deployment", "Service"},
    "auth": {"Deployment"},
    "static": {"Deployment", "Service", "Ingress"},
    "dns01": {"Deployment", "Service", "Ingress", "Certificate"},
    "postgres": {"Deployment"},
    "postgres-operator": {"Deployment"},
    "postgres-migrate": {"Job"},
}
QUANTITY = re.compile(r"([+]?(?:[0-9]+(?:\.[0-9]*)?|\.[0-9]+))([eE][+-]?[0-9]+|[KMGTPE]i|[numkMGTPE]?)\Z")
QUANTITY_SCALES = {"n": Decimal("1e-9"), "u": Decimal("1e-6"), "m": Decimal("1e-3"), "": Decimal(1)} | {
    unit: Decimal(1000 ** power) for power, unit in enumerate("kMGTPE", 1)
} | {
    unit + "i": Decimal(1024 ** power) for power, unit in enumerate("KMGTPE", 1)
}
POSTGRES_DIR = "/etc/rusty-fluxer-postgres"
POSTGRES_ENV = {"FLUXER_POSTGRES_CONFIG_FILE": POSTGRES_DIR + "/connection.conf",
                "FLUXER_POSTGRES_CA_FILE": POSTGRES_DIR + "/ca.crt"}


class PolicyError(ValueError):
    """A sanitized diagnostic suitable for the CI logs."""


def require(value, message):
    if not value:
        raise PolicyError(message)


def read(path):
    return json.loads(Path(path).read_bytes())


def freshness(timestamp, now, limit):
    stamp = datetime.fromisoformat(timestamp.replace("Z", "+00:00"))
    require(stamp.tzinfo is not None, "Scanner metadata must use timezone-aware timestamps.")
    require(-timedelta(hours=2) <= now - stamp <= limit, "The scanner advisory database is stale or has an invalid timestamp.")


def trivy_database(data, now):
    require(data.get("Version") == 2, "Unexpected Trivy database format.")
    freshness(data["UpdatedAt"], now, timedelta(hours=36))
    print("Trivy advisory DB updated", data["UpdatedAt"])


def rustsec_database(timestamp, revision, now):
    freshness(timestamp, now, timedelta(days=14))
    require(re.fullmatch(r"[0-9a-f]{40}", revision), "Invalid advisory database revision.")
    print("RustSec advisory DB", revision, timestamp)


def advisories(data):
    vulnerabilities = data["vulnerabilities"]
    found = vulnerabilities["list"]
    require(vulnerabilities["count"] == len(found), "RustSec vulnerability count did not match the report.")
    require(data["lockfile"]["dependency-count"] > 0, "RustSec did not scan any lockfile dependencies.")
    for item in found:
        report_advisory(item["advisory"]["id"], "RustSec vulnerability")
    for items in data["warnings"].values():
        for item in items:
            if (advisory := item.get("advisory")) is not None:
                report_advisory(advisory["id"], "RustSec warning")
    print("RustSec audited", data["lockfile"]["dependency-count"], "lockfile dependencies.")
    require(not found, "RustSec advisory check failed.")


def report_advisory(identifier, status):
    require(SAFE_ADVISORY.fullmatch(identifier), "Unexpected advisory identifier.")
    print(status, identifier)


def runtime_image(inspected, architecture, revision):
    require(len(inspected) == 1, "Exactly one runtime image is required.")
    image = inspected[0]
    labels = image["Config"]["Labels"]
    require(image["Architecture"] == architecture and image["Os"] == "linux", "The archive has the wrong platform.")
    require(DIGEST.fullmatch(image["Id"]), "The archive must have an immutable image ID.")
    require(labels.get("org.opencontainers.image.source") == SOURCE and
            labels.get("org.opencontainers.image.revision") == revision,
            "The archive lacks the matching repository and source revision.")
    require(image["Config"].get("User") == "65532:65532", "The runtime image must use the packaged non-root identity.")
    return image["Id"]


def archive_image(path, architecture, revision=None):
    # Docker's inspect ID can be an OCI index digest. Trivy reports the image
    # configuration digest, so read only the configuration of the saved image.
    with tarfile.open(path) as archive:
        def contents(name, max_bytes):
            member = archive.getmember(name)
            require(member.isfile() and member.size <= max_bytes, "Invalid image archive manifest or configuration.")
            with archive.extractfile(member) as source:
                return source.read()

        manifest = json.loads(contents("manifest.json", 64 * 1024))
        require(len(manifest) == 1, "Save exactly one platform before scanning the archive.")
        config_path = manifest[0]["Config"]
        require(re.fullmatch(r"(?:blobs/sha256/)?[0-9a-f]{64}(?:\.json)?", config_path),
                "Unexpected path for the content-addressed image configuration.")
        raw = contents(config_path, 1024 * 1024)
    sha = hashlib.sha256(raw).hexdigest()
    require(Path(config_path).stem == sha, "Image configuration contents do not match the archive digest.")
    config = json.loads(raw)
    if revision is not None:
        return runtime_image([{
            "Id": f"sha256:{sha}", "Architecture": config["architecture"], "Os": config["os"],
            "Config": config["config"],
        }], architecture, revision)
    require(config["architecture"] == architecture and config["os"] == "linux", "The archive has the wrong platform.")
    return f"sha256:{sha}"


def image_vulnerabilities(data, image_id, language):
    metadata = data["Metadata"]
    if image_id is not None:
        require(metadata.get("ImageID") == image_id, "Trivy evaluated a different image ID.")
    require(metadata.get("OS", {}).get("Family") == "alpine", "Trivy did not recognize the expected Alpine OS.")
    groups = data["Results"]
    types = {group["Type"] for group in groups if group.get("Packages") or group.get("Vulnerabilities")}
    require("alpine" in types and language in types, "Trivy did not report both OS and compiled language packages.")
    blocked = 0
    for group in groups:
        for item in group.get("Vulnerabilities") or []:
            severity = item["Severity"]
            require(severity in {"UNKNOWN", "LOW", "MEDIUM", "HIGH", "CRITICAL"}, "Unexpected image severity.")
            if severity in {"HIGH", "CRITICAL"}:
                report_advisory(item["VulnerabilityID"], severity)
                blocked += 1
            elif severity == "UNKNOWN":
                report_advisory(item["VulnerabilityID"], severity)
    require(not blocked, f"Release image has {blocked} high or critical vulnerability findings.")


def sbom(data, packages):
    require(data.get("bomFormat") == "CycloneDX" and data.get("specVersion") in {"1.5", "1.6", "1.7"},
            "A versioned CycloneDX SBOM is required.")
    require(data.get("version", 0) >= 1 and data.get("serialNumber"), "The CycloneDX SBOM lacks a document identity.")
    purls = [part.get("purl", "") for part in data["components"]]
    require(all(any(url.startswith(pkg) for url in purls) for pkg in packages),
            "The SBOM did not inventory the expected shipped dependency ecosystems.")


def quantity(value):
    match = QUANTITY.fullmatch(str(value))
    require(match, "CPU and memory require real Kubernetes quantities.")
    number, suffix = match.groups()
    try:
        if suffix in QUANTITY_SCALES:
            return Decimal(number) * QUANTITY_SCALES[suffix]
        return Decimal(number + suffix)
    except DecimalException:
        raise PolicyError("CPU and memory require real Kubernetes quantities.") from None


def workload_policy(pod, expected_digest):
    require(pod.get("automountServiceAccountToken") is False and pod.get("enableServiceLinks") is False,
            "The preview pod must disable API tokens and automatic service links.")
    require(not any(pod.get(flag) for flag in ("hostNetwork", "hostIPC", "hostPID", "initContainers", "ephemeralContainers")),
            "The preview must not use host namespaces or additional containers.")
    defaults = pod["securityContext"]
    require(defaults["seccompProfile"]["type"] == "RuntimeDefault", "Missing default seccomp profile.")
    require(len(pod["containers"]) == 1, "Expected one Rust preview container.")
    app = pod["containers"][0]
    repository, _, digest = app["image"].partition("@")
    require(repository == IMAGE and DIGEST.fullmatch(digest) and
            (expected_digest is None or digest == expected_digest),
            "The rendered deployment did not use the provided approved repository digest.")
    security = app["securityContext"]
    require(security.get("runAsNonRoot", defaults.get("runAsNonRoot")) is True and
            security.get("runAsUser", defaults.get("runAsUser")) == 65532 and
            security.get("runAsGroup", defaults.get("runAsGroup")) == 65532 and
            security.get("seccompProfile", defaults["seccompProfile"])["type"] == "RuntimeDefault" and
            security.get("allowPrivilegeEscalation") is False and
            security.get("readOnlyRootFilesystem") is True and not security.get("privileged") and
            security.get("capabilities") == {"drop": ["ALL"]},
            "The rendered app must use a non-root read-only profile with all capabilities dropped.")
    require(not any("hostPort" in port for port in app.get("ports", ())), "The application cannot use host ports.")
    for resource in ("cpu", "memory"):
        requests, limits = (app["resources"].get(key, {}).get(resource) for key in ("requests", "limits"))
        require(requests is not None and limits is not None, "The preview must bound runtime CPU and memory.")
        require(0 < quantity(requests) <= quantity(limits) <= (1 << 63) - 1,
                "CPU and memory need positive requests within their limits.")
    config = {entry["name"]: entry.get("value") for entry in app["env"]}
    require(len(config) == len(app["env"]) and not app.get("envFrom") and
            not any("valueFrom" in entry for entry in app["env"]) and
            not {name for name in config if re.search(r"TOKEN|PASSWORD|SECRET|PRIVATE_KEY", name)},
            "The chart cannot put credentials in the app environment.")
    volumes = {volume["name"]: volume for volume in pod.get("volumes", ())}
    require(len(volumes) == len(pod.get("volumes", ())) and not any("hostPath" in v for v in volumes.values()),
            "Host paths and duplicate volumes are forbidden.")
    return app, config, volumes


def secret_projection(name, key, path):
    return {"secret": {"name": name, "items": [{"key": key, "path": path}]}}


def postgres_policy(workload, profile, expected_digest):
    migrate = profile == "postgres-migrate"
    operator = profile == "postgres-operator"
    spec = workload["spec"]
    pod = spec["template"]["spec"]
    app, config, volumes = workload_policy(pod, expected_digest)
    require(pod["securityContext"].get("fsGroup") == 65532 and
            not any(pod.get(key) for key in ("serviceAccountName", "serviceAccount")) and
            not app.get("ports") and not app.get("command"),
            "PostgreSQL workloads require the dedicated file group, no custom service account, and no published ports or command override.")

    role = "migrator" if migrate else "runtime"
    connection = secret_projection("disposable-postgres-" + role, role + ".conf", "connection.conf")
    ca = secret_projection("disposable-postgres-ca", "database-ca.pem", "ca.crt")
    require(volumes.get("postgres") == {"name": "postgres", "projected": {
        "defaultMode": 0o440, "sources": [connection, ca],
    }}, "PostgreSQL requires separate role credentials and a CA from restricted existing Secret keys.")

    expected_mounts = [{"name": "postgres", "mountPath": POSTGRES_DIR, "readOnly": True}]
    if migrate:
        annotations = workload["metadata"].get("annotations", {})
        deadline = spec.get("activeDeadlineSeconds")
        single = all(type(spec.get(key, 1)) is int and spec.get(key, 1) == 1 for key in ("parallelism", "completions"))
        require(workload["apiVersion"] == "batch/v1" and "helm.sh/hook" not in annotations and
                pod.get("restartPolicy") == "Never" and type(spec.get("backoffLimit")) is int and
                spec["backoffLimit"] == 0 and single and type(deadline) is int and 0 < deadline <= 120 and
                app.get("args") == ["--migrate"],
                "The PostgreSQL migrator must be a bounded standalone one-shot Job without a Helm hook.")
        require(set(volumes) == {"postgres"} and app.get("volumeMounts") == expected_mounts and config == POSTGRES_ENV,
                "The migration Job may mount only the migrator config and trusted CA files read-only.")
        return

    require(workload["apiVersion"] == "apps/v1" and spec.get("replicas") == 1 and
            spec["strategy"]["type"] == "Recreate" and not app.get("args"),
            "PostgreSQL runtime needs exactly one Recreate replica with its default entrypoint.")
    expected = POSTGRES_ENV | {"FLUXER_RUST_LISTEN": "127.0.0.1:8088",
                               "FLUXER_DISCOVERY_FILE": "/etc/rusty-fluxer/discovery.json"}
    if operator:
        expected |= {"FLUXER_OPERATOR_LISTEN": "127.0.0.1:8089", "FLUXER_OPERATOR_ORIGIN": "http://127.0.0.1:18188"}
    require(config == expected, "PostgreSQL runtime and optional operator must use loopback and the mounted TLS inputs.")
    expected_mounts.insert(0, {"name": "discovery", "mountPath": "/etc/rusty-fluxer", "readOnly": True})
    require(app.get("volumeMounts") == expected_mounts and set(volumes) == {"postgres", "discovery"} and
            volumes["discovery"] == {"name": "discovery", "configMap": {
                "name": "disposable-discovery", "items": [{"key": "discovery.json", "path": "discovery.json"}],
            }}, "PostgreSQL runtime may mount only its discovery and database files read-only.")
    probes = {"startupProbe": "/.well-known/fluxer", "livenessProbe": "/.well-known/fluxer",
              "readinessProbe": "/_health/storage"}
    for probe, path in probes.items():
        command = ["/bin/busybox", "wget", "-q", "-O", "/dev/null", "http://127.0.0.1:8088" + path]
        require(app[probe].get("exec") == {"command": command} and
                not any(option in app[probe] for option in ("httpGet", "tcpSocket", "grpc")),
                "PostgreSQL probes must use loopback and readiness must check storage.")


def kubernetes(documents, profile, expected_digest=None):
    require(isinstance(documents, list), "Expected Helm resources as a JSON document array.")
    nonempty = [document for document in documents if document]
    by_kind = {document["kind"]: document for document in nonempty}
    require(len(by_kind) == len(nonempty), "Duplicate rendered resource kinds are forbidden.")
    require(set(by_kind) == HELM_KINDS[profile], "The chart rendered unexpected workload, Secret or exposure resources.")
    if profile.startswith("postgres"):
        kind = "Job" if profile == "postgres-migrate" else "Deployment"
        postgres_policy(by_kind[kind], profile, expected_digest)
        return

    deployment = by_kind["Deployment"]["spec"]
    _, config, volumes = workload_policy(deployment["template"]["spec"], expected_digest)
    if profile == "auth":
        require(deployment.get("replicas") == 1 and deployment["strategy"]["type"] == "Recreate",
                "Local auth needs exclusive volume access.")
        require(config["FLUXER_RUST_LISTEN"] == "127.0.0.1:8088" and
                any(v.get("secret", {}).get("secretName") == "disposable-accounts" for v in volumes.values()) and
                any(v.get("persistentVolumeClaim", {}).get("claimName") == "disposable-sessions" for v in volumes.values()),
                "Local auth must use loopback and the existing accounts Secret and sessions claim.")
    else:
        require(config["FLUXER_RUST_LISTEN"] == "0.0.0.0:8088" and
                "FLUXER_LOCAL_ACCOUNTS_FILE" not in config,
                "The exposed preview must run discovery only.")
        service = by_kind["Service"]["spec"]
        require(service["type"] == "ClusterIP" and not service.get("externalIPs") and
                not any("nodePort" in port for port in service["ports"]),
                "The application Service must be cluster-internal.")
    if profile in {"dns01", "static"}:
        ingress = by_kind["Ingress"]
        require(ingress["apiVersion"] == "networking.k8s.io/v1" and
                not any("cert-manager.io/" in key for key in ingress["metadata"].get("annotations", {})),
                "Ingress must use the reviewed API and avoid issuer annotations.")
        hosts = ingress["spec"]["rules"]
        tls = ingress["spec"]["tls"]
        require(len(hosts) == len(tls) == 1 and hosts[0]["host"] == "fluxer.example.com" and
                tls[0]["hosts"] == ["fluxer.example.com"] and tls[0]["secretName"] == "disposable-tls",
                "Expected one configured hostname and a matching TLS secret reference.")
        if profile == "dns01":
            cert = by_kind["Certificate"]
            require(cert["apiVersion"] == "cert-manager.io/v1" and
                    cert["metadata"]["namespace"] == ingress["metadata"]["namespace"] and
                    cert["metadata"]["annotations"]["helm.sh/resource-policy"] == "keep" and
                    cert["spec"]["secretName"] == tls[0]["secretName"] and
                    cert["spec"]["dnsNames"] == tls[0]["hosts"] and
                    cert["spec"]["issuerRef"]["group"] == "cert-manager.io",
                    "Certificate must be scoped to the Ingress namespace, hostname and TLS Secret.")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("check", choices=("trivy-db", "rustsec-db", "rustsec", "image", "sbom", "kubernetes"))
    parser.add_argument("input")
    parser.add_argument("--inspect")
    parser.add_argument("--archive")
    parser.add_argument("--arch", choices=("amd64", "arm64"))
    parser.add_argument("--revision")
    parser.add_argument("--profile", choices=HELM_KINDS)
    parser.add_argument("--digest")
    parser.add_argument("--language", default="rustbinary")
    parser.add_argument("--pkg", action="append", default=[])
    args = parser.parse_args()
    now = datetime.now(timezone.utc)
    try:
        data = read(args.input)
        match args.check:
            case "trivy-db":
                trivy_database(data, now)
            case "rustsec-db":
                rustsec_database(data["timestamp"], data["revision"], now)
            case "rustsec":
                advisories(data)
            case "image":
                if args.archive:
                    image_id = archive_image(args.archive, args.arch, args.revision)
                else:
                    image_id = runtime_image(read(args.inspect), args.arch, args.revision) if args.inspect else None
                require(image_id is not None, "Image identity is required for a release gate.")
                image_vulnerabilities(data, image_id, args.language)
            case "sbom":
                require(args.pkg, "Specify which ecosystems must be inventoried.")
                sbom(data, args.pkg)
            case "kubernetes":
                require(args.profile, "Specify a rendered Helm profile.")
                kubernetes(data, args.profile, args.digest)
    except (OSError, KeyError, TypeError, ValueError, DecimalException, tarfile.TarError) as error:
        diagnostic = str(error) if isinstance(error, PolicyError) else type(error).__name__
        print("Security policy failed. " + diagnostic, file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
