# SPDX-License-Identifier: AGPL-3.0-or-later
"""Render the preview chart and validate DNS-01 resources offline."""

import argparse
import hashlib
import json
import subprocess
from pathlib import Path

import yaml
from jsonschema import Draft202012Validator


CERT_MANAGER_SHA256 = "cc046deb0ef4aaa8237f1ae448ef463446905bfc310cba88f25fc614389f84fd"
KUBERNETES_SHA256 = "ea25fb66aae62d27a39649461cba91eea96a03c6395b378cc20a019f4dd77306"
NAMESPACE = "rusty-fluxer-schema-check"
HOST = "preview.example.com"
MANUAL = "static-preview-tls"
MANAGED = "managed-preview-tls"
ISSUER = "test-acme-staging"
INGRESS = ["ingress.enabled=true", f"ingress.host={HOST}", "ingress.className=nginx"]
DNS = [f"ingress.dns01.secretName={MANAGED}", f"ingress.dns01.issuerRef.name={ISSUER}", "ingress.dns01.enabled=true"]


def pinned_bytes(path, expected):
    raw = path.read_bytes()
    if hashlib.sha256(raw).hexdigest() != expected:
        raise ValueError(f"Official schema {path.name} did not match the pinned SHA-256")
    return raw


def strict_schema(schema):
    """Treat undeclared structural object fields as errors, as in strict API use."""
    if isinstance(schema, list):
        return [strict_schema(item) for item in schema]
    if not isinstance(schema, dict):
        return schema
    result = {name: strict_schema(value) for name, value in schema.items()}
    if (schema.get("type") == "object" and "properties" in schema and
            not schema.get("x-kubernetes-preserve-unknown-fields")):
        result.setdefault("additionalProperties", False)
    return result


def validators(crds_path, networking_path):
    crds = yaml.safe_load_all(pinned_bytes(crds_path, CERT_MANAGER_SHA256))
    crd = next(doc for doc in crds if doc and doc["metadata"]["name"] == "certificates.cert-manager.io")
    version = next(item for item in crd["spec"]["versions"] if item["name"] == "v1" and item["served"])
    certificate = Draft202012Validator(strict_schema(version["schema"]["openAPIV3Schema"]))

    networking = json.loads(pinned_bytes(networking_path, KUBERNETES_SHA256))
    ingress = Draft202012Validator({
        "components": strict_schema(networking["components"]),
        "$ref": "#/components/schemas/io.k8s.api.networking.v1.Ingress",
    })
    return certificate, ingress


def require(condition, label):
    if not condition:
        raise AssertionError(label)


def run(command):
    return subprocess.run(command, check=False, capture_output=True, text=True, encoding="utf-8", timeout=30)


def render(helm, chart, settings):
    return run([helm, "template", "rusty-fluxer", str(chart), "--namespace", NAMESPACE,
                *[part for setting in settings for part in ("--set", setting)]])


def verify(helm, chart, certificate_validator, ingress_validator, label, settings, tls=None, issuer=None):
    rendered = render(helm, chart, settings)
    require(rendered.returncode == 0, f"{label}: Helm render failed: {rendered.stderr}")
    documents = [doc for doc in yaml.safe_load_all(rendered.stdout) if doc]
    kinds = [doc["kind"] for doc in documents]
    expected = ["Deployment", "Service"]
    if settings:
        expected.append("Ingress")
    if issuer:
        expected.append("Certificate")
    require(sorted(kinds) == sorted(expected), f"{label}: unexpected resource kinds {kinds}")
    if not settings:
        return

    ingress = next(doc for doc in documents if doc["kind"] == "Ingress")
    service = next(doc for doc in documents if doc["kind"] == "Service")
    ingress_validator.validate(ingress)
    require(ingress["apiVersion"] == "networking.k8s.io/v1", f"{label}: ingress API")
    require(ingress["metadata"]["namespace"] == NAMESPACE, f"{label}: ingress namespace")
    require(ingress["spec"]["ingressClassName"] == "nginx", f"{label}: ingress class")
    rule, = ingress["spec"]["rules"]
    path, = rule["http"]["paths"]
    require(rule["host"] == HOST, f"{label}: ingress host")
    require(path["path"] == "/" and path["pathType"] == "Prefix", f"{label}: ingress route")
    backend = path["backend"]["service"]
    require(backend["name"] == service["metadata"]["name"], f"{label}: service reference")
    require(backend["port"]["name"] in [port["name"] for port in service["spec"]["ports"]], f"{label}: backend port")
    expected_tls = [{"hosts": [HOST], "secretName": tls}] if tls else None
    require(ingress["spec"].get("tls") == expected_tls, f"{label}: ingress TLS host/Secret")
    if not issuer:
        return

    certificate = next(doc for doc in documents if doc["kind"] == "Certificate")
    certificate_validator.validate(certificate)
    require(certificate["apiVersion"] == "cert-manager.io/v1", f"{label}: certificate API")
    meta = certificate["metadata"]
    spec = certificate["spec"]
    require(meta["namespace"] == NAMESPACE and meta["name"] == tls, f"{label}: certificate ownership")
    require(meta["annotations"]["helm.sh/resource-policy"] == "keep", f"{label}: certificate retention")
    require(spec["dnsNames"] == [HOST] and spec["secretName"] == tls, f"{label}: certificate name/Secret")
    require(spec["issuerRef"] == {"kind": issuer, "name": ISSUER, "group": "cert-manager.io"}, f"{label}: issuer reference")
    require(spec["privateKey"]["rotationPolicy"] == "Always", f"{label}: private key rotation")
    require(not any(key.startswith("cert-manager.io/") for key in ingress["metadata"].get("annotations", {})),
            f"{label}: ingress-shim would compete with the explicit Certificate")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--helm", required=True)
    parser.add_argument("--chart", required=True, type=Path)
    parser.add_argument("crds", type=Path)
    parser.add_argument("networking", type=Path)
    args = parser.parse_args()

    certificate, ingress = validators(args.crds, args.networking)
    lint = run([args.helm, "lint", "--strict", str(args.chart)])
    require(lint.returncode == 0, f"strict chart lint failed: {lint.stdout}{lint.stderr}")
    positive = [
        ("default", [], None, None),
        ("HTTP ingress", INGRESS, None, None),
        ("static TLS", INGRESS + [f"ingress.tlsSecret={MANUAL}"], MANUAL, None),
        ("namespace Issuer", INGRESS + DNS, MANAGED, "Issuer"),
        ("ClusterIssuer", INGRESS + DNS + ["ingress.dns01.issuerRef.kind=ClusterIssuer"], MANAGED, "ClusterIssuer"),
    ]
    for label, settings, tls, issuer in positive:
        verify(args.helm, args.chart, certificate, ingress, label, settings, tls, issuer)

    invalid = [
        (DNS, "ingress must be enabled"),
        ([f"ingress.tlsSecret={MANUAL}"], "ingress must be enabled"),
        (INGRESS + DNS + [f"ingress.tlsSecret={MANUAL}"], "choose either"),
        (INGRESS + DNS + ["ingress.host="], "ingress.host is required"),
        (INGRESS + DNS + ["ingress.host=127.0.0.1"], "DNS name"),
        (INGRESS + DNS + ["ingress.host=preview"], "fully qualified DNS hostname"),
        (INGRESS + DNS + ["ingress.dns01.secretName="], "secretName is required"),
        (INGRESS + DNS + ["ingress.dns01.secretName=invalid_secret"], "DNS"),
        (INGRESS + DNS + ["ingress.dns01.issuerRef.name="], "issuerRef.name is required"),
        (INGRESS + DNS + ["ingress.dns01.issuerRef.kind=Certificate"], "ClusterIssuer"),
        (INGRESS + DNS + ["ingress.dns01.provider=cloudflare"], "additional"),
        (INGRESS + ["localAuth.enabled=true"], "localAuth cannot expose"),
        (INGRESS + DNS + ["localAuth.enabled=true"], "localAuth cannot expose"),
        ([f"ingress.tlsSecret={MANUAL}", "localAuth.enabled=true"], "localAuth cannot expose"),
    ]
    for settings, expected in invalid:
        rendered = render(args.helm, args.chart, settings)
        require(rendered.returncode != 0 and expected.casefold() in rendered.stderr.casefold(),
                f"invalid configuration did not fail as expected ({settings[-1]}): {rendered.stderr}")

    print(f"{len(positive)} valid Helm renders and {len(invalid)} rejected configurations verified.")
    print("Ingress and Certificate shapes checked against Kubernetes v1.36.0 and cert-manager v1.21.0.")


if __name__ == "__main__":
    main()
