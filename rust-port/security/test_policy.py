# SPDX-License-Identifier: AGPL-3.0-or-later
"""Exercise the release policy with inert scanner and manifest examples."""

from contextlib import redirect_stderr, redirect_stdout
from copy import deepcopy
from datetime import datetime, timedelta, timezone
from hashlib import sha256
import io
import json
from pathlib import Path
import tarfile
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import patch

import policy


NOW = datetime(2026, 12, 10, tzinfo=timezone.utc)
REVISION = "2" * 40
IMAGE_ID = "sha256:" + "4" * 64
IMAGE_DIGEST = "sha256:" + "6" * 64
ALPINE_PURL = "pkg:apk/alpine/busybox@1.38.0-r1?arch=x86_64&distro=3.24.4"
CARGO_PURL = "pkg:cargo/argon2@0.6.0-rc.8"


def image_inspect():
    return [{
        "Id": IMAGE_ID, "Os": "linux", "Architecture": "amd64",
        "Config": {"User": "65532:65532", "Labels": {
            "org.opencontainers.image.source": policy.SOURCE,
            "org.opencontainers.image.revision": REVISION,
        }},
    }]


def trivy_report():
    return {
        "SchemaVersion": 2,
        "Metadata": {"ImageID": IMAGE_ID, "OS": {"Family": "alpine", "Name": "3.24.4"}},
        "Results": [
            {"Class": "os-pkgs", "Type": "alpine", "Packages": [{"Name": "busybox"}]},
            {"Class": "lang-pkgs", "Type": "rustbinary", "Packages": [{"Name": "argon2"}]},
        ],
    }


def image_archive(path, architecture, *, expected_digest=None, images=1):
    config = json.dumps({
        "os": "linux", "architecture": architecture,
        "config": image_inspect()[0]["Config"],
    }).encode()
    digest = sha256(config).hexdigest()
    config_path = f"blobs/sha256/{expected_digest or digest}"
    manifest = json.dumps([{"Config": config_path, "Layers": []}] * images).encode()
    with tarfile.open(path, "w") as archive:
        for name, contents in (("manifest.json", manifest), (config_path, config)):
            entry = tarfile.TarInfo(name)
            entry.size = len(contents)
            archive.addfile(entry, io.BytesIO(contents))
    return f"sha256:{digest}"


def rendered(profile="default"):
    auth = profile == "auth"
    app = {
        "name": "rusty-fluxer",
        "image": f"{policy.IMAGE}@{IMAGE_DIGEST}",
        "securityContext": {
            "allowPrivilegeEscalation": False, "readOnlyRootFilesystem": True,
            "capabilities": {"drop": ["ALL"]},
        },
        "env": [
            {"name": "FLUXER_DISCOVERY_FILE", "value": "/etc/rusty-fluxer/discovery.json"},
            {"name": "FLUXER_RUST_LISTEN", "value": "127.0.0.1:8088" if auth else "0.0.0.0:8088"},
        ],
        "ports": [{"name": "http", "containerPort": 8088}],
        "resources": {"requests": {"cpu": "50m", "memory": "64Mi"},
                      "limits": {"cpu": "500m", "memory": "256Mi"}},
    }
    pod = {
        "automountServiceAccountToken": False, "enableServiceLinks": False,
        "securityContext": {
            "runAsNonRoot": True, "runAsUser": 65532, "runAsGroup": 65532, "fsGroup": 65532,
            "seccompProfile": {"type": "RuntimeDefault"},
        },
        "containers": [app],
    }
    deployment = {
        "apiVersion": "apps/v1", "kind": "Deployment",
        "metadata": {"name": "rusty-fluxer", "namespace": "disposable"},
        "spec": {"replicas": 1, "strategy": {"type": "Recreate" if auth else "RollingUpdate"},
                 "template": {"spec": pod}},
    }
    if auth:
        pod["volumes"] = [
            {"name": "accounts", "secret": {"secretName": "disposable-accounts"}},
            {"name": "sessions", "persistentVolumeClaim": {"claimName": "disposable-sessions"}},
        ]
        app["volumeMounts"] = [
            {"name": "accounts", "mountPath": "/etc/rusty-fluxer/accounts", "readOnly": True},
            {"name": "sessions", "mountPath": "/var/lib/rusty-fluxer"},
        ]
        app["env"].extend((
            {"name": "FLUXER_LOCAL_ACCOUNTS_FILE", "value": "/etc/rusty-fluxer/accounts/accounts.json"},
            {"name": "FLUXER_LOCAL_SESSIONS_DB", "value": "/var/lib/rusty-fluxer/sessions.redb"},
        ))
        return [deployment]
    service = {
        "apiVersion": "v1", "kind": "Service",
        "metadata": {"name": "rusty-fluxer", "namespace": "disposable"},
        "spec": {"type": "ClusterIP", "ports": [{"port": 8088, "targetPort": "http"}]},
    }
    if profile == "default":
        return [deployment, service]
    ingress = {
        "kind": "Ingress", "apiVersion": "networking.k8s.io/v1",
        "metadata": {"name": "rusty-fluxer", "namespace": "disposable", "annotations": {}},
        "spec": {"rules": [{"host": "fluxer.example.com"}],
                 "tls": [{"hosts": ["fluxer.example.com"], "secretName": "disposable-tls"}]},
    }
    if profile == "static":
        return [deployment, service, ingress]
    certificate = {
        "kind": "Certificate", "apiVersion": "cert-manager.io/v1",
        "metadata": {"name": "rusty-fluxer", "namespace": "disposable",
                     "annotations": {"helm.sh/resource-policy": "keep"}},
        "spec": {"secretName": "disposable-tls", "dnsNames": ["fluxer.example.com"],
                 "issuerRef": {"group": "cert-manager.io", "kind": "ClusterIssuer", "name": "disposable-issuer"}},
    }
    return [deployment, service, ingress, certificate]


def rendered_postgres(profile):
    deployment, _ = rendered()
    spec = deployment["spec"]
    pod = spec["template"]["spec"]
    app, = pod["containers"]
    app.pop("ports")
    app["env"] = [
        {"name": "FLUXER_POSTGRES_CONFIG_FILE", "value": "/etc/rusty-fluxer-postgres/connection.conf"},
        {"name": "FLUXER_POSTGRES_CA_FILE", "value": "/etc/rusty-fluxer-postgres/ca.crt"},
    ]
    app["volumeMounts"] = [{"name": "postgres", "mountPath": "/etc/rusty-fluxer-postgres", "readOnly": True}]
    role = "migrator" if profile == "postgres-migrate" else "runtime"
    pod["volumes"] = [{"name": "postgres", "projected": {"defaultMode": 288, "sources": [
        {"secret": {"name": "disposable-postgres-" + role,
                    "items": [{"key": role + ".conf", "path": "connection.conf"}]}},
        {"secret": {"name": "disposable-postgres-ca",
                    "items": [{"key": "database-ca.pem", "path": "ca.crt"}]}},
    ]}}]
    if profile == "postgres-migrate":
        pod["restartPolicy"] = "Never"
        app["args"] = ["--migrate"]
        return [{"kind": "Job", "apiVersion": "batch/v1", "metadata": deployment["metadata"],
                 "spec": {"template": spec["template"], "activeDeadlineSeconds": 120, "backoffLimit": 0}}]

    spec["strategy"]["type"] = "Recreate"
    app["env"].extend([
        {"name": "FLUXER_DISCOVERY_FILE", "value": "/etc/rusty-fluxer/discovery.json"},
        {"name": "FLUXER_RUST_LISTEN", "value": "127.0.0.1:8088"},
    ])
    if profile == "postgres-operator":
        app["env"].extend([
            {"name": "FLUXER_OPERATOR_LISTEN", "value": "127.0.0.1:8089"},
            {"name": "FLUXER_OPERATOR_ORIGIN", "value": "http://127.0.0.1:18188"},
        ])
    app["volumeMounts"].insert(0, {"name": "discovery", "mountPath": "/etc/rusty-fluxer", "readOnly": True})
    pod["volumes"].insert(0, {"name": "discovery", "configMap": {
        "name": "disposable-discovery", "items": [{"key": "discovery.json", "path": "discovery.json"}],
    }})
    for name, path in (("startupProbe", "/.well-known/fluxer"), ("livenessProbe", "/.well-known/fluxer"),
                       ("readinessProbe", "/_health/storage")):
        app[name] = {"exec": {"command": ["/bin/busybox", "wget", "-q", "-O", "/dev/null", "http://127.0.0.1:8088" + path]}}
    return [deployment]


class ScannerPolicyTests(unittest.TestCase):
    def test_database_freshness_and_identity(self):
        with redirect_stdout(io.StringIO()):
            policy.trivy_database({"Version": 2, "UpdatedAt": NOW.isoformat()}, NOW)
            policy.rustsec_database(NOW.isoformat(), REVISION, NOW)
        for offset in (timedelta(hours=-37), timedelta(hours=3)):
            with self.subTest(offset=offset), self.assertRaisesRegex(ValueError, "stale or has an invalid timestamp"):
                policy.trivy_database({"Version": 2, "UpdatedAt": (NOW + offset).isoformat()}, NOW)
        with self.assertRaisesRegex(ValueError, "advisory database revision"):
            policy.rustsec_database(NOW.isoformat(), "draft", NOW)
        with self.assertRaisesRegex(ValueError, "timezone-aware"):
            policy.rustsec_database("2026-12-10T00:00:00", REVISION, NOW)
        with self.assertRaisesRegex(ValueError, "stale"):
            policy.rustsec_database((NOW - timedelta(days=15)).isoformat(), REVISION, NOW)

    def test_rustsec_warning_and_vulnerability_are_treated_separately(self):
        example = {"advisory": {"id": "RUSTSEC-2099-0001", "title": "Synthetic warning"}}
        report = {"lockfile": {"dependency-count": 2}, "vulnerabilities": {"count": 0, "list": []},
                  "warnings": {"unmaintained": [example]}}
        with redirect_stdout(io.StringIO()) as output:
            policy.advisories(report)
        self.assertIn("RustSec warning RUSTSEC-2099-0001", output.getvalue())
        self.assertNotIn("Synthetic warning", output.getvalue())
        report["vulnerabilities"] = {"count": 1, "list": [example]}
        with redirect_stdout(io.StringIO()), self.assertRaisesRegex(ValueError, "advisory check failed"):
            policy.advisories(report)
        report["vulnerabilities"]["list"] = []
        with self.assertRaisesRegex(ValueError, "count did not match"):
            policy.advisories(report)

    def test_require_exact_runtime_platform_identity_and_provenance(self):
        self.assertEqual(policy.runtime_image(image_inspect(), "amd64", REVISION), IMAGE_ID)
        for field, unsafe in (("Architecture", "arm64"), ("Os", "windows"), ("Id", "rusty-fluxer:main")):
            with self.subTest(field=field), self.assertRaises(ValueError):
                image = image_inspect()
                image[0][field] = unsafe
                policy.runtime_image(image, "amd64", REVISION)
        for label, value in (("org.opencontainers.image.source", policy.SOURCE + "-other"),
                             ("org.opencontainers.image.revision", "3" * 40)):
            with self.subTest(label=label), self.assertRaises(ValueError):
                image = image_inspect()
                image[0]["Config"]["Labels"][label] = value
                policy.runtime_image(image, "amd64", REVISION)
        image = image_inspect()
        image[0]["Config"]["User"] = "65532"
        with self.assertRaisesRegex(ValueError, "non-root identity"):
            policy.runtime_image(image, "amd64", REVISION)

    def test_archive_identity_is_platform_configuration_digest(self):
        with TemporaryDirectory() as folder:
            archive = Path(folder) / "image.tar"
            digest = image_archive(archive, "arm64")
            self.assertEqual(policy.archive_image(archive, "arm64"), digest)
            self.assertEqual(policy.archive_image(archive, "arm64", REVISION), digest)
            with self.assertRaisesRegex(ValueError, "wrong platform"):
                policy.archive_image(archive, "amd64")
            with self.assertRaisesRegex(ValueError, "matching repository and source revision"):
                policy.archive_image(archive, "arm64", "3" * 40)

    def test_archive_rejects_mismatched_configuration_and_extra_platform(self):
        with TemporaryDirectory() as folder:
            archive = Path(folder) / "image.tar"
            image_archive(archive, "amd64", expected_digest="7" * 64)
            with self.assertRaisesRegex(ValueError, "contents do not match"):
                policy.archive_image(archive, "amd64")
            image_archive(archive, "amd64", images=2)
            with self.assertRaisesRegex(ValueError, "exactly one platform"):
                policy.archive_image(archive, "amd64")

    def test_image_severity_blocks_high_and_critical_in_either_group(self):
        policy.image_vulnerabilities(trivy_report(), IMAGE_ID, "rustbinary")
        report = trivy_report()
        report["Results"][0]["Vulnerabilities"] = [{"Severity": "MEDIUM", "VulnerabilityID": "CVE-2099-0001"}]
        policy.image_vulnerabilities(report, IMAGE_ID, "rustbinary")
        for idx, severity in ((0, "HIGH"), (1, "CRITICAL")):
            with self.subTest(severity=severity):
                report = trivy_report()
                report["Results"][idx]["Vulnerabilities"] = [{"Severity": severity, "VulnerabilityID": "CVE-2099-0001"}]
                with redirect_stdout(io.StringIO()) as output, self.assertRaisesRegex(ValueError, "high or critical"):
                    policy.image_vulnerabilities(report, IMAGE_ID, "rustbinary")
                self.assertIn(f"{severity} CVE-2099-0001", output.getvalue())

    def test_image_requires_scan_identity_and_both_component_groups(self):
        with self.assertRaisesRegex(ValueError, "different image ID"):
            policy.image_vulnerabilities(trivy_report(), IMAGE_DIGEST, "rustbinary")
        report = trivy_report()
        del report["Metadata"]["OS"]
        with self.assertRaisesRegex(ValueError, "Alpine OS"):
            policy.image_vulnerabilities(report, IMAGE_ID, "rustbinary")
        for idx in (0, 1):
            with self.subTest(group=idx), self.assertRaisesRegex(ValueError, "compiled language packages"):
                report = trivy_report()
                del report["Results"][idx]
                policy.image_vulnerabilities(report, IMAGE_ID, "rustbinary")

    def test_sbom_requires_cyclonedx_and_shipped_ecosystems(self):
        report = {"bomFormat": "CycloneDX", "version": 1, "specVersion": "1.6",
                  "serialNumber": "urn:uuid:00000000-0000-0000-0000-000000000001",
                  "components": [{"purl": ALPINE_PURL}, {"purl": CARGO_PURL}]}
        expected = ["pkg:apk/alpine/", "pkg:cargo/argon2@"]
        policy.sbom(report, expected)
        report["components"].pop()
        with self.assertRaisesRegex(ValueError, "dependency ecosystems"):
            policy.sbom(report, expected)
        report["bomFormat"] = "SPDX"
        with self.assertRaisesRegex(ValueError, "CycloneDX"):
            policy.sbom(report, expected)


class KubernetesPolicyTests(unittest.TestCase):
    def test_all_reviewed_profiles_accept_inherited_nonroot_identity(self):
        for profile in ("default", "auth", "static", "dns01"):
            with self.subTest(profile=profile):
                policy.kubernetes(rendered(profile), profile)

    def test_block_unsafe_preview_pod_settings(self):
        for key in ("automountServiceAccountToken", "enableServiceLinks", "hostNetwork", "hostIPC", "hostPID"):
            with self.subTest(key=key), self.assertRaises(ValueError):
                resources = rendered()
                resources[0]["spec"]["template"]["spec"][key] = True
                policy.kubernetes(resources, "default")

    def test_block_root_container_override_and_disallowed_exposures(self):
        for key, value in (("runAsUser", 0), ("runAsGroup", 0), ("privileged", True),
                           ("readOnlyRootFilesystem", False), ("capabilities", {"add": ["SYS_ADMIN"]})):
            with self.subTest(key=key), self.assertRaises(ValueError):
                resources = rendered()
                resources[0]["spec"]["template"]["spec"]["containers"][0]["securityContext"][key] = value
                policy.kubernetes(resources, "default")
        for key, value in (("type", "LoadBalancer"), ("externalIPs", ["192.0.2.10"])):
            with self.subTest(key=key), self.assertRaisesRegex(ValueError, "cluster-internal"):
                resources = rendered()
                resources[1]["spec"][key] = value
                policy.kubernetes(resources, "default")
        unrelated = "ghcr.io/other/rusty-fluxer"
        for image in (f"{unrelated}@{IMAGE_DIGEST}", f"{policy.IMAGE}:main", f"{policy.IMAGE}@{IMAGE_DIGEST}@other"):
            with self.subTest(image=image), self.assertRaisesRegex(ValueError, "approved repository digest"):
                resources = rendered()
                resources[0]["spec"]["template"]["spec"]["containers"][0]["image"] = image
                policy.kubernetes(resources, "default")

    def test_block_secret_injection_and_malformed_duplicate_workloads(self):
        resources = rendered()
        resources[0]["spec"]["template"]["spec"]["containers"][0]["envFrom"] = [
            {"secretRef": {"name": "unreviewed-secret"}},
        ]
        with self.assertRaises(ValueError):
            policy.kubernetes(resources, "default")
        resources = rendered()
        duplicate = deepcopy(resources[0])
        duplicate["spec"]["template"]["spec"]["hostNetwork"] = True
        with self.assertRaises(ValueError):
            policy.kubernetes([duplicate, *resources], "default")

    def test_local_auth_requires_loopback_and_exclusive_existing_storage(self):
        resources = rendered("auth")
        deployment = resources[0]["spec"]
        deployment["replicas"] = 2
        with self.assertRaisesRegex(ValueError, "exclusive volume"):
            policy.kubernetes(resources, "auth")
        deployment["replicas"] = 1
        app = deployment["template"]["spec"]["containers"][0]
        app["env"][1]["value"] = "0.0.0.0:8088"
        with self.assertRaisesRegex(ValueError, "loopback"):
            policy.kubernetes(resources, "auth")
        app["env"][1]["value"] = "127.0.0.1:8088"
        deployment["template"]["spec"]["volumes"].pop()
        with self.assertRaisesRegex(ValueError, "sessions claim"):
            policy.kubernetes(resources, "auth")

    def test_dns01_certificate_cannot_cross_namespace_or_change_secret(self):
        for mutation in ("namespace", "secretName"):
            with self.subTest(mutation=mutation), self.assertRaisesRegex(ValueError, "Certificate must be scoped"):
                resources = rendered("dns01")
                if mutation == "namespace":
                    resources[-1]["metadata"][mutation] = "other"
                else:
                    resources[-1]["spec"][mutation] = "other"
                policy.kubernetes(resources, "dns01")

    def test_postgres_profiles_render_one_private_workload_at_the_requested_digest(self):
        for profile in ("postgres", "postgres-operator", "postgres-migrate"):
            with self.subTest(profile=profile):
                resources = rendered_postgres(profile)
                policy.kubernetes(resources, profile, IMAGE_DIGEST)
                with self.assertRaisesRegex(ValueError, "approved repository digest"):
                    policy.kubernetes(resources, profile, IMAGE_ID)
                for kind in ("Service", "Ingress", "Secret"):
                    with self.assertRaisesRegex(ValueError, "unexpected workload"):
                        policy.kubernetes([*resources, {"kind": kind}], profile, IMAGE_DIGEST)

    def test_postgres_rejects_wrong_role_credentials_or_ca_projection(self):
        for profile, wrong_role in (("postgres", "migrator"), ("postgres-migrate", "runtime")):
            with self.subTest(profile=profile):
                resources = rendered_postgres(profile)
                pod = resources[0]["spec"]["template"]["spec"]
                sources = pod["volumes"][-1]["projected"]["sources"]
                backup = deepcopy(sources)
                sources[0]["secret"]["name"] = "disposable-postgres-" + wrong_role
                with self.assertRaisesRegex(ValueError, "separate role credentials"):
                    policy.kubernetes(resources, profile)
                sources[:] = deepcopy(backup)
                sources[1]["secret"]["items"][0]["key"] = "wrong-ca.pem"
                with self.assertRaisesRegex(ValueError, "separate role credentials"):
                    policy.kubernetes(resources, profile)
                sources[:] = backup
                sources.append({"serviceAccountToken": {"path": "token"}})
                with self.assertRaisesRegex(ValueError, "separate role credentials"):
                    policy.kubernetes(resources, profile)

    def test_postgres_runtime_requires_loopback_storage_readiness_and_verified_tls_files(self):
        resources = rendered_postgres("postgres-operator")
        app, = resources[0]["spec"]["template"]["spec"]["containers"]
        operator = next(entry for entry in app["env"] if entry["name"] == "FLUXER_OPERATOR_LISTEN")
        operator["value"] = "0.0.0.0:8089"
        with self.assertRaisesRegex(ValueError, "must use loopback"):
            policy.kubernetes(resources, "postgres-operator")
        operator["value"] = "127.0.0.1:8089"
        app["env"].append({"name": "FLUXER_POSTGRES_INSECURE_LOCAL", "value": "true"})
        with self.assertRaisesRegex(ValueError, "mounted TLS inputs"):
            policy.kubernetes(resources, "postgres-operator")
        app["env"].pop()
        app["readinessProbe"] = app["livenessProbe"]
        with self.assertRaisesRegex(ValueError, "readiness must check storage"):
            policy.kubernetes(resources, "postgres-operator")

    def test_postgres_migration_is_single_run_and_read_only(self):
        for key, value in (("activeDeadlineSeconds", 0), ("activeDeadlineSeconds", 3600),
                           ("backoffLimit", 1), ("parallelism", 2)):
            with self.subTest(key=key), self.assertRaisesRegex(ValueError, "one-shot Job"):
                job, = rendered_postgres("postgres-migrate")
                job["spec"][key] = value
                policy.kubernetes([job], "postgres-migrate")
        job, = rendered_postgres("postgres-migrate")
        job["metadata"]["annotations"] = {"helm.sh/hook": "pre-install"}
        with self.assertRaisesRegex(ValueError, "without a Helm hook"):
            policy.kubernetes([job], "postgres-migrate")
        del job["metadata"]["annotations"]
        app, = job["spec"]["template"]["spec"]["containers"]
        app["volumeMounts"][0]["readOnly"] = False
        with self.assertRaisesRegex(ValueError, "read-only"):
            policy.kubernetes([job], "postgres-migrate")

    def test_postgres_workloads_reject_unbounded_resources_and_service_account_tokens(self):
        for profile in ("postgres", "postgres-migrate"):
            with self.subTest(profile=profile):
                resources = rendered_postgres(profile)
                pod = resources[0]["spec"]["template"]["spec"]
                pod["automountServiceAccountToken"] = True
                with self.assertRaisesRegex(ValueError, "disable API tokens"):
                    policy.kubernetes(resources, profile)
                pod["automountServiceAccountToken"] = False
                app, = pod["containers"]
                app["resources"]["limits"]["cpu"] = "0"
                with self.assertRaisesRegex(ValueError, "positive requests within their limits"):
                    policy.kubernetes(resources, profile)
                app["resources"]["limits"]["cpu"] = "0.5"
                app["resources"]["requests"]["memory"] = "1Gi"
                with self.assertRaisesRegex(ValueError, "positive requests within their limits"):
                    policy.kubernetes(resources, profile)
                app["resources"]["requests"]["memory"] = "64Mi"
                app["resources"]["limits"]["memory"] = "unbounded"
                with self.assertRaisesRegex(ValueError, "real Kubernetes quantities"):
                    policy.kubernetes(resources, profile)

    def test_malformed_cli_inputs_are_rejected_without_printing_content(self):
        example = "example content held in bad document"
        inputs = (
            ("kubernetes", [{"unsafe": example}], ["--profile", "default"]),
            ("trivy-db", {"Version": 2, "UpdatedAt": example}, []),
        )
        for check, data, flags in inputs:
            with self.subTest(check=check), TemporaryDirectory() as folder:
                path = Path(folder) / "malformed.json"
                path.write_text(json.dumps(data), encoding="utf-8")
                argv = ["policy.py", check, str(path), *flags]
                with patch("sys.argv", argv), redirect_stderr(io.StringIO()) as errors:
                    self.assertEqual(policy.main(), 1)
                self.assertIn("Security policy failed.", errors.getvalue())
                self.assertNotIn(example, errors.getvalue())
