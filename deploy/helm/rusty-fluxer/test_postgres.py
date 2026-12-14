# SPDX-License-Identifier: AGPL-3.0-or-later
"""Verify the PostgreSQL Helm profiles without a Kubernetes cluster."""

import argparse
from pathlib import Path

import yaml

from test_dns01 import render, require, run


POSTGRES = ["postgres.enabled=true", "postgres.runtimeSecret=pg-runtime", "postgres.caSecret=pg-ca"]
MAP = ["discovery.existingConfigMap=pg-discovery"]
MIGRATION = ["postgres.migrationJob.enabled=true", "postgres.migrationJob.connectionSecret=pg-migrator"]
LISTEN = "127.0.0.1:8088"
CONFIG_PATH = "/etc/rusty-fluxer-postgres/connection.conf"
CA_PATH = "/etc/rusty-fluxer-postgres/ca.crt"
DISCOVERY = f"http://{LISTEN}/.well-known/fluxer"
STORAGE = f"http://{LISTEN}/_health/storage"


def manifest(helm, chart, settings, kinds):
    rendered = render(helm, chart, settings)
    require(rendered.returncode == 0, f"Helm render failed: {rendered.stderr}")
    docs = [doc for doc in yaml.safe_load_all(rendered.stdout) if doc]
    require(sorted(doc["kind"] for doc in docs) == sorted(kinds), f"Unexpected resource kinds: {kinds}")
    return docs


def container_and_volumes(workload):
    pod = workload["spec"]["template"]["spec"]
    require(not pod["automountServiceAccountToken"], "Service account token is mounted")
    require(pod["securityContext"]["runAsUser"] == 65532 and pod["securityContext"]["runAsNonRoot"],
            "Pod must run under the dedicated non-root UID")
    container, = pod["containers"]
    require(container["securityContext"]["readOnlyRootFilesystem"], "Container root filesystem is writable")
    volumes = {volume["name"]: volume for volume in pod.get("volumes", [])}
    return container, volumes


def database_volumes(container, volumes, connection_secret, connection_key, ca_key):
    require("ports" not in container, "Private PostgreSQL container declares a port")
    require(all("persistentVolumeClaim" not in volume for volume in volumes.values()),
            "PostgreSQL unexpectedly mounts a PVC")
    mounts = {mount["name"]: mount for mount in container["volumeMounts"]}
    require(mounts["postgres"] == {"name": "postgres", "mountPath": "/etc/rusty-fluxer-postgres", "readOnly": True},
            "PostgreSQL files must be mounted read-only")
    projected = volumes["postgres"]["projected"]
    require(projected["defaultMode"] == 0o440, "PostgreSQL files do not have a restricted file mode")
    require(projected["sources"] == [
        {"secret": {"name": connection_secret, "items": [{"key": connection_key, "path": "connection.conf"}]}},
        {"secret": {"name": "pg-ca", "items": [{"key": ca_key, "path": "ca.crt"}]}},
    ], "PostgreSQL workload maps incorrect Secret names or keys")
    env = {item["name"]: item["value"] for item in container["env"]}
    require(env.pop("FLUXER_POSTGRES_CONFIG_FILE") == CONFIG_PATH and env.pop("FLUXER_POSTGRES_CA_FILE") == CA_PATH,
            "PostgreSQL env values must reference mounted files")
    return env


def verify_default_and_redb(helm, chart):
    deployment = next(doc for doc in manifest(helm, chart, [], ["Deployment", "Service"])
                      if doc["kind"] == "Deployment")
    container, volumes = container_and_volumes(deployment)
    require(not volumes and container["readinessProbe"]["httpGet"]["path"] == "/.well-known/fluxer",
            "Default discovery behavior changed")
    deployment, = manifest(helm, chart, MAP + ["localAuth.enabled=true", "localAuth.accountsSecret=dev-accounts",
                                              "localAuth.existingClaim=dev-sessions"], ["Deployment"])
    container, volumes = container_and_volumes(deployment)
    require(volumes["accounts"]["secret"]["secretName"] == "dev-accounts"
            and volumes["sessions"]["persistentVolumeClaim"]["claimName"] == "dev-sessions",
            "Existing redb persistence behavior changed")
    require(container["readinessProbe"]["exec"]["command"][-1] == DISCOVERY, "Existing redb readiness changed")


def verify_postgres(helm, chart):
    cases = [
        (MAP, "configMap", "name", "pg-discovery", "postgres.conf", "ca.crt", None),
        (["discovery.existingSecret=pg-discovery-secret", "discovery.key=instance.json",
          "postgres.runtimeKey=runtime.conf", "postgres.caKey=db-ca.pem", "postgres.operatorEnabled=true",
          "postgres.operatorOrigin=http://127.0.0.1:18188"], "secret", "secretName", "pg-discovery-secret",
         "runtime.conf", "db-ca.pem", "http://127.0.0.1:18188"),
    ]
    for settings, kind, reference, name, connection_key, ca_key, operator in cases:
        deployment, = manifest(helm, chart, POSTGRES + settings, ["Deployment"])
        require(deployment["spec"]["replicas"] == 1 and deployment["spec"]["strategy"]["type"] == "Recreate",
                "The PostgreSQL lease requires one recreated replica")
        container, volumes = container_and_volumes(deployment)
        env = database_volumes(container, volumes, "pg-runtime", connection_key, ca_key)
        expected = {"FLUXER_DISCOVERY_FILE": "/etc/rusty-fluxer/discovery.json", "FLUXER_RUST_LISTEN": LISTEN}
        if operator:
            expected["FLUXER_OPERATOR_LISTEN"] = "127.0.0.1:8089"
            expected["FLUXER_OPERATOR_ORIGIN"] = operator
        require(env == expected, "Unexpected operator, fixture or network environment")
        require(set(volumes) == {"discovery", "postgres"} and volumes["discovery"][kind][reference] == name,
                "Incorrect PostgreSQL discovery mount")
        for probe, url in {"startupProbe": DISCOVERY, "readinessProbe": STORAGE, "livenessProbe": DISCOVERY}.items():
            require(container[probe]["exec"]["command"][-1] == url, f"Incorrect PostgreSQL {probe}")

    job, = manifest(helm, chart, POSTGRES + MIGRATION + ["postgres.migrationJob.connectionKey=ddl.conf"], ["Job"])
    require(job["apiVersion"] == "batch/v1" and job["spec"]["template"]["spec"]["restartPolicy"] == "Never"
            and job["spec"]["backoffLimit"] == 0 and job["spec"]["activeDeadlineSeconds"] > 0,
            "The migration Job is not a bounded one-time workload")
    require("helm.sh/hook" not in job["metadata"].get("annotations", {}), "Migration must not run as a Helm hook")
    container, volumes = container_and_volumes(job)
    env = database_volumes(container, volumes, "pg-migrator", "ddl.conf", "ca.crt")
    require(not env and container["args"] == ["--migrate"] and set(volumes) == {"postgres"},
            "The migration workload unexpectedly starts the runtime or mounts its inputs")


def verify_invalid(helm, chart):
    ready = POSTGRES + MAP
    options = [
        (POSTGRES, "requires discovery.existingConfigMap"),
        (ready + ["discovery.existingSecret=duplicate"], "set only one"),
        (ready + ["postgres.runtimeSecret="], "postgres.runtimeSecret is required"),
        (ready + ["postgres.caSecret="], "postgres.caSecret is required"),
        (ready + ["postgres.runtimeKey=bad key"], "runtimeKey"),
        (ready + ["replicaCount=2"], "exclusive application lease"),
        (ready + ["localAuth.enabled=true"], "cannot both be enabled"),
        (ready + ["ingress.enabled=true", "ingress.host=preview.example.test"], "postgres cannot expose"),
        (ready + ["ingress.dns01.enabled=true"], "postgres cannot expose"),
        (ready + ["ingress.tlsSecret=existing-tls"], "postgres cannot expose"),
        (MIGRATION, "postgres.enabled is required"),
        (ready + ["postgres.migrationJob.enabled=true"], "migrationJob.connectionSecret is required"),
        (ready + MIGRATION + ["postgres.migrationJob.connectionSecret=pg-runtime"], "separate Secrets"),
        (ready + ["postgres.operatorEnabled=true"], "postgres.operatorOrigin is required"),
        (ready + ["postgres.operatorEnabled=true", "postgres.operatorOrigin=http://public.example.test:8088"], "explicit valid port"),
        (ready + ["postgres.operatorEnabled=true", "postgres.operatorOrigin=http://127.0.0.1:65536"], "explicit valid port"),
    ]
    for settings, expected in options:
        rendered = render(helm, chart, settings)
        require(rendered.returncode != 0 and expected.casefold() in rendered.stderr.casefold(),
                f"Invalid PostgreSQL profile did not fail as expected ({settings[-1]}): {rendered.stderr}")
    return len(options)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--helm", default="helm")
    parser.add_argument("--chart", type=Path, default=Path(__file__).resolve().parent)
    args = parser.parse_args()
    lint = run([args.helm, "lint", "--strict", str(args.chart)])
    require(lint.returncode == 0, f"Chart lint failed: {lint.stdout}{lint.stderr}")
    verify_default_and_redb(args.helm, args.chart)
    verify_postgres(args.helm, args.chart)
    count = verify_invalid(args.helm, args.chart)
    print(f"Helm lint, five valid profile renders and {count} rejected PostgreSQL configurations passed.")


if __name__ == "__main__":
    main()
