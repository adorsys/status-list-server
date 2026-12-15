"""Verify staged token-signing material before a Recreate deployment."""

import json
from pathlib import Path
import re
import subprocess
import sys
import time

class VerificationError(Exception):
    """A verification message safe for release logs."""


def run(command, error, data=None):
    result = subprocess.run(
        command, input=data, stdin=subprocess.DEVNULL if data is None else None,
        capture_output=True, check=False, start_new_session=data is not None,
    )
    if result.returncode:
        raise VerificationError(error)
    return result.stdout


def get_resource(namespace, kind, name):
    output = run(
        ["kubectl", "get", kind, name, "-n", namespace, "-o", "json", "--request-timeout=10s"],
        f"Could not read the signing verification {kind}",
    )
    return json.loads(output)


def require_ready(certificate):
    conditions = {item["type"]: item for item in certificate.get("status", {}).get("conditions", [])}
    ready = conditions.get("Ready", {})
    generation = certificate["metadata"]["generation"]
    if (ready.get("status") != "True"
            or ready.get("observedGeneration") != generation
            or conditions.get("Issuing", {}).get("status") == "True"):
        raise VerificationError("The staged signing Certificate is not ready for its current request")


def verification_job(root, secret_name, hostname, image):
    return {
        "apiVersion": "batch/v1",
        "kind": "Job",
        "metadata": {"generateName": "statuslist-signing-preflight-"},
        "spec": {
            "activeDeadlineSeconds": 180,
            "backoffLimit": 0,
            "ttlSecondsAfterFinished": 300,
            "template": {"spec": {
                "automountServiceAccountToken": False,
                "restartPolicy": "Never",
                "securityContext": {
                    "runAsNonRoot": True,
                    "runAsUser": 65534,
                    "runAsGroup": 65534,
                    "fsGroup": 65534,
                    "seccompProfile": {"type": "RuntimeDefault"},
                },
                "containers": [{
                    "name": "verify",
                    "image": image,
                    "args": ["check-signing", "/signing", hostname],
                    "env": [{"name": "SIGNING_ROOT_PEM", "value": root}],
                    "securityContext": {
                        "allowPrivilegeEscalation": False,
                        "readOnlyRootFilesystem": True,
                        "capabilities": {"drop": ["ALL"]},
                    },
                    "resources": {
                        "requests": {"cpu": "25m", "memory": "32Mi"},
                        "limits": {"cpu": "250m", "memory": "64Mi"},
                    },
                    "volumeMounts": [
                        {"name": "signing", "mountPath": "/signing", "readOnly": True},
                    ],
                }],
                "volumes": [
                    {"name": "signing", "secret": {"secretName": secret_name, "defaultMode": 0o440,
                                                   "items": [{"key": name, "path": name}
                                                             for name in ("tls.crt", "tls.key")]}},
                ],
            }},
        },
    }


def report_job_failure(namespace, name, reason):
    if re.fullmatch(r"[A-Za-z][A-Za-z0-9]{0,63}", reason):
        print(f"Signing verification Job {name} reason: {reason}", file=sys.stderr)
    try:
        logs = run(
            ["kubectl", "logs", f"job/{name}", "-n", namespace, "-c", "verify",
             "--pod-running-timeout=5s", "--request-timeout=10s"],
            "Signing verification Job logs are unavailable",
        )
    except VerificationError as error:
        print(error, file=sys.stderr)
    else:
        if logs.strip():
            print(logs.decode(errors="replace").rstrip(), file=sys.stderr)


def verify_in_cluster(namespace, root, secret_name, hostname, image):
    if not re.fullmatch(r"[^@\s]+@sha256:[a-f0-9]{64}", image):
        raise VerificationError("The signing verification image must be pinned by digest")
    certificate = get_resource(namespace, "certificate", secret_name)
    if certificate["spec"]["secretName"] != secret_name:
        raise VerificationError("The signing Certificate targets a different Secret")
    require_ready(certificate)
    job = verification_job(root, secret_name, hostname, image)
    name = run(
        ["kubectl", "create", "-n", namespace, "-f", "-", "-o", "jsonpath={.metadata.name}",
         "--request-timeout=10s"],
        "Could not create the signing verification Job", json.dumps(job).encode(),
    ).decode().strip()
    deadline = time.monotonic() + 210
    while time.monotonic() < deadline:
        status = get_resource(namespace, "job", name).get("status", {})
        conditions = {item["type"]: item for item in status.get("conditions", [])
                      if item.get("status") == "True"}
        if "Complete" in conditions:
            return
        failure = conditions.get("Failed") or conditions.get("FailureTarget")
        if failure:
            report_job_failure(namespace, name, failure.get("reason", ""))
            raise VerificationError("Signing verification failed in Job " + name)
        time.sleep(2)
    report_job_failure(namespace, name, "RunnerTimeout")
    raise VerificationError("Signing verification timed out in Job " + name)


if __name__ == "__main__":
    try:
        namespace, root_path, secret, hostname, image = sys.argv[1:]
        root = Path(root_path)
        if not root.is_file() or root.stat().st_size == 0:
            raise VerificationError("The approved adorsys status-list root is required before rollout")
        verify_in_cluster(namespace, root.read_text(), secret, hostname, image)
    except VerificationError as error:
        sys.exit(str(error))
    except (IndexError, KeyError, TypeError, ValueError, OSError):
        sys.exit("Could not read the staged Certificate or mounted signing material")
