"""Verify staged token-signing material before a Recreate deployment."""

import json
import os
from pathlib import Path
import re
import subprocess
import sys
import tempfile
import time

_CERTIFICATE = rb"-----BEGIN CERTIFICATE-----\r?\n[^-]+-----END CERTIFICATE-----"
_CHAIN = re.compile(rb"\s*(" + _CERTIFICATE + rb")\s+(" + _CERTIFICATE + rb")\s*")
_EKU_NAMES = {"1.3.6.1.5.5.7.3.45", "OAuth Status Signing", "id-kp-oauthStatusSigning"}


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


def verify_material(root, directory, hostnames):
    # Resolve the projected Secret's generation once so both reads use the same snapshot.
    snapshot = (directory / "..data").resolve(strict=True)
    chain = (snapshot / "tls.crt").read_bytes()
    key = (snapshot / "tls.key").read_bytes()
    certificates = _CHAIN.fullmatch(chain)
    if certificates is None:
        raise VerificationError("The signing Secret must contain the leaf and one intermediate")

    with tempfile.TemporaryDirectory() as directory:
        leaf = Path(directory) / "leaf.pem"
        intermediate = Path(directory) / "intermediate.pem"
        leaf.write_bytes(certificates[1] + b"\n")
        intermediate.write_bytes(certificates[2] + b"\n")
        run(["openssl", "verify", "-trusted", root, "-untrusted", intermediate, leaf],
            "The signing chain does not verify against the approved root")

        sans = run(["openssl", "x509", "-in", leaf, "-noout", "-ext", "subjectAltName"],
                   "Could not read the signing leaf subject alternative names")
        san_values = sans.decode().partition("\n")[2]
        dns_sans = {
            entry.strip()[4:].lower()
            for entry in san_values.split(",")
            if entry.strip().startswith("DNS:")
        }
        if not hostnames or any(host.lower() not in dns_sans for host in hostnames):
            raise VerificationError("The signing leaf DNS SAN does not include the public hostname")

        eku = run(["openssl", "x509", "-in", leaf, "-noout", "-ext", "extendedKeyUsage"],
                  "Could not read the signing leaf EKU")
        purposes = {purpose.strip() for purpose in eku.decode().partition("\n")[2].split(",")}
        if purposes & {"Any Extended Key Usage", "anyExtendedKeyUsage", "2.5.29.37.0"}:
            raise VerificationError("The staged signing leaf includes anyExtendedKeyUsage")
        if not _EKU_NAMES.intersection(purposes):
            raise VerificationError("The staged signing leaf lacks id-kp-oauthStatusSigning")
        usage = run(["openssl", "x509", "-in", leaf, "-noout", "-ext", "keyUsage"],
                    "Could not read the signing leaf key usage")
        if b"Digital Signature" not in usage:
            raise VerificationError("The staged signing leaf lacks digitalSignature key usage")

        leaf_public_key = run(["openssl", "x509", "-in", leaf, "-noout", "-pubkey"],
                              "Could not read the signing leaf public key")
        # Keys are piped without a controlling terminal so encrypted keys cannot prompt.
        secret_public_key = run(["openssl", "pkey", "-inform", "PEM", "-pubout"],
                                "The staged tls.key is not a readable private key", key)
        if leaf_public_key != secret_public_key:
            raise VerificationError("The staged tls.key does not match the signing leaf")


def verification_job(root, secret_name, hostnames):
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
                    "runAsUser": 65532,
                    "runAsGroup": 65532,
                    "fsGroup": 65532,
                    "seccompProfile": {"type": "RuntimeDefault"},
                },
                "containers": [{
                    "name": "verify",
                    "image": "docker.io/library/python:3.13-slim-bookworm@sha256:f0fa218d5b06f9b9235024fa061cde2cb141f726de52134471053d2d9b5324a3",
                    "command": ["python3", "-I", "-c", Path(__file__).read_text(),
                                "--verify-material", *hostnames],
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
                        {"name": "temporary", "mountPath": "/tmp"},
                    ],
                }],
                "volumes": [
                    {"name": "signing", "secret": {"secretName": secret_name, "defaultMode": 0o440,
                                                   "items": [{"key": name, "path": name}
                                                             for name in ("tls.crt", "tls.key")]}},
                    {"name": "temporary", "emptyDir": {"medium": "Memory", "sizeLimit": "1Mi"}},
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


def verify_in_cluster(namespace, root, secret_name, hostname):
    certificate = get_resource(namespace, "certificate", secret_name)
    if certificate["spec"]["secretName"] != secret_name:
        raise VerificationError("The signing Certificate targets a different Secret")
    require_ready(certificate)
    job = verification_job(root, secret_name, [hostname])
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
        if sys.argv[1] == "--verify-material":
            with tempfile.TemporaryDirectory() as directory:
                root = Path(directory) / "root.pem"
                root.write_text(os.environ["SIGNING_ROOT_PEM"])
                verify_material(root, Path("/signing"), sys.argv[2:])
        else:
            root = Path(sys.argv[2])
            if not root.is_file() or root.stat().st_size == 0:
                raise VerificationError("The approved adorsys status-list root is required before rollout")
            verify_in_cluster(sys.argv[1], root.read_text(), sys.argv[3], sys.argv[4])
    except VerificationError as error:
        sys.exit(str(error))
    except (IndexError, KeyError, TypeError, ValueError, OSError):
        sys.exit("Could not read the staged Certificate or mounted signing material")
