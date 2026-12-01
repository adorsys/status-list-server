"""Verify staged token-signing material before a Recreate deployment."""

from decimal import Decimal
import json
import os
from pathlib import Path
import re
import subprocess
import sys
import tempfile
import time

_DURATION_UNITS = {
    "h": 3600000000000,
    "m": 60000000000,
    "s": 1000000000,
    "ms": 1000000,
    "us": 1000,
    "µs": 1000,
    "μs": 1000,
    "ns": 1,
}
_DURATION_PART = re.compile(r"(\d+(?:\.\d*)?|\.\d+)(ns|us|µs|μs|ms|s|m|h)")
_CERTIFICATE = rb"-----BEGIN CERTIFICATE-----\r?\n[^-]+-----END CERTIFICATE-----"
_CHAIN = re.compile(rb"\s*(" + _CERTIFICATE + rb")\s+(" + _CERTIFICATE + rb")\s*")
_EKU_NAMES = {"1.3.6.1.5.5.7.3.45", "OAuth Status Signing", "id-kp-oauthStatusSigning"}


def duration(value):
    # Kubernetes serializes Go durations in canonical form, e.g. 720h0m0s.
    parts = _DURATION_PART.findall(value)
    if "".join(amount + unit for amount, unit in parts) != value or not parts:
        raise ValueError("The Certificate request has an invalid duration")
    return sum(Decimal(amount) * _DURATION_UNITS[unit] for amount, unit in parts)


def normalized_spec(spec):
    spec = {field: value for field, value in spec.items() if value is not None}
    issuer = dict(spec["issuerRef"])
    issuer["group"] = issuer.get("group") or "cert-manager.io"
    issuer["kind"] = issuer.get("kind") or "Issuer"
    spec["issuerRef"] = issuer
    key = dict(spec["privateKey"])
    key["encoding"] = key.get("encoding") or "PKCS1"
    spec["privateKey"] = key
    spec["duration"] = duration(spec.get("duration", "2160h"))
    if "renewBefore" in spec:
        spec["renewBefore"] = duration(spec["renewBefore"])
    spec["usages"] = sorted(spec.get("usages") or ["digital signature", "key encipherment"])
    spec.setdefault("isCA", False)
    spec.setdefault("encodeUsagesInRequest", True)
    spec.setdefault("revisionHistoryLimit", 1)
    return spec


def run(command, error, data=None):
    result = subprocess.run(
        command, input=data, stdin=subprocess.DEVNULL if data is None else None,
        capture_output=True, check=False, start_new_session=data is not None,
    )
    if result.returncode:
        raise ValueError(error)
    return result.stdout


def get_resource(namespace, kind, name):
    output = run(
        ["kubectl", "get", kind, name, "-n", namespace, "-o", "json", "--request-timeout=10s"],
        f"Could not read the signing verification {kind}",
    )
    return json.loads(output)


def verify_request(staged, rendered):
    desired_spec = normalized_spec(rendered["spec"])
    staged_spec = normalized_spec(staged["spec"])
    differences = sorted(
        field for field in desired_spec.keys() | staged_spec.keys()
        if desired_spec.get(field) != staged_spec.get(field)
    )
    if differences:
        raise ValueError("The staged Certificate request differs from Helm: " + ", ".join(differences))

    conditions = {item["type"]: item for item in staged.get("status", {}).get("conditions", [])}
    ready = conditions.get("Ready", {})
    generation = staged["metadata"]["generation"]
    if (ready.get("status") != "True"
            or ready.get("observedGeneration", generation) != generation
            or conditions.get("Issuing", {}).get("status") == "True"):
        raise ValueError("The staged signing Certificate is not ready for its current request")

def verify_material(root, directory, hostnames):
    # Resolve the projected Secret's generation once so both reads use the same snapshot.
    snapshot = (directory / "..data").resolve(strict=True)
    chain = (snapshot / "tls.crt").read_bytes()
    key = (snapshot / "tls.key").read_bytes()
    certificates = _CHAIN.fullmatch(chain)
    if certificates is None:
        raise ValueError("The signing Secret must contain the leaf and one intermediate")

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
            raise ValueError("The signing leaf DNS SAN does not include the hostname requested by Helm")

        eku = run(["openssl", "x509", "-in", leaf, "-noout", "-ext", "extendedKeyUsage"],
                  "Could not read the signing leaf EKU")
        purposes = {purpose.strip() for purpose in eku.decode().partition("\n")[2].split(",")}
        if purposes & {"Any Extended Key Usage", "anyExtendedKeyUsage", "2.5.29.37.0"}:
            raise ValueError("The staged signing leaf includes anyExtendedKeyUsage")
        if not _EKU_NAMES.intersection(purposes):
            raise ValueError("The staged signing leaf lacks id-kp-oauthStatusSigning")
        usage = run(["openssl", "x509", "-in", leaf, "-noout", "-ext", "keyUsage"],
                    "Could not read the signing leaf key usage")
        if b"Digital Signature" not in usage:
            raise ValueError("The staged signing leaf lacks digitalSignature key usage")

        leaf_public_key = run(["openssl", "x509", "-in", leaf, "-noout", "-pubkey"],
                              "Could not read the signing leaf public key")
        # Keys are piped without a controlling terminal so encrypted keys cannot prompt.
        secret_public_key = run(["openssl", "pkey", "-inform", "PEM", "-pubout"],
                                "The staged tls.key is not a readable private key", key)
        if leaf_public_key != secret_public_key:
            raise ValueError("The staged tls.key does not match the signing leaf")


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
                    "image": "docker.io/library/python:3.13-bookworm@sha256:ee1a30c36c5cf43df939eb664489fb167e1bbe07cd884ea694054f6aff4dd9d9",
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


def verify_in_cluster(namespace, root, rendered):
    name = rendered["metadata"]["name"]
    staged = get_resource(namespace, "certificate", name)
    verify_request(staged, rendered)
    spec = rendered["spec"]
    job = verification_job(root, spec["secretName"], spec["dnsNames"])
    name = run(
        ["kubectl", "create", "-n", namespace, "-f", "-", "-o", "jsonpath={.metadata.name}",
         "--request-timeout=10s"],
        "Could not create the signing verification Job", json.dumps(job).encode(),
    ).decode().strip()
    deadline = time.monotonic() + 210
    while time.monotonic() < deadline:
        status = get_resource(namespace, "job", name).get("status", {})
        conditions = {item["type"] for item in status.get("conditions", [])
                      if item.get("status") == "True"}
        if "Complete" in conditions:
            return
        if conditions & {"Failed", "FailureTarget"}:
            raise ValueError("Signing verification failed in Job " + name)
        time.sleep(2)
    raise ValueError("Signing verification timed out in Job " + name)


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
                raise ValueError("The approved adorsys status-list root is required before rollout")
            verify_in_cluster(sys.argv[1], root.read_text(), json.load(sys.stdin))
    except (KeyError, TypeError, OSError):
        sys.exit("Could not read the staged Certificate request or mounted signing material")
    except ValueError as error:
        sys.exit(str(error))
