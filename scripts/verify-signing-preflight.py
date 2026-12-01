"""Verify staged token-signing material before a Recreate deployment."""

import base64
import binascii
from decimal import Decimal
import json
from pathlib import Path
import re
import subprocess
import sys
import tempfile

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
        ["kubectl", "get", kind, name, "-n", namespace, "-o", "json"],
        f"Could not read the staged signing {kind}",
    )
    return json.loads(output)


def verify(namespace, root, rendered):
    staged = get_resource(namespace, "certificate", rendered["metadata"]["name"])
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

    if not root.is_file() or root.stat().st_size == 0:
        raise ValueError("The approved adorsys status-list root is required before rollout")

    # cert-manager may rotate between reads. Extract both fields from one response.
    data = get_resource(namespace, "secret", desired_spec["secretName"])["data"]
    chain = base64.b64decode(data["tls.crt"], validate=True)
    key = base64.b64decode(data["tls.key"], validate=True)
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
        hostnames = desired_spec["dnsNames"]
        if not hostnames or any(host.lower() not in dns_sans for host in hostnames):
            raise ValueError("The signing leaf DNS SAN does not include the hostname requested by Helm")

        eku = run(["openssl", "x509", "-in", leaf, "-noout", "-ext", "extendedKeyUsage"],
                  "Could not read the signing leaf EKU")
        purposes = eku.decode().partition("\n")[2].split(",")
        if not _EKU_NAMES.intersection(purpose.strip() for purpose in purposes):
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


if __name__ == "__main__":
    try:
        verify(sys.argv[1], Path(sys.argv[2]), json.load(sys.stdin))
    except (KeyError, TypeError, json.JSONDecodeError, binascii.Error, OSError):
        sys.exit("::error::Could not read the staged Certificate request or signing Secret")
    except ValueError as error:
        sys.exit(f"::error::{error}")
