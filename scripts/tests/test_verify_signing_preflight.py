"""Exercise the rollout preflight against a local CA and mocked Kubernetes reads."""

import base64
import copy
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import unittest

_SCRIPT = Path(__file__).resolve().parents[1] / "verify-signing-preflight.py"
_HOST = "statuslist.example.test"


@unittest.skipUnless(shutil.which("openssl"), "OpenSSL is required for signing preflight tests")
class SigningPreflightTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        temporary = tempfile.TemporaryDirectory()
        cls.addClassCleanup(temporary.cleanup)
        cls.directory = Path(temporary.name)

        def openssl(*args):
            subprocess.run(["openssl", *args], cwd=cls.directory, check=True, capture_output=True)

        for name in ("root", "intermediate", "leaf", "wrong-host"):
            openssl("genpkey", "-algorithm", "EC", "-pkeyopt", "ec_paramgen_curve:P-256",
                    "-out", f"{name}.key")
        openssl("pkcs8", "-topk8", "-in", "leaf.key", "-out", "encrypted.key",
                "-passout", "pass:fixture")
        openssl("req", "-new", "-x509", "-key", "root.key", "-subj", "/CN=Root", "-days", "30",
                "-addext", "basicConstraints=critical,CA:TRUE", "-out", "root.pem")
        for name in ("intermediate", "leaf", "wrong-host"):
            openssl("req", "-new", "-key", f"{name}.key", "-subj", f"/CN={_HOST}", "-out", f"{name}.csr")
            if name == "intermediate":
                extensions = "basicConstraints=critical,CA:TRUE,pathlen:0\nkeyUsage=keyCertSign\n"
                issuer = "root"
            else:
                hostname = _HOST if name == "leaf" else "other.example.test"
                extensions = (
                    "basicConstraints=critical,CA:FALSE\nkeyUsage=digitalSignature\n"
                    f"subjectAltName=DNS:{hostname}\nextendedKeyUsage=1.3.6.1.5.5.7.3.45\n"
                )
                issuer = "intermediate"
            (cls.directory / "extensions").write_text(extensions)
            openssl("x509", "-req", "-in", f"{name}.csr", "-CA", f"{issuer}.pem", "-CAkey",
                    f"{issuer}.key", "-CAcreateserial", "-days", "15", "-extfile", "extensions",
                    "-out", f"{name}.pem")

        kubectl = cls.directory / "kubectl"
        kubectl.write_text(
            f"#!{sys.executable}\n"
            "from pathlib import Path\nimport sys\n"
            "assert sys.argv[1] == 'get' and sys.argv[4:] == ['-n', 'statuslist', '-o', 'json']\n"
            "assert sys.argv[3] == 'statuslist-token-signing'\n"
            "kind = sys.argv[2]\n"
            "if kind == 'secret':\n"
            "    with Path('secret-reads').open('a') as log: log.write('read\\n')\n"
            "print(Path(kind + '.json').read_text())\n"
        )
        kubectl.chmod(0o700)

    def setUp(self):
        self.rendered = {
            "metadata": {"name": "statuslist-token-signing"},
            "spec": {
                "secretName": "statuslist-token-signing",
                "dnsNames": [_HOST],
                "issuerRef": {"name": "status-signing"},
                "privateKey": {"algorithm": "ECDSA", "size": 256, "rotationPolicy": "Always"},
                "renewBefore": "720h",
            },
        }
        self.staged = copy.deepcopy(self.rendered)
        self.staged["metadata"]["generation"] = 2
        self.staged["status"] = {
            "conditions": [{"type": "Ready", "status": "True", "observedGeneration": 2}],
        }
        self.staged["spec"].update(duration="2160h0m0s", renewBefore="720h0m0s", isCA=False,
                                   usages=["key encipherment", "digital signature"],
                                   revisionHistoryLimit=1, encodeUsagesInRequest=True)
        self.staged["spec"]["issuerRef"].update(kind="Issuer", group="cert-manager.io")
        self.staged["spec"]["privateKey"]["encoding"] = "PKCS1"

    def run_preflight(self, leaf="leaf", key="leaf", expected_reads=1):
        chain = (self.directory / f"{leaf}.pem").read_bytes() + (self.directory / "intermediate.pem").read_bytes()
        private_key = (self.directory / f"{key}.key").read_bytes()
        secret = {"data": {name: base64.b64encode(value).decode()
                           for name, value in (("tls.crt", chain), ("tls.key", private_key))}}
        with tempfile.TemporaryDirectory() as directory:
            work = Path(directory)
            (work / "certificate.json").write_text(json.dumps(self.staged))
            (work / "secret.json").write_text(json.dumps(secret))
            result = subprocess.run(
                [sys.executable, _SCRIPT, "statuslist", self.directory / "root.pem"],
                input=json.dumps(self.rendered), text=True, capture_output=True, cwd=work,
                env={**os.environ, "PATH": f"{self.directory}{os.pathsep}{os.environ['PATH']}"},
            )
            reads = work / "secret-reads"
            self.assertEqual(len(reads.read_text().splitlines()) if reads.exists() else 0, expected_reads)
        self.assertNotIn("PRIVATE KEY", result.stdout + result.stderr)
        self.assertNotIn(secret["data"]["tls.key"], result.stdout + result.stderr)
        return result

    def test_matching_secret_and_defaulted_request_pass(self):
        result = self.run_preflight()
        self.assertEqual(result.returncode, 0, result.stderr)

    def test_wrong_private_key_is_rejected(self):
        result = self.run_preflight(key="wrong-host")
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("tls.key does not match", result.stderr)

    def test_wrong_dns_san_is_rejected_even_when_common_name_matches(self):
        result = self.run_preflight(leaf="wrong-host", key="wrong-host")
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("DNS SAN", result.stderr)

    def test_request_drift_is_rejected_before_secret_read(self):
        for field, value in (("secretName", "other-secret"), ("dnsNames", ["other.example.test"]),
                             ("duration", "1440h"), ("renewBefore", "480h"),
                             ("privateKey", {"algorithm": "RSA", "size": 2048})):
            with self.subTest(field=field):
                spec = self.staged["spec"]
                original = spec[field]
                spec[field] = value
                result = self.run_preflight(expected_reads=0)
                self.assertNotEqual(result.returncode, 0)
                self.assertIn(f"differs from Helm: {field}", result.stderr)
                spec[field] = original

    def test_stale_ready_condition_is_rejected_before_secret_read(self):
        self.staged["status"]["conditions"][0]["observedGeneration"] = 1
        result = self.run_preflight(expected_reads=0)
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("not ready for its current request", result.stderr)

    def test_encrypted_private_key_is_rejected(self):
        result = self.run_preflight(key="encrypted")
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("tls.key is not a readable private key", result.stderr)
