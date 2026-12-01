"""Exercise the rollout preflight against a local CA and mocked Kubernetes reads."""

import copy
import importlib.util
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

_SCRIPT = Path(__file__).resolve().parents[1] / "verify-signing-preflight.py"
_HOST = "statuslist.example.test"
_SPEC = importlib.util.spec_from_file_location("verify_signing_preflight", _SCRIPT)
_PREFLIGHT = importlib.util.module_from_spec(_SPEC)
_SPEC.loader.exec_module(_PREFLIGHT)
_STAGED_NAME = "statuslist-token-signing-stage"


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
            "if sys.argv[1] == 'create':\n"
            "    assert sys.argv[2:] == ['-n', 'statuslist', '-f', '-', '-o', 'jsonpath={.metadata.name}', '--request-timeout=10s']\n"
            "    Path('job.json').write_text(sys.stdin.read())\n"
            "    print('test-job')\n"
            "else:\n"
            "    assert sys.argv[1] == 'get' and sys.argv[4:] == ['-n', 'statuslist', '-o', 'json', '--request-timeout=10s']\n"
            "    kind = sys.argv[2]\n"
            "    assert (kind, sys.argv[3]) in [('certificate', 'statuslist-token-signing-stage'), ('job', 'test-job')]\n"
            "    print(Path(kind + '-status.json').read_text())\n"
        )
        kubectl.chmod(0o700)

    def setUp(self):
        self.rendered = {
            "metadata": {"name": _STAGED_NAME},
            "spec": {
                "secretName": _STAGED_NAME,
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

    def run_preflight(self, job_condition="Complete"):
        with tempfile.TemporaryDirectory() as directory:
            work = Path(directory)
            (work / "certificate-status.json").write_text(json.dumps(self.staged))
            status = {"status": {"conditions": [{"type": job_condition, "status": "True"}]}}
            (work / "job-status.json").write_text(json.dumps(status))
            result = subprocess.run(
                [sys.executable, _SCRIPT, "statuslist", self.directory / "root.pem"],
                input=json.dumps(self.rendered), text=True, capture_output=True, cwd=work,
                env={**os.environ, "PATH": f"{self.directory}{os.pathsep}{os.environ['PATH']}"},
            )
            path = work / "job.json"
            return result, json.loads(path.read_text()) if path.exists() else None

    def verify_material(self, leaf="leaf", key="leaf"):
        chain = (self.directory / f"{leaf}.pem").read_bytes() + (self.directory / "intermediate.pem").read_bytes()
        with tempfile.TemporaryDirectory() as directory:
            mount = Path(directory)
            snapshot = mount / "generation"
            snapshot.mkdir()
            (mount / "..data").symlink_to(snapshot)
            (snapshot / "tls.crt").write_bytes(chain)
            (snapshot / "tls.key").write_bytes((self.directory / f"{key}.key").read_bytes())
            _PREFLIGHT.verify_material(self.directory / "root.pem", mount, [_HOST])

    def test_ready_staged_request_uses_only_job_status_and_mounts_selected_secret(self):
        result, job = self.run_preflight()
        self.assertEqual(result.returncode, 0, result.stderr)
        pod = job["spec"]["template"]["spec"]
        self.assertFalse(pod["automountServiceAccountToken"])
        self.assertEqual(pod["volumes"][0]["secret"]["secretName"], _STAGED_NAME)
        self.assertEqual(pod["containers"][0]["command"][-2:], ["--verify-material", _HOST])
        self.assertTrue(pod["containers"][0]["volumeMounts"][0]["readOnly"])

    def test_failed_job_blocks_rollout(self):
        result, _ = self.run_preflight(job_condition="Failed")
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("Signing verification failed in Job", result.stderr)

    def test_matching_mounted_secret_passes(self):
        self.verify_material()

    def test_wrong_private_key_is_rejected(self):
        with self.assertRaisesRegex(ValueError, "tls.key does not match"):
            self.verify_material(key="wrong-host")

    def test_wrong_dns_san_is_rejected_even_when_common_name_matches(self):
        with self.assertRaisesRegex(ValueError, "DNS SAN"):
            self.verify_material(leaf="wrong-host", key="wrong-host")

    def test_request_drift_is_rejected_before_creating_job(self):
        for field, value in (("secretName", "other-secret"), ("dnsNames", ["other.example.test"]),
                             ("duration", "1440h"), ("renewBefore", "480h"),
                             ("privateKey", {"algorithm": "RSA", "size": 2048})):
            with self.subTest(field=field), patch.dict(self.staged["spec"], {field: value}):
                result, job = self.run_preflight()
                self.assertIsNone(job)
                self.assertNotEqual(result.returncode, 0)
                self.assertIn(f"differs from Helm: {field}", result.stderr)

    def test_stale_ready_condition_is_rejected_before_creating_job(self):
        self.staged["status"]["conditions"][0]["observedGeneration"] = 1
        result, job = self.run_preflight()
        self.assertIsNone(job)
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("not ready for its current request", result.stderr)

    def test_encrypted_private_key_is_rejected(self):
        with self.assertRaisesRegex(ValueError, "tls.key is not a readable private key"):
            self.verify_material(key="encrypted")
