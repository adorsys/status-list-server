"""Exercise the rollout preflight against mocked Kubernetes reads."""

import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

_SCRIPT = Path(__file__).resolve().parents[1] / "verify-signing-preflight.py"
_HOST = "statuslist.example.test"
_STAGED_NAME = "statuslist-token-signing-stage"
_IMAGE = f"ghcr.io/adorsys/status-list-server@sha256:{'a' * 64}"


class SigningPreflightTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        temporary = tempfile.TemporaryDirectory()
        cls.addClassCleanup(temporary.cleanup)
        cls.directory = Path(temporary.name)

        (cls.directory / "root.pem").write_text("approved root")

        kubectl = cls.directory / "kubectl"
        kubectl.write_text(
            f"#!{sys.executable}\n"
            "from pathlib import Path\nimport sys\n"
            "if sys.argv[1] == 'create':\n"
            "    assert sys.argv[2:] == ['-n', 'statuslist', '-f', '-', '-o', 'jsonpath={.metadata.name}', '--request-timeout=10s']\n"
            "    Path('job.json').write_text(sys.stdin.read())\n"
            "    print('test-job')\n"
            "elif sys.argv[1] == 'logs':\n"
            "    assert sys.argv[2:7] == ['job/test-job', '-n', 'statuslist', '-c', 'verify']\n"
            "    print(Path('job.log').read_text(), end='')\n"
            "else:\n"
            "    assert sys.argv[1] == 'get' and sys.argv[4:] == ['-n', 'statuslist', '-o', 'json', '--request-timeout=10s']\n"
            "    kind = sys.argv[2]\n"
            "    assert (kind, sys.argv[3]) in [('certificate', 'statuslist-token-signing-stage'), ('job', 'test-job')]\n"
            "    print(Path(kind + '-status.json').read_text())\n"
        )
        kubectl.chmod(0o700)

    def setUp(self):
        self.staged = {
            "metadata": {"name": _STAGED_NAME, "generation": 2},
            "spec": {"secretName": _STAGED_NAME},
            "status": {"conditions": [{"type": "Ready", "status": "True", "observedGeneration": 2}]},
        }

    def run_preflight(self, job_condition="Complete", reason="", logs=None, image=_IMAGE):
        with tempfile.TemporaryDirectory() as directory:
            work = Path(directory)
            (work / "certificate-status.json").write_text(json.dumps(self.staged))
            status = {"status": {"conditions": [{"type": job_condition, "status": "True", "reason": reason}]}}
            (work / "job-status.json").write_text(json.dumps(status))
            if logs is not None:
                (work / "job.log").write_text(logs)
            result = subprocess.run(
                [sys.executable, _SCRIPT, "statuslist", self.directory / "root.pem", _STAGED_NAME, _HOST, image],
                text=True, capture_output=True, cwd=work,
                env={**os.environ, "PATH": f"{self.directory}{os.pathsep}{os.environ['PATH']}"},
            )
            path = work / "job.json"
            return result, json.loads(path.read_text()) if path.exists() else None

    def test_ready_staged_request_uses_only_job_status_and_mounts_selected_secret(self):
        result, job = self.run_preflight()
        self.assertEqual(result.returncode, 0, result.stderr)
        pod = job["spec"]["template"]["spec"]
        self.assertFalse(pod["automountServiceAccountToken"])
        self.assertEqual(pod["volumes"][0]["secret"]["secretName"], _STAGED_NAME)
        self.assertEqual(pod["containers"][0]["image"], _IMAGE)
        self.assertEqual(pod["containers"][0]["args"], ["check-signing", "/signing", _HOST])
        self.assertEqual(len(pod["volumes"]), 1)
        self.assertTrue(pod["containers"][0]["volumeMounts"][0]["readOnly"])

    def test_failed_job_blocks_rollout(self):
        result, _ = self.run_preflight(
            job_condition="Failed", reason="BackoffLimitExceeded",
            logs="The staged tls.key does not match the signing leaf\n",
        )
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("Signing verification failed in Job", result.stderr)
        self.assertIn("BackoffLimitExceeded", result.stderr)
        self.assertIn("tls.key does not match", result.stderr)

    def test_deadline_failure_reports_reason_when_no_pod_logs_exist(self):
        result, _ = self.run_preflight(job_condition="Failed", reason="DeadlineExceeded")
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("DeadlineExceeded", result.stderr)
        self.assertIn("Job logs are unavailable", result.stderr)

    def test_mutable_image_is_rejected_before_creating_job(self):
        result, job = self.run_preflight(image="ghcr.io/adorsys/status-list-server:latest")
        self.assertIsNone(job)
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("pinned by digest", result.stderr)

    def test_certificate_targeting_another_secret_is_rejected_before_creating_job(self):
        self.staged["spec"]["secretName"] = "other-secret"
        result, job = self.run_preflight()
        self.assertIsNone(job)
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("targets a different Secret", result.stderr)

    def test_stale_ready_condition_is_rejected_before_creating_job(self):
        self.staged["status"]["conditions"][0]["observedGeneration"] = 1
        result, job = self.run_preflight()
        self.assertIsNone(job)
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("not ready for its current request", result.stderr)
