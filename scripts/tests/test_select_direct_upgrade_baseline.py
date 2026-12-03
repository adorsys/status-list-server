"""Behavior of the direct-upgrade baseline selector."""

from __future__ import annotations

import pathlib
import subprocess
import unittest

_ROOT = pathlib.Path(__file__).resolve().parents[2]


class SelectDirectUpgradeBaselineTest(unittest.TestCase):
    def select(self, baseline: str, latest: str, deployment_baseline: str, released: str = "v1.2.0\nv1.3.0") -> subprocess.CompletedProcess[str]:
        return subprocess.run(
            ["bash", "scripts/select-direct-upgrade-baseline.sh", baseline, latest, deployment_baseline, released],
            cwd=_ROOT,
            capture_output=True,
            text=True,
        )

    def test_distinct_deployment_release_runs_as_second_baseline(self) -> None:
        latest = self.select("latest-final", "v1.3.0", "v1.2.0")
        deployment = self.select("deployment-baseline", "v1.3.0", "v1.2.0")
        self.assertEqual(latest.returncode, 0, latest.stderr)
        self.assertEqual(latest.stdout, "tag=v1.3.0\n")
        self.assertEqual(deployment.returncode, 0, deployment.stderr)
        self.assertEqual(deployment.stdout, "tag=v1.2.0\n")

    def test_matching_deployment_release_still_runs_with_private_values(self) -> None:
        result = self.select("deployment-baseline", "v1.3.0", "v1.3.0")
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(result.stdout, "tag=v1.3.0\n")

    def test_missing_or_unreleased_deployment_baseline_fails_closed(self) -> None:
        latest = self.select("latest-final", "v1.3.0", "")
        self.assertEqual(latest.returncode, 0, latest.stderr)
        self.assertEqual(latest.stdout, "tag=v1.3.0\n")
        for tag in ("", "v1.3.0-rc.1", "v1.4.0", "v01.2.0", "v1.1.2"):
            with self.subTest(tag=tag):
                result = self.select("deployment-baseline", "v1.3.0", tag)
                self.assertNotEqual(result.returncode, 0)
                self.assertIn("DEPLOYMENT_BASELINE_TAG", result.stderr)

    def test_unreleased_stable_baseline_fails_closed(self) -> None:
        result = self.select("deployment-baseline", "v1.10.0", "v1.2.5", "v1.9.0\nv1.10.0")
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("released repository tag", result.stderr)

    def test_semver_ordering_accepts_older_released_baseline(self) -> None:
        result = self.select("deployment-baseline", "v1.10.0", "v1.9.0", "v1.9.0\nv1.10.0")
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(result.stdout, "tag=v1.9.0\n")
