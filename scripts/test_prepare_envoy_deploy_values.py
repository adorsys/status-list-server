import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest


SCRIPT = Path(__file__).with_name("prepare-envoy-deploy-values.py")
BASE = "-f deploy/helm/chart/values-datev-staging.yaml\n--set statuslist.issuerRegistry.volume.configMap.name=status-list-server-issuers"


class PrepareEnvoyDeployValuesTest(unittest.TestCase):
    def run_prepare(self, mode: str, cidrs: str, portal_hostname: str = "") -> tuple[subprocess.CompletedProcess[str], str, str]:
        with tempfile.TemporaryDirectory() as directory:
            site = Path(directory) / "site.yaml"
            github_env = Path(directory) / "github-env"
            result = subprocess.run(
                [
                    sys.executable,
                    str(SCRIPT),
                    "--mode", mode,
                    "--trusted-proxies", cidrs,
                    "--portal-hostname", portal_hostname,
                    "--site-values", str(site),
                    "--github-env", str(github_env),
                ],
                env={**os.environ, "HELM_VALUES_ARGS": BASE},
                capture_output=True,
                text=True,
                check=False,
            )
            return result, github_env.read_text() if github_env.exists() else "", site.read_text() if site.exists() else ""

    def test_nginx_keeps_existing_values(self) -> None:
        result, env, site = self.run_prepare("nginx", "")
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn(BASE, env)
        self.assertNotIn("values-envoy-gateway.yaml", env)
        self.assertEqual(site, "")

    def test_overlap_places_site_values_last(self) -> None:
        result, env, site = self.run_prepare("overlap", "10.0.3.0/24, 10.0.4.0/24")
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertLess(env.index("values-envoy-gateway.yaml"), env.index("values-envoy-gateway-overlap.yaml"))
        self.assertLess(env.index("values-envoy-gateway-overlap.yaml"), env.index("site.yaml"))
        self.assertIn('APP_RATE_LIMIT__TRUSTED_PROXIES: "10.0.3.0/24,10.0.4.0/24"', site)

    def test_envoy_excludes_overlap(self) -> None:
        result, env, _ = self.run_prepare("envoy", "10.0.6.0/24")
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn("values-envoy-gateway.yaml", env)
        self.assertNotIn("values-envoy-gateway-overlap.yaml", env)

    def test_portal_link_is_optional_in_nginx_mode(self) -> None:
        result, env, site = self.run_prepare("nginx", "", "statuslist-portal.eudi-adorsys.com")
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn("site.yaml", env)
        self.assertIn('APP_SERVER__LINKS__PORTAL: "https://statuslist-portal.eudi-adorsys.com"', site)
        self.assertNotIn("TRUSTED_PROXIES", site)

    def test_portal_link_and_gateway_cidrs_share_final_values(self) -> None:
        result, env, site = self.run_prepare("overlap", "10.0.3.0/24", "statuslist-portal.eudi-adorsys.com")
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn("APP_SERVER__LINKS__PORTAL", site)
        self.assertIn("APP_RATE_LIMIT__TRUSTED_PROXIES", site)
        self.assertLess(env.index("values-envoy-gateway-overlap.yaml"), env.index("site.yaml"))

    def test_rejects_invalid_portal_hostnames(self) -> None:
        for hostname in ("https://portal.example.com", "portal.example.com/path", "portal.example.com\nSTATUSLIST_VALUES_END", "-portal.example.com", "portal"):
            with self.subTest(hostname=hostname):
                result, env, site = self.run_prepare("nginx", "", hostname)
                self.assertNotEqual(result.returncode, 0)
                self.assertEqual(env, "")
                self.assertEqual(site, "")

    def test_rejects_missing_or_invalid_cidrs(self) -> None:
        for cidrs in ("", "10.0.3.1/24", "10.0.3.0/24,", "10.0.3.0/24\nSTATUSLIST_VALUES_END"):
            with self.subTest(cidrs=cidrs):
                result, env, site = self.run_prepare("overlap", cidrs)
                self.assertNotEqual(result.returncode, 0)
                self.assertEqual(env, "")
                self.assertEqual(site, "")


if __name__ == "__main__":
    unittest.main()
