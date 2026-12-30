import json
import pathlib
import re
import sys
import unittest

ROOT = pathlib.Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "scripts"))

from validate_dashboard import validate  # noqa: E402


class TestDashboard(unittest.TestCase):
    def test_dashboard_valid(self):
        errors = validate(ROOT / "grafana" / "dashboards" / "network-flows.json")
        self.assertEqual(errors, [])

    def test_dashboard_panels_cover_required_views(self):
        dash = json.loads(
            (ROOT / "grafana" / "dashboards" / "network-flows.json").read_text())
        titles = " ".join(p["title"].lower() for p in dash["panels"])
        for view in ("allowed vs. dropped", "drop reasons", "detections by type",
                     "active bans", "top destination ports", "throughput"):
            self.assertIn(view, titles)


class TestCompose(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.compose = (ROOT / "docker-compose.yml").read_text()

    def test_images_pinned_no_latest(self):
        images = re.findall(r"^\s+image:\s+(\S+)", self.compose, re.M)
        self.assertGreaterEqual(len(images), 4)
        for image in images:
            self.assertIn(":", image)
            self.assertFalse(image.endswith(":latest"), image)

    def test_ports_bound_to_localhost(self):
        ports = re.findall(r'-\s+"([^"]+:\d+:\d+)"', self.compose)
        self.assertGreaterEqual(len(ports), 3)
        for port in ports:
            self.assertTrue(port.startswith("127.0.0.1:"), port)

    def test_grafana_password_from_env_no_default(self):
        self.assertIn("GRAFANA_ADMIN_PASSWORD:?", self.compose)
        self.assertNotRegex(self.compose, r"GF_SECURITY_ADMIN_PASSWORD:\s*[\"']?\w")

    def test_env_example_has_no_real_password(self):
        env = (ROOT / ".env.example").read_text()
        self.assertRegex(env, r"(?m)^GRAFANA_ADMIN_PASSWORD=\s*$")


class TestPrometheusConfig(unittest.TestCase):
    def test_alerts_present(self):
        alerts = (ROOT / "prometheus" / "alerts.yml").read_text()
        for alert in ("DropRateSpike", "ScanDetectionSurge", "FlowExporterDown"):
            self.assertIn(f"alert: {alert}", alerts)

    def test_scrape_jobs_present(self):
        config = (ROOT / "prometheus" / "prometheus.yml").read_text()
        for job in ("flow-exporter", "node-exporter"):
            self.assertIn(f"job_name: {job}", config)


if __name__ == "__main__":
    unittest.main()
