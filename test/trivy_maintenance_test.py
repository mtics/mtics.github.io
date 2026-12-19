import datetime as dt
import json
import os
from pathlib import Path
import sys
import tempfile
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "bin"))
import trivy_maintenance as maintenance


class MaintenanceTest(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.addCleanup(os.chdir, os.getcwd())
        os.chdir(tmp.name)
        self.today = dt.date(2026, 12, 20)
        Path(".trivy-unfixed-baseline.json").write_text('{"review_before":"2027-01-19"}')
        Path(".trivyignore.yaml").write_text("    expired_at: 2027-02-03\n")
        Path("reports").mkdir()
        for image, arch in maintenance.SLOTS:
            self.write_report(f"trivy-{image}-{arch}.json", [])

    def write_report(self, name, rows):
        report = {"Results": [{"Type": "debian", "Packages": [{"Name": "libexpat1"}],
                               "Vulnerabilities": rows}]}
        Path("reports", name).write_text(json.dumps(report))

    def inspect(self, decision="unchanged", status="success"):
        with patch.dict(os.environ, DECISION=decision, RESULTS=json.dumps({"baseline": status})):
            return maintenance.context(Path("."), self.today)

    def test_review_conditions(self):
        self.assertFalse(self.inspect()["reasons"])
        self.assertIn("inventory changes", self.inspect("review")["reasons"])
        self.assertIn("baseline", self.inspect("", "failure")["reasons"])
        self.today = dt.date(2027, 1, 5)
        self.assertIn("baseline review due", self.inspect()["reasons"])
        self.assertFalse(self.inspect("renew")["reasons"])
        self.today = dt.date(2027, 1, 20)
        self.assertIn("exception review due", self.inspect("renew")["reasons"])

    def test_partial_evidence_and_arm_only_fixes(self):
        self.write_report("trivy-development-arm64.json", [
            dict(Severity="HIGH", PkgName="libexpat1", InstalledVersion="1", FixedVersion="2"),
            dict(Severity="HIGH", Status="affected"),
            dict(Severity="LOW", FixedVersion="2"),
        ])
        self.assertEqual(["libexpat1"], [row["package"] for row in self.inspect()["fixes"]])
        Path("reports/trivy-delivery-amd64.json").unlink()
        self.assertEqual(["trivy-delivery-amd64.json"], self.inspect()["missing"])
        with patch.object(maintenance, "ROOT", Path(".")), patch.object(sys, "argv", ["tool", "refresh"]):
            with self.assertRaisesRegex(ValueError, "complete scan"):
                maintenance.main()

    def test_pin_scope(self):
        snapshot = "ARG DEBIAN_SNAPSHOT=20261219T200000Z\n"
        version = "ARG CHROMIUM_VERSION=156.0.8078.149-1~deb12u1"
        Path("Dockerfile").write_text(snapshot * 2 + version)
        Path(".devcontainer").mkdir()
        Path(".devcontainer/Dockerfile").write_text(snapshot)
        Path("test").mkdir()
        contract = Path("test/release_contract_test.rb")
        contract.write_text(snapshot + version.replace(".", r"\."))
        new = "157.0.8100.1-1~deb12u1"
        with self.assertRaises(ValueError):
            maintenance.bump("20261220T000000Z", new + "\nRUN false")
        with self.assertRaises(ValueError):
            maintenance.bump("20261218T000000Z", new)
        with patch.object(maintenance.subprocess, "run") as command:
            maintenance.bump("20261220T000000Z", new)
            command.assert_called_once_with(["dpkg", "--compare-versions", new, "ge",
                                             version.split("=")[1]], check=True)
        expected = snapshot.replace("1219T20", "1220T00")
        self.assertEqual(expected * 2 + "ARG CHROMIUM_VERSION=" + new, Path("Dockerfile").read_text())
        self.assertEqual(expected, Path(".devcontainer/Dockerfile").read_text())
        self.assertEqual(expected + "ARG CHROMIUM_VERSION=" + new.replace(".", r"\."), contract.read_text())


if __name__ == "__main__":
    unittest.main()
