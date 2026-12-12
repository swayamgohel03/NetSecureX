import unittest
import sys
import os

sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), '..')))
from security.vulnerability_rules import VulnerabilityRules
from security.risk_assessment import RiskAssessment
from database.database import init_db, get_db_connection
from database.models import ScanModel, HostModel, PortModel, FindingModel

class TestRiskAndDatabase(unittest.TestCase):

    @classmethod
    def setUpClass(cls):
        init_db()

    def test_rule_telnet(self):
        sample_ports = [{"port_number": 23, "service_name": "telnet", "state": "open"}]
        findings = VulnerabilityRules.evaluate(sample_ports)
        self.assertEqual(len(findings), 1)
        self.assertEqual(findings[0]["risk_level"], "HIGH")
        self.assertIn("Telnet", findings[0]["title"])

    def test_rule_ftp(self):
        sample_ports = [{"port_number": 21, "service_name": "ftp", "state": "open"}]
        findings = VulnerabilityRules.evaluate(sample_ports)
        self.assertEqual(len(findings), 1)
        self.assertEqual(findings[0]["risk_level"], "MEDIUM")
        self.assertIn("FTP", findings[0]["title"])

    def test_rule_http(self):
        sample_ports = [{"port_number": 80, "service_name": "http", "state": "open"}]
        findings = VulnerabilityRules.evaluate(sample_ports)
        self.assertEqual(len(findings), 1)
        self.assertEqual(findings[0]["risk_level"], "INFORMATIONAL")
        self.assertIn("HTTP", findings[0]["title"])

    def test_rule_ssh(self):
        sample_ports = [{"port_number": 22, "service_name": "ssh", "state": "open"}]
        findings = VulnerabilityRules.evaluate(sample_ports)
        self.assertEqual(len(findings), 1)
        self.assertEqual(findings[0]["risk_level"], "INFORMATIONAL")
        self.assertIn("SSH", findings[0]["title"])

    def test_rule_unknown_service(self):
        sample_ports = [{"port_number": 9999, "service_name": "unknown", "state": "open"}]
        findings = VulnerabilityRules.evaluate(sample_ports)
        self.assertEqual(len(findings), 1)
        self.assertEqual(findings[0]["risk_level"], "LOW")
        self.assertIn("Unidentified", findings[0]["title"])

    def test_rule_multiple_ports(self):
        sample_ports = [
            {"port_number": 80, "service_name": "http", "state": "open"},
            {"port_number": 443, "service_name": "https", "state": "open"},
            {"port_number": 22, "service_name": "ssh", "state": "open"},
            {"port_number": 3306, "service_name": "mysql", "state": "open"},
            {"port_number": 8080, "service_name": "http-proxy", "state": "open"}
        ]
        assessment = RiskAssessment.evaluate_scan(sample_ports)
        self.assertTrue(any("Multiple" in f["title"] for f in assessment["findings"]))

    def test_database_lifecycle(self):
        # 1. Create Scan
        scan_id = ScanModel.create(
            target="127.0.0.1",
            scan_type="test-quick",
            duration=1.25,
            host_count=1,
            open_port_count=2,
            high_risk=0,
            medium_risk=1,
            low_risk=0,
            info_risk=1,
            raw_output="test output"
        )
        self.assertIsNotNone(scan_id)

        # 2. Add Host, Port, Finding
        hid = HostModel.create(scan_id, "127.0.0.1", "localhost", "up")
        pid = PortModel.create(scan_id, hid, 21, "TCP", "open", "ftp")
        fid = FindingModel.create(
            scan_id, "NSX-TEST", "FTP Test", "Port 21", "Evidence", "Concern", "Impact", "MEDIUM", "Remediation"
        )

        # 3. Read Scan
        data = ScanModel.get_by_id(scan_id)
        self.assertIsNotNone(data)
        self.assertEqual(data["scan"]["target"], "127.0.0.1")
        self.assertEqual(len(data["ports"]), 1)
        self.assertEqual(len(data["findings"]), 1)

        # 4. Delete Scan
        ScanModel.delete(scan_id)
        deleted = ScanModel.get_by_id(scan_id)
        self.assertIsNone(deleted)

if __name__ == '__main__':
    unittest.main()
