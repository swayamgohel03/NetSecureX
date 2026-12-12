import unittest
import sys
import os

sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), '..')))
from scanner.nmap_scanner import TargetValidator, NmapScanner

class TestScanner(unittest.TestCase):

    def test_target_validation_authorized(self):
        # localhost
        valid, val = TargetValidator.validate_target("localhost")
        self.assertTrue(valid)
        self.assertEqual(val, "127.0.0.1")

        # 127.0.0.1
        valid, val = TargetValidator.validate_target("127.0.0.1")
        self.assertTrue(valid)
        self.assertEqual(val, "127.0.0.1")

        # Private RFC 1918 addresses
        valid, val = TargetValidator.validate_target("192.168.1.50")
        self.assertTrue(valid)
        valid, val = TargetValidator.validate_target("10.0.0.15")
        self.assertTrue(valid)
        valid, val = TargetValidator.validate_target("172.16.5.1")
        self.assertTrue(valid)

    def test_target_validation_unauthorized_public(self):
        # Public IP addresses must be rejected
        valid, msg = TargetValidator.validate_target("8.8.8.8")
        self.assertFalse(valid)
        self.assertIn("public", msg.lower())

        valid, msg = TargetValidator.validate_target("1.1.1.1")
        self.assertFalse(valid)

    def test_target_validation_malformed(self):
        # Command injection strings / shell characters
        valid, msg = TargetValidator.validate_target("127.0.0.1; rm -rf /")
        self.assertFalse(valid)

        valid, msg = TargetValidator.validate_target("invalid..ip")
        self.assertFalse(valid)

        valid, msg = TargetValidator.validate_target("")
        self.assertFalse(valid)

    def test_port_validation(self):
        valid, p = TargetValidator.validate_port_range("80,443")
        self.assertTrue(valid)

        valid, p = TargetValidator.validate_port_range("1-1024")
        self.assertTrue(valid)

        # Invalid port
        valid, err = TargetValidator.validate_port_range("99999")
        self.assertFalse(valid)

        valid, err = TargetValidator.validate_port_range("80; evil_cmd")
        self.assertFalse(valid)

    def test_authorization_requirement(self):
        # Scan must fail if authorization_confirmed is False
        res = NmapScanner.scan(target="127.0.0.1", authorization_confirmed=False)
        self.assertFalse(res["success"])
        self.assertIn("authorization", res["error"].lower())

    def test_localhost_scan(self):
        # Must execute safely on localhost with confirmation
        res = NmapScanner.scan(target="127.0.0.1", scan_type="quick", authorization_confirmed=True)
        self.assertTrue(res["success"])
        self.assertEqual(res["target"], "127.0.0.1")
        self.assertIn("ports", res)
        self.assertTrue(res["duration"] >= 0)

if __name__ == '__main__':
    unittest.main()
