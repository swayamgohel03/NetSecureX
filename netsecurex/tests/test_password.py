import unittest
import sys
import os

# Add parent directory to sys.path
sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), '..')))
from security.password_analyzer import PasswordAnalyzer

class TestPasswordAnalyzer(unittest.TestCase):

    def test_empty_password(self):
        res = PasswordAnalyzer.analyze("")
        self.assertEqual(res["score"], 0)
        self.assertEqual(res["category"], "VERY WEAK")
        self.assertIn("Password cannot be empty.", res["suggestions"])

    def test_weak_password(self):
        res = PasswordAnalyzer.analyze("123456")
        self.assertIn(res["category"], ["VERY WEAK", "WEAK"])
        self.assertTrue(res["score"] < 50)
        self.assertTrue(res["has_sequential"] or res["has_common_pattern"])

    def test_medium_password(self):
        res = PasswordAnalyzer.analyze("CyberLab2026")
        self.assertIn(res["category"], ["MEDIUM", "STRONG"])
        self.assertTrue(res["has_uppercase"])
        self.assertTrue(res["has_lowercase"])
        self.assertTrue(res["has_numbers"])

    def test_strong_password(self):
        res = PasswordAnalyzer.analyze("Kx9#mQ8$vL2!pZ7@")
        self.assertIn(res["category"], ["STRONG", "VERY STRONG"])
        self.assertTrue(res["score"] >= 80)
        self.assertTrue(res["has_special"])
        self.assertTrue(res["entropy_bits"] > 60)

    def test_repeated_characters(self):
        res = PasswordAnalyzer.analyze("aaaaabbbbb11111")
        self.assertTrue(res["has_repeated"])
        self.assertTrue(any("repeated" in s.lower() for s in res["suggestions"]))

    def test_sequential_characters(self):
        res = PasswordAnalyzer.analyze("abcd1234wxyz")
        self.assertTrue(res["has_sequential"])

if __name__ == '__main__':
    unittest.main()
