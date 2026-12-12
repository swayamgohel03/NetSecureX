import unittest
import sys
import os

sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), '..')))
from security.hash_generator import HashGenerator

class TestHashGenerator(unittest.TestCase):

    def test_empty_input(self):
        res = HashGenerator.generate("")
        self.assertEqual(res["input_length"], 0)
        self.assertEqual(len(res["results"]), 4)
        # Empty string MD5 is well known
        md5_result = next(r for r in res["results"] if r["algorithm"] == "MD5")
        self.assertEqual(md5_result["hash"], "d41d8cd98f00b204e9800998ecf8427e")
        sha256_result = next(r for r in res["results"] if r["algorithm"] == "SHA-256")
        self.assertEqual(sha256_result["hash"], "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855")

    def test_normal_text(self):
        res = HashGenerator.generate("netsecurex")
        self.assertEqual(res["input_length"], 10)
        md5_result = next(r for r in res["results"] if r["algorithm"] == "MD5")
        sha256_result = next(r for r in res["results"] if r["algorithm"] == "SHA-256")
        self.assertEqual(len(md5_result["hash"]), 32)
        self.assertEqual(len(sha256_result["hash"]), 64)

    def test_unicode_text(self):
        res = HashGenerator.generate("CyberSec🔒🛡️2026")
        self.assertTrue(len(res["results"]) == 4)
        for r in res["results"]:
            self.assertTrue(len(r["hash"]) > 0)

    def test_long_text(self):
        long_str = "A" * 10000
        res = HashGenerator.generate(long_str)
        self.assertEqual(res["input_length"], 10000)
        sha512_result = next(r for r in res["results"] if r["algorithm"] == "SHA-512")
        self.assertEqual(len(sha512_result["hash"]), 128)

if __name__ == '__main__':
    unittest.main()
