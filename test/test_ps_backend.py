"""Unit tests for ps_backend (parsing of the check script's return)."""

import base64
import gzip
import json
import os
import sys
import unittest

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "pkgscope"))

import ps_backend as B  # noqa: E402

RES = {"status": "FOUND", "os": "Rocky Linux 9.9", "findings": [{"category": "package", "version": "1"}],
       "containers": [{"location": "podman:a", "image": "nginx", "status": "Up"}]}


class ParseReturn(unittest.TestCase):
    def test_plain_json(self):
        r = B.parse_return("h", {"retcode": 0, "stdout": "note\n" + json.dumps(RES)})
        self.assertEqual((r["status"], r["error"], len(r["containers"])), ("FOUND", "", 1))

    def test_compressed(self):
        data = base64.b64encode(gzip.compress(json.dumps(RES).encode())).decode()
        r = B.parse_return("h", {"retcode": 0, "stdout": B.GZ_PREFIX + data})
        self.assertEqual((r["status"], r["os"], len(r["findings"])), ("FOUND", "Rocky Linux 9.9", 1))

    def test_broken_compressed(self):
        r = B.parse_return("h", {"retcode": 0, "stdout": B.GZ_PREFIX + "bm90IGd6aXA="})
        self.assertEqual(r["status"], "ERROR")

    def test_trimmed_by_salt(self):
        r = B.parse_return("h", {"retcode": 0, "stdout": "VALUE_TRIMMED"})
        self.assertIn("max_event_size", r["error"])


if __name__ == "__main__":
    unittest.main()
