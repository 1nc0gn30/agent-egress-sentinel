"""Unit + integration tests for the read-only policy dry-run endpoint.

Covers GET /api/check (v2.8.0): live verdicts, categories, validation
errors, and proof that dry-run checks never record traffic.

100% Python Standard Library — Zero External Dependencies.
"""

from __future__ import annotations

import http.client
import json
import os
import shutil
import sys
import tempfile
import threading
import time
import unittest
from pathlib import Path
from urllib.parse import quote

# Ensure src is on sys.path
sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "src"))

from agent_egress_sentinel.collector import EgressCollector
from agent_egress_sentinel.rules_engine import RulesEngine
from agent_egress_sentinel.server import EgressServer


class TestCheckEndpoint(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.temp_dir = tempfile.mkdtemp()
        cls.db_path = os.path.join(cls.temp_dir, "check_test.db")
        cls.collector = EgressCollector(db_path=cls.db_path, neuro_sync_enabled=False)
        cls.rules = RulesEngine(quarantine_mode="allow_all")
        cls.server = EgressServer(
            ("127.0.0.1", 0),
            collector=cls.collector,
            rules=cls.rules,
            proxy=None,
        )
        cls.web_port = cls.server.server_address[1]
        cls.server_thread = threading.Thread(target=cls.server.serve_forever, daemon=True)
        cls.server_thread.start()
        time.sleep(0.15)

    @classmethod
    def tearDownClass(cls):
        cls.server.shutdown()
        cls.server.server_close()
        cls.collector.close()
        shutil.rmtree(cls.temp_dir, ignore_errors=True)

    def _get(self, path: str):
        conn = http.client.HTTPConnection("127.0.0.1", self.web_port, timeout=3.0)
        conn.request("GET", path, headers={"Host": f"127.0.0.1:{self.web_port}"})
        resp = conn.getresponse()
        data = resp.read()
        conn.close()
        return resp.status, json.loads(data.decode("utf-8"))

    def test_allows_benign_external_under_monitor_mode(self):
        status, payload = self._get("/api/check?host=api.openai.com&port=443")
        self.assertEqual(status, 200)
        self.assertEqual(payload["host"], "api.openai.com")
        self.assertEqual(payload["port"], 443)
        self.assertEqual(payload["category"], "llm_api")
        self.assertTrue(payload["allowed"])
        self.assertEqual(payload["quarantine_mode"], "allow_all")

    def test_blocks_metadata_endpoint_by_ssrf_guard(self):
        status, payload = self._get("/api/check?host=169.254.169.254&port=80")
        self.assertEqual(status, 200)
        self.assertEqual(payload["category"], "private_network")
        self.assertFalse(payload["allowed"])
        self.assertIn("SSRF", payload["reason"])

    def test_honors_explicit_blocklist(self):
        self.rules.add_blocked_domain("evil-tracker.example")
        try:
            status, payload = self._get("/api/check?host=evil-tracker.example")
            self.assertEqual(status, 200)
            self.assertFalse(payload["allowed"])
            self.assertIn("blocklist", payload["reason"])
        finally:
            self.rules.remove_blocked_domain("evil-tracker.example")

    def test_resolved_ip_ssrf_vector_blocked(self):
        status, payload = self._get("/api/check?host=cdn.example.com&resolved_ip=10.9.9.9")
        self.assertEqual(status, 200)
        self.assertFalse(payload["allowed"])

    def test_missing_host_returns_400(self):
        status, payload = self._get("/api/check")
        self.assertEqual(status, 400)
        self.assertIn("host", payload["error"])

    def test_bad_port_returns_400(self):
        for bad in ("abc", "0", "70000", "-1"):
            status, _ = self._get(f"/api/check?host=example.com&port={quote(bad)}")
            self.assertEqual(status, 400, f"port={bad!r} should be rejected")

    def test_check_records_nothing(self):
        before = self.collector.get_stats().get("total_requests", 0)
        self._get("/api/check?host=api.openai.com")
        self._get("/api/check?host=169.254.169.254")
        after = self.collector.get_stats().get("total_requests", 0)
        self.assertEqual(before, after)


if __name__ == "__main__":
    unittest.main()
