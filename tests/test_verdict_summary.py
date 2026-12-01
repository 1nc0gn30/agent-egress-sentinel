"""Unit tests for the egress verdict summarizer.

100% Python Standard Library — Zero External Dependencies.
"""

from __future__ import annotations

import unittest

from agent_egress_sentinel.rules_engine import verdict_summary


def _d(domain, q=0, sent=0, recv=0):
    return {"domain": domain, "quarantined_count": q,
            "total_bytes_sent": sent, "total_bytes_recv": recv}


class TestVerdictSummary(unittest.TestCase):
    def test_counts_rates_and_top_talker(self):
        out = verdict_summary([
            _d("a.example", 0, 100, 50),
            _d("b.example", 3, 1000, 0),
            _d("c.example", 0, 10, 10),
        ])
        self.assertEqual(out["tracked"], 3)
        self.assertEqual(out["blocked"], 1)
        self.assertEqual(out["permitted"], 2)
        self.assertAlmostEqual(out["block_rate"], 1 / 3)
        self.assertEqual(out["total_bytes"], 1170)
        self.assertEqual(out["top_domain"], "b.example")
        self.assertEqual(out["top_bytes"], 1000)

    def test_empty_is_zeroed(self):
        out = verdict_summary([])
        self.assertEqual(out, {"tracked": 0, "blocked": 0, "permitted": 0,
                               "block_rate": 0.0, "total_bytes": 0,
                               "top_domain": None, "top_bytes": 0})

    def test_garbage_never_raises(self):
        for bad in (None, "x", 42, [None, 7, "junk"]):
            out = verdict_summary(bad)
            self.assertEqual(out["tracked"], 0 if not isinstance(bad, list) else 0)

    def test_malformed_fields_degrade(self):
        out = verdict_summary([{"quarantined_count": "lots", "total_bytes_sent": None},
                               {"domain": "ok.example", "total_bytes_sent": 40, "total_bytes_recv": 2}])
        self.assertEqual(out["tracked"], 2)
        self.assertEqual(out["blocked"], 0)
        self.assertEqual(out["top_domain"], "ok.example")
        self.assertEqual(out["top_bytes"], 42)

    def test_negative_bytes_clamp(self):
        out = verdict_summary([_d("a.example", 0, -500, -500)])
        self.assertEqual(out["total_bytes"], 0)


if __name__ == "__main__":
    unittest.main()
