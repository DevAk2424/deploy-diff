import json
import tempfile
import unittest
from pathlib import Path

from deploy_diff.cli import main
from deploy_diff.core import (compare, extract_stack_traces, fingerprint,
                              normalize_message, parse_entry, redact,
                              render_json, render_markdown, render_text)

BEFORE = """2026-12-30T09:00:01Z INFO [checkout] started
2026-12-30T09:01:00Z ERROR [payments] gateway timeout after 3000ms request 9f2c1a44-1234-4abc-9def-0123456789ab
2026-12-30T09:02:00Z ERROR [payments] gateway timeout after 5000ms request 77aa10bc-2222-4def-8abc-0123456789cd
2026-12-30T09:03:00Z ERROR [inventory] stock reserve failed sku 'A-100'
2026-12-30T09:04:00Z WARN [checkout] slow query took 1800ms
"""
AFTER = """2026-12-30T11:00:01Z INFO [checkout] started
2026-12-30T11:01:00Z ERROR [payments] gateway timeout after 4000ms request 1111aaaa-3333-4abc-9def-0123456789ef
2026-12-30T11:02:00Z WARN [checkout] slow query took 1900ms
2026-12-30T11:03:00Z WARN [checkout] slow query took 2100ms
2026-12-30T11:04:00Z ERROR [search] connection refused to 10.0.4.17:9200
2026-12-30T11:05:00Z ERROR [search] connection refused to 10.0.4.18:9200
"""

class ParseTests(unittest.TestCase):
    def test_level_service_timestamp(self):
        e = parse_entry(1, "2026-12-30T09:00:01Z ERROR [payments] boom")
        self.assertEqual(e.level, "ERROR")
        self.assertEqual(e.service, "payments")
        self.assertIsNotNone(e.timestamp)

    def test_warning_and_critical_aliases(self):
        self.assertEqual(parse_entry(1, "WARNING [a] x").level, "WARN")
        self.assertEqual(parse_entry(1, "CRITICAL [a] x").level, "FATAL")

    def test_normalize_collapses_ids_numbers_paths(self):
        a = normalize_message("timeout 3000ms id 9f2c1a44-1234-4abc-9def-0123456789ab /api/cart/9")
        b = normalize_message("timeout 9000ms id 77aa10bc-2222-4def-8abc-0123456789cd /api/cart/3")
        self.assertEqual(a, b)

    def test_fingerprint_stable_and_service_sensitive(self):
        self.assertEqual(fingerprint("ERROR", "a", "x"), fingerprint("ERROR", "a", "x"))
        self.assertNotEqual(fingerprint("ERROR", "a", "x"), fingerprint("ERROR", "b", "x"))

class RedactTests(unittest.TestCase):
    def test_redacts_credentials(self):
        out = redact("password=hunter2 token: abc123 Bearer xyz.123 AKIAIOSFODNN7EXAMPLE")
        for secret in ["hunter2", "abc123", "xyz.123", "AKIAIOSFODNN7EXAMPLE"]:
            self.assertNotIn(secret, out)

    def test_redacts_pii(self):
        out = redact("mail user@example.com card 4111 1111 1111 1111 ssn 123-45-6789 phone 555-123-4567")
        for secret in ["user@example.com", "4111", "123-45-6789", "555-123-4567"]:
            self.assertNotIn(secret, out)

    def test_redact_keeps_normal_text(self):
        self.assertIn("gateway timeout", redact("ERROR gateway timeout after 3s"))

class CompareTests(unittest.TestCase):
    def setUp(self):
        self.report = compare(BEFORE, AFTER)

    def test_new_fixed_recurring_split(self):
        self.assertEqual([i["service"] for i in self.report.new], ["search"])
        self.assertEqual([i["service"] for i in self.report.fixed], ["inventory"])
        self.assertEqual({i["service"] for i in self.report.recurring},
                         {"payments", "checkout"})

    def test_recurring_delta_and_pct(self):
        slow = next(i for i in self.report.recurring if i["service"] == "checkout")
        self.assertEqual((slow["before_count"], slow["after_count"], slow["delta"]), (1, 2, 1))
        self.assertEqual(slow["delta_pct"], 100.0)
        gw = next(i for i in self.report.recurring if i["service"] == "payments")
        self.assertEqual(gw["delta_pct"], -50.0)

    def test_verdict_flags_regression(self):
        self.assertIn("REGRESSION RISK", self.report.verdict)

    def test_improved_verdict_when_only_fixed(self):
        report = compare(BEFORE, "2026-12-30T11:00:01Z INFO [checkout] ok\n")
        self.assertIn("IMPROVED", report.verdict)
        self.assertEqual(report.new, [])

    def test_empty_side_raises(self):
        with self.assertRaises(ValueError):
            compare("", AFTER)
        with self.assertRaises(ValueError):
            compare(BEFORE, "  ")

    def test_report_is_redacted_by_default(self):
        report = compare(BEFORE, AFTER + "ERROR [x] failed password=topsecret1\n")
        self.assertNotIn("topsecret1", render_markdown(report))
        self.assertTrue(report.redacted)

    def test_summaries_and_timeline(self):
        self.assertEqual(self.report.before.by_level["ERROR"], 3)
        self.assertTrue(self.report.after.timeline)
        self.assertGreater(self.report.after.error_rate, 0)

    def test_stack_trace_diff(self):
        before = BEFORE + "Traceback (most recent call last):\n  File \"a.py\", line 1\nValueError: x\n"
        after = AFTER + "Traceback (most recent call last):\n  File \"b.py\", line 2\nKeyError: y\n"
        report = compare(before, after)
        self.assertEqual(len(report.new_traces), 1)
        self.assertEqual(len(report.fixed_traces), 1)

    def test_extract_stack_traces(self):
        traces = extract_stack_traces(BEFORE.splitlines() + [
            "Traceback (most recent call last):", "  File \"a.py\", line 1", "ValueError: x"])
        self.assertEqual(len(traces), 1)

class RenderAndCliTests(unittest.TestCase):
    def test_renderers(self):
        report = compare(BEFORE, AFTER)
        self.assertIn("NEW (1)", render_text(report))
        self.assertIn("## Fixed by this release", render_markdown(report))
        data = json.loads(render_json(report))
        self.assertEqual(len(data["new"]), 1)

    def test_cli_and_fail_on_new_gate(self):
        with tempfile.TemporaryDirectory() as tmp:
            before = Path(tmp) / "before.log"; after = Path(tmp) / "after.log"
            out = Path(tmp) / "report.md"
            before.write_text(BEFORE); after.write_text(AFTER)
            self.assertEqual(main([str(before), str(after), "--format", "markdown",
                                   "-o", str(out)]), 0)
            self.assertIn("DeployDiff", out.read_text())
            self.assertEqual(main([str(before), str(after), "--fail-on-new"]), 2)
            self.assertEqual(main([str(before), str(before), "--fail-on-new"]), 0)

if __name__ == "__main__":
    unittest.main()
