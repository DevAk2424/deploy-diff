import json
import tempfile
import unittest
from pathlib import Path

from deploy_diff.cli import main
from deploy_diff.core import (DiffConfig, compare, compare_to_baseline,
                              detect_format, load_config, make_baseline,
                              parse_entry, render_html, render_json,
                              render_markdown, render_text, token_similarity)

BEFORE = """2026-12-30T09:00:01Z INFO [checkout] started
2026-12-30T09:01:00Z ERROR [payments] gateway timeout after 3000ms
2026-12-30T09:02:00Z ERROR [inventory] stock reserve failed sku 'A-100'
2026-12-30T09:03:00Z WARN [checkout] slow query took 1800ms
"""
AFTER = """2026-12-30T11:00:01Z INFO [checkout] started
2026-12-30T11:01:00Z ERROR [payments] gateway timeout after 4000ms
2026-12-30T11:02:00Z ERROR [search] connection refused to 10.0.4.17:9200
2026-12-30T11:03:00Z FATAL [billing] schema mismatch column 'tax_rate' missing
"""

class FormatTests(unittest.TestCase):
    def test_json_lines(self):
        e = parse_entry(1, '{"ts":"2026-12-30T09:00:01Z","level":"error",'
                           '"service":"payments","msg":"gateway timeout 3000ms"}')
        self.assertEqual((e.format, e.level, e.service), ("json", "ERROR", "payments"))
        self.assertIsNotNone(e.timestamp)
        self.assertIn("gateway timeout", e.signature)

    def test_json_numeric_level_and_epoch(self):
        e = parse_entry(1, '{"time":1767085201000,"level":50,"app":"api","message":"boom"}')
        self.assertEqual((e.level, e.service), ("ERROR", "api"))
        self.assertIsNotNone(e.timestamp)

    def test_logfmt(self):
        e = parse_entry(1, 'ts=2026-12-30T09:00:01Z level=warn service=checkout '
                           'msg="slow query took 1800ms"')
        self.assertEqual((e.format, e.level, e.service), ("logfmt", "WARN", "checkout"))
        self.assertIn("slow query", e.signature)

    def test_syslog_with_level_and_priority(self):
        e = parse_entry(1, "Dec 30 09:00:01 web1 payments[421]: ERROR gateway timeout")
        self.assertEqual((e.format, e.level, e.service), ("syslog", "ERROR", "payments"))
        e2 = parse_entry(1, "<131>Dec 30 09:00:01 web1 billing: schema mismatch")
        self.assertEqual((e2.format, e2.level), ("syslog", "ERROR"))

    def test_detect_format_and_mixed_compare(self):
        self.assertEqual(detect_format('{"level":"error","msg":"x"}\n'
                                       '{"level":"info","msg":"y"}')["dominant"], "json")
        report = compare(BEFORE, '{"level":"fatal","service":"billing","msg":"schema mismatch"}\n')
        self.assertEqual(report.after.formats, {"json": 1})
        self.assertEqual(report.new[0]["service"], "billing")

class RiskAndImpactTests(unittest.TestCase):
    def test_risk_score_explainable_and_bounded(self):
        report = compare(BEFORE, AFTER)
        self.assertGreater(report.risk_score, 0)
        self.assertLessEqual(report.risk_score, 100)
        names = {f["factor"] for f in report.risk_factors}
        self.assertIn("new FATAL fingerprints", names)
        self.assertIn("affected services", names)
        self.assertIn(f"Risk score: {report.risk_score}/100", report.verdict)

    def test_identical_logs_zero_risk(self):
        report = compare(BEFORE, BEFORE)
        self.assertEqual(report.risk_score, 0)
        self.assertEqual(report.risk_band, "LOW")

    def test_service_impact_ranking_and_blast_radius(self):
        report = compare(BEFORE, AFTER)
        top = report.service_impact[0]
        self.assertEqual(top["service"], "billing")  # FATAL weight beats ERROR
        self.assertGreater(top["blast_radius_pct"], 0)
        fixed = {s["service"]: s for s in report.service_impact}
        self.assertEqual(fixed["inventory"]["fixed_lines"], 1)

    def test_rate_normalization_and_sample_warning(self):
        big_after = AFTER + "".join(
            f"2026-12-30T11:{10 + i:02d}:00Z INFO [checkout] ok {i}\n"
            for i in range(30))
        report = compare(BEFORE, big_after)
        self.assertTrue(any("Sample sizes differ" in w for w in report.warnings))
        self.assertGreater(report.before.issues_per_1k, report.after.issues_per_1k)
        self.assertIsNotNone(report.after.issues_per_minute)

class ClusteringTests(unittest.TestCase):
    def test_similarity(self):
        self.assertGreater(token_similarity(
            "gateway timeout after <n> request <uuid>",
            "gateway timeout after <n> request <uuid> retry"), 0.8)
        self.assertLess(token_similarity("gateway timeout", "schema mismatch"), 0.3)

    def test_near_duplicate_wording_change_is_recurring_not_new(self):
        before = "ERROR [payments] gateway timeout after 3000ms upstream bank\n"
        after = "ERROR [payments] gateway timeout after 4000ms upstream bank retry\n"
        report = compare(before, after)
        self.assertEqual(report.new, [])
        self.assertEqual(len(report.recurring), 1)
        self.assertEqual(report.recurring[0]["cluster_size"], 2)
        self.assertGreaterEqual(report.recurring[0]["cluster_confidence"], 0.82)

    def test_clustering_can_be_disabled(self):
        before = "ERROR [payments] gateway timeout after 3000ms upstream bank\n"
        after = "ERROR [payments] gateway timeout after 4000ms upstream bank retry\n"
        report = compare(before, after,
                         config=DiffConfig(similarity_threshold=1.0))
        self.assertEqual(len(report.new), 1)
        self.assertEqual(len(report.fixed), 1)

class ConfigAndBaselineTests(unittest.TestCase):
    def test_ignore_patterns(self):
        cfg = DiffConfig(ignore_patterns=["slow query"])
        report = compare(BEFORE, AFTER, config=cfg)
        self.assertNotIn("checkout", {i["service"] for i in report.fixed})

    def test_load_toml_and_json_config(self):
        with tempfile.TemporaryDirectory() as tmp:
            toml = Path(tmp) / "deploydiff.toml"
            toml.write_text('ignore_patterns = ["noise"]\n'
                            'fail_risk_threshold = 55\n'
                            '[severity_weights]\nFATAL = 9.0\n')
            cfg = load_config(toml)
            self.assertEqual(cfg.ignore_patterns, ["noise"])
            self.assertEqual(cfg.fail_risk_threshold, 55)
            self.assertEqual(cfg.severity_weights["FATAL"], 9.0)
            js = Path(tmp) / "deploydiff.json"
            js.write_text(json.dumps({"similarity_threshold": 0.9}))
            self.assertEqual(load_config(js).similarity_threshold, 0.9)

    def test_baseline_roundtrip(self):
        baseline = make_baseline(BEFORE)
        self.assertEqual(baseline["deploydiff_baseline"], 1)
        report = compare_to_baseline(baseline, AFTER)
        self.assertEqual({i["service"] for i in report.new},
                         {"search", "billing"})
        with self.assertRaises(ValueError):
            compare_to_baseline({"deploydiff_baseline": 99}, AFTER)

    def test_cli_baseline_and_risk_gate(self):
        with tempfile.TemporaryDirectory() as tmp:
            before = Path(tmp) / "before.log"; after = Path(tmp) / "after.log"
            base = Path(tmp) / "baseline.json"
            before.write_text(BEFORE); after.write_text(AFTER)
            self.assertEqual(main([str(before), "--save-baseline", str(base),
                                   "--no-config"]), 0)
            self.assertTrue(base.is_file())
            self.assertEqual(main(["--baseline", str(base), str(after),
                                   "--no-config"]), 0)
            self.assertEqual(main(["--baseline", str(base), str(after),
                                   "--no-config", "--fail-on-risk", "10"]), 2)
            self.assertEqual(main([str(before), str(before),
                                   "--no-config", "--fail-on-risk", "10"]), 0)

class RenderTests(unittest.TestCase):
    def test_html_report_standalone_and_escaped(self):
        report = compare(BEFORE, AFTER + "ERROR [x] <script>alert(1)</script>\n")
        page = render_html(report)
        self.assertIn("<!DOCTYPE html>", page)
        self.assertIn("risk score", page)
        self.assertNotIn("<script>alert", page)
        self.assertIn("&lt;script&gt;", page)

    def test_text_markdown_json_include_advanced_sections(self):
        report = compare(BEFORE, AFTER)
        self.assertIn("RISK SCORE", render_text(report))
        self.assertIn("SERVICE IMPACT", render_text(report))
        self.assertIn("## Service impact", render_markdown(report))
        data = json.loads(render_json(report))
        self.assertEqual(data["risk_score"], report.risk_score)
        self.assertTrue(data["service_impact"])
        self.assertIn("issues_per_1k", data["after"])

    def test_cli_html_format(self):
        with tempfile.TemporaryDirectory() as tmp:
            before = Path(tmp) / "before.log"; after = Path(tmp) / "after.log"
            out = Path(tmp) / "report.html"
            before.write_text(BEFORE); after.write_text(AFTER)
            self.assertEqual(main([str(before), str(after), "--format", "html",
                                   "-o", str(out), "--no-config"]), 0)
            self.assertIn("DeployDiff incident report", out.read_text())

if __name__ == "__main__":
    unittest.main()
