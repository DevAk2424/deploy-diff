# DeployDiff

[![GitHub stars](https://img.shields.io/github/stars/DevAk2424/deploy-diff?style=flat-square)](https://github.com/DevAk2424/deploy-diff/stargazers)
[![GitHub forks](https://img.shields.io/github/forks/DevAk2424/deploy-diff?style=flat-square)](https://github.com/DevAk2424/deploy-diff/forks)
[![Last commit](https://img.shields.io/github/last-commit/DevAk2424/deploy-diff?style=flat-square)](https://github.com/DevAk2424/deploy-diff/commits/main)
[![Repo size](https://img.shields.io/github/repo-size/DevAk2424/deploy-diff?style=flat-square)](https://github.com/DevAk2424/deploy-diff)
[![License: MIT](https://img.shields.io/github/license/DevAk2424/deploy-diff?style=flat-square)](LICENSE)

**What did this release break, fix, or leave recurring?**

Log viewers tell you what broke. DeployDiff tells you what *changed* because
of a release. Give it logs from before and after a deploy — plain text,
JSON lines, logfmt, or syslog, auto-detected per line — and it fingerprints
every error and warning, clusters near-duplicate messages whose wording
shifted in the release, then sorts them into **New**, **Fixed**, and
**Recurring** with count deltas, a severity-weighted **risk score (0–100)**
with explainable factors, per-service **blast radius**, and rate
normalization for unequal log windows. Secrets and PII are redacted by
default so the report is safe to paste into an incident channel.

Free, local, and privacy-first: no accounts, no API keys, no uploads, no
tracking. The web UI runs entirely in your browser; the CLI is pure Python
standard library with zero dependencies.

## Architecture

![DeployDiff architecture: before and after logs in plain, JSON, logfmt, or syslog format flow through a multi-format parser, fingerprinting with near-duplicate clustering, and redaction with rate normalization into a diff engine that reports new, fixed, and recurring errors with a risk score and service blast radius](docs/architecture.svg)

Animated Lucid-style diagram; source: [docs/architecture.svg](docs/architecture.svg).

## Live metrics

Badges above update in real time from GitHub. Measured values below were
checked on 2026-12-30; reproduce with the commands in Quick start and Tests.

| Metric | Value |
| --- | --- |
| Tests | 37 passing (`python3 -m unittest discover -s tests`) |
| Dependencies | 0 (Python standard library + single-file web UI) |
| Code size | 1,692 lines (970 Python, 406 web UI, 316 tests) |
| Repository files | 19 |
| Log formats | 4 auto-detected: plain, JSON lines, logfmt, syslog |
| Redaction patterns | 10 (keys, tokens, JWTs, passwords, email, card, SSN, phone) |
| Report formats | Text, Markdown, JSON, standalone HTML |
| Sample verdict | `REGRESSION RISK`, risk score 44/100 (MODERATE) |
| Sample diff | 2 new, 2 fixed, 2 recurring fingerprints |
| Sample error rate | 36.36% before, 45.45% after |
| Cost | Free, MIT licensed, runs offline |

## Quick start

### Web UI

Open `index.html` in any browser, or use the GitHub Pages deployment if
enabled for this repo. Paste both logs (or load the sample), click
**Compare releases**, and download a Markdown, JSON, or standalone HTML
incident report. The web UI mirrors the CLI: format auto-detection, risk
score with factors, service impact, near-duplicate clustering, and
sample-size warnings.

### CLI

```bash
git clone https://github.com/DevAk2424/deploy-diff.git
cd deploy-diff
python3 -m deploy_diff examples/before.log examples/after.log
```

Example output:

```text
REGRESSION RISK: 2 new issue fingerprint(s), 4 new error/fatal line(s) after the release. Risk score: 44/100 (MODERATE).

Before: 11 entries (plain=11), 6 issues, error rate 36.36%, 545.45 issues/1k lines, 0.822 issues/min
After : 11 entries (plain=11), 6 issues, error rate 45.45%, 545.45 issues/1k lines, 0.822 issues/min
Redacted: yes

RISK SCORE 44/100 (MODERATE)
  +18.0  new FATAL fingerprints: 1 new FATAL fingerprint(s), 1 line(s), weight 5.0
  +10.0  new ERROR fingerprints: 1 new ERROR fingerprint(s), 3 line(s), weight 3.0
  +13.6  error-rate increase: error rate 36.36% -> 45.45% (+9.09 pts)
  +6.0  affected services: 2 service(s) with new issues: billing, search
  -4.0  fixed credit: 2 fingerprint(s) fixed by this release

SERVICE IMPACT (ranked by weighted new issues)
  search: new 1 fp/3 lines, fixed 0 fp/0 lines, recurring delta +0, blast radius 50.0% of after issues
  billing: new 1 fp/1 lines, fixed 0 fp/0 lines, recurring delta +0, blast radius 16.7% of after issues
  ...

NEW (2)
  [4872c45a55] ERROR [search] 0 -> 3 (new): connection refused to <ip> index <value>
  [38b2697ecc] FATAL [billing] 0 -> 1 (new): schema mismatch column <value> missing password=<redacted>

FIXED (2)
  [f4be26bb61] ERROR [inventory] 1 -> 0 (-100.0%): nullpointerexception at com.shop.stock.reserve(stock.java:<n>) sku <value>
  [420506234d] ERROR [auth] 1 -> 0 (-100.0%): token validation failed for session <hex>

RECURRING (2)
  [4da412d85c] ERROR [payments] 2 -> 1 (-50.0%): gateway timeout after <n> request <uuid>
  [cacedca54f] WARN [checkout] 2 -> 1 (-50.0%): slow query took <n> on <path>
```

In the sample, the release fixed the inventory crash and the auth failure,
halved the payment timeouts — and introduced a search outage plus a billing
schema mismatch. Risk 44/100 says: review before you celebrate.

Structured logs work the same way, and formats can even differ per side:

```bash
python3 -m deploy_diff examples/before.json.log examples/after.json.log
python3 -m deploy_diff examples/before.logfmt.log examples/after.logfmt.log
```

### Options

```bash
# Shareable incident reports
python3 -m deploy_diff before.log after.log --format markdown -o report.md
python3 -m deploy_diff before.log after.log --format html -o report.html
python3 -m deploy_diff before.log after.log --format json

# CI / release gates: exit code 2 when tripped
python3 -m deploy_diff before.log after.log --fail-on-new
python3 -m deploy_diff before.log after.log --fail-on-risk 70

# Baseline mode: snapshot a known-good log once, gate every deploy against it
python3 -m deploy_diff good.log --save-baseline baseline.json
python3 -m deploy_diff --baseline baseline.json after.log --fail-on-risk 70

# Config: ignore noise, tune severity weights and thresholds
python3 -m deploy_diff before.log after.log --config deploydiff.example.toml

# Limit fingerprints per section
python3 -m deploy_diff before.log after.log --top 10
```

Install as a command (optional):

```bash
pip install .
deploy-diff before.log after.log
```

## Advanced features

- **Multi-format parsing.** Plain text, JSON lines (string or numeric
  pino-style levels, epoch or ISO timestamps), logfmt `key=value`, and
  syslog (RFC3164 priority or inline level) are auto-detected per line, so
  mixed-format logs and Java/Python stack traces parse correctly. Each
  side's format mix is reported.
- **Risk score 0–100.** Severity-weighted and explainable: new FATAL/ERROR/
  WARN fingerprints, recurring growth, error-rate increase, and affected
  services add capped points; fixed fingerprints earn credit. Bands:
  LOW < 25, MODERATE < 50, HIGH < 75, CRITICAL ≥ 75. Every factor is
  listed with its points and the evidence behind it.
- **Service impact ranking.** Services ranked by severity-weighted new
  issues, with new/fixed fingerprints and lines, recurring delta, net
  change, and blast radius (share of after-release issue lines).
- **Rate normalization.** Issues/errors per 1k lines and issues per minute
  (when timestamps exist), plus explicit warnings when sample sizes or
  time windows differ materially, so a bigger after-log does not fake a
  regression.
- **Near-duplicate clustering.** Error messages whose wording changed
  slightly in the release (token Jaccard similarity ≥ 0.82 by default,
  same level and service) cluster into one fingerprint with a confidence
  score and variant list, instead of reading as one Fixed plus one New.
- **Baseline mode.** `--save-baseline` snapshots a known-good log's
  fingerprints (no raw log stored); `--baseline` compares any future log
  against it. Built for CI release gates with `--fail-on-new` and
  `--fail-on-risk N` exit codes.
- **Config file.** `deploydiff.toml` or `deploydiff.json` in the working
  directory is auto-loaded (`--config` / `--no-config` to override):
  ignore-pattern regexes for known noise, severity weights, risk
  threshold, clustering similarity, and sample-ratio warning. See
  [deploydiff.example.toml](deploydiff.example.toml).
- **HTML report.** `--format html` writes a standalone, shareable report
  with inline CSS and no external assets; log content is escaped.

## How it works

1. **Parse** each line with format auto-detection: timestamp, level
   (`WARN`/`ERROR`/`FATAL` are issues), and service.
2. **Normalize** the message: UUIDs, hex ids, IPs, paths, quoted values,
   and numbers collapse to placeholders, so the same failure with
   different ids groups together.
3. **Fingerprint** level + service + normalized message, then **cluster**
   near-duplicate fingerprints across both sides.
4. **Diff** the fingerprint sets: only-after is New, only-before is Fixed,
   in-both is Recurring with a count delta and percentage change.
5. **Score and rank**: risk factors, service blast radius, and normalized
   rates turn the diff into a go/no-go signal.
6. **Redact** before reporting: AWS keys, GitHub tokens, API keys, JWTs,
   bearer tokens, `password=`/`secret=`/`token=` values, emails, card
   numbers, SSNs, and phone numbers are masked by default.
   `--no-redact` disables this; do not use it for shared reports.

The report also includes level/service/format breakdowns, error rates,
timelines, and new vs fixed stack traces.

## Privacy

Logs are sensitive. DeployDiff never sends them anywhere: the web UI is a
single static file with no network calls, and the CLI reads local files
only. Baselines store fingerprints and counts, not raw logs. Redaction is
on by default because the report is meant to be shared.

## Tests

```bash
python3 -m unittest discover -s tests -v
```

37 tests cover parsing (plain, JSON, logfmt, syslog), normalization,
fingerprint stability, redaction, the new/fixed/recurring split, delta
math, verdicts, stack-trace diffing, risk scoring, service impact, rate
normalization and sample warnings, near-duplicate clustering, config
loading (TOML and JSON), baseline round-trips, all four renderers
(including HTML escaping), and the CLI release gates.

## Roadmap

- Deploy markers: split one log at a deploy timestamp instead of two files
- Multi-window trend: compare a release against several prior windows
- OpenTelemetry / OTLP JSON log format support
- Per-service risk thresholds in config

## License

MIT. See [LICENSE](LICENSE).
