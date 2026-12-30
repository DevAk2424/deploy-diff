# DeployDiff

[![GitHub stars](https://img.shields.io/github/stars/DevAk2424/deploy-diff?style=flat-square)](https://github.com/DevAk2424/deploy-diff/stargazers)
[![GitHub forks](https://img.shields.io/github/forks/DevAk2424/deploy-diff?style=flat-square)](https://github.com/DevAk2424/deploy-diff/forks)
[![Last commit](https://img.shields.io/github/last-commit/DevAk2424/deploy-diff?style=flat-square)](https://github.com/DevAk2424/deploy-diff/commits/main)
[![Repo size](https://img.shields.io/github/repo-size/DevAk2424/deploy-diff?style=flat-square)](https://github.com/DevAk2424/deploy-diff)
[![License: MIT](https://img.shields.io/github/license/DevAk2424/deploy-diff?style=flat-square)](LICENSE)

**What did this release break, fix, or leave recurring?**

Log viewers tell you what broke. DeployDiff tells you what *changed* because
of a release. Paste or upload logs from before and after a deploy; it
fingerprints every error and warning, then sorts them into **New**,
**Fixed**, and **Recurring** with count deltas — and redacts secrets and PII
so the report is safe to paste into an incident channel.

Free, local, and privacy-first: no accounts, no API keys, no uploads, no
tracking. The web UI runs entirely in your browser; the CLI is pure Python
standard library.

## Architecture

![DeployDiff architecture: before and after logs flow through parser, fingerprinter, and redactor into the diff engine, which reports new, fixed, and recurring errors](docs/architecture.svg)

Animated Lucid-style diagram; source: [docs/architecture.svg](docs/architecture.svg).

## Live metrics

Badges above update in real time from GitHub. Measured values below were
checked on 2026-12-30; reproduce with the commands in Quick start and Tests.

| Metric | Value |
| --- | --- |
| Tests | 18 passing (`python3 -m unittest discover -s tests`) |
| Dependencies | 0 (Python standard library + single-file web UI) |
| Code size | 721 lines (380 Python, 209 web UI, 132 tests) |
| Repository files | 13 |
| Redaction patterns | 10 (keys, tokens, JWTs, passwords, email, card, SSN, phone) |
| Sample verdict | `REGRESSION RISK` |
| Sample diff | 2 new, 2 fixed, 2 recurring fingerprints |
| Sample error rate | 36.36% before, 45.45% after |
| Cost | Free, MIT licensed, runs offline |

## Quick start

### Web UI

Open `index.html` in any browser, or use the GitHub Pages deployment if
enabled for this repo. Paste both logs (or load the sample), click
**Compare releases**, and download a Markdown or JSON incident report.

### CLI

```bash
git clone https://github.com/DevAk2424/deploy-diff.git
cd deploy-diff
python3 -m deploy_diff examples/before.log examples/after.log
```

Example output:

```text
REGRESSION RISK: 2 new issue fingerprint(s), 4 new error/fatal line(s) after the release.

Before: 11 entries, 6 issues, error rate 36.36%
After:  11 entries, 6 issues, error rate 45.45%
Redacted: yes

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
schema mismatch. That is the whole story of the deploy in ten lines.

### Options

```bash
# Shareable incident report
python3 -m deploy_diff before.log after.log --format markdown -o report.md

# Machine-readable
python3 -m deploy_diff before.log after.log --format json

# CI / release gate: exit code 2 when new error/fatal fingerprints appear
python3 -m deploy_diff before.log after.log --fail-on-new

# Limit fingerprints per section
python3 -m deploy_diff before.log after.log --top 10
```

Install as a command (optional):

```bash
pip install .
deploy-diff before.log after.log
```

## How it works

1. **Parse** each line for timestamp, level (`WARN`/`ERROR`/`FATAL` are
   issues), and service (`[service]` or `service=name`).
2. **Normalize** the message: UUIDs, hex ids, IPs, paths, quoted values, and
   numbers collapse to placeholders, so the same failure with different ids
   groups together.
3. **Fingerprint** level + service + normalized message.
4. **Diff** the fingerprint sets: only-after is New, only-before is Fixed,
   in-both is Recurring with a count delta and percentage change.
5. **Redact** before reporting: AWS keys, GitHub tokens, API keys, JWTs,
   bearer tokens, `password=`/`secret=`/`token=` values, emails, card
   numbers, SSNs, and phone numbers are masked by default.
   `--no-redact` disables this; do not use it for shared reports.

The report also includes level/service breakdowns, error rates, timelines,
and new vs fixed stack traces.

## Privacy

Logs are sensitive. DeployDiff never sends them anywhere: the web UI is a
single static file with no network calls, and the CLI reads local files
only. Redaction is on by default because the report is meant to be shared.

## Tests

```bash
python3 -m unittest discover -s tests -v
```

18 tests cover parsing, normalization, fingerprint stability, redaction,
the new/fixed/recurring split, delta math, verdicts, stack-trace diffing,
renderers, and the CLI release gate.

## Roadmap

- Deploy markers: split one log at a deploy timestamp instead of two files
- Rate normalization: compare per-minute rates when log windows differ
- JSON log format support (structured logging fields)
- Fingerprint ignore-list file for known noise

## License

MIT. See [LICENSE](LICENSE).
