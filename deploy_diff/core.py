"""Core DeployDiff logic. Standard library only, fully offline.

The idea: a log viewer tells you what broke. DeployDiff tells you what
*changed* because of a release. It fingerprints error/warning lines in a
before log and an after log, then sorts fingerprints into New, Fixed and
Recurring, with count deltas. Secrets and PII are redacted by default so
the report is safe to paste into an incident channel.
"""
from __future__ import annotations

import hashlib
import json
import re
from collections import Counter
from dataclasses import dataclass, field
from datetime import datetime

LEVELS = ["TRACE", "DEBUG", "INFO", "WARN", "WARNING", "ERROR", "FATAL", "CRITICAL"]
LEVEL_RE = re.compile(r"\b(" + "|".join(LEVELS) + r")\b", re.IGNORECASE)
ISSUE_LEVELS = {"WARN", "ERROR", "FATAL"}
TS_PATTERNS = [
    (re.compile(r"\d{4}-\d{2}-\d{2}[T ]\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:Z|[+-]\d{2}:?\d{2})?"),
     ["%Y-%m-%dT%H:%M:%S.%f%z", "%Y-%m-%dT%H:%M:%S%z", "%Y-%m-%d %H:%M:%S.%f", "%Y-%m-%d %H:%M:%S"]),
    (re.compile(r"\d{4}/\d{2}/\d{2} \d{2}:\d{2}:\d{2}"), ["%Y/%m/%d %H:%M:%S"]),
    (re.compile(r"(?:Jan|Feb|Mar|Apr|May|Jun|Jul|Aug|Sep|Oct|Nov|Dec)\s+\d{1,2} \d{2}:\d{2}:\d{2}"),
     ["%b %d %H:%M:%S"]),
    (re.compile(r"\b\d{2}:\d{2}:\d{2}(?:\.\d+)?\b"), ["%H:%M:%S.%f", "%H:%M:%S"]),
]
SERVICE_RE = re.compile(r"\[([A-Za-z0-9_.\-]{2,40})\]|service[=:]\s*([A-Za-z0-9_.\-]+)", re.IGNORECASE)
STACK_START = re.compile(r"^\s*(Traceback \(most recent call last\)|at [\w.$]+\(|Caused by:|[\w.]+(?:Exception|Error):)")
STACK_LINE = re.compile(r"^\s+(at |File \"|\.\.\.)")

# --- Redaction -------------------------------------------------------------
# Ordered: specific credential shapes first, generic key=value last.
REDACTIONS = [
    (re.compile(r"\bAKIA[0-9A-Z]{16}\b"), "<aws-access-key>"),
    (re.compile(r"\bgh[pousr]_[A-Za-z0-9_]{20,}\b"), "<github-token>"),
    (re.compile(r"\bsk-[A-Za-z0-9_\-]{16,}\b"), "<api-key>"),
    (re.compile(r"\beyJ[A-Za-z0-9_\-]+\.[A-Za-z0-9_\-]+\.[A-Za-z0-9_\-]+\b"), "<jwt>"),
    (re.compile(r"(?i)\bBearer\s+[A-Za-z0-9._\-]+"), "Bearer <token>"),
    (re.compile(r"(?i)\b(password|passwd|pwd|secret|token|api[_-]?key|authorization|auth)\s*[:=]\s*\S+"),
     r"\1=<redacted>"),
    (re.compile(r"\b[A-Za-z0-9._%+\-]+@[A-Za-z0-9.\-]+\.[A-Za-z]{2,}\b"), "<email>"),
    (re.compile(r"\b(?:\d[ \-]?){13,16}\b"), "<card>"),
    (re.compile(r"\b\d{3}-\d{2}-\d{4}\b"), "<ssn>"),
    (re.compile(r"(?<!\d)(?:\+?1[ .\-]?)?\(?\d{3}\)?[ .\-]\d{3}[ .\-]\d{4}(?!\d)"), "<phone>"),
]

def redact(text: str) -> str:
    """Mask secrets and common PII so a report can be shared safely."""
    out = text
    for pattern, replacement in REDACTIONS:
        out = pattern.sub(replacement, out)
    return out

# --- Parsing ---------------------------------------------------------------

def parse_timestamp(line: str) -> datetime | None:
    for pattern, formats in TS_PATTERNS:
        match = pattern.search(line)
        if not match:
            continue
        raw = match.group(0).replace("Z", "+0000")
        raw = re.sub(r"([+-]\d{2}):(\d{2})$", r"\1\2", raw)
        for fmt in formats:
            try:
                return datetime.strptime(raw, fmt)
            except ValueError:
                continue
    return None

def normalize_message(message: str) -> str:
    """Collapse ids, numbers, paths and quoted values so repeats group."""
    text = message.lower()
    text = re.sub(r"[0-9a-f]{8}-[0-9a-f-]{27,}", "<uuid>", text)
    text = re.sub(r"\b[0-9a-f]{12,}\b", "<hex>", text)
    text = re.sub(r"\b\d{1,3}(?:\.\d{1,3}){3}(?::\d+)?\b", "<ip>", text)
    text = re.sub(r"(/[\w.\-]+)+", "<path>", text)
    text = re.sub(r"'[^']*'|\"[^\"]*\"", "<value>", text)
    text = re.sub(r"\b\d+(?:\.\d+)?(?:ms|s|kb|mb|gb)?\b", "<n>", text)
    text = re.sub(r"\s+", " ", text).strip(" :-")
    return text[:200]

def fingerprint(level: str, service: str, normalized: str) -> str:
    digest = hashlib.sha1(f"{level}|{service}|{normalized}".encode()).hexdigest()
    return digest[:10]

@dataclass
class Entry:
    line_no: int
    raw: str
    level: str = "UNKNOWN"
    service: str = "unknown"
    timestamp: datetime | None = None
    message: str = ""
    signature: str = ""
    fingerprint: str = ""

def parse_entry(line_no: int, raw: str) -> Entry:
    level_match = LEVEL_RE.search(raw)
    level = level_match.group(1).upper() if level_match else "UNKNOWN"
    if level == "WARNING":
        level = "WARN"
    if level == "CRITICAL":
        level = "FATAL"
    svc = SERVICE_RE.search(raw)
    service = (svc.group(1) or svc.group(2)) if svc else "unknown"
    message = raw
    for pattern, _ in TS_PATTERNS:
        message = pattern.sub("", message, count=1)
    message = LEVEL_RE.sub("", message, count=1)
    message = re.sub(r"^\s*\[[A-Za-z0-9_.\-]{2,40}\]\s*", "", message)
    message = re.sub(r"^\s*[\[\]():\- ]+", "", message).strip()
    signature = normalize_message(message)
    return Entry(line_no=line_no, raw=raw, level=level, service=service,
                 timestamp=parse_timestamp(raw), message=message,
                 signature=signature,
                 fingerprint=fingerprint(level, service, signature))

def extract_stack_traces(lines: list[str]) -> list[str]:
    traces, current = [], []
    for line in lines:
        if STACK_START.match(line) and not (
                current and re.match(r"^[\w.]+(?:Exception|Error):", line)):
            # An exception line closing a traceback belongs to that trace.
            if current:
                traces.append("\n".join(current))
            current = [line.rstrip()]
        elif current and (STACK_LINE.match(line) or line.startswith((" ", "\t"))
                          or re.match(r"^[\w.]+(?:Exception|Error):", line)):
            current.append(line.rstrip())
        elif current:
            traces.append("\n".join(current)); current = []
    if current:
        traces.append("\n".join(current))
    return traces

def _trace_key(trace: str) -> str:
    parts = trace.splitlines()
    return normalize_message(parts[0]) + " | " + normalize_message(parts[-1])

# --- Summaries and comparison ----------------------------------------------

@dataclass
class SideSummary:
    total_lines: int
    parsed_entries: int
    by_level: dict = field(default_factory=dict)
    by_service: dict = field(default_factory=dict)
    issue_count: int = 0
    error_rate: float = 0.0
    first_seen: str | None = None
    last_seen: str | None = None
    timeline: list = field(default_factory=list)

def summarize(entries: list[Entry], total_lines: int) -> SideSummary:
    by_level = Counter(e.level for e in entries)
    by_service = Counter(e.service for e in entries)
    errors = by_level.get("ERROR", 0) + by_level.get("FATAL", 0)
    stamped = sorted(e.timestamp for e in entries if e.timestamp)
    timeline = []
    if stamped:
        span_minutes = max((stamped[-1] - stamped[0]).total_seconds() / 60, 1)
        bucket = 1 if span_minutes <= 120 else 10 if span_minutes <= 1440 else 60
        buckets: Counter[str] = Counter()
        for e in entries:
            if not e.timestamp:
                continue
            minute = (e.timestamp.minute // bucket) * bucket
            key = e.timestamp.replace(minute=minute, second=0, microsecond=0).isoformat()
            buckets[key] += 1
        timeline = [{"bucket": k, "count": buckets[k]} for k in sorted(buckets)]
    return SideSummary(
        total_lines=total_lines, parsed_entries=len(entries),
        by_level=dict(by_level.most_common()), by_service=dict(by_service.most_common()),
        issue_count=sum(1 for e in entries if e.level in ISSUE_LEVELS),
        error_rate=round(100 * errors / max(len(entries), 1), 2),
        first_seen=stamped[0].isoformat() if stamped else None,
        last_seen=stamped[-1].isoformat() if stamped else None,
        timeline=timeline)

def _issue_index(entries: list[Entry]) -> dict[str, dict]:
    index: dict[str, dict] = {}
    for e in entries:
        if e.level not in ISSUE_LEVELS:
            continue
        item = index.setdefault(e.fingerprint, {
            "fingerprint": e.fingerprint, "level": e.level, "service": e.service,
            "signature": e.signature, "count": 0, "example": e.raw.strip()[:300],
            "first_line": e.line_no})
        item["count"] += 1
    return index

@dataclass
class DiffReport:
    before: SideSummary
    after: SideSummary
    new: list = field(default_factory=list)
    fixed: list = field(default_factory=list)
    recurring: list = field(default_factory=list)
    new_traces: list = field(default_factory=list)
    fixed_traces: list = field(default_factory=list)
    verdict: str = ""
    redacted: bool = True

    def to_dict(self) -> dict:
        return {
            "verdict": self.verdict, "redacted": self.redacted,
            "before": self.before.__dict__, "after": self.after.__dict__,
            "new": self.new, "fixed": self.fixed, "recurring": self.recurring,
            "new_traces": self.new_traces, "fixed_traces": self.fixed_traces}

def compare(before_text: str, after_text: str, top: int = 20,
            do_redact: bool = True) -> DiffReport:
    if not before_text.strip():
        raise ValueError("Before log is empty.")
    if not after_text.strip():
        raise ValueError("After log is empty.")
    if do_redact:
        before_text, after_text = redact(before_text), redact(after_text)
    before_lines, after_lines = before_text.splitlines(), after_text.splitlines()
    before_entries = [parse_entry(i + 1, ln) for i, ln in enumerate(before_lines) if ln.strip()]
    after_entries = [parse_entry(i + 1, ln) for i, ln in enumerate(after_lines) if ln.strip()]
    b_index, a_index = _issue_index(before_entries), _issue_index(after_entries)

    new, fixed, recurring = [], [], []
    for fp, item in a_index.items():
        if fp not in b_index:
            new.append({**item, "before_count": 0, "after_count": item["count"],
                        "delta": item["count"], "delta_pct": None})
    for fp, item in b_index.items():
        if fp not in a_index:
            fixed.append({**item, "before_count": item["count"], "after_count": 0,
                          "delta": -item["count"], "delta_pct": -100.0})
        else:
            b, a = item["count"], a_index[fp]["count"]
            recurring.append({**a_index[fp], "before_count": b, "after_count": a,
                              "delta": a - b,
                              "delta_pct": round(100 * (a - b) / b, 1) if b else None})
    new.sort(key=lambda x: -x["after_count"])
    fixed.sort(key=lambda x: -x["before_count"])
    recurring.sort(key=lambda x: -abs(x["delta"]))

    def trace_index(lines):
        idx = {}
        for trace in extract_stack_traces(lines):
            key = _trace_key(trace)
            item = idx.setdefault(key, {"count": 0, "trace": trace[:1200]})
            item["count"] += 1
        return idx
    b_traces, a_traces = trace_index(before_lines), trace_index(after_lines)
    new_traces = sorted((v for k, v in a_traces.items() if k not in b_traces),
                        key=lambda x: -x["count"])[:5]
    fixed_traces = sorted((v for k, v in b_traces.items() if k not in a_traces),
                          key=lambda x: -x["count"])[:5]

    before = summarize(before_entries, len(before_lines))
    after = summarize(after_entries, len(after_lines))
    new_errors = sum(i["after_count"] for i in new if i["level"] in ("ERROR", "FATAL"))
    if new_errors:
        verdict = (f"REGRESSION RISK: {len(new)} new issue fingerprint(s), "
                   f"{new_errors} new error/fatal line(s) after the release.")
    elif fixed and not new:
        verdict = f"IMPROVED: {len(fixed)} issue fingerprint(s) fixed, none new."
    elif new:
        verdict = f"REVIEW: {len(new)} new warning fingerprint(s), no new errors."
    else:
        verdict = "STABLE: no new issue fingerprints after the release."
    return DiffReport(before=before, after=after, new=new[:top], fixed=fixed[:top],
                      recurring=recurring[:top], new_traces=new_traces,
                      fixed_traces=fixed_traces, verdict=verdict, redacted=do_redact)

# --- Rendering -------------------------------------------------------------

def _pct(item: dict) -> str:
    return "new" if item["delta_pct"] is None else f"{item['delta_pct']:+.1f}%"

def render_text(report: DiffReport) -> str:
    lines = [report.verdict, "",
             f"Before: {report.before.parsed_entries} entries, "
             f"{report.before.issue_count} issues, error rate {report.before.error_rate}%",
             f"After:  {report.after.parsed_entries} entries, "
             f"{report.after.issue_count} issues, error rate {report.after.error_rate}%",
             f"Redacted: {'yes' if report.redacted else 'no'}"]
    for title, items in [("NEW", report.new), ("FIXED", report.fixed),
                         ("RECURRING", report.recurring)]:
        lines += ["", f"{title} ({len(items)})"]
        if not items:
            lines.append("  none")
        for i in items:
            lines.append(f"  [{i['fingerprint']}] {i['level']} [{i['service']}] "
                         f"{i['before_count']} -> {i['after_count']} ({_pct(i)}): {i['signature']}")
    return "\n".join(lines) + "\n"

def render_markdown(report: DiffReport) -> str:
    lines = ["# DeployDiff incident report", "", f"**Verdict:** {report.verdict}", "",
             "| | Before | After |", "|---|---|---|",
             f"| Entries | {report.before.parsed_entries} | {report.after.parsed_entries} |",
             f"| Issues (WARN+) | {report.before.issue_count} | {report.after.issue_count} |",
             f"| Error rate | {report.before.error_rate}% | {report.after.error_rate}% |",
             "", f"Secrets/PII redacted: {'yes' if report.redacted else 'no'}"]
    for title, items in [("New errors and warnings", report.new),
                         ("Fixed by this release", report.fixed),
                         ("Recurring", report.recurring)]:
        lines += ["", f"## {title} ({len(items)})", ""]
        if not items:
            lines.append("None.")
        for i in items:
            lines.append(f"- `[{i['fingerprint']}]` **{i['level']}** [{i['service']}] "
                         f"{i['before_count']} -> {i['after_count']} ({_pct(i)}): `{i['signature']}`")
            lines.append(f"  - Example: `{i['example']}`")
    for title, traces in [("New stack traces", report.new_traces),
                          ("Fixed stack traces", report.fixed_traces)]:
        if traces:
            lines += ["", f"## {title}", ""]
            for t in traces:
                lines += [f"### {t['count']}x", "", "```", t["trace"], "```", ""]
    for label, side in [("Before", report.before), ("After", report.after)]:
        lines += ["", f"## {label} breakdown", "",
                  "- By level: " + ", ".join(f"{k}={v}" for k, v in side.by_level.items()),
                  "- By service: " + ", ".join(f"{k}={v}" for k, v in side.by_service.items())]
        if side.timeline:
            lines.append("- Timeline: " + ", ".join(
                f"{t['bucket']}={t['count']}" for t in side.timeline))
    return "\n".join(lines) + "\n"

def render_json(report: DiffReport) -> str:
    return json.dumps(report.to_dict(), indent=2)
