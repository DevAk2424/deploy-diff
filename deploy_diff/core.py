"""Core DeployDiff logic. Standard library only, fully offline.

A log viewer tells you what broke. DeployDiff tells you what *changed*
because of a release: it fingerprints error/warning lines in a before log
and an after log (plain text, JSON lines, logfmt, or syslog), clusters
near-duplicate messages, then sorts fingerprints into New, Fixed and
Recurring with count deltas, a severity-weighted risk score, per-service
impact, and rate normalization. Secrets and PII are redacted by default
so reports are safe to paste into an incident channel.
"""
from __future__ import annotations

import hashlib
import html
import json
import math
import re
from collections import Counter
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path

LEVELS = ["TRACE", "DEBUG", "INFO", "WARN", "WARNING", "ERROR", "FATAL", "CRITICAL"]
LEVEL_RE = re.compile(r"\b(" + "|".join(LEVELS) + r")\b", re.IGNORECASE)
ISSUE_LEVELS = {"WARN", "ERROR", "FATAL"}
LEVEL_ALIASES = {"WARNING": "WARN", "CRITICAL": "FATAL", "ERR": "ERROR",
                 "SEVERE": "ERROR", "NOTICE": "INFO", "INFORMATION": "INFO"}
# Numeric levels used by some JSON loggers (pino/bunyan style).
NUMERIC_LEVELS = {10: "TRACE", 20: "DEBUG", 30: "INFO", 40: "WARN",
                  50: "ERROR", 60: "FATAL"}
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
SYSLOG_RE = re.compile(
    r"^(?:<(\d{1,3})>)?(?:Jan|Feb|Mar|Apr|May|Jun|Jul|Aug|Sep|Oct|Nov|Dec)\s+\d{1,2} "
    r"\d{2}:\d{2}:\d{2}\s+(\S+)\s+([A-Za-z0-9_.\-/]+?)(?:\[\d+\])?:\s*(.*)$")
LOGFMT_PAIR = re.compile(r"""([A-Za-z_][\w.\-]*)=("(?:[^"\\]|\\.)*"|\S+)""")

# --- Redaction -------------------------------------------------------------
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

# --- Configuration ---------------------------------------------------------

@dataclass
class DiffConfig:
    """Tunables, loadable from deploydiff.toml / deploydiff.json."""
    ignore_patterns: list = field(default_factory=list)   # regexes, matched on raw line
    severity_weights: dict = field(
        default_factory=lambda: {"WARN": 1.0, "ERROR": 3.0, "FATAL": 5.0})
    fail_risk_threshold: int = 70        # CI gate: exit 2 at/above this score
    similarity_threshold: float = 0.82   # token Jaccard for near-duplicate clustering
    sample_ratio_warn: float = 2.0       # warn when one side is this many x larger

    @classmethod
    def from_dict(cls, data: dict) -> "DiffConfig":
        cfg = cls()
        flat = dict(data.get("deploydiff", data))
        if "ignore_patterns" in flat:
            cfg.ignore_patterns = [str(p) for p in flat["ignore_patterns"]]
        if "ignore" in flat:
            cfg.ignore_patterns = [str(p) for p in flat["ignore"]]
        weights = flat.get("severity_weights") or {}
        for level, weight in weights.items():
            cfg.severity_weights[str(level).upper()] = float(weight)
        if "fail_risk_threshold" in flat:
            cfg.fail_risk_threshold = int(flat["fail_risk_threshold"])
        if "similarity_threshold" in flat:
            cfg.similarity_threshold = float(flat["similarity_threshold"])
        if "sample_ratio_warn" in flat:
            cfg.sample_ratio_warn = float(flat["sample_ratio_warn"])
        return cfg

def load_config(path: str | Path) -> DiffConfig:
    """Load a .toml or .json config file."""
    p = Path(path)
    text = p.read_text(encoding="utf-8")
    if p.suffix == ".json":
        return DiffConfig.from_dict(json.loads(text))
    if p.suffix == ".toml":
        try:
            import tomllib
        except ModuleNotFoundError as exc:  # Python < 3.11
            raise ValueError("TOML config needs Python 3.11+; use JSON instead.") from exc
        return DiffConfig.from_dict(tomllib.loads(text))
    raise ValueError(f"Unsupported config format: {p.suffix} (use .toml or .json)")

def discover_config(directory: str | Path = ".") -> DiffConfig | None:
    """Auto-load ./deploydiff.toml or ./deploydiff.json when present."""
    for name in ("deploydiff.toml", "deploydiff.json"):
        candidate = Path(directory) / name
        if candidate.is_file():
            return load_config(candidate)
    return None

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

def _coerce_timestamp(value) -> datetime | None:
    if value is None:
        return None
    if isinstance(value, (int, float)):  # epoch seconds or millis
        seconds = value / 1000 if value > 1e11 else value
        try:
            return datetime.fromtimestamp(seconds, tz=timezone.utc).replace(tzinfo=None)
        except (OverflowError, OSError, ValueError):
            return None
    return parse_timestamp(str(value))

def _coerce_level(value) -> str:
    if isinstance(value, (int, float)):
        return NUMERIC_LEVELS.get(int(value), "UNKNOWN")
    level = str(value).strip().upper()
    return LEVEL_ALIASES.get(level, level if level in LEVELS else "UNKNOWN")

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
    format: str = "plain"

def _finish(entry: Entry) -> Entry:
    entry.signature = normalize_message(entry.message)
    entry.fingerprint = fingerprint(entry.level, entry.service, entry.signature)
    return entry

def _parse_json(line_no: int, raw: str) -> Entry | None:
    stripped = raw.strip()
    if not (stripped.startswith("{") and stripped.endswith("}")):
        return None
    try:
        data = json.loads(stripped)
    except json.JSONDecodeError:
        return None
    if not isinstance(data, dict):
        return None
    level = _coerce_level(data.get("level", data.get("severity", data.get("lvl", ""))))
    service = str(data.get("service") or data.get("app") or data.get("logger")
                  or data.get("component") or "unknown")
    message = str(data.get("msg") or data.get("message") or data.get("event")
                  or data.get("error") or "")
    if not message:  # fall back to remaining fields, minus routing keys
        skip = {"level", "severity", "lvl", "service", "app", "logger",
                "component", "ts", "time", "timestamp", "@timestamp"}
        message = " ".join(f"{k}={v}" for k, v in data.items() if k not in skip)
    stamp = _coerce_timestamp(data.get("ts", data.get("time",
                              data.get("timestamp", data.get("@timestamp")))))
    return _finish(Entry(line_no, raw, level, service, stamp, message, format="json"))

def _parse_logfmt(line_no: int, raw: str) -> Entry | None:
    pairs = LOGFMT_PAIR.findall(raw)
    if len(pairs) < 2:
        return None
    fields = {k.lower(): v.strip('"') for k, v in pairs}
    if not ({"level", "lvl", "severity"} & fields.keys()
            or {"msg", "message", "event"} & fields.keys()):
        return None
    level = _coerce_level(fields.get("level", fields.get("lvl",
                          fields.get("severity", ""))))
    service = fields.get("service") or fields.get("app") or fields.get("logger") or "unknown"
    message = fields.get("msg") or fields.get("message") or fields.get("event") or ""
    if not message:
        skip = {"level", "lvl", "severity", "service", "app", "logger",
                "ts", "time", "timestamp"}
        message = " ".join(f"{k}={v}" for k, v in fields.items() if k not in skip)
    stamp = _coerce_timestamp(fields.get("ts", fields.get("time",
                              fields.get("timestamp")))) or parse_timestamp(raw)
    return _finish(Entry(line_no, raw, level, service, stamp, message, format="logfmt"))

def _parse_syslog(line_no: int, raw: str) -> Entry | None:
    match = SYSLOG_RE.match(raw.strip())
    if not match:
        return None
    priority, _host, service, rest = match.groups()
    level_match = LEVEL_RE.search(rest)
    if level_match:
        level = _coerce_level(level_match.group(1))
        message = LEVEL_RE.sub("", rest, count=1).strip(" :-")
    elif priority is not None:  # RFC3164 severity = priority % 8
        severity = int(priority) % 8
        level = ("FATAL" if severity <= 2 else "ERROR" if severity == 3
                 else "WARN" if severity == 4 else "INFO")
        message = rest
    else:
        level, message = "UNKNOWN", rest
    return _finish(Entry(line_no, raw, level, service.rsplit("/", 1)[-1],
                         parse_timestamp(raw), message, format="syslog"))

def parse_entry(line_no: int, raw: str) -> Entry:
    """Parse one line, auto-detecting JSON / logfmt / syslog / plain."""
    for parser in (_parse_json, _parse_logfmt, _parse_syslog):
        entry = parser(line_no, raw)
        if entry is not None:
            return entry
    level_match = LEVEL_RE.search(raw)
    level = _coerce_level(level_match.group(1)) if level_match else "UNKNOWN"
    svc = SERVICE_RE.search(raw)
    service = (svc.group(1) or svc.group(2)) if svc else "unknown"
    message = raw
    for pattern, _ in TS_PATTERNS:
        message = pattern.sub("", message, count=1)
    message = LEVEL_RE.sub("", message, count=1)
    message = re.sub(r"^\s*\[[A-Za-z0-9_.\-]{2,40}\]\s*", "", message)
    message = re.sub(r"^\s*[\[\]():\- ]+", "", message).strip()
    return _finish(Entry(line_no, raw, level, service,
                         parse_timestamp(raw), message, format="plain"))

def detect_format(text: str) -> dict:
    """Dominant log format plus per-format line counts."""
    counts: Counter[str] = Counter()
    for i, line in enumerate(text.splitlines()):
        if line.strip():
            counts[parse_entry(i + 1, line).format] += 1
    dominant = counts.most_common(1)[0][0] if counts else "plain"
    return {"dominant": dominant, "counts": dict(counts.most_common())}

def extract_stack_traces(lines: list[str]) -> list[str]:
    traces, current = [], []
    for line in lines:
        if STACK_START.match(line) and not (
                current and re.match(r"^[\w.]+(?:Exception|Error):", line)):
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

# --- Summaries, clustering, risk -------------------------------------------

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
    formats: dict = field(default_factory=dict)
    issues_per_1k: float = 0.0
    errors_per_1k: float = 0.0
    duration_minutes: float | None = None
    issues_per_minute: float | None = None

def summarize(entries: list[Entry], total_lines: int) -> SideSummary:
    by_level = Counter(e.level for e in entries)
    by_service = Counter(e.service for e in entries)
    formats = Counter(e.format for e in entries)
    errors = by_level.get("ERROR", 0) + by_level.get("FATAL", 0)
    issues = sum(1 for e in entries if e.level in ISSUE_LEVELS)
    stamped = sorted(e.timestamp for e in entries if e.timestamp)
    timeline, duration = [], None
    if stamped:
        duration = round(max((stamped[-1] - stamped[0]).total_seconds() / 60, 0), 2)
        span = max(duration, 1)
        bucket = 1 if span <= 120 else 10 if span <= 1440 else 60
        buckets: Counter[str] = Counter()
        for e in entries:
            if not e.timestamp:
                continue
            minute = (e.timestamp.minute // bucket) * bucket
            key = e.timestamp.replace(minute=minute, second=0, microsecond=0).isoformat()
            buckets[key] += 1
        timeline = [{"bucket": k, "count": buckets[k]} for k in sorted(buckets)]
    n = max(len(entries), 1)
    return SideSummary(
        total_lines=total_lines, parsed_entries=len(entries),
        by_level=dict(by_level.most_common()), by_service=dict(by_service.most_common()),
        issue_count=issues, error_rate=round(100 * errors / n, 2),
        first_seen=stamped[0].isoformat() if stamped else None,
        last_seen=stamped[-1].isoformat() if stamped else None,
        timeline=timeline, formats=dict(formats.most_common()),
        issues_per_1k=round(1000 * issues / n, 2),
        errors_per_1k=round(1000 * errors / n, 2),
        duration_minutes=duration,
        issues_per_minute=round(issues / duration, 3) if duration else None)

def _issue_index(entries: list[Entry]) -> dict[str, dict]:
    index: dict[str, dict] = {}
    for e in entries:
        if e.level not in ISSUE_LEVELS:
            continue
        item = index.setdefault(e.fingerprint, {
            "fingerprint": e.fingerprint, "level": e.level, "service": e.service,
            "signature": e.signature, "count": 0, "example": e.raw.strip()[:300],
            "first_line": e.line_no, "cluster_size": 1, "cluster_confidence": 1.0,
            "variants": [e.signature]})
        item["count"] += 1
    return index

def _tokens(signature: str) -> set[str]:
    return set(re.findall(r"[a-z0-9<>]+", signature))

def token_similarity(a: str, b: str) -> float:
    """Jaccard similarity over signature tokens, 0.0-1.0."""
    ta, tb = _tokens(a), _tokens(b)
    if not ta or not tb:
        return 0.0
    return len(ta & tb) / len(ta | tb)

def _cluster_indexes(before_idx: dict, after_idx: dict,
                     threshold: float) -> tuple[dict, dict]:
    """Merge near-duplicate fingerprints (same level+service, similar tokens).

    A message whose wording changed slightly in the release would otherwise
    show as one Fixed plus one New. Clustering across both sides maps such
    variants onto one canonical fingerprint, so they read as Recurring.
    """
    if threshold >= 1.0:
        return before_idx, after_idx
    items = {}
    for idx in (before_idx, after_idx):
        for fp, item in idx.items():
            items.setdefault(fp, item)
    fps = sorted(items)
    parent = {fp: fp for fp in fps}
    similarity: dict[tuple, float] = {}

    def find(x):
        while parent[x] != x:
            parent[x] = parent[parent[x]]; x = parent[x]
        return x

    for i, fp_a in enumerate(fps):
        for fp_b in fps[i + 1:]:
            a, b = items[fp_a], items[fp_b]
            if a["level"] != b["level"] or a["service"] != b["service"]:
                continue
            sim = token_similarity(a["signature"], b["signature"])
            if sim >= threshold:
                similarity[(fp_a, fp_b)] = sim
                parent[find(fp_b)] = find(fp_a)
    groups: dict[str, list[str]] = {}
    for fp in fps:
        groups.setdefault(find(fp), []).append(fp)
    canonical: dict[str, str] = {}
    meta: dict[str, dict] = {}
    for members in groups.values():
        # Representative: highest combined count, then fingerprint for stability.
        rep = max(members, key=lambda fp: (
            before_idx.get(fp, {}).get("count", 0)
            + after_idx.get(fp, {}).get("count", 0), fp))
        sims = [s for (x, y), s in similarity.items()
                if x in members and y in members]
        meta[rep] = {
            "cluster_size": len(members),
            "cluster_confidence": round(min(sims), 3) if sims else 1.0,
            "variants": sorted({items[fp]["signature"] for fp in members})}
        for fp in members:
            canonical[fp] = rep

    def remap(idx: dict) -> dict:
        out: dict[str, dict] = {}
        for fp, item in idx.items():
            rep = canonical[fp]
            if rep in out:
                out[rep]["count"] += item["count"]
            else:
                merged = {**items[rep], "count": item["count"], **meta[rep]}
                out[rep] = merged
        return out
    return remap(before_idx), remap(after_idx)

def _risk_score(new: list, fixed: list, recurring: list,
                before: SideSummary, after: SideSummary,
                config: DiffConfig) -> tuple[int, str, list]:
    """Severity-weighted 0-100 risk with explainable, capped factors."""
    w = config.severity_weights
    factors = []

    def add(name, points, detail):
        points = round(points, 1)
        if points:
            factors.append({"factor": name, "points": points, "detail": detail})

    for level, per, cap in (("FATAL", 18, 36), ("ERROR", 10, 30), ("WARN", 3, 9)):
        hits = [i for i in new if i["level"] == level]
        if hits:
            add(f"new {level} fingerprints", min(cap, per * len(hits)),
                f"{len(hits)} new {level} fingerprint(s), "
                f"{sum(i['after_count'] for i in hits)} line(s), weight {w.get(level, 1)}")
    growth = sum(max(i["delta"], 0) * w.get(i["level"], 1) for i in recurring)
    add("recurring growth", min(15, growth / 2),
        f"severity-weighted recurring increase {growth:g}")
    rate_delta = after.error_rate - before.error_rate
    if rate_delta > 0:
        add("error-rate increase", min(15, rate_delta * 1.5),
            f"error rate {before.error_rate}% -> {after.error_rate}% "
            f"(+{rate_delta:.2f} pts)")
    services = {i["service"] for i in new}
    add("affected services", min(9, 3 * len(services)),
        f"{len(services)} service(s) with new issues: "
        + (", ".join(sorted(services)) or "none"))
    add("fixed credit", -min(10, 2 * len(fixed)),
        f"{len(fixed)} fingerprint(s) fixed by this release")
    score = max(0, min(100, round(sum(f["points"] for f in factors))))
    band = ("CRITICAL" if score >= 75 else "HIGH" if score >= 50
            else "MODERATE" if score >= 25 else "LOW")
    return score, band, factors

def _service_impact(new: list, fixed: list, recurring: list,
                    after: SideSummary, config: DiffConfig) -> list:
    """Rank services by introduced vs fixed issue volume (blast radius)."""
    w = config.severity_weights
    impact: dict[str, dict] = {}

    def slot(service):
        return impact.setdefault(service, {
            "service": service, "new_fingerprints": 0, "new_lines": 0,
            "fixed_fingerprints": 0, "fixed_lines": 0,
            "recurring_delta": 0, "weighted_new": 0.0})
    for i in new:
        s = slot(i["service"]); s["new_fingerprints"] += 1
        s["new_lines"] += i["after_count"]
        s["weighted_new"] += i["after_count"] * w.get(i["level"], 1)
    for i in fixed:
        s = slot(i["service"]); s["fixed_fingerprints"] += 1
        s["fixed_lines"] += i["before_count"]
    for i in recurring:
        slot(i["service"])["recurring_delta"] += i["delta"]
    total_after = max(after.issue_count, 1)
    for s in impact.values():
        s["net_lines"] = s["new_lines"] - s["fixed_lines"] + s["recurring_delta"]
        s["blast_radius_pct"] = round(100 * s["new_lines"] / total_after, 1)
        s["weighted_new"] = round(s["weighted_new"], 1)
    return sorted(impact.values(),
                  key=lambda s: (-s["weighted_new"], -s["new_lines"], s["service"]))

def _sample_warnings(before: SideSummary, after: SideSummary,
                     config: DiffConfig) -> list[str]:
    warnings = []
    small, large = sorted([before.parsed_entries, after.parsed_entries])
    if small and large / small >= config.sample_ratio_warn:
        warnings.append(
            f"Sample sizes differ materially ({before.parsed_entries} vs "
            f"{after.parsed_entries} entries, {large / small:.1f}x). "
            "Compare per-1k-line rates, not raw counts.")
    bd, ad = before.duration_minutes, after.duration_minutes
    if bd and ad:
        lo, hi = sorted([bd, ad])
        if lo and hi / lo >= config.sample_ratio_warn:
            warnings.append(
                f"Time windows differ materially ({bd:g} vs {ad:g} minutes, "
                f"{hi / lo:.1f}x). Compare issues/minute, not raw counts.")
    return warnings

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
    risk_score: int = 0
    risk_band: str = "LOW"
    risk_factors: list = field(default_factory=list)
    service_impact: list = field(default_factory=list)
    warnings: list = field(default_factory=list)

    def to_dict(self) -> dict:
        return {
            "verdict": self.verdict, "redacted": self.redacted,
            "risk_score": self.risk_score, "risk_band": self.risk_band,
            "risk_factors": self.risk_factors,
            "service_impact": self.service_impact, "warnings": self.warnings,
            "before": self.before.__dict__, "after": self.after.__dict__,
            "new": self.new, "fixed": self.fixed, "recurring": self.recurring,
            "new_traces": self.new_traces, "fixed_traces": self.fixed_traces}

def _entries(text: str, config: DiffConfig) -> list[Entry]:
    ignore = [re.compile(p, re.IGNORECASE) for p in config.ignore_patterns]
    entries = []
    for i, line in enumerate(text.splitlines()):
        if not line.strip() or any(p.search(line) for p in ignore):
            continue
        entries.append(parse_entry(i + 1, line))
    return entries

def _trace_index(lines: list[str]) -> dict:
    idx = {}
    for trace in extract_stack_traces(lines):
        key = _trace_key(trace)
        item = idx.setdefault(key, {"count": 0, "trace": trace[:1200]})
        item["count"] += 1
    return idx

def _build_report(b_index, a_index, before, after, b_traces, a_traces,
                  top, do_redact, config) -> DiffReport:
    b_index, a_index = _cluster_indexes(b_index, a_index,
                                        config.similarity_threshold)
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
    new_traces = sorted((v for k, v in a_traces.items() if k not in b_traces),
                        key=lambda x: -x["count"])[:5]
    fixed_traces = sorted((v for k, v in b_traces.items() if k not in a_traces),
                          key=lambda x: -x["count"])[:5]
    score, band, factors = _risk_score(new, fixed, recurring, before, after, config)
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
    verdict += f" Risk score: {score}/100 ({band})."
    return DiffReport(
        before=before, after=after, new=new[:top], fixed=fixed[:top],
        recurring=recurring[:top], new_traces=new_traces,
        fixed_traces=fixed_traces, verdict=verdict, redacted=do_redact,
        risk_score=score, risk_band=band, risk_factors=factors,
        service_impact=_service_impact(new, fixed, recurring, after, config),
        warnings=_sample_warnings(before, after, config))

def compare(before_text: str, after_text: str, top: int = 20,
            do_redact: bool = True, config: DiffConfig | None = None) -> DiffReport:
    config = config or DiffConfig()
    if not before_text.strip():
        raise ValueError("Before log is empty.")
    if not after_text.strip():
        raise ValueError("After log is empty.")
    if do_redact:
        before_text, after_text = redact(before_text), redact(after_text)
    before_lines, after_lines = before_text.splitlines(), after_text.splitlines()
    before_entries = _entries(before_text, config)
    after_entries = _entries(after_text, config)
    return _build_report(
        _issue_index(before_entries), _issue_index(after_entries),
        summarize(before_entries, len(before_lines)),
        summarize(after_entries, len(after_lines)),
        _trace_index(before_lines), _trace_index(after_lines),
        top, do_redact, config)

# --- Baseline mode ----------------------------------------------------------

BASELINE_VERSION = 1

def make_baseline(text: str, do_redact: bool = True,
                  config: DiffConfig | None = None) -> dict:
    """Snapshot a known-good log's fingerprints for later CI comparison.

    Stores fingerprints, signatures and counts only, never raw log lines
    beyond one redacted example per fingerprint.
    """
    config = config or DiffConfig()
    if not text.strip():
        raise ValueError("Baseline log is empty.")
    if do_redact:
        text = redact(text)
    entries = _entries(text, config)
    summary = summarize(entries, len(text.splitlines()))
    return {"deploydiff_baseline": BASELINE_VERSION, "redacted": do_redact,
            "summary": summary.__dict__,
            "issues": _issue_index(entries),
            "traces": _trace_index(text.splitlines())}

def compare_to_baseline(baseline: dict, after_text: str, top: int = 20,
                        do_redact: bool = True,
                        config: DiffConfig | None = None) -> DiffReport:
    config = config or DiffConfig()
    if baseline.get("deploydiff_baseline") != BASELINE_VERSION:
        raise ValueError("Not a DeployDiff baseline file (version mismatch).")
    if not after_text.strip():
        raise ValueError("After log is empty.")
    if do_redact:
        after_text = redact(after_text)
    after_entries = _entries(after_text, config)
    before = SideSummary(**baseline["summary"])
    return _build_report(
        baseline["issues"], _issue_index(after_entries), before,
        summarize(after_entries, len(after_text.splitlines())),
        baseline.get("traces", {}), _trace_index(after_text.splitlines()),
        top, do_redact, config)

# --- Rendering -------------------------------------------------------------

def _pct(item: dict) -> str:
    return "new" if item["delta_pct"] is None else f"{item['delta_pct']:+.1f}%"

def _cluster_note(item: dict) -> str:
    if item.get("cluster_size", 1) > 1:
        return (f" [cluster of {item['cluster_size']} variants, "
                f"confidence {item['cluster_confidence']:.2f}]")
    return ""

def _rate_line(label: str, side: SideSummary) -> str:
    per_min = (f", {side.issues_per_minute} issues/min"
               if side.issues_per_minute is not None else "")
    formats = ", ".join(f"{k}={v}" for k, v in side.formats.items())
    return (f"{label}: {side.parsed_entries} entries ({formats}), "
            f"{side.issue_count} issues, error rate {side.error_rate}%, "
            f"{side.issues_per_1k} issues/1k lines{per_min}")

def render_text(report: DiffReport) -> str:
    lines = [report.verdict, "",
             _rate_line("Before", report.before),
             _rate_line("After ", report.after),
             f"Redacted: {'yes' if report.redacted else 'no'}"]
    for warning in report.warnings:
        lines.append(f"Warning: {warning}")
    lines += ["", f"RISK SCORE {report.risk_score}/100 ({report.risk_band})"]
    for f in report.risk_factors:
        lines.append(f"  {f['points']:+.1f}  {f['factor']}: {f['detail']}")
    if report.service_impact:
        lines += ["", "SERVICE IMPACT (ranked by weighted new issues)"]
        for s in report.service_impact:
            lines.append(
                f"  {s['service']}: new {s['new_fingerprints']} fp/{s['new_lines']} lines, "
                f"fixed {s['fixed_fingerprints']} fp/{s['fixed_lines']} lines, "
                f"recurring delta {s['recurring_delta']:+d}, "
                f"blast radius {s['blast_radius_pct']}% of after issues")
    for title, items in [("NEW", report.new), ("FIXED", report.fixed),
                         ("RECURRING", report.recurring)]:
        lines += ["", f"{title} ({len(items)})"]
        if not items:
            lines.append("  none")
        for i in items:
            lines.append(f"  [{i['fingerprint']}] {i['level']} [{i['service']}] "
                         f"{i['before_count']} -> {i['after_count']} ({_pct(i)}): "
                         f"{i['signature']}{_cluster_note(i)}")
    return "\n".join(lines) + "\n"

def render_markdown(report: DiffReport) -> str:
    lines = ["# DeployDiff incident report", "", f"**Verdict:** {report.verdict}", "",
             f"**Risk score:** {report.risk_score}/100 ({report.risk_band})", "",
             "| Factor | Points | Detail |", "|---|---|---|"]
    for f in report.risk_factors:
        lines.append(f"| {f['factor']} | {f['points']:+.1f} | {f['detail']} |")
    lines += ["", "| | Before | After |", "|---|---|---|",
              f"| Entries | {report.before.parsed_entries} | {report.after.parsed_entries} |",
              f"| Formats | {report.before.formats} | {report.after.formats} |",
              f"| Issues (WARN+) | {report.before.issue_count} | {report.after.issue_count} |",
              f"| Error rate | {report.before.error_rate}% | {report.after.error_rate}% |",
              f"| Issues / 1k lines | {report.before.issues_per_1k} | {report.after.issues_per_1k} |",
              f"| Issues / minute | {report.before.issues_per_minute} | {report.after.issues_per_minute} |",
              "", f"Secrets/PII redacted: {'yes' if report.redacted else 'no'}"]
    for warning in report.warnings:
        lines += ["", f"> Warning: {warning}"]
    if report.service_impact:
        lines += ["", "## Service impact", "",
                  "| Service | New fp/lines | Fixed fp/lines | Recurring delta | Blast radius |",
                  "|---|---|---|---|---|"]
        for s in report.service_impact:
            lines.append(f"| {s['service']} | {s['new_fingerprints']}/{s['new_lines']} "
                         f"| {s['fixed_fingerprints']}/{s['fixed_lines']} "
                         f"| {s['recurring_delta']:+d} | {s['blast_radius_pct']}% |")
    for title, items in [("New errors and warnings", report.new),
                         ("Fixed by this release", report.fixed),
                         ("Recurring", report.recurring)]:
        lines += ["", f"## {title} ({len(items)})", ""]
        if not items:
            lines.append("None.")
        for i in items:
            lines.append(f"- `[{i['fingerprint']}]` **{i['level']}** [{i['service']}] "
                         f"{i['before_count']} -> {i['after_count']} ({_pct(i)}): "
                         f"`{i['signature']}`{_cluster_note(i)}")
            lines.append(f"  - Example: `{i['example']}`")
            if i.get("cluster_size", 1) > 1:
                for variant in i["variants"]:
                    lines.append(f"  - Variant: `{variant}`")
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

def render_html(report: DiffReport) -> str:
    """Standalone HTML report: inline CSS, no external assets, shareable."""
    esc = html.escape
    band_color = {"LOW": "#3fb950", "MODERATE": "#d29922",
                  "HIGH": "#f0883e", "CRITICAL": "#f85149"}[report.risk_band]

    def issue_table(title, color, items):
        rows = "".join(
            f"<tr><td><code>{esc(i['fingerprint'])}</code></td><td>{esc(i['level'])}</td>"
            f"<td>{esc(i['service'])}</td><td>{i['before_count']} &rarr; {i['after_count']}"
            f" ({esc(_pct(i))})</td><td><code>{esc(i['signature'])}</code>"
            f"{esc(_cluster_note(i))}<br><span class='muted'>{esc(i['example'])}</span>"
            f"</td></tr>" for i in items)
        body = (f"<table><tr><th>Fingerprint</th><th>Level</th><th>Service</th>"
                f"<th>Before &rarr; After</th><th>Signature</th></tr>{rows}</table>"
                if items else "<p class='muted'>None.</p>")
        return (f"<h2><span class='dot' style='background:{color}'></span>"
                f"{esc(title)} ({len(items)})</h2>{body}")

    factors = "".join(
        f"<tr><td>{esc(f['factor'])}</td><td>{f['points']:+.1f}</td>"
        f"<td>{esc(f['detail'])}</td></tr>" for f in report.risk_factors)
    impact = "".join(
        f"<tr><td>{esc(s['service'])}</td><td>{s['new_fingerprints']}/{s['new_lines']}</td>"
        f"<td>{s['fixed_fingerprints']}/{s['fixed_lines']}</td>"
        f"<td>{s['recurring_delta']:+d}</td><td>{s['blast_radius_pct']}%</td></tr>"
        for s in report.service_impact)
    warnings = "".join(f"<p class='warn'>Warning: {esc(w)}</p>"
                       for w in report.warnings)
    traces = ""
    for title, items in [("New stack traces", report.new_traces),
                         ("Fixed stack traces", report.fixed_traces)]:
        for t in items:
            traces += f"<h3>{esc(title)} ({t['count']}x)</h3><pre>{esc(t['trace'])}</pre>"
    return f"""<!DOCTYPE html>
<html lang="en"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>DeployDiff incident report</title>
<style>
body{{font:15px/1.55 -apple-system,Segoe UI,Roboto,Helvetica,Arial,sans-serif;
margin:0;background:#0f1419;color:#e6edf3}}
main{{max-width:1080px;margin:auto;padding:28px 20px 48px}}
h1{{font-size:26px}} h2{{font-size:19px;margin:26px 0 10px}}
.dot{{display:inline-block;width:10px;height:10px;border-radius:50%;margin-right:8px}}
.verdict{{font-size:17px;font-weight:700;padding:14px 16px;border:1px solid #2a3644;
border-radius:10px;background:#171e26}}
.risk{{font-size:44px;font-weight:800;color:{band_color}}}
table{{width:100%;border-collapse:collapse;background:#171e26;border:1px solid #2a3644}}
th,td{{text-align:left;padding:9px 12px;border-bottom:1px solid #2a3644;
vertical-align:top;font-size:13.5px}}
th{{color:#8b98a5}} code{{font:12px ui-monospace,Menlo,Consolas,monospace;
word-break:break-all}} .muted{{color:#8b98a5}} .warn{{color:#d29922}}
pre{{background:#171e26;border:1px solid #2a3644;border-radius:8px;padding:12px;
overflow:auto;font-size:12.5px}}
.stats{{display:grid;grid-template-columns:repeat(auto-fit,minmax(150px,1fr));
gap:12px;margin:16px 0}}
.stat{{background:#171e26;border:1px solid #2a3644;border-radius:10px;padding:12px}}
.stat b{{font-size:22px;display:block}} .stat span{{color:#8b98a5;font-size:13px}}
</style></head><body><main>
<h1>DeployDiff incident report</h1>
<div class="verdict">{esc(report.verdict)}</div>
{warnings}
<div class="stats">
<div class="stat"><span class="risk">{report.risk_score}</span>
<span>risk score / 100 ({esc(report.risk_band)})</span></div>
<div class="stat"><b>{len(report.new)}</b><span>new fingerprints</span></div>
<div class="stat"><b>{len(report.fixed)}</b><span>fixed fingerprints</span></div>
<div class="stat"><b>{len(report.recurring)}</b><span>recurring</span></div>
<div class="stat"><b>{report.before.error_rate}% &rarr; {report.after.error_rate}%</b>
<span>error rate</span></div>
<div class="stat"><b>{report.before.issues_per_1k} &rarr; {report.after.issues_per_1k}</b>
<span>issues / 1k lines</span></div>
</div>
<h2>Risk factors</h2>
<table><tr><th>Factor</th><th>Points</th><th>Detail</th></tr>{factors}</table>
<h2>Service impact</h2>
<table><tr><th>Service</th><th>New fp/lines</th><th>Fixed fp/lines</th>
<th>Recurring delta</th><th>Blast radius</th></tr>{impact}</table>
<p class="muted">Before formats: {esc(str(report.before.formats))} ·
After formats: {esc(str(report.after.formats))} ·
Secrets/PII redacted: {'yes' if report.redacted else 'no'}</p>
{issue_table("New errors and warnings", "#f85149", report.new)}
{issue_table("Fixed by this release", "#3fb950", report.fixed)}
{issue_table("Recurring", "#d29922", report.recurring)}
{traces}
</main></body></html>
"""
