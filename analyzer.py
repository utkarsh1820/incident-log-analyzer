"""Log preprocessing and incident analysis.

The preprocessing stage is deterministic: it parses timestamps/severity, removes
exact duplicates, groups normalized patterns and builds a compact summary.
An optional OpenAI call turns that summary into structured hypotheses.
"""
from __future__ import annotations
import json, os, re
from collections import Counter, defaultdict
from datetime import datetime
from typing import Any

TIMESTAMP_RE = re.compile(
    r'(?P<ts>\d{4}-\d{2}-\d{2}[T ]\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:Z|[+-]\d{2}:?\d{2})?)'
)
SEVERITY_RE = re.compile(r'\b(CRITICAL|FATAL|ERROR|WARN(?:ING)?|INFO|DEBUG)\b', re.I)
# Replace variable values so repeated errors with different IDs/counts form one pattern.
NORMALIZERS = [
    (re.compile(r'\b[0-9a-f]{8}-[0-9a-f-]{27,}\b', re.I), '<UUID>'),
    (re.compile(r'\b0x[0-9a-f]+\b', re.I), '<HEX>'),
    (re.compile(r'\b\d+(?:\.\d+)?\s*(?:ms|s|sec|seconds|m|minutes)?\b', re.I), '<N>'),
    (re.compile(r'(?<=user_id=)[^\s,]+'), '<ID>'),
    (re.compile(r'(?<=request_id=)[^\s,]+'), '<ID>'),
]

def parse_timestamp(line: str) -> str | None:
    match = TIMESTAMP_RE.search(line)
    if not match:
        return None
    value = match.group("ts").replace("Z", "+00:00")
    try:
        return datetime.fromisoformat(value).isoformat(sep=" ")
    except ValueError:
        return match.group("ts")

def severity(line: str) -> str:
    match = SEVERITY_RE.search(line)
    if not match:
        return "INFO"
    value = match.group(1).upper()
    return "WARN" if value == "WARNING" else ("ERROR" if value == "FATAL" else value)

def normalize_pattern(line: str) -> str:
    # Strip timestamp first; then normalize volatile identifiers/numbers.
    cleaned = TIMESTAMP_RE.sub("<TIMESTAMP>", line)
    for pattern, replacement in NORMALIZERS:
        cleaned = pattern.sub(replacement, cleaned)
    return re.sub(r'\s+', ' ', cleaned).strip()

def preprocess_logs(raw: str) -> dict[str, Any]:
    lines = [line.strip() for line in raw.splitlines() if line.strip()]
    exact_unique = list(dict.fromkeys(lines))
    groups: dict[str, list[dict[str, str]]] = defaultdict(list)
    for line in exact_unique:
        item = {"timestamp": parse_timestamp(line) or "", "severity": severity(line), "message": line}
        groups[normalize_pattern(line)].append(item)

    patterns = []
    timeline_by_message = {}
    for pattern, items in groups.items():
        times = sorted(x["timestamp"] for x in items if x["timestamp"])
        patterns.append({
            "pattern": pattern, "count": len(items),
            "first_seen": times[0] if times else None,
            "last_seen": times[-1] if times else None,
            "severity": max((x["severity"] for x in items),
                            key=lambda s: ["DEBUG","INFO","WARN","ERROR","CRITICAL"].index(s)),
            "examples": [x["message"] for x in items[:2]],
        })
        for item in items:
            key = (item["timestamp"], item["message"])
            timeline_by_message[key] = {**item, "count": 1}

    # Keep the timeline compact: one event per exact unique line, sorted by time.
    timeline = sorted(timeline_by_message.values(), key=lambda x: x["timestamp"] or "9999")
    patterns.sort(key=lambda x: (["DEBUG","INFO","WARN","ERROR","CRITICAL"].index(x["severity"]), x["count"]), reverse=True)
    return {
        "raw_lines": len(lines), "exact_unique_lines": len(exact_unique),
        "duplicates_removed": len(lines) - len(exact_unique),
        "patterns": patterns, "timeline": timeline,
    }

def _heuristic_analysis(summary: dict[str, Any]) -> tuple[list[dict], list[str]]:
    text = " ".join(p["pattern"].lower() for p in summary["patterns"])
    causes, steps = [], []
    def add(cause, confidence, evidence):
        causes.append({"cause": cause, "confidence": confidence, "evidence": evidence})
    if any(x in text for x in ["connection pool", "too many connections", "acquire connection", "pool exhausted"]):
        add("Database connection pool exhaustion", .94, "Logs indicate connection acquisition failures or an exhausted pool.")
        steps += ["Inspect active, idle, and waiting database connections; compare them with the configured pool limit.",
                  "Check for connections not returned to the pool and review slow queries/transaction duration.",
                  "Temporarily reduce request concurrency or increase pool capacity only after checking database limits."]
    if any(x in text for x in ["slow query", "query timeout", "statement timeout", "execution time"]):
        add("Slow or regressed database query", .86, "Query latency or statement timeout messages appear in the log patterns.")
        steps += ["Compare query latency and execution plans before and after the latest deployment.",
                  "Inspect database CPU, locks, indexes, and slow-query logs."]
    if any(x in text for x in ["upstream timed out", "connection reset", "connection refused", "no route to host", "network"]):
        add("Upstream service or network connectivity failure", .82, "The logs contain upstream timeout, reset, refusal, or network errors.")
        steps += ["Check upstream service health, DNS resolution, network policies, and load-balancer target health.",
                  "Correlate failures with deploys and infrastructure/network events."]
    if any(x in text for x in ["traceback", "exception", "keyerror", "typeerror", "valueerror"]):
        add("Unhandled application exception", .78, "A Python traceback or application exception is present.")
        steps += ["Read the first application frame in the traceback and inspect the failing input and code path.",
                  "Check whether the exception rate began after a code or configuration change."]
    if any(x in text for x in [" 500 ", " 502 ", " 503 ", " 504 ", " 5xx"]):
        add("Elevated HTTP 5xx responses", .70, "Server-side HTTP errors are present and may be a symptom of an upstream failure.")
        steps.append("Break down 5xx responses by endpoint and correlate them with upstream and application errors.")
    if not causes:
        add("Insufficient evidence to identify a specific root cause", .35, "No known signature matched the condensed log patterns.")
        steps = ["Inspect the highest-severity patterns and surrounding lines.",
                 "Add request IDs and trace IDs to correlate events across services.",
                 "Compare the incident start time with recent deployments and infrastructure changes."]
    # De-duplicate steps while preserving order; cap output.
    return sorted(causes, key=lambda x: x["confidence"], reverse=True), list(dict.fromkeys(steps))[:6]

def _llm_analysis(summary: dict[str, Any], service: str, window: str):
    api_key = os.getenv("OPENAI_API_KEY")
    if not api_key:
        return None
    try:
        from openai import OpenAI
        client = OpenAI(api_key=api_key)
        compact = {
            "service": service, "window": window,
            "patterns": summary["patterns"][:10],
            "timeline": summary["timeline"][:20],
        }
        response = client.chat.completions.create(
            model=os.getenv("OPENAI_MODEL", "gpt-4o-mini"),
            response_format={"type": "json_object"},
            temperature=0.1,
            messages=[
                {"role":"system","content":(
                    "You are an SRE incident analyst. Use only evidence in the supplied logs. "
                    "Return JSON with keys hypotheses (array of objects: cause, confidence from 0 to 1, evidence), "
                    "next_steps (array of concise strings), and timeline (array of objects: timestamp, severity, message, count). "
                    "Do not claim certainty. Rank hypotheses by confidence. Never request secrets."
                )},
                {"role":"user","content":"Analyze this preprocessed incident data:\n"+json.dumps(compact)},
            ],
        )
        data = json.loads(response.choices[0].message.content)
        if not all(k in data for k in ("hypotheses","next_steps")):
            return None
        return data
    except Exception:
        # A failed/misconfigured external service must not break the core analyzer.
        return None

def analyze_logs(raw: str, service: str = "unknown", window: str = "Last 1 hour") -> dict[str, Any]:
    processed = preprocess_logs(raw)
    patterns = processed["patterns"]
    timeline = processed["timeline"]
    # Keep only top N patterns in the model-facing summary to reduce token use.
    compact_patterns = patterns[:10]
    condensed = {
        "service": service, "window": window,
        "patterns": compact_patterns,
        "timeline": timeline[:30],
    }
    original_chars = len(raw)
    condensed_text = json.dumps(condensed, separators=(",", ":"))
    compression = round(max(0, 1 - len(condensed_text) / max(original_chars, 1)) * 100)
    llm = _llm_analysis({"patterns": compact_patterns, "timeline": timeline[:30]}, service, window)
    if llm:
        hypotheses = llm.get("hypotheses", [])
        steps = llm.get("next_steps", [])
        if llm.get("timeline"):
            timeline = llm["timeline"]
        mode = "OpenAI LLM + deterministic preprocessing"
    else:
        hypotheses, steps = _heuristic_analysis(processed)
        mode = "Local rules-based fallback"
    return {
        "service": service, "window": window, "analysis_mode": mode,
        "stats": {
            "raw_lines": processed["raw_lines"],
            "unique_patterns": len(patterns),
            "duplicates_removed": processed["duplicates_removed"],
            "compression_percent": compression,
        },
        "timeline": timeline,
        "hypotheses": hypotheses,
        "next_steps": steps,
        "top_patterns": patterns[:10],
        "condensed_summary": condensed_text,
    }

def read_uploaded_file(uploaded_file) -> str:
    return uploaded_file.getvalue().decode("utf-8", errors="replace")
