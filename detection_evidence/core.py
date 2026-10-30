"""Strict input validation and conservative, deterministic event correlation.

No network access, command execution, detector training, or attack automation.
A candidate link is not proof of detection. Review decisions are user assertions.
"""
from __future__ import annotations

import csv
import hashlib
import ipaddress
import json
import math
import re
from collections import Counter, defaultdict
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any

from . import __version__

MAX_BYTES = 20 * 1024 * 1024
MAX_ROWS = 50_000
MAX_TESTS = 5_000
MAX_CANDIDATES = 200_000
TIME_RE = re.compile(r"^\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d(?:\.\d{1,6})?(?:Z|[+-]\d\d:\d\d)$")
ID_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_.:/-]{0,159}$")


class InputError(ValueError):
    """Invalid input with a user-readable message."""


def text(value: Any, label: str, *, empty: bool = False) -> str:
    if not isinstance(value, str):
        raise InputError(f"{label}: expected a string")
    value = value.strip()
    if not empty and not value:
        raise InputError(f"{label}: cannot be empty")
    if len(value) > 4000 or any(ord(c) < 32 and c not in "\t\n\r" for c in value):
        raise InputError(f"{label}: invalid or excessively long text")
    return value


def identifier(value: Any, label: str) -> str:
    value = text(value, label)
    if not ID_RE.fullmatch(value):
        raise InputError(f"{label}: use at most 160 letters, digits or _ . : / -")
    return value


def asset_id(value: Any, label: str) -> str:
    value = identifier(value, label)
    try:
        return str(ipaddress.ip_address(value))
    except ValueError:
        return value  # Named asset IDs are exact/case-sensitive; no DNS resolution.


def timestamp(value: Any, label: str) -> datetime:
    value = text(value, label)
    if not TIME_RE.fullmatch(value):
        raise InputError(f"{label}: require ISO 8601 with timezone, e.g. 2026-10-01T10:00:00Z")
    try:
        parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
        return parsed.astimezone(timezone.utc)
    except (ValueError, OverflowError) as exc:
        raise InputError(f"{label}: invalid date/time") from exc


def iso(value: datetime) -> str:
    return value.astimezone(timezone.utc).isoformat().replace("+00:00", "Z")


def read_bytes(path: Path) -> bytes:
    with path.open("rb") as stream:
        data = stream.read(MAX_BYTES + 1)
    if len(data) > MAX_BYTES:
        raise InputError(f"{path.name}: exceeds {MAX_BYTES // 1024 // 1024} MiB limit")
    return data


def read_text(path: Path) -> str:
    try:
        return read_bytes(path).decode("utf-8-sig")
    except UnicodeDecodeError as exc:
        raise InputError(f"{path.name}: must be UTF-8") from exc


def reject_constant(value: str) -> None:
    raise InputError(f"non-finite JSON number is not allowed: {value}")


def unique_object(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    result: dict[str, Any] = {}
    for key, value in pairs:
        if key in result:
            raise InputError(f"duplicate JSON key: {key}")
        result[key] = value
    return result


def read_jsonl(path: Path) -> list[dict[str, Any]]:
    rows = []
    for line_number, line in enumerate(read_text(path).splitlines(), 1):
        if not line.strip():
            continue
        try:
            row = json.loads(line, parse_constant=reject_constant, object_pairs_hook=unique_object)
        except (ValueError, RecursionError) as exc:
            raise InputError(f"{path.name}:{line_number}: invalid JSON: {exc}") from exc
        if not isinstance(row, dict):
            raise InputError(f"{path.name}:{line_number}: expected a JSON object")
        rows.append(row)
        if len(rows) > MAX_ROWS:
            raise InputError(f"{path.name}: too many rows (maximum {MAX_ROWS})")
    return rows


def read_csv(path: Path, required: set[str]) -> list[dict[str, str]]:
    import io
    try:
        reader = csv.DictReader(io.StringIO(read_text(path)), strict=True)
        headers = reader.fieldnames or []
        if len(headers) != len(set(headers)):
            raise InputError(f"{path.name}: duplicate CSV columns")
        missing = required - set(headers)
        if missing:
            raise InputError(f"{path.name}: missing columns: {', '.join(sorted(missing))}")
        rows = []
        for number, row in enumerate(reader, 2):
            if None in row or any(v is None for v in row.values()):
                raise InputError(f"{path.name}:{number}: wrong number of CSV fields")
            rows.append(row)
            if len(rows) > MAX_ROWS:
                raise InputError(f"{path.name}: too many rows")
        return rows
    except csv.Error as exc:
        raise InputError(f"{path.name}: malformed CSV: {exc}") from exc


@dataclass(frozen=True)
class TestCase:
    test_id: str
    scenario: str
    asset_id: str
    kind: str
    execution_status: str
    telemetry_status: str
    started_at: datetime
    ended_at: datetime
    expected_rule_ids: tuple[str, ...]
    notes: str = ""

    @property
    def eligible(self) -> bool:
        return self.execution_status == "succeeded" and self.telemetry_status == "verified"


@dataclass(frozen=True)
class Alert:
    alert_id: str
    timestamp: datetime
    asset_id: str
    rule_id: str
    message: str = ""


@dataclass(frozen=True)
class Review:
    test_id: str
    alert_id: str
    decision: str
    reviewer: str
    rationale: str


def load_tests(path: Path) -> list[TestCase]:
    required = {"test_id", "scenario", "asset_id", "kind", "execution_status", "telemetry_status", "started_at", "ended_at", "expected_rule_ids"}
    tests = []
    seen = set()
    for n, row in enumerate(read_csv(path, required), 2):
        label = f"{path.name}:{n}"
        tid = identifier(row["test_id"], label + ":test_id")
        if tid in seen:
            raise InputError(f"{label}: duplicate test_id {tid}")
        seen.add(tid)
        kind = text(row["kind"], label + ":kind")
        execution = text(row["execution_status"], label + ":execution_status")
        telemetry = text(row["telemetry_status"], label + ":telemetry_status")
        if kind not in {"adversary", "benign"}:
            raise InputError(f"{label}: kind must be adversary or benign")
        if execution not in {"succeeded", "failed", "skipped"}:
            raise InputError(f"{label}: execution_status must be succeeded, failed or skipped")
        if telemetry not in {"verified", "missing", "unknown"}:
            raise InputError(f"{label}: telemetry_status must be verified, missing or unknown")
        start, end = timestamp(row["started_at"], label + ":started_at"), timestamp(row["ended_at"], label + ":ended_at")
        if end < start:
            raise InputError(f"{label}: ended_at precedes started_at")
        rules = tuple(identifier(r.strip(), label + ":expected_rule_ids") for r in row["expected_rule_ids"].split("|"))
        if len(rules) > 100 or len(rules) != len(set(rules)):
            raise InputError(f"{label}: duplicate or excessive expected_rule_ids (maximum 100)")
        tests.append(TestCase(tid, text(row["scenario"], label + ":scenario"), asset_id(row["asset_id"], label + ":asset_id"), kind, execution, telemetry, start, end, rules, text(row.get("notes", ""), label + ":notes", empty=True)))
    if not tests:
        raise InputError("tests file must contain at least one test")
    if len(tests) > MAX_TESTS:
        raise InputError(f"maximum {MAX_TESTS} tests per run")
    return tests


def load_alerts(path: Path) -> list[Alert]:
    alerts = []
    seen = set()
    for n, row in enumerate(read_jsonl(path), 1):
        label = f"{path.name}:record {n}"
        required = {"alert_id", "timestamp", "asset_id", "rule_id"}
        if not required <= row.keys():
            raise InputError(f"{label}: missing alert fields: {', '.join(sorted(required - row.keys()))}")
        aid = identifier(row["alert_id"], label + ":alert_id")
        if aid in seen:
            raise InputError(f"{label}: duplicate alert_id {aid}")
        seen.add(aid)
        alerts.append(Alert(aid, timestamp(row["timestamp"], label + ":timestamp"), asset_id(row["asset_id"], label + ":asset_id"), identifier(row["rule_id"], label + ":rule_id"), text(row.get("message", ""), label + ":message", empty=True)))
    return alerts


def load_reviews(path: Path | None) -> list[Review]:
    if path is None:
        return []
    required = {"test_id", "alert_id", "decision", "reviewer", "rationale"}
    reviews = []
    seen = set()
    for n, row in enumerate(read_csv(path, required), 2):
        label = f"{path.name}:{n}"
        tid, aid = identifier(row["test_id"], label), identifier(row["alert_id"], label)
        if (tid, aid) in seen:
            raise InputError(f"{label}: duplicate review pair {tid}/{aid}")
        seen.add((tid, aid))
        decision = text(row["decision"], label)
        if decision not in {"confirm", "reject", "uncertain"}:
            raise InputError(f"{label}: decision must be confirm, reject or uncertain")
        reviews.append(Review(tid, aid, decision, text(row["reviewer"], label), text(row["rationale"], label)))
    return reviews


def correlate(tests: list[TestCase], alerts: list[Alert], reviews: list[Review], grace_seconds: float = 0) -> dict[str, Any]:
    """Match exact asset/rule IDs in inclusive test windows plus end grace.

    The same alert linked to multiple windows remains ambiguous even if a
    reviewer marks it confirmed. Narrow the test design, not the truth label.
    """
    if not math.isfinite(grace_seconds) or not 0 <= grace_seconds <= 3600:
        raise InputError("grace_seconds must be finite and between 0 and 3600")
    # Sorted indexes avoid scanning every alert for every test.
    from bisect import bisect_left, bisect_right
    index: dict[tuple[str, str], list[Alert]] = defaultdict(list)
    for alert in alerts:
        index[(alert.asset_id, alert.rule_id)].append(alert)
    times = {}
    for key, bucket in index.items():
        bucket.sort(key=lambda a: (a.timestamp, a.alert_id))
        times[key] = [a.timestamp for a in bucket]
    candidates: dict[str, list[Alert]] = {}
    linked: dict[str, set[str]] = defaultdict(set)
    total = 0
    for test in tests:
        found = []
        try:
            until = test.ended_at + timedelta(seconds=grace_seconds)
        except OverflowError as exc:
            raise InputError(f"{test.test_id}: end time plus grace exceeds supported dates") from exc
        for rule in test.expected_rule_ids:
            key = (test.asset_id, rule)
            bucket = index.get(key, [])
            moments = times.get(key, [])
            found.extend(bucket[bisect_left(moments, test.started_at):bisect_right(moments, until)])
        found.sort(key=lambda a: (a.timestamp, a.alert_id))
        candidates[test.test_id] = found
        total += len(found)
        if total > MAX_CANDIDATES:
            raise InputError("too many candidate links; narrow test windows or split the dataset")
        for alert in found:
            linked[alert.alert_id].add(test.test_id)
    pairs = {(tid, a.alert_id) for tid, group in candidates.items() for a in group}
    review_map = {}
    for review in reviews:
        key = (review.test_id, review.alert_id)
        if key not in pairs:
            raise InputError(f"review {key[0]}/{key[1]} does not refer to a matching candidate")
        if key in review_map:
            raise InputError(f"duplicate review {key[0]}/{key[1]}")
        review_map[key] = review
    results = []
    for test in tests:
        detail = []
        for alert in candidates[test.test_id]:
            review = review_map.get((test.test_id, alert.alert_id))
            detail.append({"alert_id": alert.alert_id, "timestamp": iso(alert.timestamp), "rule_id": alert.rule_id, "message": alert.message, "seconds_after_test_start": round((alert.timestamp - test.started_at).total_seconds(), 6), "shared_with_tests": sorted(linked[alert.alert_id] - {test.test_id}), "decision": review.decision if review else "unreviewed", "reviewer": review.reviewer if review else "", "rationale": review.rationale if review else ""})
        confirmed = [d for d in detail if d["decision"] == "confirm" and not d["shared_with_tests"]]
        unresolved = [d for d in detail if d["decision"] in {"unreviewed", "uncertain"} or (d["shared_with_tests"] and d["decision"] != "reject")]
        if not test.eligible:
            outcome, reason = "inconclusive", "Test did not succeed or telemetry was not verified."
        elif confirmed:
            outcome = "supported_detection" if test.kind == "adversary" else "reviewed_benign_alert"
            reason = "At least one exclusive candidate was confirmed by the supplied reviewer. This is not independent validation."
        elif unresolved:
            outcome, reason = "needs_review", "Candidate alerts are unreviewed, uncertain or shared with other test windows."
        else:
            outcome = "no_supporting_alert" if test.kind == "adversary" else "no_expected_alert"
            reason = "No candidate met the configured conditions, or all candidates were rejected. This is not proof of a detection failure or absence of other alerts."
        results.append({"test_id": test.test_id, "scenario": test.scenario, "asset_id": test.asset_id, "kind": test.kind, "execution_status": test.execution_status, "telemetry_status": test.telemetry_status, "started_at": iso(test.started_at), "ended_at": iso(test.ended_at), "expected_rule_ids": list(test.expected_rule_ids), "notes": test.notes, "eligible": test.eligible, "outcome": outcome, "reason": reason, "candidates": detail})
    eligible = [r for r in results if r["eligible"] and r["kind"] == "adversary"]
    supported = sum(r["outcome"] == "supported_detection" for r in eligible)
    return {"schema_version": "1.0", "tool_version": __version__, "policy": {"asset_match": "exact; IPs canonicalised; named IDs case-sensitive", "rule_match": "exact; expected rules are alternatives (any one may support a test)", "window": "inclusive start to end plus grace", "grace_seconds": grace_seconds, "review_required": True, "shared_alerts_count_as_supported": False}, "summary": {"tests": len(tests), "alerts": len(alerts), "eligible_adversary_tests": len(eligible), "reviewer_supported_adversary_tests": supported, "reviewer_supported_fraction": supported / len(eligible) if eligible else None, "reviewed_benign_alert_tests": sum(r["outcome"] == "reviewed_benign_alert" for r in results), "outcomes": dict(sorted(Counter(r["outcome"] for r in results).items())), "unmatched_alerts": sum(not linked[a.alert_id] for a in alerts), "shared_alerts": sum(len(v) > 1 for v in linked.values())}, "results": results, "unmatched_alert_ids": [a.alert_id for a in alerts if not linked[a.alert_id]], "limitations": ["Correlation is not causation. Review decisions, test success and telemetry status are user-supplied assertions.", "Supported fraction is scoped to the listed eligible test cases; it is not detection accuracy, ATT&CK coverage, recall or precision.", "Benign alerts are contextual observations; no population false-positive rate is estimated.", "Only mapped rule IDs are considered. Other alerts can be unmatched without being false positives.", "Source hashes help detect changes; they do not authenticate the producer or make results tamper-proof.", "Asset naming, clock synchronisation, rule mappings and telemetry completeness must be checked outside this tool."]}


def file_manifest(path: Path) -> dict[str, Any]:
    data = read_bytes(path)
    return {"name": path.name, "sha256": hashlib.sha256(data).hexdigest(), "bytes": len(data)}
