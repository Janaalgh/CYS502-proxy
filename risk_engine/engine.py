"""Main orchestration layer for the CYS502 session-hijacking Risk Engine.

This module connects the existing components:
    baseline.py -> rules.py -> scoring.py

It returns a risk decision for the response component. It does not revoke a
session or modify the proxy/database itself.
"""

from __future__ import annotations

from collections import OrderedDict
from typing import Any, Mapping, Sequence

from .baseline import analyze_request, build_baseline
from .config import (
    BASELINE_SIZE,
    MAX_TRAVEL_SPEED_KMH,
    MIN_TRAVEL_DISTANCE_KM,
    PARALLEL_REUSE_REQUIRE_NEW_DEVICE,
    PARALLEL_REUSE_WINDOW_SECONDS,
)
from .rules import evaluate_baseline_deviations, evaluate_session_rules
from .scoring import score_session


def _valid_timestamp(record: Mapping[str, Any]) -> float | None:
    """Return a numeric timestamp for chronological processing, if valid."""
    value = record.get("timestamp")
    if isinstance(value, bool):
        return None
    try:
        timestamp = float(value)
    except (TypeError, ValueError):
        return None
    return timestamp


def _ordered_request_records(
    session_features: Mapping[str, Any],
) -> list[Mapping[str, Any]]:
    """Get request records with valid timestamps in chronological order."""
    raw_records = session_features.get("request_records", [])
    if not isinstance(raw_records, Sequence) or isinstance(raw_records, (str, bytes)):
        return []

    valid_records: list[tuple[float, Mapping[str, Any]]] = []
    for record in raw_records:
        if not isinstance(record, Mapping):
            continue
        timestamp = _valid_timestamp(record)
        if timestamp is not None:
            valid_records.append((timestamp, record))

    valid_records.sort(key=lambda item: item[0])
    return [record for _, record in valid_records]


def _merge_signals(
    baseline_signals: Sequence[Mapping[str, Any]],
    rule_signals: Sequence[Mapping[str, Any]],
) -> list[dict[str, Any]]:
    """Merge repeated baseline findings by rule while retaining their evidence.

    The scorer counts each rule once per session by default. Keeping all
    observations under ``evidence`` preserves the details for reports/debugging
    without accidentally inflating the score just because a behavior repeated.
    """
    merged: OrderedDict[str, dict[str, Any]] = OrderedDict()

    for signal in list(baseline_signals) + list(rule_signals):
        rule_name = signal.get("rule")
        if not isinstance(rule_name, str) or not rule_name:
            continue

        normalized = dict(signal)
        existing = merged.get(rule_name)
        if existing is None:
            normalized.setdefault("evidence", [])
            merged[rule_name] = normalized
            continue

        # Preserve the original description and add each observation as evidence.
        evidence = existing.setdefault("evidence", [])
        if "observed_value" in normalized or "timestamp" in normalized:
            evidence.append(
                {
                    key: normalized.get(key)
                    for key in ("observed_value", "timestamp", "endpoint", "ip")
                    if key in normalized
                }
            )
        if isinstance(normalized.get("evidence"), list):
            evidence.extend(normalized["evidence"])

    return list(merged.values())


def evaluate_session(
    session_features: Mapping[str, Any],
    *,
    baseline_size: int = BASELINE_SIZE,
    parallel_window_seconds: float = PARALLEL_REUSE_WINDOW_SECONDS,
    max_travel_speed_kmh: float = MAX_TRAVEL_SPEED_KMH,
    minimum_travel_distance_km: float = MIN_TRAVEL_DISTANCE_KM,
    parallel_require_new_device: bool = PARALLEL_REUSE_REQUIRE_NEW_DEVICE,
) -> dict[str, Any]:
    """Evaluate one extracted session and return its risk decision.

    The first ``baseline_size`` validly timestamped requests are used to learn
    normal behavior. Each later request is compared with that fixed baseline.
    Parallel-reuse and impossible-travel rules are evaluated across all
    available request records, even while a baseline is still being collected.

    ``revoke`` is only a recommendation. Actual token revocation must be
    performed by the response/revocation integration.
    """
    if not isinstance(session_features, Mapping):
        raise TypeError("session_features must be a mapping")

    session_id = session_features.get("session_id")
    request_records = _ordered_request_records(session_features)

    # baseline.py independently validates and sorts timestamps. The ordered
    # list here ensures later requests are evaluated in the same chronology.
    baseline = build_baseline(request_records, baseline_size=baseline_size)

    baseline_analyses: list[dict[str, Any]] = []
    baseline_signals: list[dict[str, Any]] = []

    if baseline.get("ready"):
        baseline_count = baseline["baseline_request_count"]
        later_records = request_records[baseline_count:]
        previous_timestamp = baseline.get("last_baseline_timestamp")

        for request_record in later_records:
            analysis = analyze_request(
                request_record,
                baseline,
                previous_timestamp=previous_timestamp,
            )
            baseline_analyses.append(
                {
                    "timestamp": request_record.get("timestamp"),
                    "endpoint": request_record.get("endpoint"),
                    "analysis": analysis,
                }
            )
            baseline_signals.extend(
                {
                    **signal,
                    "timestamp": request_record.get("timestamp"),
                    "endpoint": request_record.get("endpoint"),
                    "ip": request_record.get("ip"),
                }
                for signal in evaluate_baseline_deviations(analysis, request_record)
            )
            current_timestamp = _valid_timestamp(request_record)
            if current_timestamp is not None:
                previous_timestamp = current_timestamp

    # Evaluate cross-request patterns using the complete session history.
    # This includes rapid multi-IP reuse and geographically implausible travel.
    rule_results = evaluate_session_rules(
        {
            "session_id": session_id,
            "request_records": request_records,
        },
        parallel_window_seconds=parallel_window_seconds,
        max_travel_speed_kmh=max_travel_speed_kmh,
        minimum_travel_distance_km=minimum_travel_distance_km,
        parallel_require_new_device=parallel_require_new_device,
    )

    signals = _merge_signals(baseline_signals, rule_results.get("signals", []))
    scoring_result = score_session(
        {"session_id": session_id, "signals": signals}
    )

    return {
        "session_id": session_id,
        "baseline": baseline,
        "baseline_ready": bool(baseline.get("ready")),
        "baseline_analyses": baseline_analyses,
        "evaluated_request_count": len(baseline_analyses),
        "signals": signals,
        "detections": {
            "parallel_token_reuse": rule_results.get("parallel_token_reuse", {}),
            "impossible_travel": rule_results.get("impossible_travel", {}),
        },
        "risk_score": scoring_result["risk_score"],
        "uncapped_risk_score": scoring_result["uncapped_risk_score"],
        "severity": scoring_result["severity"],
        "revoke": scoring_result["revoke"],
        "reasons": scoring_result["reasons"],
        "score_breakdown": scoring_result["score_breakdown"],
        "ignored_signals": scoring_result["ignored_signals"],
    }


# Alternative name for callers that prefer an action-oriented function name.
process_session = evaluate_session
