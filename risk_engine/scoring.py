"""Risk scoring for the CYS502 behavior-based session-hijacking project.

Input:
    The dictionary returned by rules.evaluate_session_rules(), or a list of
    signal dictionaries containing a ``rule`` field.

Output:
    A capped numerical score, severity, scoring breakdown, and a revocation
    recommendation. This module does NOT revoke a token itself; the response
    and revocation integration performs that action.
"""

from __future__ import annotations

from math import isfinite
from typing import Any, Mapping, Sequence

from .config import (
    MAX_RISK_SCORE,
    REVOKE_SEVERITIES,
    RISK_WEIGHTS,
    SEVERITY_THRESHOLDS,
)


def _extract_signals(rule_results: Any) -> list[Mapping[str, Any]]:
    """Accept the output of evaluate_session_rules() or a signal list."""
    if rule_results is None:
        return []

    if isinstance(rule_results, Mapping):
        raw_signals = rule_results.get("signals", [])
    elif isinstance(rule_results, Sequence) and not isinstance(
        rule_results, (str, bytes)
    ):
        raw_signals = rule_results
    else:
        raise TypeError("rule_results must be a mapping or a sequence of signals")

    if not isinstance(raw_signals, Sequence) or isinstance(
        raw_signals, (str, bytes)
    ):
        raise TypeError("the 'signals' value must be a sequence")

    return [signal for signal in raw_signals if isinstance(signal, Mapping)]


def _severity_for_score(score: int) -> str:
    """Return the configured severity containing this score."""
    for severity, score_range in SEVERITY_THRESHOLDS.items():
        minimum, maximum = score_range
        if minimum <= score <= maximum:
            return severity
    raise ValueError(
        "SEVERITY_THRESHOLDS must cover every score from 0 to MAX_RISK_SCORE"
    )


def score_session(
    rule_results: Mapping[str, Any] | Sequence[Mapping[str, Any]] | None,
    *,
    deduplicate: bool = True,
) -> dict[str, Any]:
    """Calculate the session's risk score from detected rule signals.

    Each recognized signal contributes the weight configured in config.py.
    By default, a rule is counted only once per scoring call so duplicate
    copies of the same finding do not inflate the score accidentally. Set
    ``deduplicate=False`` when repeated findings are intentionally meant to
    contribute repeatedly.

    ``revoke`` is a recommendation for the response component, not an action
    performed here. Actual session revocation must be handled separately.
    """
    if not isinstance(deduplicate, bool):
        raise TypeError("deduplicate must be a boolean")

    signals = _extract_signals(rule_results)
    score_breakdown: list[dict[str, Any]] = []
    reasons: list[str] = []
    ignored_signals: list[str] = []
    seen_rules: set[str] = set()
    raw_score = 0

    for signal in signals:
        rule_name = signal.get("rule")
        if not isinstance(rule_name, str) or not rule_name:
            ignored_signals.append("<missing rule name>")
            continue

        if rule_name not in RISK_WEIGHTS:
            ignored_signals.append(rule_name)
            continue

        if deduplicate and rule_name in seen_rules:
            continue
        seen_rules.add(rule_name)

        points = RISK_WEIGHTS[rule_name]
        raw_score += points
        description = signal.get("description")

        score_breakdown.append(
            {
                "rule": rule_name,
                "points": points,
                "description": description,
            }
        )
        reasons.append(
            str(description) if description else rule_name.replace("_", " ")
        )

    final_score = min(raw_score, MAX_RISK_SCORE)
    severity = _severity_for_score(final_score)

    return {
        "session_id": (
            rule_results.get("session_id")
            if isinstance(rule_results, Mapping)
            else None
        ),
        "risk_score": final_score,
        "uncapped_risk_score": raw_score,
        "severity": severity,
        "revoke": severity in REVOKE_SEVERITIES,
        "score_breakdown": score_breakdown,
        "reasons": reasons,
        "ignored_signals": ignored_signals,
    }


# Descriptive alias for callers that prefer a calculation-style function name.
calculate_risk_score = score_session
