"""
Calculate the evaluation metrics from a finished test run.

Run from the project root after tests/scenarios.py:

    python tests/evaluate.py

Part 1 reports what the running system actually did (live results).
Part 2 replays the recorded sessions through the Risk Engine offline to
compare it with a simple rule, remove one rule at a time (ablation), and
try other revocation thresholds (sensitivity).

All tables are printed and saved in tests/results/.
"""

import csv
import sqlite3
import sys
from contextlib import contextmanager
from pathlib import Path
from statistics import mean


TESTS_DIR = Path(__file__).resolve().parent
PROJECT_ROOT = TESTS_DIR.parent
RESULTS_DIR = TESTS_DIR / "results"
DB_PATH = PROJECT_ROOT / "sessions.db"
sys.path.insert(0, str(PROJECT_ROOT))

from features.extractor import extract_features
from risk_engine import config
from risk_engine.engine import evaluate_session

SEVERITY_ORDER = ["LOW", "MEDIUM", "HIGH", "CRITICAL"]


def load_ground_truth():
    with open(TESTS_DIR / "ground_truth.csv", newline="") as file:
        rows = list(csv.DictReader(file))
    for row in rows:
        row["attack_start"] = float(row["attack_start"]) if row["attack_start"] else None
    return rows


def load_traffic_log():
    with open(RESULTS_DIR / "traffic_log.csv", newline="") as file:
        rows = list(csv.DictReader(file))
    for row in rows:
        row["timestamp"] = float(row["timestamp"])
        row["status"] = int(row["status"])
    return rows


def load_live_status():
    """Revocation time and highest logged severity for every session."""
    connection = sqlite3.connect(DB_PATH)
    try:
        revoked = dict(connection.execute(
            "SELECT session_id, revoked_at FROM session_status WHERE status = 'revoked'"
        ).fetchall())
        severities = {}
        for session_id, severity in connection.execute(
            "SELECT session_id, severity FROM response_events"
        ):
            current = severities.get(session_id, "LOW")
            if SEVERITY_ORDER.index(severity) > SEVERITY_ORDER.index(current):
                current = severity
            severities[session_id] = current
    finally:
        connection.close()
    return revoked, severities


def rates(rows, flagged_key):
    """Confusion-matrix counts and rates for a list of labelled rows."""
    tp = sum(r["label"] == "attack" and r[flagged_key] for r in rows)
    fn = sum(r["label"] == "attack" and not r[flagged_key] for r in rows)
    fp = sum(r["label"] == "normal" and r[flagged_key] for r in rows)
    tn = sum(r["label"] == "normal" and not r[flagged_key] for r in rows)
    return {
        "TP": tp, "FN": fn, "FP": fp, "TN": tn,
        "detection_rate": tp / (tp + fn) if tp + fn else None,
        "false_positive_rate": fp / (fp + tn) if fp + tn else None,
        "precision": tp / (tp + fp) if tp + fp else None,
    }


def percent(value):
    return "-" if value is None else f"{value * 100:.1f}%"


def print_table(title, headers, rows, filename):
    """Print a Markdown table and save the same rows as CSV."""
    print(f"\n### {title}\n")
    print("| " + " | ".join(headers) + " |")
    print("|" + "---|" * len(headers))
    for row in rows:
        print("| " + " | ".join(str(cell) for cell in row) + " |")

    with open(RESULTS_DIR / filename, "w", newline="") as file:
        writer = csv.writer(file)
        writer.writerow(headers)
        writer.writerows(rows)


def live_results(truth, log):
    revoked, severities = load_live_status()
    log_by_session = {}
    for entry in log:
        log_by_session.setdefault(entry["session_id"], []).append(entry)

    rows = []
    for item in truth:
        session_id = item["session_id"]
        entries = log_by_session.get(session_id, [])
        revoked_at = revoked.get(session_id)

        attacker = [e for e in entries if e["actor"] == "attacker"]
        after_revocation = [e for e in entries if revoked_at and e["timestamp"] > revoked_at]

        rows.append({
            **item,
            "revoked": revoked_at is not None,
            "alerted": severities.get(session_id, "LOW") != "LOW",
            "max_severity": severities.get(session_id, "LOW"),
            "detection_ms": (
                (revoked_at - item["attack_start"]) * 1000
                if revoked_at and item["attack_start"] else None
            ),
            "attacker_served": sum(e["status"] == 200 for e in attacker),
            "attacker_total": len(attacker),
            "after_revocation": len(after_revocation),
            "after_revocation_blocked": sum(e["status"] == 403 for e in after_revocation),
        })
    return rows


def report_live(rows):
    table = []
    for scenario in sorted({r["scenario"] for r in rows}):
        group = [r for r in rows if r["scenario"] == scenario]
        times = [r["detection_ms"] for r in group if r["detection_ms"] is not None]
        severities = sorted({r["max_severity"] for r in group}, key=SEVERITY_ORDER.index)
        table.append([
            scenario,
            group[0]["label"],
            len(group),
            "/".join(severities),
            sum(r["alerted"] for r in group),
            sum(r["revoked"] for r in group),
            f"{mean(times):.0f}" if times else "-",
            f"{sum(r['attacker_served'] for r in group)}/{sum(r['attacker_total'] for r in group)}"
            if group[0]["label"] == "attack" else "-",
        ])
    print_table(
        "Live results per scenario",
        ["Scenario", "Label", "Sessions", "Highest severity", "Alerted (MEDIUM+)",
         "Revoked", "Mean detection time (ms)", "Attacker requests served"],
        table,
        "live_per_scenario.csv",
    )

    summary = rates(rows, "revoked")
    blocked = sum(r["after_revocation_blocked"] for r in rows)
    after = sum(r["after_revocation"] for r in rows)
    print_table(
        "Live confusion matrix (revoked = detected)",
        ["TP", "FN", "FP", "TN", "Detection rate", "False positive rate", "Precision",
         "Requests blocked after revocation (S6)"],
        [[summary["TP"], summary["FN"], summary["FP"], summary["TN"],
          percent(summary["detection_rate"]), percent(summary["false_positive_rate"]),
          percent(summary["precision"]),
          f"{blocked}/{after}" if after else "-"]],
        "live_summary.csv",
    )


@contextmanager
def weights(changes):
    """Temporarily change rule weights without editing config.py."""
    original = dict(config.RISK_WEIGHTS)
    config.RISK_WEIGHTS.update(changes)
    try:
        yield
    finally:
        config.RISK_WEIGHTS.clear()
        config.RISK_WEIGHTS.update(original)


def replay(truth, sessions, changes=None, transform=None, **engine_options):
    """Score every labelled session offline and return the scores."""
    rows = []
    with weights(changes or {}):
        for item in truth:
            session = sessions[item["session_id"]]
            if transform:
                session = transform(session)
            result = evaluate_session(session, **engine_options)
            rows.append({**item, "score": result["risk_score"], "revoke": result["revoke"]})
    return rows


def report_offline(truth):
    sessions = {s["session_id"]: s for s in extract_features(db_path=DB_PATH)}
    truth = [t for t in truth if t["session_id"] in sessions]

    # Scores per scenario with the current configuration
    current = replay(truth, sessions)
    table = []
    for scenario in sorted({r["scenario"] for r in current}):
        scores = [r["score"] for r in current if r["scenario"] == scenario]
        table.append([scenario, current[[r["scenario"] for r in current].index(scenario)]["label"],
                      min(scores), max(scores)])
    print_table("Offline risk scores per scenario",
                ["Scenario", "Label", "Min score", "Max score"], table, "offline_scores.csv")

    # Our engine compared with a simple baseline rule
    naive = [{**t, "revoke": len(set(sessions[t["session_id"]]["unique_ips"])) > 1} for t in truth]
    comparison = []
    for name, rows in (
        ("Baseline: revoke on any IP change", naive),
        ("Proposed system", current),
    ):
        r = rates(rows, "revoke")
        comparison.append([name, percent(r["detection_rate"]), percent(r["false_positive_rate"]),
                           percent(r["precision"])])
    print_table("Comparison", ["Method", "Detection rate", "False positive rate", "Precision"],
                comparison, "comparison.csv")

    # Ablation: remove one rule at a time
    ablation = []
    for rule in config.RISK_WEIGHTS:
        r = rates(replay(truth, sessions, changes={rule: 0}), "revoke")
        ablation.append([rule, percent(r["detection_rate"]), percent(r["false_positive_rate"])])
    print_table("Ablation (one rule removed at a time)",
                ["Removed rule", "Detection rate", "False positive rate"], ablation, "ablation.csv")

    # Sensitivity: different revocation thresholds
    sensitivity = []
    for threshold in (30, 35, 40, 50, 60, 70):
        rows = [{**r, "revoke": r["score"] >= threshold} for r in current]
        r = rates(rows, "revoke")
        sensitivity.append([threshold, percent(r["detection_rate"]), percent(r["false_positive_rate"])])
    print_table("Sensitivity to the revocation threshold",
                ["Revoke when score >=", "Detection rate", "False positive rate"],
                sensitivity, "sensitivity.csv")


def main():
    RESULTS_DIR.mkdir(exist_ok=True)
    truth = load_ground_truth()
    log = load_traffic_log()

    print(f"Labelled sessions: {len(truth)}")
    report_live(live_results(truth, log))
    report_offline(truth)
    print(f"\nCSV files saved in {RESULTS_DIR}")


if __name__ == "__main__":
    main()
