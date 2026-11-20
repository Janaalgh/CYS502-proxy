
import sqlite3
import json
import hashlib
from pathlib import Path
from collections import defaultdict

def extract_features(db_path="sessions.db"):
    """Extract session features from proxy request logs."""

    if not Path(db_path).is_file():
        raise FileNotFoundError(f"Database not found: {db_path}")

    conn = sqlite3.connect(db_path)
    conn.row_factory = sqlite3.Row

    try:
        rows = conn.execute("""
            SELECT timestamp, ip, user_agent, endpoint, token
            FROM requests
            ORDER BY timestamp
        """).fetchall()
    finally:
        conn.close()

    sessions = defaultdict(list)

    for row in rows:
        record = dict(row)
        # Current sensor stores the full Cookie header.
        # Use it as a temporary session identifier.
        token = record["token"] or ""

        if not token:
            continue

        sessions[token].append(record)

    results = []

    for token, requests in sessions.items():
        timestamps = [r["timestamp"] for r in requests]
        ips = sorted(set(r["ip"] for r in requests))
        agents = sorted(set(r["user_agent"] for r in requests))

        intervals = [
            timestamps[i] - timestamps[i - 1]
            for i in range(1, len(timestamps))
        ]

        fingerprint = hashlib.sha256(
            agents[0].encode("utf-8")
        ).hexdigest() if agents else None

        results.append({
            "session_id": hashlib.sha256(
                token.encode("utf-8")
            ).hexdigest(),
            "request_count": len(requests),
            "unique_ips": ips,
            "unique_ip_count": len(ips),
            "user_agents": agents,
            "device_fingerprint": fingerprint,
            "endpoints": [r["endpoint"] for r in requests],
            "average_interval_seconds": (
                sum(intervals) / len(intervals)
                if intervals else None
            ),
            "first_seen": timestamps[0],
            "last_seen": timestamps[-1]
        })

    return results


if __name__ == "__main__":
    features = extract_features()
    print(json.dumps(features, indent=2))
