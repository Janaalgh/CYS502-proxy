
import sqlite3
import json
import hashlib
from pathlib import Path
from collections import defaultdict
from http.cookies import SimpleCookie

PROJECT_ROOT = Path(__file__).resolve().parent.parent
SESSION_COOKIE_NAME = "session"


def hash_value(value):
    """Hash a value without exposing the original session token."""
    return hashlib.sha256(value.encode("utf-8")).hexdigest()


def get_session_token(cookie_header, cookie_name=SESSION_COOKIE_NAME):
    """Extract a specific session cookie from a Cookie header."""
    if not cookie_header:
        return None

    cookies = SimpleCookie()
    try:
        cookies.load(cookie_header)
    except Exception:
        return None

    if cookie_name not in cookies:
        return None

    return cookies[cookie_name].value


def extract_features(db_path=None, session_cookie_name=SESSION_COOKIE_NAME):
    """Extract session features and individual request records."""

    if db_path is None:
        db_path = PROJECT_ROOT / "sessions.db"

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
        token = get_session_token(
            record["token"], session_cookie_name
        )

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

        ip_change_count = sum(
            requests[i]["ip"] != requests[i - 1]["ip"]
            for i in range(1, len(requests))
        )

        user_agent_change_count = sum(
            requests[i]["user_agent"] != requests[i - 1]["user_agent"]
            for i in range(1, len(requests))
        )

        device_fingerprints = [
            hash_value(agent) for agent in agents
        ]

        # Preserve the timestamp, IP, and client information
        # for each request in chronological order.
        request_records = [
            {
                "timestamp": r["timestamp"],
                "ip": r["ip"],
                "user_agent": r["user_agent"],
                "device_fingerprint": hash_value(
                    r["user_agent"]
                ),
                "endpoint": r["endpoint"]
            }
            for r in requests
        ]

        results.append({
            "session_id": hash_value(token),
            "request_count": len(requests),
            "unique_ips": ips,
            "unique_ip_count": len(ips),
            "ip_change_count": ip_change_count,
            "user_agents": agents,
            "user_agent_change_count": user_agent_change_count,
            "device_fingerprints": device_fingerprints,
            "unique_device_count": len(device_fingerprints),
            "endpoints": [
                r["endpoint"] for r in requests
            ],
            "average_interval_seconds": (
                sum(intervals) / len(intervals)
                if intervals else None
            ),
            "first_seen": timestamps[0],
            "last_seen": timestamps[-1],
            "request_records": request_records
        })

    return results


if __name__ == "__main__":
    features = extract_features()
    print(json.dumps(features, indent=2))
