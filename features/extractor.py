
import sqlite3
import json
import hashlib
import ipaddress
import urllib.request
import urllib.parse
from pathlib import Path
from collections import defaultdict
from http.cookies import SimpleCookie

PROJECT_ROOT = Path(__file__).resolve().parent.parent
SESSION_COOKIE_NAME = "session"

# Lab-only locations for loopback test addresses, used to test impossible travel.
# Remove these entries when the system runs on a real network.
LAB_GEOLOCATIONS = {
    "127.0.0.5": {
        "country": "Saudi Arabia",
        "city": "Riyadh",
        "latitude": 24.7136,
        "longitude": 46.6753
    },
    "127.0.0.6": {
        "country": "United Kingdom",
        "city": "London",
        "latitude": 51.5072,
        "longitude": -0.1276
    }
}


def hash_value(value):
    """Hash a value without exposing the original session token."""
    return hashlib.sha256(value.encode("utf-8")).hexdigest()


def device_fingerprint(record):
    """
    Hash the client's TLS JA4 fingerprint, User-Agent, Accept-Language, and
    header order. The JA4 comes from the client's TLS library, so an attacker
    who copies the victim's HTTP headers still produces a different fingerprint.
    Older databases without the extra columns fall back to the User-Agent only.
    """
    parts = [
        record.get("ja4") or "",
        record.get("user_agent") or "",
        record.get("accept_language") or "",
        record.get("header_order") or ""
    ]

    if not parts[0] and not parts[2] and not parts[3]:
        return hash_value(parts[1])

    return hash_value("|".join(parts))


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


def get_geolocation(ip, cache=None):
    """
    Return approximate geographic information for a public IP.
    Private, loopback, and invalid IPs return unknown location.
    """
    unknown = {
        "country": None,
        "city": None,
        "latitude": None,
        "longitude": None
    }

    if cache is not None and ip in cache:
        return cache[ip]

    # Simulated location for a lab test address.
    if ip in LAB_GEOLOCATIONS:
        result = dict(LAB_GEOLOCATIONS[ip])
        if cache is not None:
            cache[ip] = result
        return result

    try:
        address = ipaddress.ip_address(ip)
        if not address.is_global:
            result = unknown.copy()
            if cache is not None:
                cache[ip] = result
            return result
    except (ValueError, TypeError):
        result = unknown.copy()
        if cache is not None:
            cache[ip] = result
        return result

    result = unknown.copy()

    try:
        url = (
            "https://ipwho.is/"
            + urllib.parse.quote(ip, safe="")
        )

        request = urllib.request.Request(
            url,
            headers={"User-Agent": "CYS502-FeatureExtractor/1.0"}
        )

        with urllib.request.urlopen(request, timeout=5) as response:
            data = json.load(response)

        if data.get("success") is True:
            result = {
                "country": data.get("country"),
                "city": data.get("city"),
                "latitude": data.get("latitude"),
                "longitude": data.get("longitude")
            }

    except (OSError, ValueError, TypeError):
        pass

    if cache is not None:
        cache[ip] = result

    return result


def extract_features(
    db_path=None,
    session_cookie_name=SESSION_COOKIE_NAME,
    only_token=None,
    geo_cache=None
):
    """
    Extract session features and individual request records.
    Pass only_token to extract a single session, and geo_cache to reuse
    location lookups between calls.
    """
    if db_path is None:
        db_path = PROJECT_ROOT / "sessions.db"

    if not Path(db_path).is_file():
        raise FileNotFoundError(f"Database not found: {db_path}")

    conn = sqlite3.connect(db_path)
    conn.row_factory = sqlite3.Row

    try:
        columns = {
            row[1] for row in conn.execute("PRAGMA table_info(requests)")
        }

        # Databases created by the older sensor do not have these columns.
        extra_columns = [
            column if column in columns else f"'' AS {column}"
            for column in ("accept_language", "header_order", "ja4")
        ]

        query = (
            "SELECT timestamp, ip, user_agent, endpoint, token, "
            + ", ".join(extra_columns)
            + " FROM requests"
        )
        parameters = ()

        # Narrow the search first; the exact cookie match happens below.
        if only_token:
            query += " WHERE token LIKE ?"
            parameters = (f"%{only_token}%",)

        rows = conn.execute(
            query + " ORDER BY timestamp",
            parameters
        ).fetchall()
    finally:
        conn.close()

    sessions = defaultdict(list)

    for row in rows:
        record = dict(row)
        token = get_session_token(
            record["token"],
            session_cookie_name
        )

        if not token:
            continue

        if only_token and token != only_token:
            continue

        sessions[token].append(record)

    results = []

    if geo_cache is None:
        geo_cache = {}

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

        device_fingerprints = sorted(set(
            device_fingerprint(r) for r in requests
        ))

        # Look up each unique IP only once per extraction run.
        ip_geolocations = {
            ip: get_geolocation(ip, geo_cache)
            for ip in ips
        }

        # Preserve individual requests in chronological order.
        request_records = [
            {
                "timestamp": r["timestamp"],
                "ip": r["ip"],
                "user_agent": r["user_agent"],
                "device_fingerprint": device_fingerprint(r),
                "endpoint": r["endpoint"],
                "geolocation": ip_geolocations[r["ip"]]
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
            "ip_geolocations": ip_geolocations,
            "request_records": request_records
        })

    return results


if __name__ == "__main__":
    features = extract_features()
    print(json.dumps(features, indent=2))

