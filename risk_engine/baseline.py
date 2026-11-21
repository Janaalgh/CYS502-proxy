"""Per-session behavioral baseline for the CYS502 session-hijacking project.

Input records are produced by features.extractor.extract_features() under
    session["request_records"]
This module does not assign risk points or revoke sessions; it only learns
normal session behavior and reports deviations for the Risk Engine.
"""

from __future__ import annotations

from statistics import mean, pstdev
from typing import Any, Mapping, Sequence


def _timestamp(record: Mapping[str, Any]) -> float | None:
    """Return a numeric timestamp, or None when it is missing/invalid."""
    try:
        value = float(record.get("timestamp"))
    except (TypeError, ValueError):
        return None
    return value


def _text(value: Any) -> str | None:
    """Normalize optional text values without turning None into 'None'."""
    if value is None:
        return None
    value = str(value).strip()
    return value or None


def _location(record: Mapping[str, Any]) -> dict[str, Any] | None:
    """Extract usable geolocation coordinates from one request record."""
    geo = record.get("geolocation")
    if not isinstance(geo, Mapping):
        return None

    try:
        latitude = float(geo.get("latitude"))
        longitude = float(geo.get("longitude"))
    except (TypeError, ValueError):
        return None

    if not (-90 <= latitude <= 90 and -180 <= longitude <= 180):
        return None

    return {
        "country": _text(geo.get("country")),
        "city": _text(geo.get("city")),
        "latitude": latitude,
        "longitude": longitude,
    }


def build_baseline(
    request_records: Sequence[Mapping[str, Any]],
    baseline_size: int = 5,
) -> dict[str, Any]:
    """Learn normal behavior from the first N chronological requests.

    The first N requests are assumed to be legitimate. If fewer than N
    validly timestamped records are available, the returned baseline has
    ``ready=False`` and should not be used for scoring yet.
    """
    if isinstance(baseline_size, bool) or not isinstance(baseline_size, int):
        raise TypeError("baseline_size must be an integer")
    if baseline_size < 1:
        raise ValueError("baseline_size must be at least 1")

    valid_records: list[tuple[float, Mapping[str, Any]]] = []
    invalid_timestamp_count = 0

    for record in request_records:
        if not isinstance(record, Mapping):
            continue
        ts = _timestamp(record)
        if ts is None:
            invalid_timestamp_count += 1
            continue
        valid_records.append((ts, record))

    valid_records.sort(key=lambda item: item[0])

    if len(valid_records) < baseline_size:
        return {
            "ready": False,
            "required_request_count": baseline_size,
            "observed_request_count": len(valid_records),
            "invalid_timestamp_count": invalid_timestamp_count,
            "reason": "Not enough valid request records to build the baseline.",
        }

    # Only the first N requests form the baseline. Later requests are kept
    # out so they can be evaluated against the learned behavior.
    baseline_records = valid_records[:baseline_size]

    known_ips = {
        value
        for _, record in baseline_records
        if (value := _text(record.get("ip"))) is not None
    }
    known_devices = {
        value
        for _, record in baseline_records
        if (value := _text(record.get("device_fingerprint"))) is not None
    }
    known_endpoints = {
        value
        for _, record in baseline_records
        if (value := _text(record.get("endpoint"))) is not None
    }

    intervals = [
        baseline_records[index][0] - baseline_records[index - 1][0]
        for index in range(1, len(baseline_records))
    ]
    # Negative intervals should not occur after sorting, but guard against
    # malformed or duplicate source data regardless.
    intervals = [interval for interval in intervals if interval >= 0]

    locations_by_key: dict[tuple[float, float], dict[str, Any]] = {}
    for _, record in baseline_records:
        location = _location(record)
        if location is not None:
            key = (location["latitude"], location["longitude"])
            locations_by_key[key] = location

    timestamps = [timestamp for timestamp, _ in baseline_records]

    return {
        "ready": True,
        "required_request_count": baseline_size,
        "observed_request_count": len(valid_records),
        "baseline_request_count": len(baseline_records),
        "invalid_timestamp_count": invalid_timestamp_count,
        "known_ips": sorted(known_ips),
        "known_device_fingerprints": sorted(known_devices),
        "known_endpoints": sorted(known_endpoints),
        "known_locations": list(locations_by_key.values()),
        "average_interval_seconds": mean(intervals) if intervals else None,
        "min_interval_seconds": min(intervals) if intervals else None,
        "max_interval_seconds": max(intervals) if intervals else None,
        "interval_stddev_seconds": pstdev(intervals) if len(intervals) > 1 else 0.0,
        "first_baseline_timestamp": timestamps[0],
        "last_baseline_timestamp": timestamps[-1],
    }


def analyze_request(
    request_record: Mapping[str, Any],
    baseline: Mapping[str, Any],
    previous_timestamp: float | None = None,
) -> dict[str, Any]:
    """Compare one later request with a ready baseline.

    The result contains behavioral deviations, not a risk score. Scoring
    weights and severity thresholds belong in the Risk Engine configuration.
    """
    if not baseline.get("ready", False):
        return {
            "baseline_ready": False,
            "deviations": [],
            "reason": "The session baseline is not ready.",
        }

    ip = _text(request_record.get("ip"))
    device = _text(request_record.get("device_fingerprint"))
    endpoint = _text(request_record.get("endpoint"))
    timestamp = _timestamp(request_record)

    known_ips = set(baseline.get("known_ips", []))
    known_devices = set(baseline.get("known_device_fingerprints", []))
    known_endpoints = set(baseline.get("known_endpoints", []))

    new_ip = ip is not None and ip not in known_ips
    new_device = device is not None and device not in known_devices
    new_endpoint = endpoint is not None and endpoint not in known_endpoints

    elapsed_seconds = None
    if timestamp is not None and previous_timestamp is not None:
        try:
            elapsed = timestamp - float(previous_timestamp)
            if elapsed >= 0:
                elapsed_seconds = elapsed
        except (TypeError, ValueError):
            pass

    deviations: list[str] = []
    if new_ip:
        deviations.append("new_ip")
    if new_device:
        deviations.append("new_device_fingerprint")
    if new_endpoint:
        deviations.append("new_endpoint")

    return {
        "baseline_ready": True,
        "new_ip": new_ip,
        "new_device_fingerprint": new_device,
        "new_endpoint": new_endpoint,
        "elapsed_seconds_since_previous_request": elapsed_seconds,
        "deviations": deviations,
    }
