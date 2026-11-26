"""Behavioral detection rules for the CYS502 session-hijacking project.

This module evaluates deviations and suspicious patterns. It deliberately does
not assign risk points or revoke sessions; those responsibilities belong to the
Risk Engine and response/revocation integration.

Expected request-record shape (from features/extractor.py):
    {
        "timestamp": 1730000000.0,
        "ip": "203.0.113.10",
        "device_fingerprint": "...",
        "endpoint": "/profile",
        "geolocation": {
            "country": "...", "city": "...",
            "latitude": 24.7, "longitude": 46.7
        }
    }
"""

from __future__ import annotations

from math import asin, cos, isfinite, radians, sin, sqrt
from typing import Any, Mapping, Sequence


def _timestamp(record: Mapping[str, Any]) -> float | None:
    """Return a finite numeric Unix timestamp, or None if unavailable."""
    value = record.get("timestamp")
    if isinstance(value, bool):
        return None
    try:
        timestamp = float(value)
    except (TypeError, ValueError):
        return None
    return timestamp if isfinite(timestamp) else None


def _valid_events(
    request_records: Sequence[Mapping[str, Any]],
) -> list[dict[str, Any]]:
    """Normalize records that have both a valid timestamp and a non-empty IP."""
    events: list[dict[str, Any]] = []
    for record in request_records:
        if not isinstance(record, Mapping):
            continue
        timestamp = _timestamp(record)
        ip = record.get("ip")
        if timestamp is None or ip is None:
            continue
        ip_text = str(ip).strip()
        if not ip_text:
            continue
        events.append({"timestamp": timestamp, "ip": ip_text, "record": record})
    events.sort(key=lambda event: event["timestamp"])
    return events


def _coordinates(record: Mapping[str, Any]) -> tuple[float, float] | None:
    """Read validated latitude/longitude from a request's geolocation object."""
    geolocation = record.get("geolocation")
    if not isinstance(geolocation, Mapping):
        return None

    latitude_value = geolocation.get("latitude")
    longitude_value = geolocation.get("longitude")
    if isinstance(latitude_value, bool) or isinstance(longitude_value, bool):
        return None

    try:
        latitude = float(latitude_value)
        longitude = float(longitude_value)
    except (TypeError, ValueError):
        return None

    if not isfinite(latitude) or not isfinite(longitude):
        return None
    if not (-90 <= latitude <= 90 and -180 <= longitude <= 180):
        return None
    return latitude, longitude


def _haversine_km(
    first: tuple[float, float], second: tuple[float, float]
) -> float:
    """Calculate great-circle distance between two coordinates in kilometers."""
    earth_radius_km = 6371.0088
    lat1, lon1 = map(radians, first)
    lat2, lon2 = map(radians, second)
    latitude_delta = lat2 - lat1
    longitude_delta = lon2 - lon1

    haversine = (
        sin(latitude_delta / 2) ** 2
        + cos(lat1) * cos(lat2) * sin(longitude_delta / 2) ** 2
    )
    central_angle = 2 * asin(min(1.0, sqrt(haversine)))
    return earth_radius_km * central_angle


def evaluate_baseline_deviations(
    baseline_analysis: Mapping[str, Any],
    request_record: Mapping[str, Any] | None = None,
) -> list[dict[str, Any]]:
    """Convert baseline.py's deviation flags into consistent rule signals.

    The baseline module identifies new IPs, device fingerprints, and endpoints.
    This function gives those findings a common format for scoring.py to use.
    """
    if not baseline_analysis.get("baseline_ready", False):
        return []

    request_record = request_record or {}
    rules = (
        ("new_ip", "ip", "Request used an IP address not present in the baseline."),
        (
            "new_device_fingerprint",
            "device_fingerprint",
            "Request used a device fingerprint not present in the baseline.",
        ),
        (
            "new_endpoint",
            "endpoint",
            "Request accessed an endpoint not present in the baseline.",
        ),
    )

    signals: list[dict[str, Any]] = []
    for flag, field, description in rules:
        if baseline_analysis.get(flag) is True:
            signals.append(
                {
                    "rule": flag,
                    "description": description,
                    "observed_value": request_record.get(field),
                }
            )
    return signals


def detect_parallel_token_reuse(
    request_records: Sequence[Mapping[str, Any]],
    window_seconds: float = 60.0,
    require_different_device: bool = False,
) -> dict[str, Any]:
    """Flag rapid use of the same session token from different IP addresses.

    The extractor groups records by the session cookie, so these records
    represent uses of the same token. Because the current sensor logs request
    start timestamps (not request durations), this rule detects rapid multi-IP
    reuse within a time window; it cannot prove truly simultaneous requests.

    With ``require_different_device=True``, a pair of requests is ignored when
    both carry the same device fingerprint. This avoids flagging a user whose
    device changes network, at the cost of missing an attacker who copies the
    victim's full fingerprint and uses the token from a nearby location.
    """
    if isinstance(window_seconds, bool):
        raise TypeError("window_seconds must be a positive number")
    try:
        window = float(window_seconds)
    except (TypeError, ValueError) as exc:
        raise TypeError("window_seconds must be a positive number") from exc
    if not isfinite(window) or window <= 0:
        raise ValueError("window_seconds must be greater than zero")

    events = _valid_events(request_records)
    findings_by_ip_pair: dict[tuple[str, str], dict[str, Any]] = {}

    for first_index, first in enumerate(events):
        for second in events[first_index + 1 :]:
            elapsed = second["timestamp"] - first["timestamp"]
            if elapsed > window:
                break
            if first["ip"] == second["ip"]:
                continue
            if require_different_device:
                first_device = first["record"].get("device_fingerprint")
                second_device = second["record"].get("device_fingerprint")
                if first_device and first_device == second_device:
                    continue

            ip_pair = tuple(sorted((first["ip"], second["ip"])))
            if ip_pair in findings_by_ip_pair:
                continue

            findings_by_ip_pair[ip_pair] = {
                "ip_addresses": list(ip_pair),
                "first_timestamp": first["timestamp"],
                "second_timestamp": second["timestamp"],
                "elapsed_seconds": elapsed,
            }

    findings = list(findings_by_ip_pair.values())
    return {
        "rule": "parallel_token_reuse",
        "detected": bool(findings),
        "window_seconds": window,
        "findings": findings,
    }


def detect_impossible_travel(
    request_records: Sequence[Mapping[str, Any]],
    max_speed_kmh: float = 1000.0,
    minimum_distance_km: float = 100.0,
) -> dict[str, Any]:
    """Flag consecutive geolocated requests requiring an unusually high speed.

    Defaults are conservative starting values for a student simulation, not
    universal security thresholds. IP geolocation is approximate, and VPNs,
    mobile networks, proxies, and inaccurate geo data can cause false alerts.
    """
    if isinstance(max_speed_kmh, bool) or isinstance(minimum_distance_km, bool):
        raise TypeError("speed and distance thresholds must be numeric")
    try:
        speed_limit = float(max_speed_kmh)
        distance_limit = float(minimum_distance_km)
    except (TypeError, ValueError) as exc:
        raise TypeError("speed and distance thresholds must be numeric") from exc
    if not isfinite(speed_limit) or speed_limit <= 0:
        raise ValueError("max_speed_kmh must be greater than zero")
    if not isfinite(distance_limit) or distance_limit < 0:
        raise ValueError("minimum_distance_km cannot be negative")

    events = _valid_events(request_records)
    located_events: list[dict[str, Any]] = []
    for event in events:
        coordinates = _coordinates(event["record"])
        if coordinates is not None:
            located_events.append({**event, "coordinates": coordinates})

    findings: list[dict[str, Any]] = []
    for first, second in zip(located_events, located_events[1:]):
        elapsed_seconds = second["timestamp"] - first["timestamp"]
        if elapsed_seconds <= 0:
            continue

        distance_km = _haversine_km(first["coordinates"], second["coordinates"])
        if distance_km < distance_limit:
            continue

        elapsed_hours = elapsed_seconds / 3600.0
        speed_kmh = distance_km / elapsed_hours
        if speed_kmh > speed_limit:
            first_geo = first["record"].get("geolocation", {})
            second_geo = second["record"].get("geolocation", {})
            findings.append(
                {
                    "from_ip": first["ip"],
                    "to_ip": second["ip"],
                    "from_city": first_geo.get("city") if isinstance(first_geo, Mapping) else None,
                    "to_city": second_geo.get("city") if isinstance(second_geo, Mapping) else None,
                    "from_country": first_geo.get("country") if isinstance(first_geo, Mapping) else None,
                    "to_country": second_geo.get("country") if isinstance(second_geo, Mapping) else None,
                    "first_timestamp": first["timestamp"],
                    "second_timestamp": second["timestamp"],
                    "elapsed_seconds": elapsed_seconds,
                    "distance_km": round(distance_km, 2),
                    "estimated_speed_kmh": round(speed_kmh, 2),
                }
            )

    return {
        "rule": "impossible_travel",
        "detected": bool(findings),
        "max_speed_kmh": speed_limit,
        "minimum_distance_km": distance_limit,
        "findings": findings,
    }


def evaluate_session_rules(
    session_features: Mapping[str, Any],
    baseline_analysis: Mapping[str, Any] | None = None,
    current_request: Mapping[str, Any] | None = None,
    parallel_window_seconds: float = 60.0,
    max_travel_speed_kmh: float = 1000.0,
    minimum_travel_distance_km: float = 100.0,
    parallel_require_new_device: bool = False,
) -> dict[str, Any]:
    """Run the available rules for one extracted session.

    ``baseline_analysis`` and ``current_request`` are optional. Supply them
    when evaluating a post-baseline request with baseline.analyze_request().
    This function returns findings only; it does not calculate a risk score
    or decide whether to revoke the session.
    """
    request_records = session_features.get("request_records", [])
    if not isinstance(request_records, Sequence) or isinstance(request_records, (str, bytes)):
        request_records = []

    baseline_signals: list[dict[str, Any]] = []
    if baseline_analysis is not None:
        baseline_signals = evaluate_baseline_deviations(
            baseline_analysis,
            current_request,
        )

    parallel_result = detect_parallel_token_reuse(
        request_records,
        window_seconds=parallel_window_seconds,
        require_different_device=parallel_require_new_device,
    )
    travel_result = detect_impossible_travel(
        request_records,
        max_speed_kmh=max_travel_speed_kmh,
        minimum_distance_km=minimum_travel_distance_km,
    )

    signals = list(baseline_signals)
    if parallel_result["detected"]:
        signals.append(
            {
                "rule": "parallel_token_reuse",
                "description": "The same session token was observed from different IP addresses within the configured time window.",
                "evidence": parallel_result["findings"],
            }
        )
    if travel_result["detected"]:
        signals.append(
            {
                "rule": "impossible_travel",
                "description": "Consecutive geolocated requests imply travel above the configured speed threshold.",
                "evidence": travel_result["findings"],
            }
        )

    return {
        "session_id": session_features.get("session_id"),
        "signals": signals,
        "parallel_token_reuse": parallel_result,
        "impossible_travel": travel_result,
    }
