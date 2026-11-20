# Feature Extractor

## Overview
This module extracts session-level behavioral features from HTTP request logs collected by the proxy sensor.

## Input
SQLite database: `sessions.db`

Expected table: `requests`

Required columns:
- timestamp
- ip
- user_agent
- endpoint
- token (Cookie header)

## Extracted Features
- session_id: SHA-256 hash of the session cookie value
- request_count: Total requests per session
- unique_ips: Distinct IP addresses
- unique_ip_count: Number of distinct IP addresses
- ip_change_count: Number of IP changes
- user_agents: Distinct User-Agent values
- user_agent_change_count: Number of User-Agent changes
- device_fingerprints: SHA-256 hashes of User-Agent values
- unique_device_count: Number of distinct User-Agent values
- endpoints: Requested endpoints
- average_interval_seconds: Average time between requests
- first_seen: First request timestamp
- last_seen: Last request timestamp

## Usage
Run from the project root:

    python features/extractor.py

Or import the function:

    from features.extractor import extract_features
    features = extract_features()

The function returns a list of dictionaries suitable for JSON serialization.

## Configuration
The default session cookie name is `session`.

Update `SESSION\_COOKIE\_NAME` if the application uses a different cookie name.

The database is expected at the project root by default.

## Limitations
- Device fingerprints currently use User-Agent only.
- Geolocation, Accept-Language, header ordering, and JA3/JA4 are not yet collected by the sensor.
- Requests without the configured session cookie are skipped.
- The Risk Engine integration has not yet been validated.
