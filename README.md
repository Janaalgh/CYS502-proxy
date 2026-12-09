# CYS 502 — Behavior-Based Session Hijacking Detection and Automated Response

A reverse proxy that detects session hijacking from the behavior of each
session and revokes stolen tokens automatically. All traffic passes through
the proxy, so detection happens in the network path without changing the web
application. Every request is scored against a per-session baseline; when the
risk is high, the session token is revoked in a server-side store and the
request is blocked.

The device fingerprint combines the client's JA4 TLS fingerprint with its HTTP
headers, so an attacker who copies every HTTP header is still caught when the
TLS stack differs.

## Project structure

| Folder | Description |
| --- | --- |
| `proxy/` | Reverse proxy, traffic sensor, and the Flask test application |
| `features/` | Session-level feature extraction from the captured requests |
| `risk_engine/` | Per-session baseline, scoring, detection rules, and token revocation |
| `response/` | Automated response and the live monitoring dashboard |
| `tests/` | Labelled attack/normal scenarios and the evaluation metrics |

Each folder has its own README with the details of that part.

## Setup

    pip install -r proxy/requirements.txt --break-system-packages

## Run

Run every command from the project root, so all parts share one `sessions.db`.

1. Start the web application:

       python3 proxy/app.py

2. In a second terminal, start the reverse proxy and sensor (it terminates TLS
   so it can read each client's JA4 fingerprint):

       mitmdump --mode reverse:http://127.0.0.1:5000 -p 8443 -s proxy/sensor.py --set connection_strategy=lazy

3. In a third terminal, start the dashboard:

       python3 -m response.dashboard

Clients connect to the proxy over HTTPS at `https://127.0.0.1:8443`.

## Tests

See `tests/README.md` to generate the labelled scenarios and calculate the
evaluation metrics (detection rate, false positive rate, and detection time):

    python3 tests/scenarios.py --runs 30
    python3 tests/evaluate.py

## Shared data format

Each request is stored in `sessions.db`, table `requests`, with the fields:

    timestamp, ip, user_agent, endpoint, token, accept_language, header_order, ja4

All parts of the project read this same database, so these field names must
not change.
