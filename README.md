# CYS 502 - Behavior-Based Session Hijacking Detection and Automated Response

A reverse proxy that detects session hijacking from the behavior of each
session and revokes stolen tokens automatically. All traffic passes through
the proxy, so detection happens at the network layer without changing the web
application. Every request is scored against a per-session baseline; when the
risk is high, the session token is revoked in a server-side store and the
request is blocked.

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

```
pip install -r proxy/requirements.txt
```

## Run

Run every command from the project root, so all parts share one `sessions.db`.

1. Start the web application:
   ```
   python proxy/app.py
   ```
2. In a second terminal, start the proxy and sensor:
   ```
   mitmdump -s proxy/sensor.py --listen-port 8080
   ```
3. In a third terminal, start the dashboard:
   ```
   python -m response.dashboard
   ```
4. Send traffic through the proxy:
   ```
   curl.exe -x http://127.0.0.1:8080 http://127.0.0.1:5000/login
   ```

The sensor evaluates the session on every request before forwarding it. If the
session is revoked, or the request makes it high risk, the sensor answers with
HTTP 403 and the request never reaches the web application.

## Tests

See `tests/README.md` to generate the labelled scenarios and calculate the
evaluation metrics (detection rate, false positive rate, and detection time).

## Shared data format

Each request is stored in `sessions.db`, table `requests`, with the fields:

```
timestamp, ip, user_agent, endpoint, token, accept_language, header_order
```

All parts of the project read this same database, so these field names must
not change.
