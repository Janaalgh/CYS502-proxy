# CYS 502 — Proxy & Sensor (Member 1)

Network-layer sensor for the session hijacking detection project.
All traffic passes through mitmproxy; each request is logged to SQLite.

## Setup
pip install -r proxy/requirements.txt

## Run
Run every command from the project root, so all modules share one sessions.db.
1. Start the web app:
   python proxy/app.py
2. In a second terminal, start the sensor:
   mitmdump -s proxy/sensor.py --listen-port 8080
3. In a third terminal, start the dashboard:
   python -m response.dashboard
4. Send traffic through the proxy:
   curl.exe -x http://127.0.0.1:8080 http://127.0.0.1:5000/login

The sensor evaluates the session on every request before forwarding it.
If the session is revoked, or this request makes it high risk, the sensor
answers with HTTP 403 and the request never reaches the web app.

## Tests
See tests/README.md to generate the labelled scenarios and calculate the metrics.

## Data for the team
Each request is stored in sessions.db, table requests, with fields:
timestamp, ip, user_agent, endpoint, token, accept_language, header_order