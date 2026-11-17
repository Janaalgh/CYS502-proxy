# CYS 502 — Proxy & Sensor (Member 1)

Network-layer sensor for the session hijacking detection project.
All traffic passes through mitmproxy; each request is logged to SQLite.

## Setup
pip install -r requirements.txt

## Run
1. Start the web app:
   python app.py
2. In a second terminal, start the sensor:
   mitmdump -s sensor.py --listen-port 8080
3. Send traffic through the proxy:
   curl.exe -x http://127.0.0.1:8080 http://127.0.0.1:5000/login

## Data for the team
Each request is stored in sessions.db, table requests, with fields:
timestamp, ip, user_agent, endpoint, token