# Proxy and Traffic Sensor

## Overview

This module is the entry point of the system. It runs a reverse proxy in front
of the web application and captures every request for analysis. All client and
attacker traffic passes through the proxy, so detection happens at the network
layer without changing the application. The proxy also terminates TLS, so it can
read each client's JA4 fingerprint.

## Files

| File | Description |
| --- | --- |
| `app.py` | A small Flask test application. It issues a session token at `/login` and serves the protected pages `/profile` and `/grades`. |
| `sensor.py` | A mitmproxy add-on. It records each request in `sessions.db` and checks the session before the request reaches the application. |
| `requirements.txt` | The Python packages the project needs (Flask, mitmproxy, and curl_cffi). |

## What the sensor records

For every request, the sensor stores one row in `sessions.db`, table
`requests`, with these fields:

```
timestamp, ip, user_agent, endpoint, token, accept_language, header_order, ja4
```

These fields are the shared input for the Feature Extractor, so their names
must not change.

## Request blocking

The sensor evaluates the session on every request before forwarding it. If the
session has been revoked, or this request makes the session high risk, the
sensor answers with HTTP 403 and the request never reaches the web application.
This is how a stolen token is stopped from the first request.

## Run

Run from the project root so all parts share one `sessions.db`:

```
python proxy/app.py
mitmdump --mode reverse:http://127.0.0.1:5000 -p 8443 -s proxy/sensor.py --set connection_strategy=lazy
```

Clients connect to the proxy over HTTPS at `https://127.0.0.1:8443`.
