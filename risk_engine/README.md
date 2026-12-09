# Risk Engine

## Overview

This module decides whether a session is being hijacked. It takes the
session-level features from the Feature Extractor, learns what is normal for
each session, scores how far later requests deviate from that, and recommends
whether to revoke the session. It also stores which tokens are active or
revoked.

## Files

| File | Description |
| --- | --- |
| `config.py` | Settings: baseline size, risk weights, severity tiers, and rule thresholds. |
| `baseline.py` | Learns normal behavior from the first few requests of a session. |
| `rules.py` | Detection rules: new IP/device/endpoint, parallel token reuse, and impossible travel. |
| `scoring.py` | Adds the weights of the detected signals and maps the total to a severity tier. |
| `engine.py` | Connects baseline, rules, and scoring, and returns the risk decision for one session. |
| `revocation.py` | Stores each session as active or revoked and checks a token's status. |

## How it works

1. The first few requests of a session form its baseline (normal behavior).
2. Each later request is compared with that baseline and with the whole session
   history.
3. Each suspicious signal adds risk points. No single weak signal (new IP, new device, new endpoint) reaches HIGH on its own; weak signals must combine. The two strong signals, parallel token reuse and impossible travel, each reach HIGH on their own. The device fingerprint includes the JA4 TLS fingerprint.
4. A HIGH or CRITICAL score recommends revoking the session. The response
   module performs the actual revocation.

## Severity tiers

| Tier | Score range | Meaning |
| --- | --- | --- |
| LOW | 0–19 | Normal |
| MEDIUM | 20–39 | Flagged, extra logging |
| HIGH | 40–69 | Revoke and alert |
| CRITICAL | 70–100 | Revoke and alert |

The weights and thresholds in config.py are initial values chosen for the lab. The sensitivity analysis supports the HIGH-tier threshold; the weights were not re-tuned from the test results.
## Note

Revocation stores only a SHA-256 hash of the session token, never the raw
token.
