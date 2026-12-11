# Testing and Evaluation

## Files
- `scenarios.py` sends labelled traffic through the proxy. Each run of a scenario creates a new session.
- `evaluate.py` reads the results and calculates the metrics.
- `ground_truth.csv` is written by `scenarios.py`: session_id, scenario, label, attack_start.
- `results/` holds the traffic log and every result table as CSV.

Legitimate clients use a real browser TLS stack (via curl_cffi), so they have a browser JA4
fingerprint. The attacker uses a plain Python TLS stack with a different JA4, so it is caught
even when it copies every HTTP header.

## Scenarios

| ID | Label | What happens |
|---|---|---|
| S1 | normal | Normal use from one device and one network |
| S2 | attack | Stolen cookie replayed more than 60 s later from a different device |
| S3 | attack | Same as S2, but the attacker copies the victim's User-Agent |
| S4 | attack | Stolen cookie used while the victim is active, from a different device |
| S5 | normal | The same user changes network during the session |
| S6 | check | Every request sent after a revocation must be blocked with 403 (measured across all sessions) |
| S7 | attack | Full header clone replayed later from a distant location (lab addresses 127.0.0.5 Riyadh and 127.0.0.6 London) |
| S8 | attack | Full header clone used while the victim is active, from a nearby network |
| N2 | normal | Legitimate mobile user roaming across several networks |
| N3 | normal | Legitimate VPN user whose exit location may change country |

Different clients are simulated with loopback source addresses (127.x.x.x).

## How to run
From the project root, with the web app and the sensor running and an empty database:

1. Delete `sessions.db` and restart the web app and the reverse proxy:

       python3 proxy/app.py
       mitmdump --mode reverse:http://127.0.0.1:5000 -p 8443 -s proxy/sensor.py --set connection_strategy=lazy

2. Generate the traffic (it waits 65 s before the later attacks):

       python3 tests/scenarios.py --runs 30

3. Calculate the metrics:

       python3 tests/evaluate.py

If binding to 127.x.x.x addresses fails on Windows, run step 2 from WSL or Linux.

## Metrics
- Detection rate = TP / (TP + FN), where an attack session counts as detected when it is revoked.
- False positive rate = FP / (FP + TN).
- Precision = TP / (TP + FP).
- Detection time = revoked_at - attack_start.
- Attacker requests served = attacker requests that got HTTP 200.
- Revocation enforcement (S6) = requests blocked with 403 / requests sent after revocation.

`evaluate.py` also replays the recorded sessions offline to compare the engine with a simple
IP-change rule, to remove one rule at a time (ablation), and to try other revocation
thresholds (sensitivity).

## Limits of these tests
- The traffic is scripted. The timing, request counts and source addresses are randomized, but
  the risk score of a scenario is deterministic, so repeating a run mainly checks that the
  system behaves the same way each time.
- Loopback addresses simulate different clients on one machine; they are not a real network.
- The attacker uses a plain Python TLS stack, so its JA4 differs from the browser clients. An
  attacker that forges the victim's JA4 would not be caught by the device signal.
- The scores reflect the scenarios defined here, not real user traffic.
