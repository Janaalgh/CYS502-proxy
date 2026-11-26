Girl 5 - Testing + Report

# Testing and Evaluation

## Files
- `scenarios.py` sends labelled traffic through the proxy. Each run of a scenario creates a new session.
- `evaluate.py` reads the results and calculates the metrics.
- `ground_truth.csv` is written by `scenarios.py`: session_id, scenario, label, attack_start.
- `results/` holds the traffic log and every result table as CSV.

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

Different clients are simulated with loopback source addresses (127.x.x.x).

## How to run
From the project root, with the web app and the sensor running and an empty database:

1. Delete `sessions.db` and restart `python proxy/app.py` and `mitmdump -s proxy/sensor.py --listen-port 8080`.
2. `python tests/scenarios.py --runs 10` (takes about 3 minutes; it waits 65 s before the later attacks).
3. `python tests/evaluate.py`

If binding to 127.x.x.x addresses fails on Windows, run step 2 from WSL or Linux.

## Metrics
- Detection rate = TP / (TP + FN), where an attack session counts as detected when it is revoked.
- False positive rate = FP / (FP + TN).
- Precision = TP / (TP + FP).
- Detection time = revoked_at - attack_start.
- Attacker requests served = attacker requests that got HTTP 200.
- Revocation enforcement (S6) = requests blocked with 403 / requests sent after revocation.

`evaluate.py` also replays the recorded sessions offline to compare the engine with a simple
IP-change rule and with the original engine, to remove one rule at a time (ablation), and to
try other revocation thresholds (sensitivity).

## Limits of these tests
- The traffic is scripted, so every run of a scenario produces the same score. Repeating a run
  mainly checks that the system behaves the same way each time.
- Loopback addresses simulate different clients on one machine; they are not a real network.
- The scores reflect the scenarios defined here, not real user traffic.
