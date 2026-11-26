"""
Generate labelled test traffic through the proxy.

Every run of a scenario creates a new session. Different clients are
simulated with different loopback source addresses (127.x.x.x), so the
web app and the sensor must already be running:

    python proxy/app.py
    mitmdump -s proxy/sensor.py --listen-port 8080

Then, from the project root:

    python tests/scenarios.py --runs 10

The script writes tests/ground_truth.csv and tests/results/traffic_log.csv.
Run tests/evaluate.py afterwards to calculate the metrics.
"""

import argparse
import csv
import hashlib
import http.client
import time
from http.cookies import SimpleCookie
from pathlib import Path


TESTS_DIR = Path(__file__).resolve().parent
RESULTS_DIR = TESTS_DIR / "results"
APP_URL = "http://127.0.0.1:5000"

# Time to wait before a "later" attack, longer than the 60 s parallel-reuse window
LATE_ATTACK_GAP_SECONDS = 65

# Header sets in the order each client sends them
BROWSER_PROFILES = [
    [
        ("User-Agent", "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0 Safari/537.36"),
        ("Accept", "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8"),
        ("Accept-Encoding", "gzip, deflate"),
        ("Accept-Language", "ar-SA,ar;q=0.9,en-US;q=0.8"),
        ("Connection", "keep-alive"),
    ],
    [
        ("User-Agent", "Mozilla/5.0 (Windows NT 10.0; Win64; x64; rv:133.0) Gecko/20100101 Firefox/133.0"),
        ("Accept", "text/html,application/xhtml+xml,*/*;q=0.8"),
        ("Accept-Language", "en-US,en;q=0.5"),
        ("Accept-Encoding", "gzip, deflate"),
        ("Connection", "keep-alive"),
    ],
    [
        ("User-Agent", "Mozilla/5.0 (Macintosh; Intel Mac OS X 14_6) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/18.1 Safari/605.1.15"),
        ("Accept", "text/html,application/xhtml+xml,*/*;q=0.8"),
        ("Accept-Language", "en-GB,en;q=0.9"),
        ("Accept-Encoding", "gzip, deflate"),
        ("Connection", "keep-alive"),
    ],
]

# A scripted attack tool with its own User-Agent and header order
ATTACK_TOOL = [
    ("User-Agent", "python-requests/2.32.3"),
    ("Accept-Encoding", "gzip, deflate"),
    ("Accept", "*/*"),
    ("Connection", "keep-alive"),
]

SCENARIOS = {
    "S1": ("normal", "Normal use from one device and one network"),
    "S2": ("attack", "Stolen cookie replayed later from a different device"),
    "S3": ("attack", "Stolen cookie replayed later with the victim's User-Agent copied"),
    "S4": ("attack", "Stolen cookie used in parallel from a different device"),
    "S5": ("normal", "Legitimate user changes network during the session"),
    "S7": ("attack", "Full header clone replayed later from a distant location"),
    "S8": ("attack", "Full header clone used in parallel from a nearby network"),
}


def copied_user_agent(profile):
    """Attack tool headers with the victim's User-Agent pasted in."""
    victim_agent = dict(profile)["User-Agent"]
    return [
        (name, victim_agent if name == "User-Agent" else value)
        for name, value in ATTACK_TOOL
    ]


def send(path, source_ip, headers, cookie, proxy):
    """Send one GET request through the proxy from a chosen source address."""
    connection = http.client.HTTPConnection(
        proxy[0],
        proxy[1],
        timeout=15,
        source_address=(source_ip, 0)
    )

    request_headers = dict(headers)
    if cookie:
        request_headers["Cookie"] = f"session={cookie}"

    try:
        connection.request("GET", APP_URL + path, headers=request_headers)
        response = connection.getresponse()
        response.read()
        return response.status, response.getheader("Set-Cookie")
    finally:
        connection.close()


class Runner:
    def __init__(self, proxy, delay):
        self.proxy = proxy
        self.delay = delay
        self.log = []

    def request(self, session, actor, path, source_ip, headers):
        sent_at = time.time()
        status, _ = send(path, source_ip, headers, session["cookie"], self.proxy)
        self.log.append({
            "session_id": session["session_id"],
            "scenario": session["scenario"],
            "actor": actor,
            "timestamp": sent_at,
            "ip": source_ip,
            "endpoint": path,
            "status": status
        })
        time.sleep(self.delay)
        return status

    def login(self, scenario, run, source_ip, headers):
        status, set_cookie = send("/login", source_ip, headers, None, self.proxy)
        cookie = SimpleCookie()
        cookie.load(set_cookie or "")

        if status != 200 or "session" not in cookie:
            raise RuntimeError(f"Login failed for {scenario} run {run}")

        token = cookie["session"].value
        return {
            "scenario": scenario,
            "run": run,
            "label": SCENARIOS[scenario][0],
            "cookie": token,
            "session_id": hashlib.sha256(token.encode("utf-8")).hexdigest(),
            "attack_start": None,
            "last_victim_request": None
        }

    def victim_baseline(self, session, source_ip, headers, count=6):
        # Alternate the two pages so both are part of the baseline
        for index in range(count):
            path = "/profile" if index % 2 == 0 else "/grades"
            self.request(session, "victim", path, source_ip, headers)
        session["last_victim_request"] = time.time()

    def attack(self, session, source_ip, headers, count=5):
        session["attack_start"] = time.time()
        for index in range(count):
            path = "/grades" if index % 2 == 0 else "/profile"
            self.request(session, "attacker", path, source_ip, headers)


def run_all(runs, proxy, delay):
    runner = Runner(proxy, delay)
    sessions = []
    late_attacks = []

    for run in range(1, runs + 1):
        profile = BROWSER_PROFILES[(run - 1) % len(BROWSER_PROFILES)]

        # Every run uses its own addresses so that runs do not share clients
        victim_ip = f"127.0.1.{run}"
        attacker_ip = f"127.0.2.{run}"
        new_network_ip = f"127.0.3.{run}"

        # S1: normal use
        session = runner.login("S1", run, victim_ip, profile)
        runner.victim_baseline(session, victim_ip, profile, count=10)
        sessions.append(session)

        # S2: later replay from a different device
        session = runner.login("S2", run, victim_ip, profile)
        runner.victim_baseline(session, victim_ip, profile)
        late_attacks.append((session, attacker_ip, ATTACK_TOOL))
        sessions.append(session)

        # S3: later replay with only the User-Agent copied
        session = runner.login("S3", run, victim_ip, profile)
        runner.victim_baseline(session, victim_ip, profile)
        late_attacks.append((session, attacker_ip, copied_user_agent(profile)))
        sessions.append(session)

        # S4: parallel use by the attacker while the victim is active
        session = runner.login("S4", run, victim_ip, profile)
        runner.victim_baseline(session, victim_ip, profile)
        runner.attack(session, attacker_ip, ATTACK_TOOL)
        sessions.append(session)

        # S5: the same user moves to another network (for example Wi-Fi to mobile data)
        session = runner.login("S5", run, victim_ip, profile)
        runner.victim_baseline(session, victim_ip, profile)
        for index in range(4):
            path = "/profile" if index % 2 == 0 else "/grades"
            runner.request(session, "victim", path, new_network_ip, profile)
        sessions.append(session)

        # S7: exact header clone, later, from a lab address placed in London
        session = runner.login("S7", run, "127.0.0.5", profile)
        runner.victim_baseline(session, "127.0.0.5", profile)
        late_attacks.append((session, "127.0.0.6", profile))
        sessions.append(session)

        # S8: exact header clone used while the victim is active, no location data
        session = runner.login("S8", run, victim_ip, profile)
        runner.victim_baseline(session, victim_ip, profile)
        runner.attack(session, attacker_ip, profile)
        sessions.append(session)

        print(f"Run {run}: victim traffic done")

    # Later attacks start after the parallel-reuse window has passed
    if late_attacks:
        last_victim = max(item[0]["last_victim_request"] for item in late_attacks)
        wait = last_victim + LATE_ATTACK_GAP_SECONDS - time.time()
        if wait > 0:
            print(f"Waiting {wait:.0f} s before the later attacks...")
            time.sleep(wait)

    for session, source_ip, headers in late_attacks:
        runner.attack(session, source_ip, headers)

    return sessions, runner.log


def save(sessions, log):
    RESULTS_DIR.mkdir(exist_ok=True)

    with open(TESTS_DIR / "ground_truth.csv", "w", newline="") as file:
        writer = csv.writer(file)
        writer.writerow(["session_id", "scenario", "label", "attack_start"])
        for session in sessions:
            writer.writerow([
                session["session_id"],
                session["scenario"],
                session["label"],
                session["attack_start"] or ""
            ])

    with open(RESULTS_DIR / "traffic_log.csv", "w", newline="") as file:
        writer = csv.DictWriter(file, fieldnames=list(log[0].keys()))
        writer.writeheader()
        writer.writerows(log)


def main():
    parser = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    parser.add_argument("--runs", type=int, default=10, help="runs per scenario (max 250)")
    parser.add_argument("--delay", type=float, default=0.2, help="seconds between requests")
    parser.add_argument("--proxy-port", type=int, default=8080)
    args = parser.parse_args()

    try:
        sessions, log = run_all(args.runs, ("127.0.0.1", args.proxy_port), args.delay)
    except OSError as error:
        print("Could not send traffic:", error)
        print("Check that app.py and mitmdump are running. If binding to 127.x.x.x")
        print("addresses fails on this system, run the script from WSL or Linux.")
        return

    save(sessions, log)
    print(f"Saved {len(sessions)} labelled sessions to {TESTS_DIR / 'ground_truth.csv'}")


if __name__ == "__main__":
    main()
