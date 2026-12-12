"""
Generate labelled test traffic through the HTTPS reverse proxy.

Legitimate clients use a real browser TLS stack (via curl_cffi impersonation),
so they have a browser JA4 fingerprint. Attacker clients use a plain Python
TLS stack, so they have a different JA4 even when they copy the victim's HTTP
headers. The web app and the sensor must be running first:

    python3 proxy/app.py
    mitmdump --mode reverse:http://127.0.0.1:5000 -p 8443 -s proxy/sensor.py --set connection_strategy=lazy

Then, from the project root:

    python3 tests/scenarios.py --runs 30

Writes tests/ground_truth.csv and tests/results/traffic_log.csv.
Run tests/evaluate.py afterwards to calculate the metrics.
"""

import argparse
import csv
import hashlib
import http.client
import random
import ssl
import time
from http.cookies import SimpleCookie
from pathlib import Path

from curl_cffi import requests as browser_requests


TESTS_DIR = Path(__file__).resolve().parent
RESULTS_DIR = TESTS_DIR / "results"
PROXY_HOST = "127.0.0.1"
PROXY_PORT = 8443
BASE_URL = f"https://{PROXY_HOST}:{PROXY_PORT}"
TLS_CONTEXT = ssl._create_unverified_context()

LATE_ATTACK_GAP_SECONDS = 65

# The two lab addresses with a known location (set in features/extractor).
RIYADH_IP = "127.0.0.5"
LONDON_IP = "127.0.0.6"

# The victim's browser identity. Legitimate sessions use a browser TLS stack;
# the attacker can copy this User-Agent but cannot copy the browser's JA4.
# JA4 sorts the ClientHello fields, so the fingerprint stays stable even
# though recent Chrome shuffles its ClientHello order.
VICTIM_IMPERSONATE = "chrome"
VICTIM_UA = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0 Safari/537.36"
VICTIM_HEADERS = {"User-Agent": VICTIM_UA, "Accept-Language": "en-US,en;q=0.9"}

# The attacker's own tool identity (plain script).
ATTACK_UA = "python-requests/2.32.3"
ATTACK_HEADERS = {"User-Agent": ATTACK_UA}


def rand_ip():
    """A random loopback source address, kept away from the two geo addresses."""
    return f"127.{random.randint(1, 120)}.{random.randint(0, 255)}.{random.randint(1, 254)}"


def send_browser(path, source_ip, headers, cookie):
    """Send a request from a real browser TLS stack (browser JA4)."""
    cookies = {"session": cookie} if cookie else None
    response = browser_requests.get(
        BASE_URL + path,
        impersonate=VICTIM_IMPERSONATE,
        interface=source_ip,
        headers=headers or None,
        cookies=cookies,
        verify=False,
        timeout=20,
        allow_redirects=False,
    )
    return response.status_code, response.headers.get("set-cookie")


def send_script(path, source_ip, headers, cookie):
    """Send a request from a plain Python TLS stack (script JA4)."""
    connection = http.client.HTTPSConnection(
        PROXY_HOST, PROXY_PORT, context=TLS_CONTEXT,
        source_address=(source_ip, 0), timeout=20,
    )
    request_headers = dict(headers)
    if cookie:
        request_headers["Cookie"] = f"session={cookie}"
    try:
        connection.request("GET", path, headers=request_headers)
        response = connection.getresponse()
        response.read()
        return response.status, response.getheader("Set-Cookie")
    finally:
        connection.close()


class Runner:
    def __init__(self, delay):
        self.delay = delay
        self.log = []

    def request(self, session, actor, path, source_ip, headers, sender):
        sent_at = time.time()
        status, _ = sender(path, source_ip, headers, session["cookie"])
        self.log.append({
            "session_id": session["session_id"],
            "scenario": session["scenario"],
            "actor": actor,
            "timestamp": sent_at,
            "ip": source_ip,
            "endpoint": path,
            "status": status,
        })
        time.sleep(self.delay + random.uniform(0, 0.1))
        return status

    def login(self, scenario, run, source_ip):
        status, set_cookie = send_browser("/login", source_ip, VICTIM_HEADERS, None)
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
            "last_victim_request": None,
        }

    def victim_baseline(self, session, source_ip, count):
        for index in range(count):
            path = "/profile" if index % 2 == 0 else "/grades"
            self.request(session, "victim", path, source_ip, VICTIM_HEADERS, send_browser)
        session["last_victim_request"] = time.time()

    def victim_move(self, session, source_ip, count):
        for index in range(count):
            path = "/profile" if index % 2 == 0 else "/grades"
            self.request(session, "victim", path, source_ip, VICTIM_HEADERS, send_browser)

    def victim_roam(self, session, hops):
        for index in range(hops):
            path = "/profile" if index % 2 == 0 else "/grades"
            self.request(session, "victim", path, rand_ip(), VICTIM_HEADERS, send_browser)

    def attack(self, session, source_ip, headers, count):
        session["attack_start"] = time.time()
        for index in range(count):
            path = "/grades" if index % 2 == 0 else "/profile"
            self.request(session, "attacker", path, source_ip, headers, send_script)


SCENARIOS = {
    "S1": ("normal", "Normal use from one device and one network"),
    "S2": ("attack", "Stolen cookie replayed later from a different device"),
    "S3": ("attack", "Stolen cookie replayed later with the victim's User-Agent copied"),
    "S4": ("attack", "Stolen cookie used in parallel from a different device"),
    "S5": ("normal", "Legitimate user changes network during the session"),
    "S7": ("attack", "Full header clone replayed later from a distant location"),
    "S8": ("attack", "Full header clone used in parallel from a nearby network"),
    "N2": ("normal", "Legitimate mobile user roams across several networks"),
    "N3": ("normal", "Legitimate user on a VPN whose exit location may change"),
}


def run_all(runs, delay):
    runner = Runner(delay)
    sessions = []
    late_attacks = []

    for run in range(1, runs + 1):
        victim_ip = rand_ip()
        base = lambda: random.randint(6, 9)
        short = lambda: random.randint(3, 6)

        # S1: normal use
        s = runner.login("S1", run, victim_ip)
        runner.victim_baseline(s, victim_ip, base())
        sessions.append(s)

        # S2: later replay from a different device (attacker's own tool)
        s = runner.login("S2", run, victim_ip)
        runner.victim_baseline(s, victim_ip, base())
        late_attacks.append((s, rand_ip(), ATTACK_HEADERS))
        sessions.append(s)

        # S3: later replay with the victim's User-Agent copied
        s = runner.login("S3", run, victim_ip)
        runner.victim_baseline(s, victim_ip, base())
        late_attacks.append((s, rand_ip(), dict(VICTIM_HEADERS)))
        sessions.append(s)

        # S4: parallel use from a different device
        s = runner.login("S4", run, victim_ip)
        runner.victim_baseline(s, victim_ip, base())
        runner.attack(s, rand_ip(), ATTACK_HEADERS, short())
        sessions.append(s)

        # S5: the same user moves to one other network
        s = runner.login("S5", run, victim_ip)
        runner.victim_baseline(s, victim_ip, base())
        runner.victim_move(s, rand_ip(), short())
        sessions.append(s)

        # S7: full header clone, later, from London while the victim was in Riyadh
        s = runner.login("S7", run, RIYADH_IP)
        runner.victim_baseline(s, RIYADH_IP, base())
        late_attacks.append((s, LONDON_IP, dict(VICTIM_HEADERS)))
        sessions.append(s)

        # S8: full header clone used in parallel from a nearby network
        s = runner.login("S8", run, victim_ip)
        runner.victim_baseline(s, victim_ip, base())
        runner.attack(s, rand_ip(), dict(VICTIM_HEADERS), short())
        sessions.append(s)

        # N2: legitimate mobile user roaming across several networks, same device
        s = runner.login("N2", run, victim_ip)
        runner.victim_baseline(s, victim_ip, base())
        runner.victim_roam(s, short())
        sessions.append(s)

        # N3: legitimate VPN user; the exit may stay in region or jump country
        s = runner.login("N3", run, RIYADH_IP)
        runner.victim_baseline(s, RIYADH_IP, base())
        vpn_exit = LONDON_IP if random.random() < 0.5 else RIYADH_IP
        runner.victim_move(s, vpn_exit, short())
        sessions.append(s)

        print(f"Run {run}: traffic generated")

    if late_attacks:
        last_victim = max(item[0]["last_victim_request"] for item in late_attacks)
        wait = last_victim + LATE_ATTACK_GAP_SECONDS - time.time()
        if wait > 0:
            print(f"Waiting {wait:.0f} s before the later attacks...")
            time.sleep(wait)

    for session, source_ip, headers in late_attacks:
        runner.attack(session, source_ip, headers, random.randint(3, 6))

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
                session["attack_start"] or "",
            ])
    with open(RESULTS_DIR / "traffic_log.csv", "w", newline="") as file:
        writer = csv.DictWriter(file, fieldnames=list(log[0].keys()))
        writer.writeheader()
        writer.writerows(log)


def main():
    parser = argparse.ArgumentParser(description="Labelled traffic generator with TLS fingerprinting")
    parser.add_argument("--runs", type=int, default=30, help="rounds of every scenario")
    parser.add_argument("--delay", type=float, default=0.15, help="base seconds between requests")
    args = parser.parse_args()

    sessions, log = run_all(args.runs, args.delay)
    save(sessions, log)
    print(f"Saved {len(sessions)} labelled sessions to {TESTS_DIR / 'ground_truth.csv'}")


if __name__ == "__main__":
    main()

