from mitmproxy import http
import sqlite3
import sys
import time
from pathlib import Path

# Use the database in the project root so every module reads the same file
PROJECT_ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(PROJECT_ROOT))
DB_PATH = PROJECT_ROOT / "sessions.db"

from risk_engine.revocation import is_cookie_revoked
from response.integration import run_detection_for_cookie

# Headers whose relative order is stable for one client and differs between tools
FINGERPRINT_HEADERS = (
    "host",
    "user-agent",
    "accept",
    "accept-language",
    "accept-encoding",
    "connection",
)

# Create or open the database and the requests table
conn = sqlite3.connect(str(DB_PATH), check_same_thread=False)
conn.execute("""
    CREATE TABLE IF NOT EXISTS requests (
        timestamp REAL,
        ip TEXT,
        user_agent TEXT,
        endpoint TEXT,
        token TEXT,
        accept_language TEXT,
        header_order TEXT
    )
""")

# Add the new columns to a database created by the older version of the sensor
existing_columns = {row[1] for row in conn.execute("PRAGMA table_info(requests)")}
for column in ("accept_language", "header_order"):
    if column not in existing_columns:
        conn.execute(f"ALTER TABLE requests ADD COLUMN {column} TEXT")
conn.commit()

def header_order(headers):
    # Keep only the fingerprint headers, in the order the client sent them
    names = [name.lower() for name in headers.keys()]
    return ",".join(name for name in names if name in FINGERPRINT_HEADERS)

def block(flow, status, message):
    flow.response = http.Response.make(
        status,
        message,
        {"Content-Type": "application/json"},
    )

def request(flow: http.HTTPFlow):
    record = (
        time.time(),
        flow.client_conn.peername[0],
        flow.request.headers.get("User-Agent", ""),
        flow.request.path,
        flow.request.headers.get("Cookie", ""),
        flow.request.headers.get("Accept-Language", ""),
        header_order(flow.request.headers),
    )
    conn.execute(
        "INSERT INTO requests (timestamp, ip, user_agent, endpoint, token, accept_language, header_order) VALUES (?, ?, ?, ?, ?, ?, ?)",
        record,
    )
    conn.commit()
    print("saved:", record[:4])

    # Block any request that carries a revoked session token
    if is_cookie_revoked(record[4]):
        block(flow, 403, b'{"error": "session revoked"}')
        print("blocked: revoked session")
        return

    # Evaluate this session now, before the request reaches the web app
    try:
        result = run_detection_for_cookie(record[4])
    except Exception as error:
        # Let the request through if detection fails, and report the error
        print("detection error:", error)
        return

    if result is not None and result["revoke"]:
        block(flow, 403, b'{"error": "session revoked"}')
        print("blocked: session revoked by this request")
