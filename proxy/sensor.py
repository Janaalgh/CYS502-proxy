from mitmproxy import http
import hashlib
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

# GREASE values are random padding a client may add; TLS fingerprints ignore them.
GREASE_VALUES = {
    0x0a0a, 0x1a1a, 0x2a2a, 0x3a3a, 0x4a4a, 0x5a5a, 0x6a6a, 0x7a7a,
    0x8a8a, 0x9a9a, 0xaaaa, 0xbaba, 0xcaca, 0xdada, 0xeaea, 0xfafa,
}
_VERSION_NAMES = {0x0304: "13", 0x0303: "12", 0x0302: "11", 0x0301: "10"}


def _u16(data, index):
    return (data[index] << 8) | data[index + 1]


def compute_ja4(raw):
    """Compute the JA4 TLS client fingerprint from a raw ClientHello.

    JA4 summarizes the TLS version, cipher suites, extensions and signature
    algorithms the client offers. The cipher and extension lists are sorted
    before hashing, so the fingerprint stays stable even for clients (such as
    recent Chrome) that shuffle their ClientHello. The fingerprint comes from
    the client's TLS library, not its HTTP headers, so an attacker who copies
    the victim's headers still has a different JA4.
    """
    data = raw
    index = 0
    if data[0] == 0x01:            # handshake type: client_hello
        index = 4                  # skip type (1) + length (3)
    legacy_version = _u16(data, index)
    index += 2
    index += 32                    # client random
    session_id_length = data[index]
    index += 1 + session_id_length

    cipher_length = _u16(data, index)
    index += 2
    ciphers = [
        _u16(data, index + offset)
        for offset in range(0, cipher_length, 2)
        if _u16(data, index + offset) not in GREASE_VALUES
    ]
    index += cipher_length

    compression_length = data[index]
    index += 1 + compression_length

    extensions, signature_algorithms, supported_versions = [], [], []
    has_sni = False
    alpn = "00"
    if index < len(data):
        ext_total = _u16(data, index)
        index += 2
        end = index + ext_total
        while index < end:
            ext_type = _u16(data, index)
            ext_length = _u16(data, index + 2)
            index += 4
            body = data[index:index + ext_length]
            if ext_type not in GREASE_VALUES:
                extensions.append(ext_type)
            if ext_type == 0x0000:                 # server_name (SNI)
                has_sni = True
            elif ext_type == 0x0010 and len(body) >= 3:   # ALPN
                first_length = body[2]
                value = bytes(body[3:3 + first_length]).decode("ascii", "ignore")
                if value:
                    alpn = value[0] + value[-1]
            elif ext_type == 0x000d:               # signature_algorithms
                list_length = _u16(body, 0)
                signature_algorithms = [
                    _u16(body, 2 + k) for k in range(0, list_length, 2)
                    if _u16(body, 2 + k) not in GREASE_VALUES
                ]
            elif ext_type == 0x002b:               # supported_versions
                list_length = body[0]
                supported_versions = [
                    _u16(body, 1 + k) for k in range(0, list_length, 2)
                    if _u16(body, 1 + k) not in GREASE_VALUES
                ]
            index += ext_length

    version = max(supported_versions) if supported_versions else legacy_version
    tls_version = _VERSION_NAMES.get(version, "00")
    ja4_a = (
        f"t{tls_version}{'d' if has_sni else 'i'}"
        f"{min(len(ciphers), 99):02d}{min(len(extensions), 99):02d}{alpn}"
    )

    cipher_string = ",".join(f"{c:04x}" for c in sorted(ciphers))
    ja4_b = hashlib.sha256(cipher_string.encode()).hexdigest()[:12] if ciphers else "000000000000"

    sorted_extensions = sorted(e for e in extensions if e not in (0x0000, 0x0010))
    c_string = ",".join(f"{e:04x}" for e in sorted_extensions)
    if signature_algorithms:
        c_string += "_" + ",".join(f"{s:04x}" for s in signature_algorithms)
    ja4_c = hashlib.sha256(c_string.encode()).hexdigest()[:12]

    return f"{ja4_a}_{ja4_b}_{ja4_c}"


# Remember each client connection's JA4 so later requests on it can be tagged.
JA4_BY_CONNECTION = {}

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
        header_order TEXT,
        ja4 TEXT
    )
""")

# Add the new columns to a database created by an older version of the sensor
existing_columns = {row[1] for row in conn.execute("PRAGMA table_info(requests)")}
for column in ("accept_language", "header_order", "ja4"):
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


def tls_clienthello(data):
    # Fingerprint the client's TLS handshake and remember it for this connection
    try:
        JA4_BY_CONNECTION[id(data.context.client)] = compute_ja4(
            data.client_hello.raw_bytes(wrap_in_record=False)
        )
    except Exception as error:
        print("ja4 error:", error)


def request(flow: http.HTTPFlow):
    ja4 = JA4_BY_CONNECTION.get(id(flow.client_conn), "")
    record = (
        time.time(),
        flow.client_conn.peername[0],
        flow.request.headers.get("User-Agent", ""),
        flow.request.path,
        flow.request.headers.get("Cookie", ""),
        flow.request.headers.get("Accept-Language", ""),
        header_order(flow.request.headers),
        ja4,
    )
    conn.execute(
        "INSERT INTO requests (timestamp, ip, user_agent, endpoint, token, accept_language, header_order, ja4) VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
        record,
    )
    conn.commit()
    print("saved:", record[:4], "ja4:", ja4)

    # Block any request that carries a revoked session token
    if is_cookie_revoked(record[4]):
        block(flow, 403, b'{"error": "session revoked"}')
        print("blocked: revoked session")
        return

    # Evaluate this session now, before the request reaches the web app
    try:
        result = run_detection_for_cookie(record[4])
    except Exception as error:
        print("detection error:", error)
        return

    if result is not None and result["revoke"]:
        block(flow, 403, b'{"error": "session revoked"}')
        print("blocked: session revoked by this request")
