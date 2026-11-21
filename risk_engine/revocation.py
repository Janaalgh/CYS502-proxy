"""SQLite-backed session registration and revocation for the CYS502 project.

The module stores only SHA-256 session identifiers, never raw session tokens.

Identifier contract:
- ``register_session(token)``, ``revoke(token)``, and ``is_revoked(token)``
  accept the raw value of the Flask ``session`` cookie.
- ``register_session_id(session_id)``, ``revoke_session_id(session_id)``,
  and ``is_session_id_revoked(session_id)`` accept the SHA-256 session_id
  produced by features/extractor.py.
- ``is_cookie_revoked(cookie_header)`` is a helper for the proxy: it extracts
  the configured cookie from the HTTP Cookie header and checks its status.

The default database is the project's existing sessions.db in the repository
root. Pass ``db_path`` explicitly in tests or when using another database.
"""

from __future__ import annotations

import hashlib
import re
import sqlite3
import time
from http.cookies import SimpleCookie
from pathlib import Path
from typing import Any

PROJECT_ROOT = Path(__file__).resolve().parent.parent
DEFAULT_DB_PATH = PROJECT_ROOT / "sessions.db"
SESSION_COOKIE_NAME = "session"
_SESSION_ID_PATTERN = re.compile(r"^[0-9a-f]{64}$")


def hash_token(token: str) -> str:
    """Return the SHA-256 identifier used by the Feature Extractor."""
    if not isinstance(token, str) or not token.strip():
        raise ValueError("token must be a non-empty string")
    return hashlib.sha256(token.encode("utf-8")).hexdigest()


def _validate_session_id(session_id: str) -> str:
    """Validate and normalize a SHA-256 session identifier."""
    if not isinstance(session_id, str):
        raise TypeError("session_id must be a string")
    normalized = session_id.strip().lower()
    if not _SESSION_ID_PATTERN.fullmatch(normalized):
        raise ValueError("session_id must be a 64-character SHA-256 hex digest")
    return normalized


def extract_token_from_cookie(
    cookie_header: str | None,
    cookie_name: str = SESSION_COOKIE_NAME,
) -> str | None:
    """Extract the configured session-cookie value from a Cookie header."""
    if not cookie_header or not isinstance(cookie_header, str):
        return None
    if not isinstance(cookie_name, str) or not cookie_name:
        raise ValueError("cookie_name must be a non-empty string")

    cookies = SimpleCookie()
    try:
        cookies.load(cookie_header)
    except Exception:
        return None

    morsel = cookies.get(cookie_name)
    return morsel.value if morsel is not None and morsel.value else None


def session_id_from_cookie(
    cookie_header: str | None,
    cookie_name: str = SESSION_COOKIE_NAME,
) -> str | None:
    """Return the extractor-compatible SHA-256 ID from a Cookie header."""
    token = extract_token_from_cookie(cookie_header, cookie_name)
    return hash_token(token) if token else None


def _connect(db_path: str | Path | None = None) -> sqlite3.Connection:
    """Open the status database and ensure its table exists."""
    path = Path(db_path) if db_path is not None else DEFAULT_DB_PATH
    path.parent.mkdir(parents=True, exist_ok=True)

    connection = sqlite3.connect(str(path), timeout=10.0)
    connection.row_factory = sqlite3.Row
    connection.execute("PRAGMA busy_timeout = 10000")
    connection.execute(
        """
        CREATE TABLE IF NOT EXISTS session_status (
            session_id TEXT PRIMARY KEY,
            status TEXT NOT NULL CHECK (status IN ('active', 'revoked')),
            created_at REAL NOT NULL,
            updated_at REAL NOT NULL,
            revoked_at REAL,
            reason TEXT
        )
        """
    )
    connection.commit()
    return connection


def register_session(token: str, db_path: str | Path | None = None) -> str:
    """Register a raw session-cookie value as active; return its hashed ID.

    Existing revoked sessions are deliberately not reactivated by registration.
    """
    return register_session_id(hash_token(token), db_path=db_path)


def register_session_id(
    session_id: str,
    db_path: str | Path | None = None,
) -> str:
    """Register an extractor-produced session_id as active if it is new."""
    normalized_id = _validate_session_id(session_id)
    now = time.time()
    connection = _connect(db_path)
    try:
        connection.execute(
            """
            INSERT OR IGNORE INTO session_status
                (session_id, status, created_at, updated_at, revoked_at, reason)
            VALUES (?, 'active', ?, ?, NULL, NULL)
            """,
            (normalized_id, now, now),
        )
        connection.commit()
    finally:
        connection.close()
    return normalized_id


def revoke(
    token: str,
    reason: str = "Risk Engine revocation decision",
    db_path: str | Path | None = None,
) -> bool:
    """Revoke a raw session-cookie value and return whether it is now revoked."""
    return revoke_session_id(hash_token(token), reason=reason, db_path=db_path)


def revoke_session_id(
    session_id: str,
    reason: str = "Risk Engine revocation decision",
    db_path: str | Path | None = None,
) -> bool:
    """Revoke a SHA-256 session_id returned by the Feature Extractor.

    This is the recommended function for Girl 4 when she receives the
    ``session_id`` from engine.evaluate_session().
    """
    normalized_id = _validate_session_id(session_id)
    if not isinstance(reason, str) or not reason.strip():
        raise ValueError("reason must be a non-empty string")

    now = time.time()
    connection = _connect(db_path)
    try:
        connection.execute(
            """
            INSERT INTO session_status
                (session_id, status, created_at, updated_at, revoked_at, reason)
            VALUES (?, 'revoked', ?, ?, ?, ?)
            ON CONFLICT(session_id) DO UPDATE SET
                status = 'revoked',
                updated_at = excluded.updated_at,
                revoked_at = excluded.revoked_at,
                reason = excluded.reason
            """,
            (normalized_id, now, now, now, reason.strip()),
        )
        connection.commit()
    finally:
        connection.close()
    return True


def is_revoked(token: str, db_path: str | Path | None = None) -> bool:
    """Check whether a raw session-cookie value has been revoked."""
    return is_session_id_revoked(hash_token(token), db_path=db_path)


def is_session_id_revoked(
    session_id: str,
    db_path: str | Path | None = None,
) -> bool:
    """Check whether an extractor-produced SHA-256 session_id is revoked."""
    normalized_id = _validate_session_id(session_id)
    connection = _connect(db_path)
    try:
        row = connection.execute(
            "SELECT status FROM session_status WHERE session_id = ?",
            (normalized_id,),
        ).fetchone()
    finally:
        connection.close()
    return row is not None and row["status"] == "revoked"


def is_cookie_revoked(
    cookie_header: str | None,
    cookie_name: str = SESSION_COOKIE_NAME,
    db_path: str | Path | None = None,
) -> bool:
    """Check an HTTP Cookie header; suitable for use by the mitmproxy addon.

    A missing or malformed session cookie returns False. The caller should
    separately handle unauthenticated requests if required by the application.
    """
    session_id = session_id_from_cookie(cookie_header, cookie_name)
    if session_id is None:
        return False
    return is_session_id_revoked(session_id, db_path=db_path)


def get_status(
    token: str,
    db_path: str | Path | None = None,
) -> str:
    """Return 'active', 'revoked', or 'unknown' for a raw session token."""
    return get_status_by_id(hash_token(token), db_path=db_path)


def get_status_by_id(
    session_id: str,
    db_path: str | Path | None = None,
) -> str:
    """Return 'active', 'revoked', or 'unknown' for a hashed session ID."""
    normalized_id = _validate_session_id(session_id)
    connection = _connect(db_path)
    try:
        row = connection.execute(
            "SELECT status FROM session_status WHERE session_id = ?",
            (normalized_id,),
        ).fetchone()
    finally:
        connection.close()
    return str(row["status"]) if row is not None else "unknown"
