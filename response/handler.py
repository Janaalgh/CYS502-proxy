
import sqlite3
import time
from pathlib import Path

from risk_engine.revocation import (
    revoke_session_id,
    get_status_by_id,
)


# Use the project's existing database
PROJECT_ROOT = Path(__file__).resolve().parent.parent
DEFAULT_DB_PATH = PROJECT_ROOT / "sessions.db"


def log_response_event(
    session_id,
    risk_score,
    severity,
    action,
    reason,
    db_path=None,
):
    """Save the response action in the SQLite database."""

    database = Path(db_path) if db_path else DEFAULT_DB_PATH

    connection = sqlite3.connect(database)

    try:
        connection.execute("""
            CREATE TABLE IF NOT EXISTS response_events (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                timestamp REAL NOT NULL,
                session_id TEXT NOT NULL,
                risk_score REAL NOT NULL,
                severity TEXT NOT NULL,
                action TEXT NOT NULL,
                reason TEXT
            )
        """)

        connection.execute("""
            INSERT INTO response_events (
                timestamp,
                session_id,
                risk_score,
                severity,
                action,
                reason
            )
            VALUES (?, ?, ?, ?, ?, ?)
        """, (
            time.time(),
            session_id,
            risk_score,
            severity,
            action,
            reason,
        ))

        connection.commit()

    finally:
        connection.close()


def get_last_severity(session_id, db_path=None):
    """Return the severity of the last logged event for a session."""

    database = Path(db_path) if db_path else DEFAULT_DB_PATH

    connection = sqlite3.connect(database)

    try:
        row = connection.execute("""
            SELECT severity
            FROM response_events
            WHERE session_id = ?
            ORDER BY id DESC
            LIMIT 1
        """, (session_id,)).fetchone()

    except sqlite3.OperationalError:
        # The response_events table does not exist yet
        return None

    finally:
        connection.close()

    return row[0] if row else None


def process_risk_result(result, db_path=None):
    """
    Process the Risk Engine result and perform the recommended response.
    """

    session_id = result.get("session_id")
    risk_score = result.get("risk_score", 0)
    severity = result.get("severity", "UNKNOWN")
    should_revoke = result.get("revoke", False)
    reasons = result.get("reasons", [])

    if not session_id:
        raise ValueError("Risk result is missing session_id")

    reason_text = "; ".join(str(reason) for reason in reasons)

    if should_revoke:
        current_status = get_status_by_id(
            session_id,
            db_path=db_path,
        )

        if current_status != "revoked":
            revoke_session_id(
                session_id,
                reason=reason_text or "High-risk session detected",
                db_path=db_path,
            )

        action = "REVOKED"

        print("SECURITY ALERT: High-risk session detected!")
        print(f"Session ID: {session_id}")
        print(f"Risk Score: {risk_score}")
        print(f"Severity: {severity}")
        print("Action: Session revoked")

    elif severity == "MEDIUM":
        action = "ALERT"

        print("SECURITY WARNING: Suspicious session activity.")
        print(f"Session ID: {session_id}")
        print(f"Risk Score: {risk_score}")
        print("Action: Alert raised, session kept active")

    else:
        action = "MONITORED"

        print(f"Session monitored. Risk score: {risk_score}")

    log_response_event(
        session_id,
        risk_score,
        severity,
        action,
        reason_text,
        db_path=db_path,
    )

    return {
        "session_id": session_id,
        "risk_score": risk_score,
        "severity": severity,
        "action": action,
    }
