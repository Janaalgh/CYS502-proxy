import sqlite3
from pathlib import Path

from flask import Flask, jsonify, render_template


PROJECT_ROOT = Path(__file__).resolve().parent.parent
DATABASE = PROJECT_ROOT / "sessions.db"

app = Flask(__name__)


def get_dashboard_data():
    """Retrieve session and response information."""

    connection = sqlite3.connect(DATABASE)
    connection.row_factory = sqlite3.Row

    try:
        events = connection.execute("""
            SELECT
                session_id,
                risk_score,
                severity,
                action,
                reason,
                timestamp
            FROM response_events
            ORDER BY timestamp DESC
        """).fetchall()

        sessions = connection.execute("""
            SELECT
                session_id,
                status,
                updated_at,
                reason
            FROM session_status
            ORDER BY updated_at DESC
        """).fetchall()

        return {
            "total_sessions": len(sessions),
            "active_sessions": sum(
                row["status"] == "active" for row in sessions
            ),
            "revoked_sessions": sum(
                row["status"] == "revoked" for row in sessions
            ),
            "total_alerts": len(events),
            "sessions": [dict(row) for row in sessions],
            "alerts": [dict(row) for row in events],
        }

    finally:
        connection.close()


@app.route("/")
def dashboard():
    return render_template("dashboard.html")


@app.route("/api/dashboard")
def dashboard_api():
    return jsonify(get_dashboard_data())


if __name__ == "__main__":
    app.run(debug=True, port=5001)

