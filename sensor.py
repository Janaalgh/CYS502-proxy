from mitmproxy import http
import sqlite3
import time

# إنشاء/فتح قاعدة البيانات وجدول الطلبات
conn = sqlite3.connect("sessions.db", check_same_thread=False)
conn.execute("""
    CREATE TABLE IF NOT EXISTS requests (
        timestamp REAL,
        ip TEXT,
        user_agent TEXT,
        endpoint TEXT,
        token TEXT
    )
""")
conn.commit()

def request(flow: http.HTTPFlow):
    record = (
        time.time(),
        flow.client_conn.peername[0],
        flow.request.headers.get("User-Agent", ""),
        flow.request.path,
        flow.request.headers.get("Cookie", ""),
    )
    conn.execute(
        "INSERT INTO requests (timestamp, ip, user_agent, endpoint, token) VALUES (?, ?, ?, ?, ?)",
        record,
    )
    conn.commit()
    print("saved:", record)