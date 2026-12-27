import os
import sqlite3
from datetime import datetime

DB_NAME = "data/security_logs.db"


def _connect():
    # Ensure the database directory exists before opening SQLite.
    os.makedirs(os.path.dirname(DB_NAME) or ".", exist_ok=True)
    connection = sqlite3.connect(DB_NAME, timeout=15)
    connection.row_factory = sqlite3.Row
    return connection


def initialize_database():
    with _connect() as connection:
        connection.execute("""
            CREATE TABLE IF NOT EXISTS activity_logs (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                username TEXT NOT NULL,
                event_type TEXT NOT NULL,
                status TEXT NOT NULL,
                ip_address TEXT,
                timestamp TEXT NOT NULL
            )
        """)
        connection.execute("""
            CREATE TABLE IF NOT EXISTS security_alerts (
                alert_id TEXT PRIMARY KEY,
                source TEXT NOT NULL,
                username TEXT NOT NULL,
                event TEXT NOT NULL,
                status TEXT NOT NULL,
                ip_address TEXT,
                event_timestamp TEXT NOT NULL,
                risk_score INTEGER NOT NULL,
                severity TEXT NOT NULL,
                reason TEXT,
                alert_status TEXT NOT NULL DEFAULT 'Open',
                created_at TEXT NOT NULL,
                acknowledged_by TEXT,
                acknowledged_at TEXT
            )
        """)
        connection.execute("""
            CREATE INDEX IF NOT EXISTS idx_security_alerts_status
            ON security_alerts(alert_status)
        """)
        connection.execute("""
            CREATE INDEX IF NOT EXISTS idx_security_alerts_timestamp
            ON security_alerts(event_timestamp)
        """)


def record_activity(username, event_type, status):
    with _connect() as connection:
        connection.execute("""
            INSERT INTO activity_logs
            (username, event_type, status, ip_address, timestamp)
            VALUES (?, ?, ?, ?, ?)
        """, (
            username,
            event_type,
            status,
            "127.0.0.1",
            datetime.now().strftime("%Y-%m-%d %H:%M:%S")
        ))


def get_all_logs():
    with _connect() as connection:
        rows = connection.execute("""
            SELECT * FROM activity_logs
            ORDER BY id DESC
        """).fetchall()
        return [tuple(row) for row in rows]


def save_security_alerts(alerts):
    """Insert new alerts or refresh their details without resetting acknowledgement."""
    if not alerts:
        return 0

    now = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    saved = 0
    with _connect() as connection:
        for alert in alerts:
            connection.execute("""
                INSERT INTO security_alerts (
                    alert_id, source, username, event, status, ip_address,
                    event_timestamp, risk_score, severity, reason,
                    alert_status, created_at
                )
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 'Open', ?)
                ON CONFLICT(alert_id) DO UPDATE SET
                    source = excluded.source,
                    username = excluded.username,
                    event = excluded.event,
                    status = excluded.status,
                    ip_address = excluded.ip_address,
                    event_timestamp = excluded.event_timestamp,
                    risk_score = excluded.risk_score,
                    severity = excluded.severity,
                    reason = excluded.reason
            """, (
                alert["alert_id"],
                alert["source"],
                str(alert.get("username", "")),
                str(alert.get("event", "")),
                str(alert.get("status", "")),
                str(alert.get("ip_address", "")),
                str(alert.get("event_timestamp", "")),
                int(alert.get("risk_score", 0)),
                str(alert.get("severity", "High")),
                str(alert.get("reason", "")),
                now
            ))
            saved += 1
    return saved


def get_security_alerts(alert_ids=None):
    with _connect() as connection:
        if alert_ids is None:
            rows = connection.execute("""
                SELECT * FROM security_alerts
                ORDER BY event_timestamp DESC, created_at DESC
            """).fetchall()
        else:
            ids = list(dict.fromkeys(alert_ids))
            if not ids:
                return []
            placeholders = ",".join("?" for _ in ids)
            rows = connection.execute(
                f"""SELECT * FROM security_alerts
                    WHERE alert_id IN ({placeholders})
                    ORDER BY event_timestamp DESC""",
                ids
            ).fetchall()
        return [dict(row) for row in rows]


def acknowledge_security_alert(alert_id, acknowledged_by):
    with _connect() as connection:
        cursor = connection.execute("""
            UPDATE security_alerts
            SET alert_status = 'Acknowledged',
                acknowledged_by = ?,
                acknowledged_at = ?
            WHERE alert_id = ?
              AND alert_status != 'Acknowledged'
        """, (
            acknowledged_by,
            datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
            alert_id
        ))
        return cursor.rowcount > 0
