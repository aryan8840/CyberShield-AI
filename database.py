
import sqlite3
import json
from datetime import datetime, timezone


def create_database():
    conn = sqlite3.connect("cybershield.db")
    cursor = conn.cursor()

    cursor.execute("""
        CREATE TABLE IF NOT EXISTS alerts (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            attack_type TEXT NOT NULL,
            prediction TEXT NOT NULL,
            details TEXT,
            timestamp TEXT NOT NULL
        )
    """)

    conn.commit()
    conn.close()


def save_alert(attack_type, prediction, details, username):
    conn = sqlite3.connect("cybershield.db")
    cursor = conn.cursor()

    cursor.execute("""
        INSERT INTO alerts
        (attack_type, prediction, details, timestamp, username)
        VALUES (?, ?, ?, ?, ?)
    """, (
        attack_type,
        prediction,
        json.dumps(details),
        datetime.now(timezone.utc).isoformat(),
        username
    ))

    conn.commit()
    conn.close()


def get_alerts(username):
    conn = sqlite3.connect("cybershield.db")
    conn.row_factory = sqlite3.Row
    cursor = conn.cursor()

    cursor.execute("""
        SELECT * FROM alerts
        WHERE username = ?
        ORDER BY id DESC
        LIMIT 100
    """, (username,))

    alerts = []

    for row in cursor.fetchall():
        alert = dict(row)
        alert["details"] = json.loads(alert["details"])
        alerts.append(alert)

    conn.close()
    return alerts


if __name__ == "__main__":
    create_database()
    print("Database Ready")
def get_statistics(username):

    conn = sqlite3.connect("cybershield.db")
    cursor = conn.cursor()

    cursor.execute("SELECT COUNT(*) FROM alerts WHERE username = ?", (username,))
    total = cursor.fetchone()[0]

    cursor.execute("""
        SELECT attack_type, COUNT(*)
        FROM alerts
        WHERE username = ? AND prediction IN ('ATTACK', 'PHISHING')
        GROUP BY attack_type
    """, (username,))

    categories = dict(cursor.fetchall())

    conn.close()

    threats = sum(categories.values())

    return {
        "total_scans": total,
        "total_threats": threats,
        "normal_scans": total - threats,

        "phishing_attacks":
            categories.get("Phishing", 0),

        "network_attacks":
            categories.get("Network Intrusion", 0),

        "brute_force_attacks":
            categories.get("Brute Force", 0),

        "port_scan_attacks":
            categories.get("Port Scan", 0),

        "dos_attacks":
            categories.get("DoS", 0),
            "file_threats": categories.get("Suspicious File", 0),

        "threat_rate":
            round(threats / total * 100, 2)
            if total > 0 else 0
    }

    return {
        "total_scans": total,
        "total_threats": threats,
        "normal_scans": total - threats,
        "phishing_attacks": phishing,
        "network_attacks": intrusion,
        "threat_rate": round(
            threats / total * 100, 2
        ) if total > 0 else 0
    }
def create_users_table():

    conn = sqlite3.connect("cybershield.db")

    conn.execute("""
        CREATE TABLE IF NOT EXISTS users (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            username TEXT UNIQUE NOT NULL,
            password_hash TEXT NOT NULL
        )
    """)

    conn.commit()
    conn.close()


def create_user(username, password_hash):

    conn = sqlite3.connect("cybershield.db")

    try:
        conn.execute("""
            INSERT INTO users (username, password_hash)
            VALUES (?, ?)
        """, (username, password_hash))

        conn.commit()
        return True

    except sqlite3.IntegrityError:
        return False

    finally:
        conn.close()


def get_user(username):

    conn = sqlite3.connect("cybershield.db")
    conn.row_factory = sqlite3.Row

    user = conn.execute("""
        SELECT * FROM users WHERE username = ?
    """, (username,)).fetchone()

    conn.close()

    return dict(user) if user else None

from datetime import timedelta


def get_daily_activity(username):

    today = datetime.now(timezone.utc).date()

    activity = []

    with sqlite3.connect("cybershield.db") as conn:

        for i in range(6, -1, -1):

            day = today - timedelta(days=i)

            date_string = day.isoformat()

            cursor = conn.execute("""
                SELECT
                    COUNT(*),
                    SUM(
                        CASE
                            WHEN prediction IN
                            ('ATTACK', 'PHISHING')
                            THEN 1
                            ELSE 0
                        END
                    )
                FROM alerts
                WHERE DATE(timestamp) = ? AND username = ?
            """, (date_string, username))

            total, threats = cursor.fetchone()

            threats = threats or 0

            activity.append({

                "date": date_string,

                "total_scans": total,

                "threats": threats,

                "normal": total - threats

            })

    return activity


def migrate_multi_user():

    create_database()
    create_users_table()

    with sqlite3.connect("cybershield.db") as conn:

        conn.execute("BEGIN IMMEDIATE")

        users = [
            row[1] for row in
            conn.execute("PRAGMA table_info(users)")
        ]

        if "role" not in users:
            conn.execute("""
                ALTER TABLE users
                ADD COLUMN role TEXT NOT NULL DEFAULT 'user'
            """)

        alerts = [
            row[1] for row in
            conn.execute("PRAGMA table_info(alerts)")
        ]

        if "username" not in alerts:
            conn.execute("""
                ALTER TABLE alerts
                ADD COLUMN username TEXT
            """)

        conn.execute("""
            CREATE INDEX IF NOT EXISTS idx_alert_username
            ON alerts(username)
        """)

    print("Multi-user database ready")


def set_admin_role(username):

    with sqlite3.connect("cybershield.db") as conn:
        conn.execute(
            "UPDATE users SET role = 'admin' WHERE username = ?",
            (username,)
        )
