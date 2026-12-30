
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


def save_alert(attack_type, prediction, details):
    conn = sqlite3.connect("cybershield.db")
    cursor = conn.cursor()

    cursor.execute("""
        INSERT INTO alerts
        (attack_type, prediction, details, timestamp)
        VALUES (?, ?, ?, ?)
    """, (
        attack_type,
        prediction,
        json.dumps(details),
        datetime.now(timezone.utc).isoformat()
    ))

    conn.commit()
    conn.close()


def get_alerts():
    conn = sqlite3.connect("cybershield.db")
    conn.row_factory = sqlite3.Row
    cursor = conn.cursor()

    cursor.execute("""
        SELECT * FROM alerts
        ORDER BY id DESC
        LIMIT 100
    """)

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
def get_statistics():

    conn = sqlite3.connect("cybershield.db")
    cursor = conn.cursor()

    cursor.execute("SELECT COUNT(*) FROM alerts")
    total = cursor.fetchone()[0]

    cursor.execute("""
        SELECT attack_type, COUNT(*)
        FROM alerts
        WHERE prediction IN ('ATTACK', 'PHISHING')
        GROUP BY attack_type
    """)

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


def get_daily_activity():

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
                WHERE DATE(timestamp) = ?
            """, (date_string,))

            total, threats = cursor.fetchone()

            threats = threats or 0

            activity.append({

                "date": date_string,

                "total_scans": total,

                "threats": threats,

                "normal": total - threats

            })

    return activity
