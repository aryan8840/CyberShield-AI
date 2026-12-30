import sqlite3
from ipaddress import ip_address
from datetime import datetime, timezone


def create_blocklist():

    with sqlite3.connect("cybershield.db") as conn:

        conn.execute("""
            CREATE TABLE IF NOT EXISTS blocklist (
                ip TEXT PRIMARY KEY,
                reason TEXT NOT NULL,
                blocked_at TEXT NOT NULL
            )
        """)

        conn.execute("""
            CREATE TABLE IF NOT EXISTS prevention_history (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                ip TEXT NOT NULL,
                action TEXT NOT NULL,
                timestamp TEXT NOT NULL
            )
        """)


def block_ip(ip, reason):

    ip = str(ip_address(ip))

    timestamp = datetime.now(timezone.utc).isoformat()

    with sqlite3.connect("cybershield.db") as conn:

        cursor = conn.execute("""
            INSERT OR IGNORE INTO blocklist
            (ip, reason, blocked_at)
            VALUES (?, ?, ?)
        """, (ip, reason, timestamp))

        if cursor.rowcount == 0:

            return {
                "ip": ip,
                "status": "ALREADY_BLOCKED"
            }

        conn.execute("""
            INSERT INTO prevention_history
            (ip, action, timestamp)
            VALUES (?, ?, ?)
        """, (ip, "BLOCKED", timestamp))

    return {
        "ip": ip,
        "status": "BLOCKED",
        "mode": "SIMULATION"
    }


def unblock_ip(ip):

    ip = str(ip_address(ip))

    timestamp = datetime.now(timezone.utc).isoformat()

    with sqlite3.connect("cybershield.db") as conn:

        cursor = conn.execute(
            "DELETE FROM blocklist WHERE ip = ?",
            (ip,)
        )

        if cursor.rowcount == 0:

            return {
                "ip": ip,
                "status": "NOT_BLOCKED"
            }

        conn.execute("""
            INSERT INTO prevention_history
            (ip, action, timestamp)
            VALUES (?, ?, ?)
        """, (ip, "UNBLOCKED", timestamp))

    return {
        "ip": ip,
        "status": "UNBLOCKED",
        "mode": "SIMULATION"
    }


def get_blocklist():

    with sqlite3.connect("cybershield.db") as conn:

        conn.row_factory = sqlite3.Row

        rows = conn.execute("""
            SELECT * FROM blocklist
            ORDER BY blocked_at DESC
        """).fetchall()

        return [dict(row) for row in rows]


def get_prevention_history():

    with sqlite3.connect("cybershield.db") as conn:

        conn.row_factory = sqlite3.Row

        rows = conn.execute("""
            SELECT * FROM prevention_history
            ORDER BY id DESC LIMIT 100
        """).fetchall()

        return [dict(row) for row in rows]


if __name__ == "__main__":

    create_blocklist()

    print(block_ip("192.0.2.100", "Brute Force Test"))

    print(get_blocklist())