
import sqlite3
import json
from pathlib import Path

passed = 0
total = 0


def check(name, condition):
    global passed, total

    total += 1

    if condition:
        print(f"[PASS] {name}")
        passed += 1
    else:
        print(f"[FAIL] {name}")


print("=" * 50)
print("CYBERSHIELD DATABASE TESTING")
print("=" * 50)

db = Path("cybershield.db")

check("Database file exists", db.is_file())

if not db.is_file():
    raise SystemExit(1)

conn = sqlite3.connect(
    db.resolve().as_uri() + "?mode=ro",
    uri=True
)

cursor = conn.cursor()

# Database integrity

cursor.execute("PRAGMA integrity_check")

check("Database integrity",
      cursor.fetchone()[0] == "ok")

# Required tables

cursor.execute(
    "SELECT name FROM sqlite_master WHERE type='table'"
)

tables = [row[0] for row in cursor.fetchall()]

for table in ["alerts", "users", "blocklist"]:
    check(f"{table} table exists", table in tables)

# Alert records

cursor.execute("SELECT COUNT(*) FROM alerts")
alert_count = cursor.fetchone()[0]

check("Alert records available", alert_count > 0)

# Alert details

cursor.execute("SELECT details FROM alerts")

valid_json = True

for row in cursor.fetchall():
    try:
        json.loads(row[0])
    except (ValueError, TypeError):
        valid_json = False

check("Alert JSON data valid", valid_json)

# User password security

cursor.execute("SELECT password_hash FROM users")

hashes = cursor.fetchall()

check("User accounts available", len(hashes) > 0)

check(
    "Passwords stored as Argon2 hashes",
    bool(hashes) and all(
        isinstance(row[0], str)
        and row[0].startswith("$argon2")
        for row in hashes
    )
)

# Duplicate usernames

cursor.execute("""
    SELECT username FROM users
    GROUP BY username
    HAVING COUNT(*) > 1
""")

check("No duplicate usernames",
      len(cursor.fetchall()) == 0)

conn.close()

print("=" * 50)
print(f"Total Alert Records: {alert_count}")
print(f"Tests Passed: {passed}/{total}")
print(f"Success Rate: {passed / total * 100:.2f}%")

raise SystemExit(0 if passed == total else 1)
