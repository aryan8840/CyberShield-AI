import os
import sqlite3

from database import migrate_multi_user, get_user
from auth import hash_password, verify_password


def setup_demo_account():

    username = os.getenv("DEMO_USERNAME", "").strip()
    password = os.getenv("DEMO_PASSWORD", "")

    if not username or not 12 <= len(password) <= 256:
        raise RuntimeError("Valid admin credentials are required.")

    migrate_multi_user()

    user = get_user(username)

    if user and verify_password(password, user["password_hash"]):
        password_hash = user["password_hash"]
    else:
        password_hash = hash_password(password)

    with sqlite3.connect("cybershield.db") as conn:

        conn.execute("""
            INSERT INTO users (username, password_hash, role)
            VALUES (?, ?, 'admin')
            ON CONFLICT(username)
            DO UPDATE SET
                password_hash = excluded.password_hash,
                role = 'admin'
        """, (username, password_hash))

    print("Cloud admin account configured successfully.")


if __name__ == "__main__":
    setup_demo_account()
