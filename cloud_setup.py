import os
import sqlite3

from database import create_users_table, get_user
from auth import hash_password, verify_password


def setup_demo_account():

    username = os.getenv("DEMO_USERNAME", "").strip()
    password = os.getenv("DEMO_PASSWORD", "")

    if not username or not 12 <= len(password) <= 256:
        raise RuntimeError("Valid admin credentials are required.")

    create_users_table()

    user = get_user(username)

    if user and verify_password(password, user["password_hash"]):
        print("Admin account already configured.")
        return

    password_hash = hash_password(password)

    with sqlite3.connect("cybershield.db") as conn:

        conn.execute("""
            INSERT INTO users (username, password_hash)
            VALUES (?, ?)
            ON CONFLICT(username)
            DO UPDATE SET password_hash = excluded.password_hash
        """, (username, password_hash))

    print("Admin credentials synchronized successfully.")


if __name__ == "__main__":
    setup_demo_account()
