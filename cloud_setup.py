import os
from database import create_users_table, create_user, get_user
from auth import hash_password


def setup_demo_account():

    username = os.getenv("DEMO_USERNAME", "").strip()
    password = os.getenv("DEMO_PASSWORD", "")

    if not username or len(password) < 12:
        raise RuntimeError(
            "Valid demo credentials are required."
        )

    create_users_table()

    if get_user(username):
        print("Demo account already exists.")
        return

    if not create_user(username, hash_password(password)):
        raise RuntimeError("Demo account creation failed.")

    print("Demo account created successfully.")


if __name__ == "__main__":
    setup_demo_account()
