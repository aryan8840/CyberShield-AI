from database import create_users_table, create_user
from auth import hash_password
from getpass import getpass

create_users_table()

username = input("Enter username: ").strip()
password = getpass("Enter password: ")

if not username or len(password) < 12:
    print("Username required and password must be at least 12 characters")

else:
    hashed = hash_password(password)

    if create_user(username, hashed):
        print("Account created successfully")

    else:
        print("Username already exists")