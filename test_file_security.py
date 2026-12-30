
import requests
from getpass import getpass

BASE_URL = "http://127.0.0.1:8000"

session = requests.Session()

username = input("Enter username: ")
password = getpass("Enter password: ")

login = session.post(
    BASE_URL + "/login",
    json={
        "username": username,
        "password": password
    },
    allow_redirects=False,
    timeout=10
)

if login.status_code != 303:
    print("Login failed:", login.status_code)
    raise SystemExit(1)

tests = [
    (
        "Empty File",
        "/detect/file",
        "empty.txt",
        b"",
        {}
    ),
    (
        "Oversized File",
        "/detect/file",
        "large.txt",
        b"A" * (6 * 1024 * 1024),
        {}
    ),
    (
        "Invalid CSV Extension",
        "/upload/logs",
        "sample.txt",
        b"sample data",
        {"detection_type": "brute-force"}
    ),
    (
        "Invalid CSV Columns",
        "/upload/logs",
        "invalid.csv",
        b"name,age\nTest,20",
        {"detection_type": "brute-force"}
    ),
    (
        "Oversized CSV",
        "/upload/logs",
        "large.csv",
        b"A" * (2 * 1024 * 1024),
        {"detection_type": "brute-force"}
    )
]

passed = 0

print("\nCyberShield File Security Test")
print("-" * 45)

for name, endpoint, filename, content, data in tests:

    response = session.post(
        BASE_URL + endpoint,
        files={
            "file": (filename, content)
        },
        data=data,
        timeout=30
    )

    if response.status_code in [400, 413, 422]:
        print(f"[PASS] {name}")
        passed += 1

    else:
        print(f"[REVIEW] {name}: {response.status_code}")

print("-" * 45)
print(f"Tests Passed: {passed}/{len(tests)}")
