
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
        "Empty URL",
        "/detect/phishing",
        {"url": ""}
    ),
    (
        "Invalid IP",
        "/prevention/block",
        {"ip": "999.999.999.999", "reason": "Test"}
    ),
    (
        "Invalid network features",
        "/detect/network",
        {"network_data": [1, 2, 3]}
    ),
    (
        "Empty login logs",
        "/detect/brute-force",
        {"logs": []}
    ),
    (
        "Invalid port number",
        "/detect/port-scan",
        {"logs": [{
            "source_ip": "192.0.2.10",
            "destination_ip": "203.0.113.50",
            "destination_port": 99999
        }]}
    ),
    (
        "Negative packet count",
        "/detect/dos",
        {"logs": [{
            "source_ip": "192.0.2.10",
            "destination_ip": "203.0.113.50",
            "packet_count": -50
        }]}
    )
]

passed = 0

print("\nCyberShield Input Validation Test")
print("-" * 45)

for name, endpoint, data in tests:

    response = session.post(
        BASE_URL + endpoint,
        json=data,
        timeout=10
    )

    if response.status_code in [400, 422]:
        print(f"[PASS] {name}")
        passed += 1

    else:
        print(f"[REVIEW] {name}: {response.status_code}")

print("-" * 45)
print(f"Tests Passed: {passed}/{len(tests)}")
