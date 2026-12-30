
import requests
from getpass import getpass

BASE_URL = "http://127.0.0.1:8000"

session = requests.Session()

username = input("Admin username: ")
password = getpass("Admin password: ")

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
    ("Empty URL", "/detect/phishing",
     {"url": ""}, [400, 422]),

    ("Invalid URL", "/detect/phishing",
     {"url": "invalid url"}, [400, 422]),

    ("Invalid network data", "/detect/network",
     {"network_data": [1, 2, 3]}, [400, 422]),

    ("Empty brute force logs", "/detect/brute-force",
     {"logs": []}, [400, 422]),

    ("Empty port scan logs", "/detect/port-scan",
     {"logs": []}, [400, 422]),

    ("Empty DoS logs", "/detect/dos",
     {"logs": []}, [400, 422]),

    ("Invalid IP address", "/prevention/block",
     {"ip": "999.999.999.999",
      "reason": "Testing"}, [400, 422]),

    ("Missing request fields", "/detect/phishing",
     {}, [422]),

    ("Unknown API endpoint", "/unknown-endpoint",
     {}, [404])
]

passed = 0

print("\nCYBERSHIELD ERROR HANDLING TEST")
print("=" * 50)

for name, endpoint, payload, expected in tests:

    try:

        response = session.post(
            BASE_URL + endpoint,
            json=payload,
            timeout=10
        )

        if response.status_code in expected:
            print(f"[PASS] {name}: {response.status_code}")
            passed += 1
        else:
            print(f"[FAIL] {name}: {response.status_code}")

    except requests.RequestException as error:

        print(f"[ERROR] {name}: {error}")

# Verify server is still running

try:

    health = session.get(
        BASE_URL + "/health",
        timeout=10
    )

    if health.status_code == 200:
        print("[PASS] Server remains healthy")
        passed += 1
    else:
        print("[FAIL] Server health check")

except requests.RequestException:
    print("[FAIL] Server unavailable")

total = len(tests) + 1

print("=" * 50)
print(f"Tests Passed: {passed}/{total}")
print(f"Success Rate: {passed / total * 100:.2f}%")

raise SystemExit(0 if passed == total else 1)
