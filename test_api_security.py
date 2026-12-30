
import requests

BASE_URL = "http://127.0.0.1:8000"

endpoints = [
    "/alerts",
    "/statistics",
    "/analytics/daily",
    "/prevention/blocklist",
    "/prevention/history",
    "/prevention/auto-response/status"
]

passed = 0

print("CyberShield API Security Test")
print("-" * 50)

for endpoint in endpoints:

    response = requests.get(
        BASE_URL + endpoint,
        timeout=10,
        allow_redirects=False
    )

    if response.status_code == 401:
        print(f"[PASS] {endpoint} - Protected")
        passed += 1

    else:
        print(f"[FAIL] {endpoint} - {response.status_code}")

print("-" * 50)
print(f"Security Tests Passed: {passed}/{len(endpoints)}")

