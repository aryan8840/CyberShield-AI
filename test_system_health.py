
import requests

BASE_URL = "http://127.0.0.1:8000"

tests = [
    ("/health", 200),
    ("/login", 200),
    ("/docs", 200),
    ("/openapi.json", 200),
    ("/dashboard", 307),
    ("/alerts", 401),
    ("/statistics", 401),
    ("/analytics/daily", 401),
    ("/prevention/blocklist", 401),
    ("/prevention/history", 401)
]

passed = 0

print("=" * 55)
print("CYBERSHIELD SYSTEM HEALTH TEST")
print("=" * 55)

for endpoint, expected in tests:

    try:

        response = requests.get(
            BASE_URL + endpoint,
            timeout=10,
            allow_redirects=False
        )

        if response.status_code == expected:

            print(f"[PASS] {endpoint} - {response.status_code}")
            passed += 1

        else:

            print(f"[FAIL] {endpoint}")
            print("Expected:", expected)
            print("Received:", response.status_code)

    except requests.RequestException as error:

        print(f"[ERROR] {endpoint}: {error}")

print("=" * 55)
print(f"Tests Passed: {passed}/{len(tests)}")
print(f"Success Rate: {passed / len(tests) * 100:.2f}%")

raise SystemExit(0 if passed == len(tests) else 1)
