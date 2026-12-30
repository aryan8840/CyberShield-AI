
import requests

url = "http://127.0.0.1:8000/health"

response = requests.get(url, timeout=10)

security_headers = [
    "X-Content-Type-Options",
    "X-Frame-Options",
    "Referrer-Policy",
    "Permissions-Policy"
]

passed = 0

print("CyberShield Security Headers Test")
print("-" * 45)

for header in security_headers:

    value = response.headers.get(header)

    if value:

        print(f"[PASS] {header}: {value}")
        passed += 1

    else:

        print(f"[FAIL] {header}: Missing")

print("-" * 45)

print(f"Security Headers Passed: {passed}/4")
