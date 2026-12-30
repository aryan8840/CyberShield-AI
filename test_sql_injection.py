
import requests

url = "http://127.0.0.1:8000/login"

test_inputs = [
    "'",
    "' OR '1'='1",
    "admin' --"
]

passed = 0

print("CyberShield SQL Injection Test")
print("-" * 40)

for i, username in enumerate(test_inputs, 1):

    response = requests.post(
        url,
        json={
            "username": username,
            "password": "invalid_password"
        },
        timeout=10,
        allow_redirects=False
    )

    if response.status_code == 401:

        print(f"Test {i}: PASS - Login Rejected")
        passed += 1

    elif response.status_code == 429:

        print(f"Test {i}: INCONCLUSIVE - Rate Limited")

    else:

        print(f"Test {i}: REVIEW - {response.status_code}")

print("-" * 40)
print(f"Tests Passed: {passed}/{len(test_inputs)}")
