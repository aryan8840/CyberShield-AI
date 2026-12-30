
import requests
from getpass import getpass

BASE_URL = "http://127.0.0.1:8000"

session = requests.Session()

passed = 0
total = 0


def check(name, condition):

    global passed, total

    total += 1

    if condition:
        print(f"[PASS] {name}")
        passed += 1
    else:
        print(f"[FAIL] {name}")


print("CYBERSHIELD AUTHENTICATION TEST")
print("=" * 50)

username = input("Enter admin username: ")
password = getpass("Enter admin password: ")

# Test 1: Unauthorized access

response = session.get(
    BASE_URL + "/statistics", timeout=10
)

check("Unauthorized access blocked",
      response.status_code == 401)


# Test 2: Invalid credentials

response = session.post(
    BASE_URL + "/login",
    json={
        "username": username,
        "password": "invalid_test_password"
    },
    allow_redirects=False,
    timeout=10
)

check("Invalid credentials rejected",
      response.status_code == 401)


# Test 3: Valid login

response = session.post(
    BASE_URL + "/login",
    json={
        "username": username,
        "password": password
    },
    allow_redirects=False,
    timeout=10
)

check("Valid login successful",
      response.status_code == 303)


# Test 4: Authentication cookie

check("Authentication cookie generated",
      "access_token" in session.cookies)


# Test 5: HttpOnly cookie

cookie = response.headers.get("Set-Cookie", "")

check("HttpOnly cookie enabled",
      "httponly" in cookie.lower())


# Test 6: SameSite protection

check("SameSite protection enabled",
      "samesite=strict" in cookie.lower())


# Test 7: Authenticated access

response = session.get(
    BASE_URL + "/statistics", timeout=10
)

check("Authenticated API access",
      response.status_code == 200)


# Test 8: Logout

response = session.post(
    BASE_URL + "/logout",
    allow_redirects=False,
    timeout=10
)

check("Logout successful",
      response.status_code in [200, 303, 307])


# Test 9: Cookie removal

check("Authentication cookie removed",
      "access_token" not in session.cookies)


# Test 10: Access after logout

response = session.get(
    BASE_URL + "/statistics", timeout=10
)

check("Access blocked after logout",
      response.status_code == 401)


print("=" * 50)
print(f"Tests Passed: {passed}/{total}")
print(f"Success Rate: {passed / total * 100:.2f}%")

raise SystemExit(0 if passed == total else 1)
