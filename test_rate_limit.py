
import requests
import time

url = "http://127.0.0.1:8000/login"

data = {
    "username": "test_user",
    "password": "wrong_password"
}

print("CyberShield Security Test")
print("-" * 40)

for i in range(1, 9):

    response = requests.post(
        url,
        json=data,
        timeout=10,
        allow_redirects=False
    )

    if response.status_code == 401:

        print(f"Attempt {i}: Invalid Credentials")

    elif response.status_code == 429:

        print(f"Attempt {i}: BLOCKED BY RATE LIMITER")

    else:

        print(f"Attempt {i}: {response.status_code}")

    time.sleep(0.5)

print("-" * 40)
print("Security Test Completed")
