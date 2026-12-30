import requests
import time

url = "http://127.0.0.1:8000/detect/virustotal"

data = {
    "indicator": "google.com",
    "indicator_type": "domain"
}

for i in range(1, 7):

    response = requests.post(url, json=data, timeout=10)

    if response.status_code == 429:
        print(f"Request {i}: RATE LIMIT ACTIVE")

    elif response.status_code == 401:
        print(f"Request {i}: Authentication Required")

    else:
        print(f"Request {i}: {response.status_code}")

    time.sleep(0.5)