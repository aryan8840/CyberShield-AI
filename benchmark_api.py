
import requests
import time
import statistics
import pandas as pd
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

data = pd.read_csv(
    "datasets/KDDTest+.txt",
    header=None
)

sample = [
    value.item() if hasattr(value, "item") else value
    for value in data.iloc[0, :41].tolist()
]


def benchmark(name, endpoint, payload=None):

    times = []

    for i in range(5):

        start = time.perf_counter()

        if payload is None:
            response = session.get(
                BASE_URL + endpoint,
                timeout=15
            )
        else:
            response = session.post(
                BASE_URL + endpoint,
                json=payload,
                timeout=15
            )

        elapsed = (time.perf_counter() - start) * 1000

        if response.status_code == 200:
            times.append(elapsed)
        else:
            print("Request failed:", response.status_code)

    print("\n" + name)
    print("-" * 40)

    print("Successful Requests:", len(times), "/ 5")

    if times:
        print("Average:", round(statistics.mean(times), 2), "ms")
        print("Minimum:", round(min(times), 2), "ms")
        print("Maximum:", round(max(times), 2), "ms")


print("\nCYBERSHIELD API BENCHMARK")

benchmark("Health API", "/health")

benchmark("Statistics API", "/statistics")

benchmark(
    "Phishing Detection API",
    "/detect/phishing",
    {"url": "https://google.com"}
)

benchmark(
    "Hybrid Network Detection API",
    "/detect/network",
    {"network_data": sample}
)

benchmark("Alerts API", "/alerts")

print("\nAPI Benchmark Completed!")
