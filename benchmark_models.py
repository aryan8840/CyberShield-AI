
import time
import statistics
from pathlib import Path

start = time.perf_counter()

import pandas as pd
from phishing_detector import detect_phishing
from hybrid_engine import detect_threat

loading_time = time.perf_counter() - start

print("=" * 50)
print("CYBERSHIELD PERFORMANCE BENCHMARK")
print("=" * 50)

print("\nModel Import and Loading Time:")
print(round(loading_time, 3), "seconds")

# Phishing detection benchmark

phishing_times = []

for i in range(30):

    start = time.perf_counter()

    detect_phishing("https://google.com")

    elapsed = time.perf_counter() - start

    phishing_times.append(elapsed * 1000)

print("\nPHISHING DETECTION")
print("-" * 40)

print("Total Tests:", len(phishing_times))
print("Average Time:",
      round(statistics.mean(phishing_times), 2), "ms")
print("Minimum Time:",
      round(min(phishing_times), 2), "ms")
print("Maximum Time:",
      round(max(phishing_times), 2), "ms")

# Network detection benchmark

data = pd.read_csv(
    "datasets/KDDTest+.txt",
    header=None
)

network_times = []

for i in range(30):

    sample = data.iloc[i, :41].tolist()

    start = time.perf_counter()

    detect_threat(sample)

    elapsed = time.perf_counter() - start

    network_times.append(elapsed * 1000)

print("\nHYBRID NETWORK DETECTION")
print("-" * 40)

print("Total Tests:", len(network_times))
print("Average Time:",
      round(statistics.mean(network_times), 2), "ms")
print("Minimum Time:",
      round(min(network_times), 2), "ms")
print("Maximum Time:",
      round(max(network_times), 2), "ms")

# Model file sizes

print("\nMODEL FILE SIZES")
print("-" * 40)

total_size = 0

for file in Path("models").glob("*.pkl"):

    size = file.stat().st_size / (1024 * 1024)

    total_size += size

    print(file.name, ":", round(size, 2), "MB")

print("\nTotal Model Size:",
      round(total_size, 2), "MB")

print("\nBenchmark Completed!")
