
import pandas as pd
from phishing_detector import detect_phishing
from hybrid_engine import detect_threat

passed = 0
total = 0

print("=" * 50)
print("CYBERSHIELD AI MODEL TESTING")
print("=" * 50)

# Phishing Model Testing

print("\n1. Phishing Detection Tests")

urls = [
    "https://google.com",
    "https://github.com",
    "https://www.microsoft.com",
    "https://www.amazon.in",
    "https://www.paypal.com"
]

for url in urls:

    total += 1

    result = detect_phishing(url)

    if result["prediction"] == "LEGITIMATE":
        print(f"[PASS] {url}")
        passed += 1
    else:
        print(f"[FAIL] {url}: {result['prediction']}")


# Network Intrusion Testing

print("\n2. Network Intrusion Detection Tests")

data = pd.read_csv(
    "datasets/KDDTest+.txt",
    header=None
)

attack = data[data[41] == "neptune"].iloc[0]
normal = data[data[41] == "normal"].iloc[0]

cases = [
    (attack, "ATTACK"),
    (normal, "NORMAL")
]

for sample, expected in cases:

    total += 1

    result = detect_threat(sample.iloc[:41].tolist())

    if result["prediction"] == expected:
        print(f"[PASS] Network: {expected}")
        passed += 1
    else:
        print(f"[FAIL] Expected {expected}, "
              f"received {result['prediction']}")


# Hybrid Risk Engine Testing

print("\n3. Hybrid Risk Engine Tests")

for sample, expected in cases:

    total += 1

    result = detect_threat(sample.iloc[:41].tolist())

    required_fields = [
        "prediction",
        "attack_probability",
        "anomaly_detected",
        "anomaly_score",
        "risk_level",
        "agreement",
        "priority",
        "recommended_action",
        "assessment"
    ]

    if all(field in result for field in required_fields):
        print(f"[PASS] Hybrid response: {expected}")
        passed += 1
    else:
        print("[FAIL] Missing response fields")


print("\n" + "=" * 50)
print(f"Tests Passed: {passed}/{total}")
print(f"Success Rate: {passed / total * 100:.2f}%")

raise SystemExit(0 if passed == total else 1)
