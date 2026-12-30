
from risk_engine import assess_risk

cases = [
    (True, True, "HIGH", 1, "BOTH_MODELS"),
    (True, False, "MEDIUM", 2, "RANDOM_FOREST_ONLY"),
    (False, True, "MEDIUM", 2, "ISOLATION_FOREST_ONLY"),
    (False, False, "LOW", 3, "NEITHER_MODEL")
]

passed = 0

print("CyberShield Risk Engine Testing")
print("=" * 45)

for i, case in enumerate(cases, 1):

    rf, anomaly, risk, priority, agreement = case

    result = assess_risk(rf, anomaly)

    if (
        result["risk_level"] == risk
        and result["priority"] == priority
        and result["agreement"] == agreement
    ):
        print(f"[PASS] Test {i}: {risk}")
        passed += 1

    else:
        print(f"[FAIL] Test {i}: {result}")

print("=" * 45)
print(f"Tests Passed: {passed}/{len(cases)}")
