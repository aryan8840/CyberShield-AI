import joblib
import pandas as pd

model = joblib.load("cybershield_model.pkl")

print("CYBERSHIELD AI THREAT DETECTOR")
print("-" * 40)

try:
    failed = int(input("Enter failed login attempts: "))
    packets = int(input("Enter packets per second: "))
    ports = int(input("Enter unique ports: "))

    if min(failed, packets, ports) < 0:
        raise ValueError("Negative values are not allowed")

    data = pd.DataFrame({
        "failed_logins": [failed],
        "packets_per_second": [packets],
        "unique_ports": [ports]
    })

    result = model.predict(data)[0]

    print("\nPrediction:", result)

    if result == "ATTACK":
        print("ALERT: Potential Cyber Threat Detected")
    else:
        print("Network Activity is Normal")

except ValueError:
    print("Error: Enter valid non-negative integers")