import json
from datetime import datetime

all_alerts = []

files = [
    "alerts.json",
    "port_alerts.json",
    "dos_alerts.json"
]

for filename in files:

    try:
        with open(filename, "r") as file:
            data = json.load(file)
            all_alerts.extend(data)

    except FileNotFoundError:
        print("Missing File:", filename)

    except json.JSONDecodeError:
        print("Invalid JSON:", filename)

high = 0
medium = 0
low = 0

for alert in all_alerts:

    if alert["severity"] == "HIGH":
        high += 1

    elif alert["severity"] == "MEDIUM":
        medium += 1

    elif alert["severity"] == "LOW":
        low += 1

report = {
    "generated_at": str(datetime.now()),
    "total_alerts": len(all_alerts),
    "high_risk": high,
    "medium_risk": medium,
    "low_risk": low,
    "alerts": all_alerts
}

with open("unified_alerts.json", "w") as file:
    json.dump(report, file, indent=4)

print("CYBERSHIELD UNIFIED SECURITY REPORT")
print("-" * 40)
print("Total Alerts:", len(all_alerts))
print("High Risk:", high)
print("Medium Risk:", medium)
print("Low Risk:", low)
print("Report Generated Successfully")