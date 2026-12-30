import csv
import json
from datetime import datetime

failed_attempts = {}
alerts = []
invalid_logs = 0

try:

    with open("auth_logs.csv", "r") as file:

        data = csv.DictReader(file)

        for row in data:

            try:

                ip = row["ip"]
                status = row["status"]

                time = datetime.strptime(
                    row["timestamp"],
                    "%Y-%m-%d %H:%M:%S"
                )

                if status not in ["FAILED", "SUCCESS"]:
                    raise ValueError("Invalid login status")

                if status == "FAILED":

                    if ip not in failed_attempts:
                        failed_attempts[ip] = []

                    failed_attempts[ip].append(time)

            except (ValueError, KeyError, TypeError):

                invalid_logs += 1
                print("Warning: Invalid log skipped")


    for ip, times in failed_attempts.items():

        times.sort()

        for i in range(len(times) - 4):

            seconds = (times[i + 4] - times[i]).total_seconds()

            if seconds <= 60:

                alert = {
                    "ip": ip,
                    "attack_type": "Brute Force",
                    "severity": "HIGH",
                    "failed_attempts": 5,
                    "duration_seconds": seconds,
                    "detected_at": str(datetime.now())
                }

                alerts.append(alert)

                print("Threat Detected:", ip)

                break


    with open("alerts.json", "w") as file:

        json.dump(alerts, file, indent=4)

    print("Total Threats:", len(alerts))
    print("Invalid Logs:", invalid_logs)
    print("Alerts Saved Successfully")


except FileNotFoundError:

    print("Error: Security log file not found")

except PermissionError:

    print("Error: File access denied")