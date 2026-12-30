import csv
import json

threshold = 10
alerts = []

with open("traffic_logs.csv", "r") as file:

    data = csv.DictReader(file)

    for row in data:

        ip = row["source_ip"]
        destination = row["destination_ip"]
        packets = int(row["packet_count"])
        time = row["timestamp"]

        if packets >= threshold:

            alert = {
                "ip": ip,
                "destination_ip": destination,
                "attack_type": "Traffic Flood",
                "severity": "HIGH",
                "packets_per_second": packets,
                "timestamp": time
            }

            alerts.append(alert)

            print("Potential Traffic Flood:", ip)

with open("dos_alerts.json", "w") as file:
    json.dump(alerts, file, indent=4)

print("Total Alerts:", len(alerts))
print("DoS Alerts Saved Successfully")