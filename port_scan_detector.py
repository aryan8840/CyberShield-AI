import csv
import json

port_activity = {}
alerts = []

with open("network_logs.csv", "r") as file:

    data = csv.DictReader(file)

    for row in data:

        if row["protocol"] not in ["TCP", "UDP"]:
            continue

        source = row["source_ip"]
        destination = row["destination_ip"]
        port = int(row["destination_port"])

        connection = (source, destination)

        if connection not in port_activity:
            port_activity[connection] = set()

        port_activity[connection].add(port)

print("CYBERSHIELD PORT SCAN DETECTOR")
print("-" * 40)

for connection, ports in port_activity.items():

    if len(ports) >= 5:

        alert = {
            "ip": connection[0],
            "destination_ip": connection[1],
            "attack_type": "Port Scan",
            "severity": "MEDIUM",
            "unique_ports": len(ports)
        }

        alerts.append(alert)

        print("ALERT: Potential Port Scan")
        print("Source IP:", connection[0])
        print("Destination IP:", connection[1])
        print("Unique Ports:", len(ports))
        print("Ports:", sorted(ports))
        print("-" * 40)

with open("port_alerts.json", "w") as file:
    json.dump(alerts, file, indent=4)

print("Total Alerts:", len(alerts))
print("Port Scan Alerts Saved Successfully")