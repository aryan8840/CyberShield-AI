
from datetime import datetime


# Brute Force Detection

def detect_brute_force(logs):

    failed_logins = {}
    alerts = []

    for log in logs:

        ip = log["ip"]
        status = log["status"].lower()

        if status == "failed":

            timestamp = datetime.fromisoformat(
                log["timestamp"]
            )

            if ip not in failed_logins:
                failed_logins[ip] = []

            failed_logins[ip].append(timestamp)

    for ip, times in failed_logins.items():

        times.sort()

        for i in range(len(times) - 4):

            duration = (
                times[i + 4] - times[i]
            ).total_seconds()

            if duration <= 60:

                alerts.append({
                    "ip": ip,
                    "attack_type": "Brute Force",
                    "severity": "HIGH",
                    "failed_attempts": 5,
                    "duration_seconds": duration
                })

                break

    return {
        "prediction": "ATTACK" if alerts else "NORMAL",
        "total_logs": len(logs),
        "total_alerts": len(alerts),
        "alerts": alerts
    }


# Port Scan Detection

def detect_port_scan(logs):

    connections = {}
    alerts = []

    for log in logs:

        source = log["source_ip"]
        destination = log["destination_ip"]
        port = log["destination_port"]

        key = (source, destination)

        if key not in connections:
            connections[key] = set()

        connections[key].add(port)

    for key, ports in connections.items():

        if len(ports) >= 5:

            alerts.append({
                "source_ip": key[0],
                "destination_ip": key[1],
                "attack_type": "Port Scan",
                "unique_ports": len(ports),
                "severity": "MEDIUM"
            })

    return {
        "prediction": "ATTACK" if alerts else "NORMAL",
        "total_logs": len(logs),
        "total_alerts": len(alerts),
        "alerts": alerts
    }


# DoS Detection

def detect_dos(logs):

    alerts = []

    for log in logs:

        if log["packet_count"] >= 10:

            alerts.append({
                "source_ip": log["source_ip"],
                "destination_ip": log["destination_ip"],
                "attack_type": "Traffic Flood",
                "packet_count": log["packet_count"],
                "severity": "HIGH"
            })

    return {
        "prediction": "ATTACK" if alerts else "NORMAL",
        "total_logs": len(logs),
        "total_alerts": len(alerts),
        "alerts": alerts
    }
