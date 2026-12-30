
from prevention_engine import create_blocklist, block_ip
from ipaddress import ip_address


def automatic_response(alerts, enabled=False):

    actions = []

    if not enabled:
        return {
            "mode": "SIMULATION",
            "status": "DISABLED",
            "actions": actions
        }

    for alert in alerts:

        severity = alert.get("severity", "").upper()

        ip = alert.get("source_ip") or alert.get("ip")

        attack_type = alert.get(
            "attack_type", "Unknown Threat"
        )

        if not ip:
            continue

        try:
            ip = str(ip_address(ip))

        except ValueError:
            continue

        if severity == "HIGH":

            reason = "Automatic Response: " + attack_type

            result = block_ip(ip, reason)

            actions.append({

                "ip": ip,

                "attack_type": attack_type,

                "severity": severity,

                "action": result["status"]

            })

        else:

            actions.append({

                "ip": ip,

                "attack_type": attack_type,

                "severity": severity,

                "action": "MONITOR_ONLY"

            })

    return {

        "mode": "SIMULATION",

        "status": "COMPLETED",

        "total_actions": len(actions),

        "actions": actions

    }


if __name__ == "__main__":

    create_blocklist()

    sample_alerts = [

        {
            "ip": "192.0.2.150",
            "attack_type": "Brute Force",
            "severity": "HIGH"
        },

        {
            "source_ip": "192.0.2.151",
            "attack_type": "Port Scan",
            "severity": "MEDIUM"
        }

    ]

    import json

    result = automatic_response(
        sample_alerts,
        enabled=True
    )

    print(json.dumps(result, indent=4))
