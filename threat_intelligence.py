import json
import re
import ipaddress


def check_reputation(indicator, indicator_type):

    indicator = indicator.strip().lower()

    with open("threat_intelligence.json", "r") as file:
        database = json.load(file)

    categories = {
        "ip": "malicious_ips",
        "domain": "malicious_domains",
        "hash": "malicious_hashes"
    }

    if indicator_type not in categories:
        raise ValueError("Invalid indicator type")

    if indicator_type == "ip":
        indicator = str(ipaddress.ip_address(indicator))

    elif indicator_type == "hash":
        if not re.fullmatch(r"[a-f0-9]{64}", indicator):
            raise ValueError("Invalid SHA-256 hash")

    elif indicator_type == "domain":
        indicator = indicator.rstrip(".")

        if not re.fullmatch(r"[a-z0-9.-]+\.[a-z]{2,}", indicator):
            raise ValueError("Invalid domain")

    threat_list = database[categories[indicator_type]]

    detected = indicator in threat_list

    return {
        "indicator": indicator,
        "indicator_type": indicator_type,
        "prediction": "MATCH_FOUND" if detected else "UNKNOWN",
        "risk_level": "HIGH" if detected else "UNDETERMINED",
        "source": "CyberShield Demo Threat Database"
    }


if __name__ == "__main__":

    result = check_reputation(
        "192.0.2.100",
        "ip"
    )

    for key, value in result.items():
        print(key, ":", value)