
import os
import re
import requests

from ipaddress import ip_address


def check_virustotal(indicator, indicator_type):

    api_key = os.getenv("VT_API_KEY")

    if not api_key:
        return {"error": "API key missing"}

    indicator = indicator.strip().lower()

    endpoints = {
        "ip": "ip_addresses",
        "domain": "domains",
        "hash": "files"
    }

    if indicator_type not in endpoints:
        return {"error": "Invalid indicator type"}

    # Input validation

    if indicator_type == "ip":

        try:
            address = ip_address(indicator)

            if not address.is_global:
                return {"error": "Only public IPs are allowed"}

            indicator = str(address)

        except ValueError:
            return {"error": "Invalid IP address"}

    elif indicator_type == "domain":

        indicator = indicator.rstrip(".")

        pattern = (
            r"(?=.{1,253}$)"
            r"(?:[a-z0-9](?:[a-z0-9-]{0,61}"
            r"[a-z0-9])?\.)+[a-z]{2,63}"
        )

        if not re.fullmatch(pattern, indicator):
            return {"error": "Invalid domain"}

    elif indicator_type == "hash":

        if not re.fullmatch(r"[a-f0-9]{64}", indicator):
            return {"error": "Valid SHA256 hash required"}

    endpoint = endpoints[indicator_type]

    url = (
        f"https://www.virustotal.com/api/v3/"
        f"{endpoint}/{indicator}"
    )

    headers = {
        "x-apikey": api_key
    }

    try:

        response = requests.get(
            url,
            headers=headers,
            timeout=15,
            allow_redirects=False
        )

        if response.status_code == 200:

            attributes = response.json()["data"]["attributes"]

            stats = attributes["last_analysis_stats"]

            malicious = stats.get("malicious", 0)
            suspicious = stats.get("suspicious", 0)

            if malicious > 0:
                risk = "HIGH"

            elif suspicious > 0:
                risk = "MEDIUM"

            else:
                risk = "UNDETERMINED"

            return {
                "indicator": indicator,
                "indicator_type": indicator_type,
                "malicious": malicious,
                "suspicious": suspicious,
                "harmless": stats.get("harmless", 0),
                "undetected": stats.get("undetected", 0),
                "total_engines": sum(stats.values()),
                "risk_level": risk,
                "source": "VirusTotal"
            }

        elif response.status_code == 401:
            return {"error": "Invalid API key"}

        elif response.status_code == 403:
            return {"error": "API access denied"}

        elif response.status_code == 404:
            return {"error": "Report not found"}

        elif response.status_code == 429:
            return {"error": "API rate limit exceeded"}

        else:
            return {
                "error": f"API error: {response.status_code}"
            }

    except requests.RequestException:
        return {"error": "VirusTotal connection failed"}

    except (KeyError, ValueError, TypeError):
        return {"error": "Invalid VirusTotal report"}


if __name__ == "__main__":

    import json

    indicator_type = input(
        "Enter type (ip/domain/hash): "
    ).strip().lower()

    indicator = input(
        "Enter indicator: "
    ).strip()

    result = check_virustotal(
        indicator,
        indicator_type
    )

    print(json.dumps(result, indent=4))
