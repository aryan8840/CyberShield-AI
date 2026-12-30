
from urllib.parse import urlsplit
from ipaddress import ip_address
import math


def extract_features(url):

    url = url.strip()

    if "://" not in url:
        url = "http://" + url

    parsed = urlsplit(url)

    hostname = (parsed.hostname or "").lower()

    if not hostname:
        raise ValueError("Invalid hostname")

    if hostname.startswith("www."):
        hostname = hostname[4:]

    path = parsed.path
    query = parsed.query

    text = hostname + path + query

    suspicious_words = [
        "login", "verify", "secure",
        "update", "bank", "password",
        "account", "confirm", "wallet"
    ]

    try:
        ip_address(hostname)
        has_ip = 1
    except ValueError:
        has_ip = 0

    entropy = 0

    for char in set(hostname):
        probability = hostname.count(char) / len(hostname)
        entropy -= probability * math.log2(probability)

    return {
        "url_length": len(text),
        "hostname_length": len(hostname),
        "path_length": len(path),
        "query_length": len(query),
        "dot_count": text.count("."),
        "hyphen_count": text.count("-"),
        "digit_count": sum(c.isdigit() for c in text),
        "has_at": int("@" in url),
        "has_https": int(parsed.scheme == "https"),
        "has_ip": has_ip,
        "suspicious_words": sum(
            word in text.lower()
            for word in suspicious_words
        ),
        "hostname_dot_count": hostname.count("."),
        "subdomain_count": max(0, hostname.count(".") - 1),
        "slash_count": path.count("/"),
        "query_parameters": len(query.split("&")) if query else 0,
        "hostname_entropy": round(entropy, 4),
        "digit_ratio": round(
            sum(c.isdigit() for c in text) / max(len(text), 1),
            4
        )
    }


if __name__ == "__main__":

    first = extract_features("https://google.com")
    second = extract_features("https://www.google.com")

    print("\nGoogle without WWW:")
    print(first)

    print("\nGoogle with WWW:")
    print(second)

    print("\nTotal Features:", len(first))

    print("Features Identical:", first == second)
