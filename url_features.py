from urllib.parse import urlparse
import ipaddress


def extract_features(url):

    if "://" not in url:
        url = "http://" + url

    parsed = urlparse(url)
    hostname = parsed.hostname or ""

    suspicious_words = [
        "login", "verify", "secure",
        "update", "bank", "password",
        "account", "confirm"
    ]

    suspicious_count = 0

    for word in suspicious_words:
        if word in url.lower():
            suspicious_count += 1

    try:
        ipaddress.ip_address(hostname)
        has_ip = 1
    except ValueError:
        has_ip = 0

    features = {
        "url_length": len(url),
        "dot_count": url.count("."),
        "hyphen_count": url.count("-"),
        "has_at": int("@" in url),
        "has_https": int(parsed.scheme == "https"),
        "suspicious_words": suspicious_count,
        "has_ip": has_ip,
        "digit_count": sum(c.isdigit() for c in url),
        "hostname_dot_count": hostname.count(".")
    }

    return features


if __name__ == "__main__":

    url = input("Enter URL: ")

    result = extract_features(url)

    print("\nCYBERSHIELD URL ANALYZER")
    print("-" * 40)

    for key, value in result.items():
        print(key, ":", value)