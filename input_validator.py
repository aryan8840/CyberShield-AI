
from urllib.parse import urlsplit
from ipaddress import ip_address
import re


def validate_url(url):

    url = url.strip()

    if not url or len(url) > 4096:
        raise ValueError("Invalid URL length")

    if any(c.isspace() or ord(c) < 32 for c in url):
        raise ValueError("Invalid characters in URL")

    if any(c in url for c in '<>"\\'):
        raise ValueError("Invalid characters in URL")

    if "://" not in url:
        url = "https://" + url

    parsed = urlsplit(url)

    if parsed.scheme not in ["http", "https"]:
        raise ValueError("Only HTTP and HTTPS are allowed")

    hostname = parsed.hostname

    if not hostname:
        raise ValueError("Invalid hostname")

    try:
        ip_address(hostname)

    except ValueError:

        pattern = (
            r"(?=.{1,253}$)"
            r"(?:[a-zA-Z0-9]"
            r"(?:[a-zA-Z0-9-]{0,61}"
            r"[a-zA-Z0-9])?\.)+"
            r"[a-zA-Z]{2,63}"
        )

        if not re.fullmatch(pattern, hostname):
            raise ValueError("Invalid domain name")

    port = parsed.port

    return url


if __name__ == "__main__":

    samples = [
        "https://google.com",
        "example.com",
        "https://192.0.2.10",
        "ftp://example.com",
        "<script>alert(1)</script>",
        "https://",
        "hello world",
        "https://999.999.999.999"
    ]

    for sample in samples:

        try:
            result = validate_url(sample)
            print(f"ACCEPTED: {result}")

        except ValueError:
            print(f"REJECTED: {sample}")
