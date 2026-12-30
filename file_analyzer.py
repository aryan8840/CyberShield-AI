import hashlib
from pathlib import Path


def analyze_file(filename, content):

    extension = Path(filename).suffix.lower()

    suspicious_extensions = [
        ".exe", ".bat", ".cmd", ".scr",
        ".vbs", ".ps1", ".msi", ".dll",
        ".js", ".jar", ".hta"
    ]

    indicators = []
    risk_score = 0

    if extension in suspicious_extensions:

        indicators.append("Potentially risky file extension")
        risk_score += 40

    extensions = Path(filename).suffixes

    if len(extensions) >= 2 and extension in suspicious_extensions:

        indicators.append("Suspicious double extension")
        risk_score += 30

    if content.startswith(b"MZ"):

        indicators.append("Windows executable signature")
        risk_score += 30

    if risk_score >= 70:
        risk_level = "HIGH"

    elif risk_score >= 40:
        risk_level = "MEDIUM"

    else:
        risk_level = "LOW"

    return {
        "filename": filename,
        "file_size": len(content),
        "extension": extension,
        "md5": hashlib.md5(content).hexdigest(),
        "sha1": hashlib.sha1(content).hexdigest(),
        "sha256": hashlib.sha256(content).hexdigest(),
        "risk_score": risk_score,
        "risk_level": risk_level,
        "indicators": indicators,
        "prediction": "SUSPICIOUS" if risk_score >= 40 else "NO_INDICATORS"
    }


if __name__ == "__main__":

    result = analyze_file(
        "invoice.pdf.exe",
        b"Sample testing content"
    )

    for key, value in result.items():
        print(key, ":", value)