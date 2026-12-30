import csv
from datetime import datetime

def detect_threat(attempts):

    if attempts >= 10:
        return "HIGH RISK"

    elif attempts >= 5:
        return "MEDIUM RISK"

    else:
        return "LOW RISK"


with open("security_logs.csv", "r") as file:

    data = csv.DictReader(file)

    with open("security_report.txt", "w") as report:

        report.write("CYBERSHIELD SECURITY REPORT\n")
        report.write(str(datetime.now()) + "\n")
        report.write("-" * 50 + "\n")

        for row in data:

            ip = row["ip"]
            attempts = int(row["failed_attempts"])

            risk = detect_threat(attempts)

            result = f"{ip} | {attempts} | {risk}"

            print(result)
            report.write(result + "\n")

print("Security Report Generated Successfully")