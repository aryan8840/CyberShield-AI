import csv

failed_logins = {}
successful_logins = {}

with open("auth_logs.csv", "r") as file:

    data = csv.DictReader(file)

    for row in data:

        ip = row["ip"]
        status = row["status"]

        if ip not in failed_logins:
            failed_logins[ip] = 0
            successful_logins[ip] = 0

        if status == "FAILED":
            failed_logins[ip] += 1

        elif status == "SUCCESS":
            successful_logins[ip] += 1

print("CYBERSHIELD IP ANALYSIS")
print("------------------------------")

for ip in failed_logins:

    print("IP Address:", ip)
    print("Failed Logins:", failed_logins[ip])
    print("Successful Logins:", successful_logins[ip])
    print("------------------------------")