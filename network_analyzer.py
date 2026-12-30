import csv

protocol_count = {}
ip_count = {}
total_packets = 0
total_bytes = 0

with open("network_logs.csv", "r") as file:

    data = csv.DictReader(file)

    for row in data:

        ip = row["source_ip"]
        protocol = row["protocol"]
        size = int(row["packet_size"])

        total_packets += 1
        total_bytes += size

        if protocol not in protocol_count:
            protocol_count[protocol] = 0

        protocol_count[protocol] += 1

        if ip not in ip_count:
            ip_count[ip] = 0

        ip_count[ip] += 1

print("CYBERSHIELD NETWORK ANALYSIS")
print("-" * 40)

print("Total Packets:", total_packets)
print("Total Bytes:", total_bytes)

print("\nProtocol Analysis:")

for protocol, count in protocol_count.items():
    print(protocol, ":", count)

print("\nIP Traffic Analysis:")

for ip, count in ip_count.items():
    print(ip, ":", count)