# PROJECT 002: PYTHON NETWORK TRAFFIC ANALYSER

import csv

# Detection setting
threshold = 3

# Reset analysis statistics
total_connections = 0

connection_counts = {
    "ALLOWED": 0,
    "DENIED": 0
}

source_counts = {}
denied_by_ip = {}

# Read network traffic data
with open("/content/sample_traffic.csv", "r") as file:

    reader = csv.DictReader(file)

    for row in reader:

        ip_address = row["source_ip"].strip()
        status = row["connection_status"].strip().upper()

        # Skip records with missing IP or invalid status
        if not ip_address or status not in connection_counts:
            continue

        total_connections += 1

        # Count connection statuses
        connection_counts[status] += 1

        # Count connections by source IP
        if ip_address not in source_counts:
            source_counts[ip_address] = 0

        source_counts[ip_address] += 1

        # Count denied connections by source IP
        if status == "DENIED":

            if ip_address not in denied_by_ip:
                denied_by_ip[ip_address] = 0

            denied_by_ip[ip_address] += 1

# Prepare security report
report = []

report.append("NETWORK TRAFFIC ANALYSIS REPORT")
report.append("===============================")
report.append(f"Detection threshold: {threshold}")
report.append(f"Total connections: {total_connections}")
report.append(f"Allowed connections: {connection_counts['ALLOWED']}")
report.append(f"Denied connections: {connection_counts['DENIED']}")

report.append("")
report.append("CONNECTIONS BY SOURCE IP")
report.append("------------------------")

for ip_address, count in source_counts.items():
    report.append(f"{ip_address}: {count}")

report.append("")
report.append("DENIED CONNECTIONS BY SOURCE IP")
report.append("--------------------------------")

for ip_address, count in denied_by_ip.items():
    report.append(f"{ip_address}: {count}")

report.append("")
report.append("SUSPICIOUS ACTIVITY DETECTION")
report.append("-----------------------------")

suspicious_count = 0

for ip_address, count in denied_by_ip.items():

    if count >= threshold:
        suspicious_count += 1

        report.append(
            f"{ip_address} - {count} denied connections"
        )
        report.append("Status: POTENTIALLY SUSPICIOUS")

if suspicious_count == 0:
    report.append("No suspicious activity detected.")

report.append("")
report.append(
    f"Total suspicious IP addresses: {suspicious_count}"
)

# Display security report
for line in report:
    print(line)

# Save security report
with open("/content/report.txt", "w") as file:

    for line in report:
        file.write(line + "\n")

print("\nReport saved successfully!")
