# PROJECT 002: PYTHON NETWORK TRAFFIC ANALYSER

import csv

# Detection setting
threshold = 3

# Reset analysis statistics
total_connections = 0
valid_records = 0
invalid_records = 0
total_records = 0

connection_counts = {
    "ALLOWED": 0,
    "DENIED": 0
}

source_counts = {}
denied_by_ip = {}

# Read network traffic data
with open("/content/test_sample_traffic.csv", "r", encoding="utf-8", newline="") as file:
    reader = csv.DictReader(file)

    for row in reader:
        total_records += 1  # Count every row first

        ip_address = (row.get("source_ip") or "").strip()
        status = (row.get("connection_status") or "").strip().upper()

        # Validate IP address
        if not ip_address:
            invalid_records += 1
            continue

        # Validate connection status
        if status not in connection_counts:
            invalid_records += 1
            continue

        # Count valid records
        valid_records += 1
        total_connections += 1

        # Count connection statuses
        connection_counts[status] += 1

        # Count connections by source IP
        source_counts[ip_address] = source_counts.get(ip_address, 0) + 1

        # Count denied connections by source IP
        if status == "DENIED":
            denied_by_ip[ip_address] = denied_by_ip.get(ip_address, 0) + 1

# Prepare security report
report = [
    "NETWORK TRAFFIC ANALYSIS REPORT",
    "===============================",
    f"Detection threshold: {threshold}",
    f"Total CSV records: {total_records}",
    f"Valid records: {valid_records}",
    f"Invalid records: {invalid_records}",
    f"Analysed connections: {total_connections}",
    f"Allowed connections: {connection_counts['ALLOWED']}",
    f"Denied connections: {connection_counts['DENIED']}",
    "",
    "CONNECTIONS BY SOURCE IP",
    "------------------------",
]

for ip_address, count in source_counts.items():
    report.append(f"{ip_address}: {count}")

report.extend([
    "",
    "DENIED CONNECTIONS BY SOURCE IP",
    "--------------------------------",
])

for ip_address, count in denied_by_ip.items():
    report.append(f"{ip_address}: {count}")

report.extend([
    "",
    "SUSPICIOUS ACTIVITY DETECTION",
    "---------------------",
])

suspicious_count = 0

for ip_address, count in denied_by_ip.items():
    if count >= threshold:
        suspicious_count += 1
        report.append(f"{ip_address} - {count} denied connections")
        report.append("Status: POTENTIALLY SUSPICIOUS")

if suspicious_count == 0:
    report.append("No suspicious activity detected.")

report.extend([
    "",
    f"Total suspicious IP addresses: {suspicious_count}",
])

# Display security report
for line in report:
    print(line)

# Save security report
with open("report.txt", "w", encoding="utf-8") as file:
    for line in report:
        file.write(line + "\n")

print("\nReport saved successfully!")
