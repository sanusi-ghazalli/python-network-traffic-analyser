
# Python Network Traffic Analyser

A beginner-friendly Python cybersecurity project that analyses network traffic records, counts connection activity and identifies potentially suspicious source IP addresses.

## Project Objectives

The goal of this project is to practise Python programming and basic cybersecurity analysis using sample network traffic data.

## Features

- Reads network traffic records from a CSV file.
- Counts allowed and denied connections.
- Tracks connections by source IP address.
- Counts denied connections by source IP.
- Identifies potentially suspicious IP addresses using a configurable detection threshold.
- Generates and saves a security analysis report.

## Technologies Used

- Python
- CSV file handling
- Python dictionaries and loops
- Conditional statements
- Google Colab

## Project Structure

```text
python-network-traffic-analyser/
├── README.md
├── analyser.py
├── report.txt
├── security_analysis_report_02.ipynb
└── logs/
    └── sample_traffic.csv
```

## How to Run

1. Make sure Python 3 is installed.
2. Download or clone this repository.
3. Open a terminal in the project folder.
4. Run the following command:

```bash
python analyser.py
```

The programme reads `logs/sample_traffic.csv`, displays the analysis results and generates `report.txt`.

## Detection Logic

The analyser uses a configurable threshold to identify source IP addresses with repeated denied connections.

For example, with a threshold of 3, an IP address with 3 or more denied connections is flagged as potentially suspicious.

Being flagged does not confirm malicious activity. Further investigation is required.

## Project Scope and Limitations

- Uses fictional sample network traffic records.
- Analyses CSV data rather than capturing live network traffic.
- Uses denied connection counts as a basic detection indicator.
- Does not confirm whether an IP address is malicious.
- Does not perform automatic IP blocking or intrusion prevention.

## Learning Outcomes

Through this project, I practised:

- Reading and processing CSV files using Python.
- Working with dictionaries and loops.
- Counting network connections and analysing source IP addresses.
- Applying conditional logic and configurable detection thresholds.
- Generating a security analysis report.
