# Python Network Traffic Analyser

This is my second Python cybersecurity portfolio project. I built it to practise Python programming and learn how to analyse network traffic using sample data.

The project focuses on counting network connections, checking denied connection attempts and identifying IP addresses that may need further investigation.

## Project Objectives

I wanted to use Python to understand basic network traffic analysis and how simple detection rules can help identify unusual connection activity.

## Features

- Validates IP address formats using Python's built-in `ipaddress` module.
- Reads network traffic records from a CSV file.
- Validates required source IP and connection status fields.
- Identifies and counts invalid records.
- Tracks valid and invalid records separately.
- Counts allowed and denied connections.
- Tracks connection activity by source IP address.
- Counts denied connections for each source IP.
- Flags potentially suspicious IP addresses using a configurable detection threshold.
- Generates and saves a network traffic analysis report.

## Technologies Used

- Python
- CSV file handling
- Python dictionaries and loops
- Conditional statements
- Python ipaddress module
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

To run this project:

1. Make sure Python 3 is installed.
2. Download or clone this repository.
3. Open a terminal in the project folder.
4. Run the following command:

```bash
python analyser.py
```

The programme will read `logs/sample_traffic.csv`, analyse the network connection records, display the results and save a report as `report.txt`.

## Detection Logic

I used a configurable threshold to identify IP addresses with repeated denied connections.

For example, when the threshold is set to 3, an IP address with 3 or more denied connections will be flagged as potentially suspicious.

This does not mean the IP address is confirmed to be malicious. It only means that the activity meets the detection rule and may need further investigation.

## Project Scope and Limitations

There are a few limitations to this project:

- The project uses sample network traffic records rather than live network traffic.
- The analysis is based on CSV data.
- Denied connection counts are used as a basic indicator of potentially suspicious activity.
- The programme does not confirm whether an IP address is malicious.
- It does not perform automatic IP blocking or intrusion prevention.

## What I Learned

While working on this project, I practised:

- Reading and processing CSV files using Python.
- Using dictionaries to store and count information.
- Working with loops and conditional statements.
- Counting network connections by source IP address.
- Using a configurable threshold for basic suspicious activity detection.
- Generating and saving a security analysis report.

This project helped me understand how Python can be used for basic cybersecurity analysis, and I hope to build on these skills in my next projects.
