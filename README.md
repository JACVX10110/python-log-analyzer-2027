# Python Log Analyzer

A Python-based defensive security tool for analyzing Linux SSH authentication logs, identifying suspicious login activity, and generating security reports.

## Project Overview

Python Log Analyzer is a lightweight command-line tool designed to support basic security monitoring and authentication log analysis.

It processes Linux SSH authentication logs to identify failed and successful login attempts, detect repeated authentication failures from individual IP addresses, and generate reports for further investigation.

## Features

- Parse Linux SSH authentication logs.
- Identify failed and successful authentication attempts.
- Track failed login attempts by IP address.
- Detect suspicious IP addresses based on a configurable threshold.
- Identify usernames associated with failed authentication attempts.
- Generate CSV reports containing parsed authentication events.
- Generate TXT reports with security analysis summaries.
- Configurable detection threshold through command-line arguments.

## Project Structure

```text
python-log-analyzer/
├── logs/
│   └── sample_auth.log
├── reports/
├── src/
│   ├── __init__.py
│   ├── main.py
│   ├── log_parser.py
│   ├── analyzer.py
│   └── reporter.py
├── tests/
│   └── test_analyzer.py
├── .gitignore
├── requirements.txt
└── README.md
```

## Requirements

- Python 3.10 or higher
- Linux environment recommended

## Installation

Clone the repository:

```bash
git clone https://github.com/YOUR_USERNAME/python-log-analyzer.git
cd python-log-analyzer
```

Create a virtual environment:

```bash
python3 -m venv .venv
source .venv/bin/activate
```

Install dependencies:

```bash
pip install -r requirements.txt
```

## Usage

Run the analyzer with the default configuration:

```bash
python -m src.main
```

Specify a custom detection threshold:

```bash
python -m src.main --threshold 4
```

Specify a log file:

```bash
python -m src.main --log logs/sample_auth.log --threshold 4
```

## Generated Reports

The tool generates two reports inside the `reports/` directory:

| Report | Description |
|---|---|
| `authentication_report.csv` | Parsed SSH authentication events |
| `security_summary.txt` | Security analysis summary and alerts |

## Detection Logic

The analyzer counts failed authentication attempts by source IP address.

An alert with HIGH severity is generated when an IP address reaches or exceeds the configured threshold.

The default threshold is 5 failed attempts.

## Technologies

- Python
- Linux
- SSH Authentication Logs
- CSV
- Git and GitHub

## Disclaimer

This project is intended for educational and defensive cybersecurity purposes.

The included authentication logs are synthetic sample data. This tool is designed for basic log analysis and does not replace a full SIEM solution.

## Author

**Javier Calvachi**  
Cybersecurity Engineer

