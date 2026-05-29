# SQL injection detector

A beginner-friendly Python-based SQL Injection (SQLi) detection tool that scans HTML forms for possible SQL injection vulnerabilities using:

- Error-based detection
- Response-length comparison
- Time-based payload testing

This project is intended for educational and authorized security testing purposes only.

## Features

- Detects HTML forms automatically
- Supports GET and POST form methods
- Tests multiple SQL injection payloads
- Detects:
  - SQL error messages
  - Abnormal response differences
  - Time-delay based SQLi
- Uses randomized payload injection into form fields
- Handles hidden input fields
- Uses persistent HTTP sessions

## Instalation and usage

Clone the repo:
git clone https://github.com/yourusername/sqli-scanner.git
Install dependencies:
pip install requests beautifulsoup4
Run the script:
python3 SQLi_detector.py

When prompted, paste the target URL or type 'exit' to exit the program
