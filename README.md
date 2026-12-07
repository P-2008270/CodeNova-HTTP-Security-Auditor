# CodeNova HTTP Security Headers & TLS Auditor

## Project Description
The CodeNova HTTP Security Headers & TLS Auditor is a Python-based cybersecurity tool that checks website security headers and validates HTTPS/TLS certificates.

It identifies missing HTTP security headers, provides security recommendations, checks TLS certificate information, calculates a security posture score, and generates a Markdown audit report.

## Features
- Validates and normalizes website URLs.
- Checks six important HTTP security headers.
- Identifies missing security headers and provides recommendations.
- Validates HTTPS/TLS certificates.
- Displays TLS version and cipher suite.
- Shows certificate subject, issuer, expiry date, and remaining validity.
- Calculates a security posture score out of 100.
- Generates a detailed Markdown audit report.
- Includes automated unit tests.

## Security Headers Checked
1. Content-Security-Policy
2. Strict-Transport-Security
3. X-Frame-Options
4. X-Content-Type-Options
5. Referrer-Policy
6. Permissions-Policy

## Technologies Used
- Python 3
- Requests
- SSL
- Socket
- Certifi
- Unittest

## Project Structure

```text
CodeNova-HTTP/
│
├── main.py
├── test_auditor.py
├── requirements.txt
├── README.md
└── audit_report.md
```

## Installation

1. Install Python 3.
2. Open the project folder in VS Code.
3. Open the terminal.
4. Install the required dependencies:

```bash
py -m pip install -r requirements.txt
```

## How to Run

Run the auditor using:

```bash
py main.py
```

Enter the website URL when prompted.

Example:

```text
https://www.google.com
```

## Run Automated Tests

```bash
py -m unittest -v
```

The project includes 8 automated unit tests.

## Sample Results

- Target: https://www.google.com
- HTTP Status Code: 200
- TLS Version: TLS 1.3
- TLS Certificate Validation: PASSED
- Security Posture Score: 29/100
- Audit Report: Successfully generated

*Note: The sample score represents only the six selected HTTP security headers and TLS certificate validation. It is not a complete assessment of the target website's security.*

## Output Report

The tool automatically generates an `audit_report.md` file containing:
- Target website
- Audit date
- Security posture score
- HTTP security header results
- TLS certificate details
- Security recommendations
- Final assessment

## Disclaimer

This tool is developed for educational purposes and authorized security auditing only. Only test websites that you own or have permission to assess.

## Author
Developed as part of the CodeNova Cybersecurity Internship - Batch 02.