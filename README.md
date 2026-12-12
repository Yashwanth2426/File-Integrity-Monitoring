
# File Integrity Monitoring and Forensic Analysis Tool

## Overview

A cybersecurity tool developed using Python and Flask to monitor file integrity and detect unauthorized or unexpected file changes. The application uses cryptographic hashing to compare current file hashes with a previously generated baseline.

It provides a web-based dashboard for monitoring file changes, classifying security events and generating forensic reports.

## Features

- Password-protected baseline generation
- File integrity verification using cryptographic hashing
- Detection of modified, deleted and newly added files
- Support for SHA-256, SHA-512, SHA-1 and MD5
- Severity-based event classification
- Interactive web dashboard
- Security event logging
- Scan result filtering
- Downloadable forensic reports
- Environment variable-based password configuration

## Technologies Used

- Python
- Flask
- HTML5
- CSS3
- Jinja2
- Hashlib
- Python Logging
- Git and GitHub

## How It Works

1. The user enters the directory path and selects a hashing algorithm.
2. The application calculates file hashes and generates a baseline.
3. During an integrity scan, current file hashes are compared with the stored baseline.
4. Files are classified as safe, modified, newly added or deleted.
5. Results are displayed on the dashboard with severity levels.
6. A forensic report is generated and made available for download.

## Severity Classification

| File Status | Severity |
|-------------|----------|
| Safe | None |
| New File | Low |
| Modified File | Medium |
| Deleted File | High |

## Project Structure

    File-Integrity-Monitoring/
    ├── app.py
    ├── file_integrity_checker.py
    ├── templates/
    │   └── index.html
    ├── requirements.txt
    ├── .gitignore
    └── README.md

## Installation and Setup

### 1. Clone the repository

    git clone https://github.com/Yashwanth2426/File-Integrity-Monitoring.git

    cd File-Integrity-Monitoring

### 2. Install dependencies

    python -m pip install -r requirements.txt

### 3. Set the security password

Windows PowerShell:

    $env:SECURITY_PASSWORD = "your-password"

Linux:

    export SECURITY_PASSWORD="your-password"

### 4. Run the application

    python app.py

### 5. Open the dashboard

Visit http://127.0.0.1:5000 in your browser.

Generate a baseline before performing an integrity scan.
Use the same directory and hashing algorithm for both operations.

## Applications

- File integrity monitoring
- Digital forensic analysis
- File tampering detection
- Security auditing
- Cybersecurity education

## Future Enhancements

- Real-time file monitoring
- Email notifications for integrity changes
- Database integration
- User authentication and role-based access control
- SIEM integration
- Automated incident response

## Disclaimer

This project is developed for educational purposes and local security monitoring. Detected file changes do not necessarily indicate a security breach.

SHA-256 or SHA-512 is recommended for integrity verification. MD5 and SHA-1 are included for educational purposes.

## Author

Cheerla Yashwanth

GitHub: https://github.com/Yashwanth2426
