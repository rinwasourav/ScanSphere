# 🛡️ ScanSphere (WebScanner)

[![CI & Tests](https://github.com/rinwasourav/ScanSphere/actions/workflows/ci.yml/badge.svg)](https://github.com/rinwasourav/ScanSphere/actions)
[![Python Version](https://img.shields.io/badge/python-3.9%20%7C%203.10%20%7C%203.11%20%7C%203.12%20%7C%203.13-blue.svg)](https://github.com/rinwasourav/ScanSphere)
[![License: MIT](https://img.shields.io/badge/License-MIT-yellow.svg)](LICENSE)
[![Code Style: Ruff](https://img.shields.io/endpoint?url=https://raw.githubusercontent.com/astral-sh/ruff/main/assets/badge/v2.json)](https://github.com/astral-sh/ruff)

A lightweight, high-performance web application vulnerability scanner written in Python. WebScanner crawls target applications, discovers forms and endpoints, and actively audits for critical security vulnerabilities — generating structured HTML, JSON, and CSV security reports.

> ⚠️ **FOR AUTHORIZED SECURITY TESTING ONLY.**  
> Only run WebScanner against systems you own or have explicit, written authorization to test. Unauthorized security scanning may violate applicable laws.

---

## 🔍 Vulnerability Checks & Detection Capabilities

| Vulnerability Type | Detection Methodology | Severity | CVSS v3.1 |
| :--- | :--- | :---: | :---: |
| **SQL Injection (SQLi)** | Error-based signature matching (MySQL, PostgreSQL, MSSQL, Oracle, SQLite) | `CRITICAL` | ~8.6 |
| **Reflected XSS** | Contextual payload reflection and execution path detection | `HIGH` | ~7.2 |
| **OS Command Injection** | Time-based blind execution (sleep payloads across 5 shell metacharacter styles) | `CRITICAL` | ~9.8 |
| **Path Traversal / LFI** | System file signature detection (`/etc/passwd`, `win.ini`) | `CRITICAL` | ~7.5 |
| **Open Redirect** | External domain location header & meta-refresh tracking | `MEDIUM` | ~6.1 |
| **Cookie Flag Deficiencies** | Passive verification of missing `HttpOnly` and `Secure` flags | `MEDIUM` | ~4.3 |
| **Missing Security Headers** | Verification of CSP, HSTS, X-Frame-Options, Referrer-Policy, etc. | `LOW / MED` | ~3.8 |

---

## ⚙️ Installation

### 1. Standard Installation (CLI)
Install directly from the repository source:

```bash
pip install -r requirements.txt
pip install -e .
```

After installation, the global command `webscan` will be available in your environment.

### 2. JavaScript / SPA Support (Playwright)
To support crawling JavaScript-rendered Single Page Applications (SPAs):

```bash
pip install -e ".[js]"
playwright install chromium
```

### 3. Developer / Testing Setup
To set up the full test suite and development dependencies:

```bash
pip install -e ".[dev]"
pytest -v
```

---

## 🚀 Quick Start & Usage

### Basic Target Scan
```bash
webscan https://target-site.example.com
```

### Advanced Crawl & Multithreading Tuning
```bash
webscan https://target-site.example.com \
  --max-pages 50 \
  --delay 0.2 \
  --threads 10
```

### JSON & CSV Automated Reporting (CI/CD Pipelines)
```bash
# Export report as JSON
webscan https://target-site.example.com --format json -o audit-report.json

# Export report as CSV
webscan https://target-site.example.com --format csv -o audit-report.csv
```

### Crawling Dynamic / SPA Web Apps (Headless Browser)
```bash
webscan https://target-site.example.com --render-js
```

### Authenticated Scanning (Session Reuse vs Automated Login)

**Option A: Automated Form Login**
```bash
webscan http://target/vulnerabilities/sqli/ \
  --login-url http://target/login.php \
  --username admin \
  --password password
```

**Option B: Existing Cookie Reuse**
```bash
webscan http://target/vulnerabilities/sqli/ \
  --cookie "PHPSESSID=abc123xyz; security=low"
```

---

## 📖 Command-Line Interface Reference

```
webscan <target> [OPTIONS]

Options:
  --max-pages INT         Maximum number of pages to crawl (Default: 20)
  --delay FLOAT           Delay between HTTP requests in seconds (Default: 0.0)
  --threads INT           Number of concurrent audit worker threads (Default: 5)
  -o, --output PATH       Path to save the generated audit report
  --format [html|json|csv] Output format for report (Default: html)
  --render-js             Use headless Chromium browser for SPA link discovery
  --cookie TEXT           Custom HTTP Cookie header string
  --login-url URL         URL of the authentication login page
  --username TEXT         Username credential for login form
  --password TEXT         Password credential for login form
  --user-field TEXT       Name attribute of username input (Default: auto-detect)
  --pass-field TEXT       Name attribute of password input (Default: auto-detect)
  -v, --verbose           Enable detailed debug logging
  -y, --yes               Skip interactive scan confirmation prompt
```

---

## 🏗️ Architecture & Project Structure

```
webscanner/
├── webscanner/
│   ├── __init__.py    # Package initialization & version info
│   ├── config.py      # Signatures, payload tables, CVSS matrix
│   ├── crawler.py     # Static & headless Playwright Web Crawler
│   ├── analyzer.py    # Vulnerability audit engines (SQLi, XSS, CMDi, LFI, etc.)
│   ├── auth.py        # Authentication session & cookie management
│   ├── report.py      # HTML, JSON, and CSV report generators
│   └── cli.py         # Argument parsing & execution workflow
├── tests/
│   ├── conftest.py    # Fixtures & local vulnerable test server setup
│   ├── test_crawler.py
│   ├── test_analyzer.py
│   └── test_report.py
├── .github/
│   └── workflows/
│       └── ci.yml     # Automated multi-python GitHub Actions test matrix
├── test_target.py     # Deliberately vulnerable Flask target app for testing
├── scanner.py         # Backward-compatible command line shim
├── pyproject.toml     # Packaging metadata and setuptools script configuration
├── LICENSE            # MIT License
├── CONTRIBUTING.md    # Contributor guidelines
└── SECURITY.md        # Vulnerability reporting security policy
```

---

## 🧪 Testing

WebScanner includes an end-to-end integration test suite using a live, deliberately vulnerable Flask web server (`test_target.py`) to verify HTTP handling, crawler navigation, payload execution, and report formatting.

```bash
# Run pytest with verbosity
pytest -v

# Run pytest with code coverage tracking
pytest --cov=webscanner --cov-report=term-missing
```

---

## 🤝 Contributing

Contributions are always welcome! Please see [CONTRIBUTING.md](CONTRIBUTING.md) for instructions on setting up your development environment and submitting pull requests.

---

## 📜 License & Security Policy

Distributed under the [MIT License](LICENSE).  
For security policy and vulnerability reporting, see [SECURITY.md](SECURITY.md).
