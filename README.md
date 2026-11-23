# 🛡️ ScanSphere

[![CI & Tests](https://github.com/rinwasourav/ScanSphere/actions/workflows/ci.yml/badge.svg)](https://github.com/rinwasourav/ScanSphere/actions)
[![Python Version](https://img.shields.io/badge/python-3.9%20%7C%203.10%20%7C%203.11%20%7C%203.12%20%7C%203.13-blue.svg)](https://github.com/rinwasourav/ScanSphere)
[![License: MIT](https://img.shields.io/badge/License-MIT-yellow.svg)](LICENSE)
[![Code Style: Ruff](https://img.shields.io/endpoint?url=https://raw.githubusercontent.com/astral-sh/ruff/main/assets/badge/v2.json)](https://github.com/astral-sh/ruff)

A Python command-line scanner for authorized web application assessments. It crawls HTML pages, discovers forms, performs passive checks by default, and can run non-destructive or timing-based probes when explicitly selected. Reports are available as HTML, JSON, CSV, or SARIF.

> ⚠️ **FOR AUTHORIZED SECURITY TESTING ONLY.**  
> Only run WebScanner against systems you own or have explicit, written authorization to test. Unauthorized security scanning may violate applicable laws.

---

## 🔍 Vulnerability Checks & Detection Capabilities

| Vulnerability Type | Detection Methodology | Severity | CVSS v3.1 |
| :--- | :--- | :---: | :---: |
| **SQL Injection (SQLi)** | Error signature checks; optional time-based probes in Aggressive profile | `CRITICAL` | ~8.6 |
| **Reflected XSS** | Payload reflection checks; reflection alone is not proof of executable XSS | `HIGH` | ~7.2 |
| **OS Command Injection** | Optional timing probes in Aggressive profile | `CRITICAL` | ~9.8 |
| **Path Traversal / LFI** | System file signature detection (`/etc/passwd`, `win.ini`) | `CRITICAL` | ~7.5 |
| **Open Redirect** | External domain location header & meta-refresh tracking | `MEDIUM` | ~6.1 |
| **Cookie Flag Deficiencies** | Passive verification of missing `HttpOnly` and `Secure` flags | `MEDIUM` | ~4.3 |
| **Missing Security Headers** | Verification of CSP, HSTS, X-Frame-Options, Referrer-Policy, etc. | `LOW / MED` | ~3.8 |

---

## ⚙️ Installation

### 1. Standard Installation (CLI)
Install from a source checkout:

```bash
python -m pip install .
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
webscan https://staging.example.com
```

### Advanced Crawl & Multithreading Tuning
```bash
webscan https://staging.example.com \
  --profile standard \
  --max-pages 50 \
  --delay 0.2 \
  --threads 10
```

### JSON & CSV Automated Reporting (CI/CD Pipelines)
```bash
# Export report as JSON
webscan https://staging.example.com --format json -o audit-report.json

# Export report as CSV
webscan https://staging.example.com --format csv -o audit-report.csv

# GitHub code-scanning ingestion
webscan https://staging.example.com --format sarif -o audit-report.sarif.json
```

### Crawling Dynamic / SPA Web Apps (Headless Browser)
```bash
webscan https://target-site.example.com --render-js
```

### Authenticated Scanning (Session Reuse vs Automated Login)

**Option A: Automated Form Login**
```bash
webscan https://staging.example.com/ \
  --login-url https://staging.example.com/login \
  --username test-user
# Enter the password at the hidden prompt.
```

**Option B: Existing Cookie Reuse**
```bash
webscan https://staging.example.com/ --cookie-prompt
# Paste the cookie header at the hidden prompt.
```

### Scan profiles and internal targets
```bash
# Passive checks only (default)
webscan https://staging.example.com --profile safe

# Active non-timing form probes
webscan https://staging.example.com --profile standard

# Timing-based SQL/command probes; requires interactive confirmation
webscan https://staging.example.com --profile aggressive

# Explicit internal scan opt-in
webscan http://10.20.0.15 --allow-private-network --allow-host 10.20.0.15 --profile safe
```

---

## 📖 Command-Line Interface Reference

```
webscan <target> [OPTIONS]

Options:
  --max-pages INT         Maximum number of pages to crawl (Default: 15)
  --delay FLOAT           Delay between HTTP requests in seconds (Default: 0.2)
  --threads INT           Number of concurrent audit worker threads (Default: 5)
  -o, --output PATH       Path to save the generated audit report
  --format [html|json|csv|sarif] Output format for report (Default: html)
  --profile [safe|standard|aggressive] Scan intensity (Default: safe)
  --render-js             Use headless Chromium browser for SPA link discovery
  --cookie TEXT           Custom HTTP Cookie header string
  --cookie-prompt         Prompt for cookie input without echoing it
  --login-url URL         URL of the authentication login page
  --username TEXT         Username credential for login form
  --password TEXT         Password (legacy; hidden prompt is safer)
  --user-field TEXT       Name attribute of username input (Default: auto-detect)
  --pass-field TEXT       Name attribute of password input (Default: auto-detect)
  -v, --verbose           Enable detailed debug logging
  --allow-private-network Opt in to private/internal address scanning
  --allow-host HOST       Explicit hostname exception (repeatable)
  -y, --yes               Skip authorization prompt for Safe/Standard only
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

The shared outbound transport restricts URL schemes, blocks private and
special-use addresses by default, validates redirects, caps retries and
response size, and applies one request budget and deadline. DNS answers are
revalidated at connection-pool acquisition and the approved IP is used by the
socket while hostname TLS verification is retained.
See [the security model](docs/security-model.md) for limits and safe operation.

```bash
# Run pytest with verbosity
pytest -v

# Run pytest with code coverage tracking
pytest --cov=webscanner --cov-report=term-missing
```

---

## 🤝 Contributing

Contributions are always welcome! Please see [CONTRIBUTING.md](CONTRIBUTING.md) for instructions on setting up your development environment and submitting pull requests.

## Current limitations

- Discovery currently covers HTML links and forms. OpenAPI specifications,
  JSON-native API request generation, and historical scan comparisons are not
  implemented.
- DNS answers are validated at connection-pool acquisition and the pool connects
  to the approved address while preserving hostname TLS verification. The system
  resolver itself is not replaced; egress controls remain useful defense in depth.
- The minimal Docker image omits Playwright; an optional Chromium image build is
  documented in [installation](docs/installation.md).
- Automated findings are indicative and need manual validation.

---

## 📜 License & Security Policy

Distributed under the [MIT License](LICENSE).  
For security policy and vulnerability reporting, see [SECURITY.md](SECURITY.md).

Additional guides: [installation](docs/installation.md),
[authentication](docs/authentication.md), [scan profiles](docs/scan-profiles.md),
[configuration](docs/configuration.md), [architecture](docs/ARCHITECTURE.md),
and [troubleshooting](docs/troubleshooting.md).
