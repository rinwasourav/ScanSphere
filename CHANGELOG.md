# Changelog

All notable changes to **WebScanner** will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.0.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [2.0.0] - 2026-08-24

### Added
- **Multi-vulnerability Audit Engine**:
  - SQL Injection (Error-based & Time-based blind detection across 5 database engines).
  - Reflected Cross-Site Scripting (XSS) with context-aware reflection matching.
  - OS Command Injection using time delay payloads.
  - Local File Inclusion (LFI) / Path Traversal with `/etc/passwd` & `win.ini` signatures.
  - Open Redirect detection.
  - Cookie security flag auditing (`HttpOnly`, `Secure`).
  - Missing HTTP Security Headers audit (`CSP`, `HSTS`, `X-Frame-Options`, `X-Content-Type-Options`, `Referrer-Policy`, `Permissions-Policy`).
- **Dynamic Crawler**:
  - Integrated Playwright headless Chromium for JavaScript-rendered SPA crawling.
  - Static HTML parser with BeautifulSoup4 and lxml.
  - HTML form extractor supporting hidden inputs and CSRF tokens.
- **Reporting System**:
  - Responsive HTML security audit report with severity charts and mitigation steps.
  - Machine-readable JSON and CSV export formats for CI/CD automation.
- **CLI & Concurrency**:
  - Global `webscan` CLI executable entry point.
  - Multithreaded payload injection with `ThreadPoolExecutor`.
  - Rate limiting, configurable request delays, and automatic exponential backoff.
- **Authentication**:
  - Automated form-based login and session re-authentication.
  - Cookie header reuse across crawl and audit tasks.

## [1.0.0] - 2026-01-15

### Added
- Initial release of WebScanner basic SQLi and XSS scanner.
