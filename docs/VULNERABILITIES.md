# 🛡️ Vulnerability Audit Rules & Detection Methodology

WebScanner audits 7 major categories of web application vulnerabilities:

## 1. SQL Injection (SQLi)
- **Error-Based**: Injecting single quotes `'`, double quotes `"`, and syntax breaks to verify DB-specific error leakages (MySQL, PostgreSQL, Oracle, MSSQL, SQLite).
- **Time-Based Blind**: Measuring response duration against baseline HTTP round-trips using sleep functions.
  Time-based probes run only in the Aggressive profile. Detection compares two
  baseline responses, a control response, and a repeated matching delay probe;
  a single slow response is not sufficient evidence.

## 2. Reflected Cross-Site Scripting (XSS)
- Injecting unique DOM markers (e.g., `<script>alert('XSS_TEST')</script>`).
- Checking response reflection; reflection alone is not confirmation that script executes in a browser context.

## 3. OS Command Injection
- Injecting shell metacharacter payloads (`; sleep 3`, `| sleep 3`, `& sleep 3`).
- Validating execution latency spikes.
- Runs only in the explicitly confirmed Aggressive profile; timing anomalies are reported with medium confidence.

## 4. Local File Inclusion (LFI) / Path Traversal
- Submitting relative path traversal vectors (`../../../../etc/passwd`, `../../../../windows/win.ini`).
- Scanning response body for root system file signatures (`root:x:0:0:`, `[fonts]`).

## 5. Open Redirects
- Injecting external host redirection targets (`https://evil-target.example.com`).
- Checking HTTP `Location` response headers.

## 6. Cookie Security Flags
- Verifying whether sensitive cookies omit `HttpOnly` or `Secure` flags.

## 7. Security Header Deficiencies
- Inspecting HTTP headers for standard security controls (`Content-Security-Policy`, `Strict-Transport-Security`, `X-Frame-Options`, `X-Content-Type-Options`).
