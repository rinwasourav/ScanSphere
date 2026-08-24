# 🛡️ Vulnerability Audit Rules & Detection Methodology

WebScanner audits 7 major categories of web application vulnerabilities:

## 1. SQL Injection (SQLi)
- **Error-Based**: Injecting single quotes `'`, double quotes `"`, and syntax breaks to verify DB-specific error leakages (MySQL, PostgreSQL, Oracle, MSSQL, SQLite).
- **Time-Based Blind**: Measuring response duration against baseline HTTP round-trips using sleep functions.

## 2. Reflected Cross-Site Scripting (XSS)
- Injecting unique DOM markers (e.g., `<script>alert('XSS_TEST')</script>`).
- Contextually parsing HTTP response body to confirm reflection inside raw HTML or attributes.

## 3. OS Command Injection
- Injecting shell metacharacter payloads (`; sleep 3`, `| sleep 3`, `& sleep 3`).
- Validating execution latency spikes.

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
