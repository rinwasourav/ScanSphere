# 🏗️ WebScanner Architecture & Internal Mechanics

WebScanner is designed as a modular, extensible, multi-stage security analysis library and CLI tool.

```
┌──────────────────────────────────────────────────────────────────┐
│                           CLI Execution                          │
│                          (webscanner/cli.py)                     │
└─────────────────────────────────┬────────────────────────────────┘
                                  │
                   ┌──────────────┴──────────────┐
                   │                             │
                   ▼                             ▼
        ┌──────────────────┐          ┌──────────────────┐
        │ Authentication   │          │ Web Crawler      │
        │ (webscanner/auth)│          │(webscanner/crawl)│
        └──────────┬───────┘          └──────────┬───────┘
                   │                             │
                   └──────────────┬──────────────┘
                                  │ (Discovered Pages & Forms)
                                  ▼
                        ┌──────────────────┐
                        │  Audit Engine    │
                        │(webscanner/audit)│
                        └──────────┬───────┘
                                  │
                                  ▼
                        ┌──────────────────┐
                        │ Report Generator │
                        │(webscanner/report│
                        └──────────────────┘
```

---

## 📦 Core Modules

### 1. `webscanner.config`
Houses central vulnerability configuration data, payload definitions, signature regular expressions, and the CVSS v3.1 rating engine matrix.

### 2. `webscanner.auth`
Handles form-based authentication and cookie session state.
- Supports automatic form field discovery (`username`, `user`, `login`, `email` & `password`, `pass`, `pwd`).
- Preserves cookies and headers across requests.
- Fires automatic re-authentication callbacks on HTTP `401`/`403` or session timeout redirects.

### 3. `webscanner.crawler`
Multi-mode application crawler responsible for discovering reachable attack surfaces.
- **Static Parser**: Uses `requests` and `BeautifulSoup4` for speed and low memory footprint.
- **Dynamic SPA Parser**: Integrates `Playwright` headless Chromium browser to execute JavaScript and harvest dynamically injected DOM links and forms.
- **Form Extractor**: Extracts form targets, HTTP methods (`GET`/`POST`), and hidden input tokens (e.g., CSRF tokens).

### 4. `webscanner.analyzer`
Active and passive security auditing engine executing targeted fuzzing across 7 vulnerability vectors:
1. SQL Injection (`SQLi`)
2. Cross-Site Scripting (`XSS`)
3. OS Command Injection (`CMDi`)
4. Local File Inclusion (`LFI`)
5. Open Redirects
6. Cookie Flag Deficiencies (`HttpOnly`, `Secure`)
7. Missing Security Headers

### 5. `webscanner.report`
Converts findings array into user-facing formats:
- **HTML**: Self-contained styled security report dashboard.
- **JSON**: Machine-readable JSON structured log.
- **CSV**: Standard tabular data export.
