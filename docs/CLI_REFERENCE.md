# 📖 CLI Reference Guide

`webscan` is the official command-line interface for WebScanner.

## Usage

```bash
webscan <target-url> [OPTIONS]
```

## Options Summary

| Flag | Type | Default | Description |
| :--- | :--- | :--- | :--- |
| `target` | `URL` | *Required* | Target URL to crawl and audit |
| `--max-pages` | `INTEGER` | `15` | Maximum number of unique pages to crawl |
| `--delay` | `FLOAT` | `0.2` | Pause duration (in seconds) between HTTP requests |
| `--threads` | `INTEGER` | `5` | Concurrent audit worker threads for form fuzzing |
| `--browser-concurrency` | `INTEGER` | `6` | Semaphore ceiling (the sync Playwright backend handles one routed request at a time; range 1–20) |
| `-o, --output` | `PATH` | `scan_report.<format>` | Output filename for report |
| `--format` | `STRING` | `html` | Export format (`html`, `json`, `csv`, `sarif`) |
| `--profile` | `STRING` | `safe` | Scan intensity (`safe`, `standard`, `aggressive`) |
| `--render-js` | `FLAG` | `false` | Enable Playwright headless browser for JavaScript SPAs |
| `--cookie` | `STRING` | `None` | Custom `Cookie` header string |
| `--cookie-prompt` | `FLAG` | `false` | Prompt for cookie input without echoing it |
| `--login-url` | `URL` | `None` | URL of the authentication page |
| `--username` | `STRING` | `None` | Username credential |
| `--password` | `STRING` | `None` | Password (hidden prompt is safer) |
| `--allow-private-network` | `FLAG` | `false` | Opt in to internal network targets; requires explicit `--allow-host` entries |
| `--allow-host` | `HOST` | | Explicit hostname exception (repeatable) |
| `--user-field` | `STRING` | Auto | Override HTML form field name for username |
| `--pass-field` | `STRING` | Auto | Override HTML form field name for password |
| `-v, --verbose` | `FLAG` | `false` | Enable verbose logging |
| `-y, --yes` | `FLAG` | `false` | Skip interactive prompt confirmation |

Aggressive mode always requires interactive authorization and an additional
`AGGRESSIVE` confirmation. Safe mode is passive by default.

## Examples

### Audit a Target Web Application
```bash
webscan https://target.example.com
```

### Save Audit Results as JSON
```bash
webscan https://target.example.com --format json -o security_audit.json
```

### Run Authenticated Audit with Custom Cookies
```bash
webscan https://target.example.com --cookie "sessionid=xyz123; role=admin"
```
