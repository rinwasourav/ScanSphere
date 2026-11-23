# Architecture

ScanSphere is a local Python CLI and library. `webscanner.cli` coordinates
authentication, discovery, analysis, and output. All Python HTTP requests from
these components share one `SecureTransport` instance attached to the
`requests.Session`.

```text
CLI ──┬── Authentication ───────────────┐
      ├── Crawler (requests / Playwright)├── SecureTransport ── TargetPolicy
      └── Analyzer (worker pool) ───────┘        │
                                                 ├── URL + DNS checks
                                                 ├── bounded retry/deadline/request count
                                                 └── manual redirect validation
      Findings ── HTML / JSON / CSV / SARIF reports
```

## Modules

- `webscanner/security/target_policy.py`: URL validation, scan host/port scope,
  DNS checks, and private/special-use address policy.
- `webscanner/security/transport.py`: shared HTTP transport, bounded requests,
  safe-method retry rules, manual redirects, and response-size limits.
- `webscanner/security/redaction.py`: credential and URL redaction for reports.
- `webscanner/auth.py`: form login and in-memory cookie handling. Login status
  stays unverified unless a configured success marker or redirect plus session
  cookie provides evidence.
- `webscanner/crawler.py`: robots/sitemap processing, link/form discovery,
  optional Playwright rendering. Browser service workers are disabled and
  browser requests are routed through the target policy.
- `webscanner/analyzer.py`: passive cookie/header checks and form probes.
  Timing checks run only when the caller selects the Aggressive profile.
- `webscanner/report.py`: HTML, JSON, CSV, and SARIF output. Reports include
  confidence, evidence, methodology, CWE identifiers where mapped, and scan
  status.

The worker pool can prepare field tasks concurrently. The shared secure
transport pins each approved hostname to a validated destination IP for its
connection pool, while preserving the original Host header, TLS SNI, and
certificate hostname verification. HTTP requests share a bounded request
budget and deadline. Browser route callbacks are serial with the synchronous
Playwright backend, even when `--browser-concurrency` is set above one. The
default transport budget is 500 requests, a 10-minute deadline, three attempts
for retryable safe methods, 5/10-second connect/read timeouts, and a 2 MB
response limit.

## Current boundaries

The crawler discovers HTML links and forms. OpenAPI parsing, JSON-native API
request generation, and historical scan comparison are not implemented yet.
The system resolver itself is not replaced, and platform networking behavior
can vary; use network egress controls as defense in depth when DNS rebinding is
in scope. Controlled local integration tests cover IPv4, IPv6 where available,
hostname verification, redirect revalidation, and pool isolation.
