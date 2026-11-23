# Security model

ScanSphere is a local command-line scanner. Users are responsible for obtaining
permission before scanning. It has no hosted service or credential database.

## Outbound scope

All HTTP requests from crawling, authentication, and analyzers use the shared
`SecureTransport`. Only HTTP and HTTPS URLs without embedded credentials are
accepted. DNS results that are private, loopback, link-local, reserved, or
otherwise non-global are rejected by default. The scoped transport resolves
again immediately before pool acquisition, validates every returned IPv4 and
IPv6 address, and connects its urllib3 pool to one approved IP. The HTTP `Host`
header, TLS SNI, and certificate hostname check retain the URL hostname. Pools
are keyed by destination IP and TLS hostname. Redirects are followed manually
and each destination is checked.

Private-network scanning requires `--allow-private-network` together with at
least one explicit `--allow-host` entry. Only use these options for systems
you are authorized to assess. Proxy environment settings are disabled because
they move DNS resolution outside the policy boundary; explicit HTTP proxies
are rejected. The system resolver is bounded by a three-second wait; timed-out
lookups fail closed.

## Credentials and reports

Passwords can be entered at a hidden prompt. Avoid `--password` because shell
history and process listings may expose command-line values. Cookie and
authorization headers are omitted from generated cURL examples, and report
fields receive common credential-pattern redaction. Treat reports as sensitive
security artifacts and store them with restrictive filesystem permissions.

## Scan impact and browser controls

The Safe profile (default) performs passive response header and cookie checks.
Standard adds non-timing form probes. Aggressive adds timing-based SQL and
command-injection probes and requires an explicit profile selection plus
interactive confirmation. The scanner uses bounded retries, per-run request
budgets, a deadline, and response-size caps.

Browser rendering executes target JavaScript. Playwright routes every document
and subresource through the pinned HTTP transport, so browser redirects and
requests use the same URL scope, deadline, request count (500 per scan), and
byte budgets. Each browser response is capped at 2 MB and the browser's
cumulative delivered-body budget is 20 MB. Font, media, and unclassified
resource types are blocked; attachment downloads are aborted. Browser
navigation is capped by the lesser of 15 seconds and the remaining scan
deadline. The synchronous Playwright API services route callbacks serially;
`--browser-concurrency` configures a semaphore ceiling but does not enable
parallel browser requests. Effective concurrency is one. The response reader
retains no more than the configured body limit, though the active stream may
read one chunk beyond the limit (at most 64 KB; for smaller caps, at most limit
plus one byte) before aborting.

The route policy blocks requests outside the configured hostname/authority
scope, including browser attempts to contact local services or read `file:`
URLs. This is network mediation, not a Chromium sandbox. Do not open untrusted
websites in the scanner browser; run rendering in a disposable non-root
container with no host mounts other than reports and an egress policy that
allows only the authorized target.

Cancellation sets a shared event, stops new work, cancels queued audit futures,
closes the Requests session, and closes browser contexts/processes during
cleanup. A blocking socket read can take up to its configured read timeout to
return (10 seconds by default; navigation timeout is 15 seconds). CI measures
SIGTERM cancellation during a streamed response and verifies that the partial
report is written with status `CANCELLED`. Report serialization runs after scan
cancellation and is synchronous; the current report size is bounded by the
scan request and finding budgets.
