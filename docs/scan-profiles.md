# Scan profiles

`--profile safe` is the default and performs passive cookie and response-header
checks. `--profile standard` also probes discovered form fields with
non-timing checks. `--profile aggressive` additionally sends time-based SQL
and command-injection payloads. Aggressive mode always requires an explicit
authorization prompt and a second `AGGRESSIVE` confirmation, including when
`--yes` is supplied.

Links and forms with common state-changing path names such as logout, purchase,
payment, transfer, delete, or unsubscribe are skipped. A seed URL with one of
these path markers is refused and the report is marked partial.

Only scan systems you own or have explicit written authorization to test.
Standard and aggressive probes submit data to the target and can affect
application state; use an authorized staging environment.
