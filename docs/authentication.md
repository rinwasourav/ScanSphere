# Authentication

For form login, pass `--login-url` and `--username`; ScanSphere prompts for the
password without echoing it. The legacy `--password` option remains available
but can expose secrets in shell history or process listings. A login response
is treated as unverified unless the configured success indicator appears or a
session cookie is observed; HTTP 200 alone is not proof of authentication.
Configure `--auth-success-indicator` and optionally
`--auth-failure-indicator` for applications with stable markers.

`--cookie-prompt` accepts copied browser cookies through a hidden prompt.
`--cookie` remains available for compatibility but can expose secrets in shell
history or process listings. Authentication state remains in memory and
generated reproduction commands omit cookies and authorization headers.
