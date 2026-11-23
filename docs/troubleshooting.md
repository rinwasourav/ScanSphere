# Troubleshooting

- **Target rejected:** use an HTTP(S) URL with a hostname and no embedded
  credentials. Internal addresses are blocked unless explicitly enabled.
- **Authentication unverified:** configure success/failure indicators and
  check a protected page manually.
- **429 responses:** retries are capped; the scan will continue with the final
  response or report network errors rather than retry indefinitely.
- **No findings in Safe mode:** Safe intentionally performs passive checks;
  choose Standard or Aggressive only on an authorized target.
- **Browser unavailable:** install the optional Playwright dependency and
  Chromium browser, or build the Docker image with
  `INSTALL_PLAYWRIGHT=true`.
