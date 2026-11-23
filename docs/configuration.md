# Configuration

The current release is configured through CLI flags; it does not load a
configuration file or environment variables.

Useful options include `--profile`, `--max-pages`, `--delay`, `--threads`,
`--format`, `--output`, `--render-js`, and authentication flags. Internal scans
require `--allow-private-network` or an explicit `--allow-host HOST` exception.
The transport currently enforces a 500-request limit, a 10-minute deadline,
three attempts for retryable safe methods, 5/10-second connect/read timeouts,
and a 2 MB response cap.
