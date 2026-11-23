# Installation

Supported Python versions are 3.9 through 3.13.

```bash
python3 -m venv .venv
source .venv/bin/activate
python -m pip install --upgrade pip
python -m pip install .
webscan --help
```

For development, run `python -m pip install -e '.[dev]'`. For JavaScript
rendering, install `python -m pip install -e '.[js]'` and then
`playwright install chromium`. Browser support is optional and increases the
attack surface because target JavaScript executes in Chromium.

## Docker

Build the minimal image with `docker build -t scansphere .`. It starts as the
unprivileged `scanner` user, writes its default output in `/reports`, and uses
exec-form entrypoint arguments so container stop signals reach the CLI. Create
a writable report directory on the host before running:

```bash
mkdir -p reports
docker run --rm --stop-timeout 20 --user "$(id -u):$(id -g)" \
  -v "$PWD/reports:/reports" scansphere \
  https://staging.example.test --format json --output /reports/scan.json
```

The default image omits Playwright and Chromium. To include Chromium, build with
`docker build --build-arg INSTALL_PLAYWRIGHT=true -t scansphere:browser .`.
That option installs Playwright's Chromium system dependencies and browser
binary, increasing image size and attack surface. Docker network access is not
restricted by the image. The browser runs as the non-root `scanner` user, with
only the report volume mounted by default. Target JavaScript still executes in
Chromium; treat browser rendering as untrusted code and use a disposable
container/network with egress limited to the authorized target. The scanner's
own scope controls still apply.

The image has a Docker `HEALTHCHECK` that runs `webscan --help`; ScanSphere is a
one-shot CLI and does not expose an HTTP health endpoint. No Compose file is
provided.

To verify the image in CI or on a machine with Docker installed:

```bash
docker build -t scansphere .
docker run --rm scansphere --help
docker build --build-arg INSTALL_PLAYWRIGHT=true -t scansphere:browser .
docker run --rm scansphere:browser --help
```

CI also verifies a real local scan, report-volume writes, the image health
check, non-root execution, graceful `SIGTERM`, and Chromium rendering. Those
runtime checks are not considered locally verified on hosts without Docker.

## Troubleshooting

- `TargetRejected`: check the URL scheme, hostname, and whether the target is
  private. Internal targets need the explicit private-network option.
- Missing `webscan`: activate the virtual environment or use `python -m pip`
  to install the package.
- Playwright launch error: install the optional extra and Chromium browser.
- Scan ends with a request-budget/deadline message: narrow the target or reduce
  the crawl breadth before raising limits in a future configured release.
