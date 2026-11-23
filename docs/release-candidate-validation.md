# Release-candidate validation

The `CI & Tests` workflow is the release-candidate validation gate. It runs the
Python 3.9–3.13 test matrix with coverage, Ruff lint/format, mypy, Bandit,
pip-audit, package build, CycloneDX SBOM generation, and whitespace checks.
Separate jobs run local HTTPS/cancellation integration tests, Playwright with
Chromium, the standard Docker image, and the optional Playwright Docker image.
All targets used by these jobs are local controlled fixtures.

The Docker job verifies the `webscan --help` Docker health check, a non-root
runtime, a real scan writing to `/reports`, and a `SIGTERM` shutdown that
produces a `CANCELLED` report. The optional image must render JavaScript and
discover the fixture link. The project is a one-shot CLI, not an HTTP service;
the Docker health check verifies CLI availability rather than a network health
endpoint.

Local verification is distinct from CI verification. If Docker or Playwright
is unavailable locally, report those checks as unverified until their dedicated
GitHub Actions jobs pass. A skipped optional integration test is not evidence
that the integration works. The Docker base image and GitHub Actions use
immutable digests/SHAs; Dependabot checks for updates weekly. Review and merge
those updates through the same validation workflow before relying on them.

Passing automation is evidence about the tested paths, not proof that the
scanner, Chromium, the container, or a target system is secure. Keep egress
restricted to authorized test targets and manually review findings and release
artifacts.
