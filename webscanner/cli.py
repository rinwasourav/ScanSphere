#!/usr/bin/env python3
"""
ScanSphere CLI (webscan / scansphere)
=====================================

Crawls an authorized target site, discovers endpoints and HTML forms, and tests
for common web vulnerabilities: SQL Injection, Reflected XSS, blind OS Command
Injection, Open Redirect, LFI/path traversal, missing cookie flags, and missing
security headers.

** FOR AUTHORIZED SECURITY TESTING ONLY. **
Only run this against systems you own or have explicit written permission
to test. Scanning systems you don't have authorization for may be illegal.
"""

from __future__ import annotations

import argparse
import logging
import os
import sys
import threading
import time
from concurrent.futures import ThreadPoolExecutor, as_completed
from urllib.parse import parse_qsl, urlparse

import requests

from .analyzer import VulnerabilityAnalyzer
from .auth import AuthenticationError, apply_raw_cookies, perform_login
from .config import DEFAULT_USER_AGENT, FUZZABLE_INPUT_TYPES
from .crawler import WebCrawler
from .report import generate_csv_report, generate_html_report, generate_json_report
from .scope import ScopePolicy, ScopeViolationError
from .transport import SafeHTTPClient
from .verification import SCAN_PROFILES

try:
    from playwright.sync_api import sync_playwright

    PLAYWRIGHT_AVAILABLE = True
except ImportError:
    PLAYWRIGHT_AVAILABLE = False

logging.basicConfig(level=logging.INFO, format="%(message)s")
log = logging.getLogger("scanner")

MAX_ALLOWED_THREADS = 20

REPORT_WRITERS = {
    "html": generate_html_report,
    "json": generate_json_report,
    "csv": generate_csv_report,
}
DEFAULT_OUTPUT_NAMES = {
    "html": "scan_report.html",
    "json": "scan_report.json",
    "csv": "scan_report.csv",
}


def parse_args(argv=None):
    parser = argparse.ArgumentParser(
        prog="scansphere",
        description="ScanSphere web application vulnerability scanner (SQLi, XSS, CMDi, LFI, "
        "open redirect, cookie & header checks).",
    )
    parser.add_argument(
        "target", help="Target base URL to scan, e.g. https://example.com"
    )
    parser.add_argument(
        "--max-pages",
        type=int,
        default=15,
        help="Maximum number of pages to crawl (default: 15)",
    )
    parser.add_argument(
        "--delay",
        type=float,
        default=0.2,
        help="Delay in seconds between requests (default: 0.2)",
    )
    parser.add_argument(
        "--threads",
        type=int,
        default=5,
        help=f"Concurrent worker threads for the audit phase (default: 5, max: {MAX_ALLOWED_THREADS})",
    )
    parser.add_argument(
        "--max-requests",
        type=int,
        default=None,
        help="Maximum total HTTP requests allowed during the scan (default: unlimited)",
    )
    parser.add_argument(
        "--max-duration",
        type=float,
        default=None,
        help="Maximum wall-clock duration in seconds for the scan (default: unlimited)",
    )
    parser.add_argument(
        "--scan-profile",
        choices=list(SCAN_PROFILES),
        default="low_impact",
        help="Verification/safety profile: passive, low_impact, or intensive (default: low_impact)",
    )
    parser.add_argument(
        "-o",
        "--output",
        default=None,
        help="Output report filename (default depends on --format)",
    )
    parser.add_argument(
        "--format",
        choices=["html", "json", "csv"],
        default="html",
        help="Report format (default: html)",
    )
    parser.add_argument(
        "--render-js",
        action="store_true",
        help="Render pages with a headless browser (Playwright) before extracting links/forms.",
    )
    parser.add_argument(
        "-y",
        "--yes",
        action="store_true",
        help="Skip the authorization confirmation prompt",
    )
    parser.add_argument(
        "-v", "--verbose", action="store_true", help="Enable verbose (debug) logging"
    )

    scope_group = parser.add_argument_group("scope & safety")
    scope_group.add_argument(
        "--allow-private-ips",
        action="store_true",
        help="Explicitly allow scanning loopback/private/RFC1918 targets (for authorized local labs only).",
    )
    scope_group.add_argument(
        "--allow-host",
        action="append",
        default=[],
        help="Additional hostname authorized for scanning (may be repeated).",
    )
    scope_group.add_argument(
        "--allow-subdomains",
        action="store_true",
        help="Allow scanning subdomains of authorized hostnames.",
    )
    scope_group.add_argument(
        "--path-prefix",
        default=None,
        help="Restrict crawling and auditing to paths under this prefix (e.g. /app).",
    )

    auth_group = parser.add_argument_group("authentication (optional)")
    auth_group.add_argument(
        "--cookie",
        help="Raw cookie string (prefer SCANSPHERE_COOKIE env var to avoid exposing secrets in shell history).",
    )
    auth_group.add_argument(
        "--login-url",
        help="URL of a login form to submit before crawling (must be within target scope).",
    )
    auth_group.add_argument("--username", help="Username for --login-url")
    auth_group.add_argument(
        "--password",
        help="Password for --login-url (prefer SCANSPHERE_PASSWORD env var to avoid exposing secrets).",
    )
    auth_group.add_argument(
        "--user-field",
        default="username",
        help="Login form field name for username (default: username)",
    )
    auth_group.add_argument(
        "--pass-field",
        default="password",
        help="Login form field name for password (default: password)",
    )
    auth_group.add_argument(
        "--login-form-selector",
        default=None,
        help="Optional CSS selector identifying the login form on --login-url.",
    )
    auth_group.add_argument(
        "--login-success-indicator",
        default=None,
        help="Optional substring expected in the response body after a successful login.",
    )

    return parser.parse_args(argv)


def validate_cli_options(args) -> ScopePolicy:
    """Validates numeric bounds, builds ScopePolicy, and checks login URL scope."""
    if args.max_pages < 1:
        raise ScopeViolationError("--max-pages must be at least 1.")
    if args.delay < 0:
        raise ScopeViolationError("--delay cannot be negative.")
    if args.threads < 1:
        raise ScopeViolationError("--threads must be at least 1.")
    if args.threads > MAX_ALLOWED_THREADS:
        log.warning(
            "[!] Capping --threads from %d to safety limit %d.",
            args.threads,
            MAX_ALLOWED_THREADS,
        )
        args.threads = MAX_ALLOWED_THREADS
    if args.max_requests is not None and args.max_requests < 1:
        raise ScopeViolationError("--max-requests must be at least 1.")
    if args.max_duration is not None and args.max_duration <= 0:
        raise ScopeViolationError("--max-duration must be greater than 0.")

    policy = ScopePolicy.from_target(
        args.target,
        extra_hosts=args.allow_host,
        allow_subdomains=args.allow_subdomains,
        path_prefix=args.path_prefix,
        allow_private_ips=args.allow_private_ips,
    )
    policy.validate_url(args.target, resolve_dns=True)

    if args.login_url:
        policy.validate_url(args.login_url, resolve_dns=True)

    return policy


def _build_base_form_data(inputs: list[dict]) -> dict:
    """Builds base form payload while preserving repeated parameter names."""
    data: dict = {}
    for inp in inputs:
        name = inp["name"]
        value = inp.get("value", "")
        if name in data:
            if isinstance(data[name], list):
                data[name].append(value)
            else:
                data[name] = [data[name], value]
        else:
            data[name] = value
    return data


def confirm_authorization(target_url: str) -> bool:
    print(f"You are about to actively scan: {target_url}")
    print(
        "Only proceed if you own this system or have explicit written authorization to test it."
    )
    answer = input("Type 'yes' to confirm you are authorized: ").strip().lower()
    return answer == "yes"


def audit_field(analyzer: VulnerabilityAnalyzer, action: str, method: str, base_data: dict, field_name: str, delay: float) -> None:
    """Runs the check bundle against a single parameter/form field."""
    analyzer.scan_for_sqli(action, method, base_data, field_name)
    analyzer.scan_for_xss(action, method, base_data, field_name)
    analyzer.scan_for_command_injection(action, method, base_data, field_name)
    analyzer.scan_for_open_redirect(action, method, base_data, field_name)
    analyzer.scan_for_lfi(action, method, base_data, field_name)
    if delay:
        time.sleep(delay)


def run_scan(args, *, scope_policy: ScopePolicy | None = None, cancel_event: threading.Event | None = None):
    """Runs discovery + audit + verification pipeline using isolated worker sessions."""
    policy = scope_policy or validate_cli_options(args)
    session = requests.Session()
    session.trust_env = False
    session.headers.update({"User-Agent": DEFAULT_USER_AGENT})

    delay_state = {"current": args.delay}
    http_client = SafeHTTPClient(
        session,
        policy,
        delay_state=delay_state,
        max_requests=getattr(args, "max_requests", None),
        max_duration=getattr(args, "max_duration", None),
        cancel_event=cancel_event,
    )

    cookie_val = args.cookie or os.environ.get("SCANSPHERE_COOKIE")
    if args.cookie:
        log.warning(
            "[!] Passing cookies via --cookie can expose secrets in shell history/process listings. "
            "Prefer the SCANSPHERE_COOKIE environment variable."
        )
    if cookie_val:
        apply_raw_cookies(session, args.target, cookie_val)
        http_client.update_auth_from_session(session)

    password_val = args.password or os.environ.get("SCANSPHERE_PASSWORD")
    if args.password:
        log.warning(
            "[!] Passing passwords via --password can expose secrets in shell history/process listings. "
            "Prefer the SCANSPHERE_PASSWORD environment variable."
        )

    reauth_callback = None
    if args.login_url:
        if not (args.username and password_val):
            raise AuthenticationError(
                "--login-url requires --username and --password (or SCANSPHERE_PASSWORD)."
            )
        perform_login(
            session,
            args.login_url,
            args.username,
            password_val,
            args.user_field,
            args.pass_field,
            scope_policy=policy,
            form_selector=getattr(args, "login_form_selector", None),
            success_indicator=getattr(args, "login_success_indicator", None),
            http_client=http_client,
        )

        def reauth():
            try:
                perform_login(
                    session,
                    args.login_url,
                    args.username,
                    password_val,
                    args.user_field,
                    args.pass_field,
                    scope_policy=policy,
                    form_selector=getattr(args, "login_form_selector", None),
                    success_indicator=getattr(args, "login_success_indicator", None),
                    http_client=http_client,
                )
                return True
            except AuthenticationError as exc:
                log.warning("[!] Re-authentication failed: %s", exc)
                return False

        reauth_callback = reauth
        http_client.reauth_callback = reauth_callback

    browser = None
    playwright_ctx = None
    if args.render_js:
        if not PLAYWRIGHT_AVAILABLE:
            log.warning(
                "[!] --render-js requested but 'playwright' not installed. Falling back to static."
            )
        else:
            playwright_ctx = sync_playwright().start()
            browser = playwright_ctx.chromium.launch()

    try:
        crawler = WebCrawler(
            args.target,
            session,
            delay_state=delay_state,
            browser=browser,
            reauth_callback=reauth_callback,
            scope_policy=policy,
            http_client=http_client,
            cancel_event=cancel_event,
        )
        discovered_pages, discovered_forms = crawler.run(max_pages=args.max_pages)

        log.info(
            "\n[*] Discovery complete: %d page(s), %d endpoint(s), %d form(s).",
            len(discovered_pages),
            len(crawler.discovered_endpoints),
            len(discovered_forms),
        )
        log.info("[*] Starting vulnerability audit (profile: %s)...\n", args.scan_profile)

        analyzer = VulnerabilityAnalyzer(
            session,
            delay_state=delay_state,
            browser=browser,
            reauth_callback=reauth_callback,
            scope_policy=policy,
            http_client=http_client,
            scan_profile=getattr(args, "scan_profile", "low_impact"),
            cancel_event=cancel_event,
        )

        tasks = []
        if args.scan_profile != "passive":
            for form in discovered_forms:
                log.info("    -> Auditing form: %s %s", form["method"].upper(), form["action"])
                base_data = _build_base_form_data(form["inputs"])
                seen_task_fields: set[str] = set()
                for input_field in form["inputs"]:
                    field_name = input_field["name"]
                    if (
                        input_field["type"] in FUZZABLE_INPUT_TYPES
                        and field_name not in seen_task_fields
                    ):
                        seen_task_fields.add(field_name)
                        tasks.append(
                            (form["action"], form["method"], base_data, field_name)
                        )

            # Audit distinct discovered query-string parameters as well.
            for ep in crawler.discovered_endpoints:
                if ep["param_names"]:
                    parsed_ep = urlparse(ep["url"])
                    clean_url = parsed_ep._replace(query="", fragment="").geturl()
                    base_data = {
                        k: v for k, v in parse_qsl(parsed_ep.query, keep_blank_values=True) if k
                    }
                    for param_name in ep["param_names"]:
                        task = (clean_url, ep["method"].lower(), base_data, param_name)
                        if task not in tasks:
                            tasks.append(task)

        if tasks:
            log.info(
                "[*] Auditing %d parameter(s) using %d worker thread(s)...\n",
                len(tasks),
                args.threads,
            )
            with ThreadPoolExecutor(max_workers=args.threads) as executor:
                futures = [
                    executor.submit(
                        audit_field,
                        analyzer,
                        action,
                        method,
                        base_data,
                        field_name,
                        delay_state["current"],
                    )
                    for action, method, base_data, field_name in tasks
                ]
                for future in as_completed(futures):
                    future.result()

        for page in discovered_pages:
            analyzer.scan_page(page)
            if delay_state["current"]:
                time.sleep(delay_state["current"])

    finally:
        if browser:
            browser.close()
        if playwright_ctx:
            playwright_ctx.stop()
        http_client.close()

    return analyzer, discovered_pages


def main(argv=None):
    args = parse_args(argv)
    if args.verbose:
        log.setLevel(logging.DEBUG)

    try:
        policy = validate_cli_options(args)
    except ScopeViolationError as exc:
        log.error("[!] Target/option validation failed: %s", exc)
        sys.exit(1)

    if args.allow_private_ips:
        log.warning(
            "[!] Private/loopback IP scanning enabled (--allow-private-ips). "
            "Ensure you have explicit authorization."
        )

    if not args.yes and not confirm_authorization(args.target):
        log.error("[!] Authorization not confirmed. Aborting.")
        sys.exit(1)

    print("=========================================")
    print("   ScanSphere Security Assessment Engine")
    print("=========================================\n")

    try:
        analyzer, discovered_pages = run_scan(args, scope_policy=policy)
    except AuthenticationError as exc:
        log.error("[!] Authentication failed: %s", exc)
        sys.exit(1)

    output_file = args.output or DEFAULT_OUTPUT_NAMES[args.format]
    REPORT_WRITERS[args.format](
        analyzer.findings, args.target, len(discovered_pages), output_file
    )


if __name__ == "__main__":
    main()
