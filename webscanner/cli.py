#!/usr/bin/env python3
"""
webscanner CLI
==============

Crawls a target site, discovers HTML forms, and tests for common web
vulnerabilities: SQL Injection, Reflected XSS, blind OS Command Injection,
Open Redirect, LFI/path traversal, missing cookie flags, and missing
security headers.

** FOR AUTHORIZED SECURITY TESTING ONLY. **
Only run this against systems you own or have explicit written permission
to test. Scanning systems you don't have authorization for may be illegal.

Usage:
    webscan https://example.com
    webscan https://example.com --max-pages 20 --delay 0.5 -o report.html

    # Scanning behind a login (e.g. DVWA):
    webscan http://target/index.php \\
        --login-url http://target/login.php \\
        --username admin --password password

    # Or reuse a session you're already logged into via your browser:
    webscan http://target/index.php --cookie "PHPSESSID=abc123; security=low"

    # JSON/CSV output for CI pipelines:
    webscan http://target/ --format json -o report.json
    webscan http://target/ --format csv -o report.csv

    # Render JS/SPA pages with a headless browser before crawling links:
    webscan http://target/ --render-js
"""

import argparse
import logging
import signal
import sys
import threading
from concurrent.futures import FIRST_COMPLETED, ThreadPoolExecutor, wait
from getpass import getpass
from urllib.parse import urlparse

import requests

from .analyzer import VulnerabilityAnalyzer
from .auth import apply_raw_cookies, perform_login
from .config import DEFAULT_USER_AGENT, FUZZABLE_INPUT_TYPES
from .crawler import WebCrawler
from .report import (
    generate_csv_report,
    generate_html_report,
    generate_json_report,
    generate_sarif_report,
)
from .security.redaction import redact_url
from .security.scan_safety import is_sensitive_workflow
from .security.target_policy import TargetPolicy, TargetRejected
from .security.transport import ScanCancelled, SecureTransport

try:
    from playwright.sync_api import sync_playwright

    PLAYWRIGHT_AVAILABLE = True
except ImportError:
    PLAYWRIGHT_AVAILABLE = False

logging.basicConfig(level=logging.INFO, format="%(message)s")
log = logging.getLogger("scanner")

REPORT_WRITERS = {
    "html": generate_html_report,
    "json": generate_json_report,
    "csv": generate_csv_report,
    "sarif": generate_sarif_report,
}
DEFAULT_OUTPUT_NAMES = {
    "html": "scan_report.html",
    "json": "scan_report.json",
    "csv": "scan_report.csv",
    "sarif": "scan_report.sarif.json",
}


def parse_args(argv=None):
    parser = argparse.ArgumentParser(
        prog="webscan",
        description="Lightweight web application vulnerability scanner (SQLi, XSS, CMDi, LFI, "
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
        help="Concurrent worker threads for the audit phase (default: 5)",
    )
    parser.add_argument(
        "--browser-concurrency",
        type=int,
        default=6,
        help=(
            "Browser request semaphore ceiling (sync Playwright currently handles one "
            "routed request at a time; default: 6, range: 1-20)"
        ),
    )
    parser.add_argument(
        "-o",
        "--output",
        default=None,
        help="Output report filename (default depends on --format)",
    )
    parser.add_argument(
        "--format",
        choices=["html", "json", "csv", "sarif"],
        default="html",
        help="Report format (default: html)",
    )
    parser.add_argument(
        "--render-js",
        action="store_true",
        help="Render pages with a headless browser (Playwright) before extracting links/forms, "
        "for JS-heavy/SPA sites. Requires: pip install playwright && playwright install chromium",
    )
    parser.add_argument(
        "--profile",
        choices=["safe", "standard", "aggressive"],
        default="safe",
        help="Scan intensity (default: safe; aggressive includes time-based and potentially impactful probes).",
    )
    parser.add_argument(
        "--allow-private-network",
        action="store_true",
        help="Opt in to scanning private/internal addresses. Use only on authorized networks.",
    )
    parser.add_argument(
        "--allow-host",
        action="append",
        default=[],
        metavar="HOST",
        help="Explicit hostname exception for internal scanning; may be repeated.",
    )
    parser.add_argument(
        "--auth-success-indicator", help="Text expected on a successful login response."
    )
    parser.add_argument(
        "--auth-failure-indicator", help="Text that indicates a failed login response."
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

    auth_group = parser.add_argument_group("authentication (optional)")
    auth_group.add_argument(
        "--cookie",
        help='Raw cookie string to load before scanning, e.g. "PHPSESSID=abc123; security=low" '
        "(copy from your browser's devtools if you're already logged in there).",
    )
    auth_group.add_argument(
        "--cookie-prompt",
        action="store_true",
        help="Prompt for a session cookie without echoing it.",
    )
    auth_group.add_argument(
        "--login-url",
        help="URL of a login form to submit before crawling (for form-based auth like DVWA).",
    )
    auth_group.add_argument("--username", help="Username for --login-url")
    auth_group.add_argument("--password", help="Password for --login-url")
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

    return parser.parse_args(argv)


def confirm_authorization(target_url):
    print(f"You are about to scan: {redact_url(target_url)}")
    print(
        "Only proceed if you own this system or have explicit written authorization to test it."
    )
    answer = input("Type 'yes' to confirm you are authorized: ").strip().lower()
    return answer == "yes"


def confirm_aggressive_profile():
    return (
        input(
            "Aggressive mode may submit time-based or impactful probes. Type 'AGGRESSIVE' to continue: "
        ).strip()
        == "AGGRESSIVE"
    )


def audit_field(analyzer, action, method, base_data, field_name, delay):
    """Run non-browser checks for a field as one bounded worker task."""
    analyzer.scan_for_sqli(action, method, base_data, field_name)
    analyzer.scan_for_command_injection(action, method, base_data, field_name)
    analyzer.scan_for_open_redirect(action, method, base_data, field_name)
    analyzer.scan_for_lfi(action, method, base_data, field_name)
    if delay and analyzer.transport.cancel_event.wait(delay):
        analyzer.transport.raise_if_cancelled()
    return action, method, base_data, field_name


def _audit_tasks(forms, profile):
    """Yield audit work lazily so the pending work set stays bounded."""
    for form in forms:
        if is_sensitive_workflow(form["action"]):
            continue
        if form["method"].lower() not in {"get", "post"}:
            continue
        base_data = {inp["name"]: inp["value"] for inp in form["inputs"]}
        for input_field in form["inputs"]:
            if profile != "safe" and input_field["type"] in FUZZABLE_INPUT_TYPES:
                yield form["action"], form["method"], base_data, input_field["name"]


def run_scan(args):
    """Runs the full discovery + audit + report pipeline. Returns the
    VulnerabilityAnalyzer so callers (tests, other code) can inspect
    findings directly without parsing a report file back out.
    """
    session = requests.Session()
    session.headers.update({"User-Agent": DEFAULT_USER_AGENT})
    session.webscanner_allow_private = args.allow_private_network
    session.webscanner_allowed_hosts = {host.lower() for host in args.allow_host}
    scope_hosts = {host.lower() for host in [urlparse(args.target).hostname] if host}
    scope_authorities = set()
    target_parts = urlparse(args.target)
    if target_parts.hostname:
        target_host = target_parts.hostname.lower()
        scope_authorities.add(
            (
                target_host,
                target_parts.port or (443 if target_parts.scheme == "https" else 80),
            )
        )
        scope_authorities.update({(target_host, 80), (target_host, 443)})
    if args.login_url:
        login_parts = urlparse(args.login_url)
        login_host = login_parts.hostname
        if login_host:
            scope_hosts.add(login_host.lower())
            scope_authorities.add(
                (
                    login_host.lower(),
                    login_parts.port or (443 if login_parts.scheme == "https" else 80),
                )
            )
            scope_authorities.update(
                {(login_host.lower(), 80), (login_host.lower(), 443)}
            )
    session.webscanner_scope_hosts = scope_hosts
    session.webscanner_scope_authorities = scope_authorities
    SecureTransport(session, max_browser_concurrency=args.browser_concurrency)

    if args.cookie and args.cookie_prompt:
        log.error("[!] Choose either --cookie or --cookie-prompt.")
        sys.exit(2)
    cookie_value = getpass("Cookie header: ") if args.cookie_prompt else args.cookie
    if cookie_value:
        apply_raw_cookies(session, args.target, cookie_value)

    reauth_callback = None
    if args.login_url:
        password = args.password
        if not args.username:
            log.error("[!] --login-url requires --username.")
            sys.exit(1)
        if password is None:
            password = getpass("Password: ")
        authenticated = perform_login(
            session,
            args.login_url,
            args.username,
            password,
            args.user_field,
            args.pass_field,
            args.auth_success_indicator,
            args.auth_failure_indicator,
        )
        session._webscanner_auth_verified = authenticated
        if not authenticated:
            log.warning(
                "[!] Authentication was not verified; scan results may cover only unauthenticated pages."
            )

        def reauth():
            log.info("\n[!] Session loss detected. Attempting re-authentication...")
            refreshed = perform_login(
                session,
                args.login_url,
                args.username,
                password,
                args.user_field,
                args.pass_field,
                args.auth_success_indicator,
                args.auth_failure_indicator,
            )
            session._webscanner_auth_verified = refreshed
            return refreshed

        reauth_callback = reauth

    delay_state = {"current": args.delay}

    browser = None
    playwright_ctx = None
    if args.render_js:
        if not PLAYWRIGHT_AVAILABLE:
            log.warning(
                "[!] --render-js requested but 'playwright' not installed. Falling back to static."
            )
        else:
            playwright_ctx = sync_playwright().start()
            try:
                browser = playwright_ctx.chromium.launch()
            except BaseException:
                playwright_ctx.stop()
                raise

    analyzer = VulnerabilityAnalyzer(
        session,
        delay_state=delay_state,
        browser=browser,
        reauth_callback=reauth_callback,
        allow_timing=args.profile == "aggressive",
    )
    crawler = WebCrawler(
        args.target,
        session,
        delay_state=delay_state,
        browser=browser,
        reauth_callback=reauth_callback,
    )
    discovered_pages = []
    cancelled = False
    previous_sigterm = None
    if threading.current_thread() is threading.main_thread():
        previous_sigterm = signal.getsignal(signal.SIGTERM)

        def request_cancellation(_signum, _frame):
            analyzer.transport.cancel_event.set()

        signal.signal(signal.SIGTERM, request_cancellation)
    try:
        discovered_pages, discovered_forms = crawler.run(max_pages=args.max_pages)

        log.info(
            f"\n[*] Discovery complete: {len(discovered_pages)} page(s), {len(discovered_forms)} form(s)."
        )
        log.info("[*] Starting vulnerability audit...\n")

        executor = ThreadPoolExecutor(max_workers=args.threads)
        task_iterator = iter(_audit_tasks(discovered_forms, args.profile))
        pending = set()
        exhausted = False
        try:
            while pending or not exhausted:
                while len(pending) < args.threads * 2 and not exhausted:
                    if analyzer.transport.cancel_event.is_set():
                        exhausted = True
                        break
                    try:
                        task = next(task_iterator)
                    except StopIteration:
                        exhausted = True
                        break
                    pending.add(
                        executor.submit(
                            audit_field, analyzer, *task, delay_state["current"]
                        )
                    )
                if not pending:
                    break
                done, pending = wait(pending, return_when=FIRST_COMPLETED)
                for future in done:
                    task = future.result()
                    # The synchronous Playwright API is bound to its creating
                    # thread; run DOM XSS checks on this main thread.
                    analyzer.scan_for_xss(*task)
            if analyzer.transport.cancel_event.is_set():
                for future in pending:
                    future.cancel()
        except KeyboardInterrupt:
            analyzer.transport.cancel()
            cancelled = True
            for future in pending:
                future.cancel()
        finally:
            executor.shutdown(wait=True, cancel_futures=True)

        if not analyzer.transport.cancel_event.is_set():
            for page in discovered_pages:
                analyzer.transport.check_cancelled()
                analyzer.scan_page(page)
                if delay_state["current"] and analyzer.transport.cancel_event.wait(
                    delay_state["current"]
                ):
                    analyzer.transport.raise_if_cancelled()
    except (KeyboardInterrupt, ScanCancelled):
        analyzer.transport.cancel()
        cancelled = True
        discovered_pages = list(crawler.visited_urls)
        log.warning("[!] Scan cancelled. Writing the findings collected so far.")

    finally:
        if previous_sigterm is not None:
            signal.signal(signal.SIGTERM, previous_sigterm)
        if browser:
            browser.close()
        if playwright_ctx:
            playwright_ctx.stop()

    analyzer.scan_status = (
        "CANCELLED"
        if cancelled or analyzer.transport.cancel_event.is_set()
        else "partial"
        if analyzer.transport.failures
        or crawler.skipped_sensitive
        or getattr(session, "_webscanner_auth_verified", True) is False
        else "completed"
    )
    return analyzer, discovered_pages


def main(argv=None):
    args = parse_args(argv)
    if args.verbose:
        log.setLevel(logging.DEBUG)

    if not 1 <= args.max_pages <= 500:
        log.error("[!] --max-pages must be between 1 and 500.")
        sys.exit(2)
    if not 1 <= args.threads <= 20:
        log.error("[!] --threads must be between 1 and 20.")
        sys.exit(2)
    if not 1 <= args.browser_concurrency <= 20:
        log.error("[!] --browser-concurrency must be between 1 and 20.")
        sys.exit(2)
    if not 0 <= args.delay <= 10:
        log.error("[!] --delay must be between 0 and 10 seconds.")
        sys.exit(2)

    parsed = urlparse(args.target)
    if not parsed.scheme or not parsed.netloc:
        log.error("[!] Please provide a full target URL, e.g. https://example.com")
        sys.exit(1)

    if args.allow_private_network and not args.allow_host:
        log.error(
            "[!] --allow-private-network requires at least one explicit --allow-host allowlist entry."
        )
        sys.exit(2)

    try:
        TargetPolicy(
            allow_private=args.allow_private_network,
            allowed_hosts={host.lower() for host in args.allow_host},
        ).validate(args.target)
    except TargetRejected as exc:
        log.error("[!] Target rejected by security policy: %s", exc)
        sys.exit(2)

    if args.profile == "aggressive":
        if not confirm_authorization(args.target) or not confirm_aggressive_profile():
            log.error("[!] Aggressive scanning was not explicitly confirmed. Aborting.")
            sys.exit(1)
    elif not args.yes and not confirm_authorization(args.target):
        log.error("[!] Authorization not confirmed. Aborting.")
        sys.exit(1)

    print("=========================================")
    print("   Web Application Vulnerability Scanner")
    print("=========================================\n")

    active_transport = None
    previous_sigterm = signal.getsignal(signal.SIGTERM)

    def request_shutdown(_signum, _frame):
        if active_transport is not None:
            active_transport.cancel_event.set()

    signal.signal(signal.SIGTERM, request_shutdown)
    try:
        analyzer, discovered_pages = run_scan(args)
        active_transport = analyzer.transport
        output_file = args.output or DEFAULT_OUTPUT_NAMES[args.format]

        def write_report():
            REPORT_WRITERS[args.format](
                analyzer.findings,
                args.target,
                len(discovered_pages),
                output_file,
                scan_status=analyzer.scan_status,
            )

        try:
            write_report()
        except KeyboardInterrupt:
            analyzer.scan_status = "CANCELLED"
            write_report()
        if (
            active_transport.cancel_event.is_set()
            and analyzer.scan_status != "CANCELLED"
        ):
            analyzer.scan_status = "CANCELLED"
            write_report()
    finally:
        signal.signal(signal.SIGTERM, previous_sigterm)


if __name__ == "__main__":
    main()
