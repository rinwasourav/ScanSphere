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
import sys
import time
from concurrent.futures import ThreadPoolExecutor, as_completed
from urllib.parse import urlparse

import requests

from .analyzer import VulnerabilityAnalyzer
from .auth import apply_raw_cookies, perform_login
from .config import DEFAULT_USER_AGENT, FUZZABLE_INPUT_TYPES
from .crawler import WebCrawler
from .report import generate_csv_report, generate_html_report, generate_json_report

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
}
DEFAULT_OUTPUT_NAMES = {
    "html": "scan_report.html",
    "json": "scan_report.json",
    "csv": "scan_report.csv",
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
        help="Render pages with a headless browser (Playwright) before extracting links/forms, "
        "for JS-heavy/SPA sites. Requires: pip install playwright && playwright install chromium",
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
    print(f"You are about to actively scan: {target_url}")
    print(
        "Only proceed if you own this system or have explicit written authorization to test it."
    )
    answer = input("Type 'yes' to confirm you are authorized: ").strip().lower()
    return answer == "yes"


def audit_field(analyzer, action, method, base_data, field_name, delay):
    """Runs the full check bundle against a single form field. Submitted as
    one unit of work to a thread pool so multiple fields get audited
    concurrently instead of one at a time.
    """
    analyzer.scan_for_sqli(action, method, base_data, field_name)
    analyzer.scan_for_xss(action, method, base_data, field_name)
    analyzer.scan_for_command_injection(action, method, base_data, field_name)
    analyzer.scan_for_open_redirect(action, method, base_data, field_name)
    analyzer.scan_for_lfi(action, method, base_data, field_name)
    if delay:
        time.sleep(delay)


def run_scan(args):
    """Runs the full discovery + audit + report pipeline. Returns the
    VulnerabilityAnalyzer so callers (tests, other code) can inspect
    findings directly without parsing a report file back out.
    """
    session = requests.Session()
    session.headers.update({"User-Agent": DEFAULT_USER_AGENT})

    if args.cookie:
        apply_raw_cookies(session, args.target, args.cookie)

    reauth_callback = None
    if args.login_url:
        if not (args.username and args.password):
            log.error("[!] --login-url requires --username and --password.")
            sys.exit(1)
        perform_login(
            session,
            args.login_url,
            args.username,
            args.password,
            args.user_field,
            args.pass_field,
        )

        def reauth():
            log.info("\n[!] Session loss detected. Attempting re-authentication...")
            perform_login(
                session,
                args.login_url,
                args.username,
                args.password,
                args.user_field,
                args.pass_field,
            )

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
            browser = playwright_ctx.chromium.launch()

    try:
        crawler = WebCrawler(
            args.target,
            session,
            delay_state=delay_state,
            browser=browser,
            reauth_callback=reauth_callback,
        )
        discovered_pages, discovered_forms = crawler.run(max_pages=args.max_pages)

        log.info(
            f"\n[*] Discovery complete: {len(discovered_pages)} page(s), {len(discovered_forms)} form(s)."
        )
        log.info("[*] Starting vulnerability audit...\n")

        analyzer = VulnerabilityAnalyzer(
            session,
            delay_state=delay_state,
            browser=browser,
            reauth_callback=reauth_callback,
        )

        tasks = []
        for form in discovered_forms:
            log.info(f"    -> Auditing: {form['method'].upper()} {form['action']}")
            base_data = {inp["name"]: inp["value"] for inp in form["inputs"]}
            for input_field in form["inputs"]:
                if input_field["type"] in FUZZABLE_INPUT_TYPES:
                    tasks.append(
                        (form["action"], form["method"], base_data, input_field["name"])
                    )

        if tasks:
            log.info(
                f"[*] Fuzzing {len(tasks)} field(s) using {args.threads} worker thread(s)...\n"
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

    return analyzer, discovered_pages


def main(argv=None):
    args = parse_args(argv)
    if args.verbose:
        log.setLevel(logging.DEBUG)

    parsed = urlparse(args.target)
    if not parsed.scheme or not parsed.netloc:
        log.error("[!] Please provide a full target URL, e.g. https://example.com")
        sys.exit(1)

    if not args.yes and not confirm_authorization(args.target):
        log.error("[!] Authorization not confirmed. Aborting.")
        sys.exit(1)

    print("=========================================")
    print("   Web Application Vulnerability Scanner")
    print("=========================================\n")

    analyzer, discovered_pages = run_scan(args)

    output_file = args.output or DEFAULT_OUTPUT_NAMES[args.format]
    REPORT_WRITERS[args.format](
        analyzer.findings, args.target, len(discovered_pages), output_file
    )


if __name__ == "__main__":
    main()
