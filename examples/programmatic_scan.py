#!/usr/bin/env python3
"""Example: Using WebScanner as a Python library programmatically."""

import requests

from webscanner.analyzer import VulnerabilityAnalyzer
from webscanner.crawler import WebCrawler
from webscanner.report import generate_json_report


def run_custom_audit(target_url):
    print(f"[*] Starting audit for: {target_url}")
    session = requests.Session()

    # 1. Initialize Crawler
    crawler = WebCrawler(target_url, session)
    discovered_pages, discovered_forms = crawler.run(max_pages=10)
    print(f"[*] Found {len(discovered_pages)} pages and {len(discovered_forms)} forms.")

    # 2. Initialize Vulnerability Analyzer
    analyzer = VulnerabilityAnalyzer(session)

    # 3. Scan discovered pages for headers & cookie issues
    for page_url in discovered_pages:
        analyzer.scan_page(page_url)

    # 4. Export findings to JSON
    findings = analyzer.findings
    print(f"[*] Total vulnerabilities detected: {len(findings)}")
    generate_json_report(
        findings, target_url, len(discovered_pages), "audit_output.json"
    )
    print("[*] Saved audit report to audit_output.json")


if __name__ == "__main__":
    run_custom_audit("http://127.0.0.1:5000")
