import os
import sys

import pytest

from webscanner.crawler import WebCrawler

try:
    import playwright  # noqa: F401

    HAS_PLAYWRIGHT = (
        sys.platform != "darwin" or os.environ.get("SCANNER_RUN_BROWSER_TESTS") == "1"
    )
except ImportError:
    HAS_PLAYWRIGHT = False


def test_normalize_url_strips_trailing_slash_and_query(session):
    crawler = WebCrawler("http://example.com/", session)
    assert crawler.normalize_url("http://example.com/foo/") == "http://example.com/foo"
    assert (
        crawler.normalize_url("http://example.com/foo?x=1") == "http://example.com/foo"
    )
    assert crawler.normalize_url("http://example.com/") == "http://example.com/"


def test_normalize_url_dedups_equivalent_urls(session):
    """Regression test for the original bug: comparing normalized to
    raw URLs meant duplicates were never detected."""
    crawler = WebCrawler("http://example.com/", session)
    a = crawler.normalize_url("http://example.com/page")
    b = crawler.normalize_url("http://example.com/page/")
    c = crawler.normalize_url("http://example.com/page?ref=nav")
    assert a == b == c


def test_crawler_refuses_sensitive_seed_path(session):
    crawler = WebCrawler("http://127.0.0.1/logout", session)
    assert crawler.run(max_pages=1) == ([], [])
    assert crawler.skipped_sensitive is True


def test_crawl_discovers_pages_and_forms(live_server, session):
    crawler = WebCrawler(live_server + "/", session)
    pages, forms = crawler.run(max_pages=10)

    page_paths = {p.replace(live_server, "") for p in pages}
    assert "/search" in page_paths or "/" in page_paths
    assert len(forms) >= 1
    assert any(f["action"].endswith("/search") for f in forms)


def test_crawl_does_not_duplicate_pages(live_server, session):
    """The visited set should never contain more logical pages than exist
    on the small fixture site, confirming the normalize-vs-normalize dedup
    fix actually prevents re-crawling the same page repeatedly."""
    crawler = WebCrawler(live_server + "/", session)
    pages, _ = crawler.run(max_pages=20)
    normalized = {crawler.normalize_url(p) for p in pages}
    assert len(normalized) == len(pages)  # no duplicates slipped through


def test_extract_forms_captures_hidden_csrf_field(live_server, session):
    crawler = WebCrawler(live_server + "/login.php", session)
    crawler.run(max_pages=1)
    login_forms = [f for f in crawler.discovered_forms if "login.php" in f["action"]]
    assert login_forms, "expected the login form to be discovered"
    field_names = {inp["name"] for inp in login_forms[0]["inputs"]}
    assert "user_token" in field_names
    assert "username" in field_names
    assert "password" in field_names


def test_session_expiry_warning_fires_on_unauthenticated_redirect(
    live_server, session, caplog
):
    """Regression test: hitting an auth-gated page without a valid session
    should surface a clear warning instead of silently auditing whatever
    the login page happens to be."""
    import logging

    caplog.set_level(logging.WARNING, logger="scanner")
    crawler = WebCrawler(live_server + "/vuln.php", session)
    crawler.run(max_pages=1)
    assert any(
        "does not appear to be authenticated" in rec.message for rec in caplog.records
    )


@pytest.mark.skipif(not HAS_PLAYWRIGHT, reason="playwright is not installed")
def test_render_js_discovers_content_static_crawl_misses(live_server, session):
    """The JS-only link on /spa should be invisible to a static crawl but
    visible with --render-js (Playwright)."""
    static_crawler = WebCrawler(live_server + "/spa", session)
    _static_pages, static_forms = static_crawler.run(max_pages=5)
    assert len(static_forms) == 0  # the JS-injected form isn't there yet

    js_session = type(session)()
    from playwright.sync_api import sync_playwright

    with sync_playwright() as p:
        browser = p.chromium.launch()
        js_crawler = WebCrawler(live_server + "/spa", js_session, browser=browser)
        js_pages, js_forms = js_crawler.run(max_pages=5)
        browser.close()

    assert len(js_pages) >= 2  # found /spa AND /spa/hidden
    assert len(js_forms) >= 1  # found the form that only exists post-JS
