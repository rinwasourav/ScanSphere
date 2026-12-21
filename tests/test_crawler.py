import pytest

from webscanner.crawler import WebCrawler

try:
    import playwright  # noqa: F401

    HAS_PLAYWRIGHT = True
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
    crawler = WebCrawler("http://example.com/", session)
    a = crawler.normalize_url("http://example.com/page")
    b = crawler.normalize_url("http://example.com/page/")
    c = crawler.normalize_url("http://example.com/page?ref=nav")
    assert a == b == c


def test_crawl_discovers_pages_and_forms(live_server, session, local_scope_policy):
    crawler = WebCrawler(live_server + "/", session, scope_policy=local_scope_policy)
    pages, forms = crawler.run(max_pages=10)

    page_paths = {p.replace(live_server, "") for p in pages}
    assert "/search" in page_paths or "/" in page_paths
    assert len(forms) >= 1
    assert any(f["action"].endswith("/search") for f in forms)


def test_crawl_does_not_duplicate_pages(live_server, session, local_scope_policy):
    crawler = WebCrawler(live_server + "/", session, scope_policy=local_scope_policy)
    pages, _ = crawler.run(max_pages=20)
    normalized = {crawler.normalize_url(p) for p in pages}
    assert len(normalized) == len(pages)


def test_extract_forms_captures_hidden_csrf_field(
    live_server, session, local_scope_policy
):
    crawler = WebCrawler(
        live_server + "/login.php", session, scope_policy=local_scope_policy
    )
    crawler.run(max_pages=1)
    login_forms = [f for f in crawler.discovered_forms if "login.php" in f["action"]]
    assert login_forms, "expected the login form to be discovered"
    field_names = {inp["name"] for inp in login_forms[0]["inputs"]}
    assert "user_token" in field_names
    assert "username" in field_names
    assert "password" in field_names


def test_session_expiry_warning_fires_on_unauthenticated_redirect(
    live_server, session, local_scope_policy, caplog
):
    import logging

    caplog.set_level(logging.WARNING, logger="scanner")
    crawler = WebCrawler(
        live_server + "/vuln.php", session, scope_policy=local_scope_policy
    )
    crawler.run(max_pages=1)
    assert any(
        "does not appear to be authenticated" in rec.message for rec in caplog.records
    )


@pytest.mark.skipif(not HAS_PLAYWRIGHT, reason="playwright is not installed")
def test_render_js_discovers_content_static_crawl_misses(
    live_server, session, local_scope_policy
):
    static_crawler = WebCrawler(
        live_server + "/spa", session, scope_policy=local_scope_policy
    )
    _static_pages, static_forms = static_crawler.run(max_pages=5)
    assert len(static_forms) == 0

    js_session = type(session)()
    from playwright.sync_api import sync_playwright

    with sync_playwright() as p:
        browser = p.chromium.launch()
        js_crawler = WebCrawler(
            live_server + "/spa",
            js_session,
            browser=browser,
            scope_policy=local_scope_policy,
        )
        js_pages, js_forms = js_crawler.run(max_pages=5)
        browser.close()

    assert len(js_pages) >= 2
    assert len(js_forms) >= 1
