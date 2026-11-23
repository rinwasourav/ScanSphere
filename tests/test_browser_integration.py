"""Optional end-to-end browser tests using only local controlled servers."""

from __future__ import annotations

import os
import sys
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import pytest
import requests

from webscanner.crawler import WebCrawler
from webscanner.security.target_policy import TargetPolicy
from webscanner.security.transport import SecureTransport

playwright = pytest.importorskip("playwright.sync_api")


class _BrowserFixtureServer(ThreadingHTTPServer):
    daemon_threads = True

    def __init__(self, address, handler):
        super().__init__(address, handler)
        self.paths = []
        self.root_body = b"<html><body>fixture</body></html>"
        self.large_body = b"window.largeWasLoaded=true;" + b" " * 2_100_000
        self.slow_body_delay = 0
        self.redirect_to = None


def _start_server():
    class Handler(BaseHTTPRequestHandler):
        def do_GET(self):
            path = self.path.split("?", 1)[0]
            self.server.paths.append((path, self.headers.get("Host")))
            if path == "/redirect":
                self.send_response(302)
                self.send_header("Location", self.server.redirect_to)
                self.end_headers()
                return
            if path == "/large.js":
                body = self.server.large_body
                content_type = "application/javascript"
            elif path == "/download":
                body = b"download payload"
                content_type = "application/octet-stream"
                self.send_response(200)
                self.send_header("Content-Type", content_type)
                self.send_header(
                    "Content-Disposition", "attachment; filename=unsafe.bin"
                )
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)
                return
            elif path == "/slow-body":
                body = b"slow body"
                self.send_response(200)
                self.send_header("Content-Type", "text/html")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.flush()
                time.sleep(self.server.slow_body_delay)
                try:
                    self.wfile.write(body)
                    self.wfile.flush()
                except OSError:
                    pass
                return
            else:
                body = self.server.root_body if path == "/" else b"<html>child</html>"
                content_type = "text/html; charset=utf-8"
            self.send_response(200)
            self.send_header("Content-Type", content_type)
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def log_message(self, *_args):
            pass

    server = _BrowserFixtureServer(("127.0.0.1", 0), Handler)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    return server, thread


def _make_crawler(server, browser, *, max_browser_bytes=20_000_000, timeout_ms=15000):
    host = "localhost"
    port = server.server_port
    target = f"http://{host}:{port}/"
    policy = TargetPolicy(
        allow_private=True,
        scope_hosts={host},
        scope_authorities={(host, port)},
    )
    policy._resolve = lambda _hostname, _port: [
        (None, None, None, None, ("127.0.0.1", port))
    ]
    session = requests.Session()
    transport = SecureTransport(
        session,
        policy=policy,
        max_browser_bytes=max_browser_bytes,
    )
    session._webscanner_transport = transport
    crawler = WebCrawler(
        target,
        session,
        browser=browser,
        browser_navigation_timeout_ms=timeout_ms,
    )
    return target, session, transport, crawler


@pytest.fixture(scope="module")
def browser():
    if sys.platform == "darwin" and os.environ.get("SCANNER_RUN_BROWSER_TESTS") != "1":
        pytest.skip(
            "Run the browser integration job on Linux; local macOS sandbox blocks Chromium"
        )
    with playwright.sync_playwright() as engine:
        instance = engine.chromium.launch()
        yield instance
        instance.close()


def test_browser_uses_pinned_transport_and_blocks_local_escape_and_service_worker(
    browser,
):
    server, thread = _start_server()
    private_server, private_thread = _start_server()
    server.redirect_to = f"http://127.0.0.1:{private_server.server_port}/blocked"
    server.root_body = (
        b"<html><body><script>"
        b"document.body.dataset.executed='yes';"
        b"window.open('/popup','_blank');"
        b"navigator.serviceWorker.register('/sw.js')"
        b".then(()=>document.body.dataset.sw='registered')"
        b".catch(()=>document.body.dataset.sw='blocked');"
        b"fetch('/redirect').catch(()=>{});"
        b"fetch('file:///etc/passwd')"
        b".then(()=>document.body.dataset.file='read')"
        b".catch(()=>document.body.dataset.file='blocked');"
        b"</script></body></html>"
    )
    private_server.paths.clear()
    target, session, transport, crawler = _make_crawler(server, browser)
    try:
        _final_url, _content_type, content = crawler._fetch_rendered(target, browser)
        assert 'data-executed="yes"' in content
        assert 'data-sw="blocked"' in content
        assert 'data-file="blocked"' in content
        assert crawler.closed_popups >= 1
        assert any(
            host == f"localhost:{server.server_port}" for _, host in server.paths
        )
        assert private_server.paths == []
        assert transport.adapter is session.adapters["http://"]
    finally:
        session.close()
        server.shutdown()
        thread.join(timeout=2)
        server.server_close()
        private_server.shutdown()
        private_thread.join(timeout=2)
        private_server.server_close()


def test_browser_cumulative_byte_budget_stops_large_script_response(browser):
    server, thread = _start_server()
    server.root_body = b"<html><body><script src='/large.js'></script></body></html>"
    target, session, transport, crawler = _make_crawler(
        server, browser, max_browser_bytes=512
    )
    try:
        _url, _content_type, content = crawler._fetch_rendered(target, browser)
        assert "largeWasLoaded" not in content
        assert transport._browser_bytes <= transport.max_browser_bytes
        assert any(path == "/large.js" for path, _host in server.paths)
    finally:
        session.close()
        server.shutdown()
        thread.join(timeout=2)
        server.server_close()


def test_browser_download_response_is_aborted(browser):
    server, thread = _start_server()
    server.root_body = (
        b"<html><body><a id='download' href='/download'>download</a></body></html>"
    )
    target, session, _transport, crawler = _make_crawler(server, browser)
    context = browser.new_context(accept_downloads=True, service_workers="block")
    context.route("**/*", crawler._guard_browser_route)
    page = context.new_page()
    downloads = []
    page.on("download", downloads.append)
    try:
        page.goto(target, wait_until="networkidle")
        try:
            page.click("#download", timeout=1500)
        except playwright.Error as exc:
            assert "aborted" in str(exc).lower() or "download" in str(exc).lower()
        page.wait_for_timeout(100)
        assert downloads == []
        assert any(path == "/download" for path, _host in server.paths)
    finally:
        context.close()
        session.close()
        server.shutdown()
        thread.join(timeout=2)
        server.server_close()


def test_browser_navigation_timeout_is_enforced(browser):
    server, thread = _start_server()
    server.slow_body_delay = 0.8
    target, session, _transport, crawler = _make_crawler(
        server, browser, timeout_ms=150
    )
    started = time.monotonic()
    try:
        with pytest.raises(playwright.Error):
            crawler._fetch_rendered(f"{target}slow-body", browser)
        assert time.monotonic() - started < 2
    finally:
        session.close()
        server.shutdown()
        thread.join(timeout=2)
        server.server_close()


def test_browser_cancellation_closes_context_after_slow_response(browser):
    server, thread = _start_server()
    server.slow_body_delay = 0.8
    target, session, transport, crawler = _make_crawler(server, browser)
    timer = threading.Timer(0.15, transport.cancel)
    started = time.monotonic()
    timer.start()
    try:
        with pytest.raises(playwright.Error):
            crawler._fetch_rendered(f"{target}slow-body", browser)
        timer.join(timeout=1)
        assert time.monotonic() - started < 2
        assert browser.contexts == []
    finally:
        timer.cancel()
        session.close()
        server.shutdown()
        thread.join(timeout=2)
        server.server_close()
