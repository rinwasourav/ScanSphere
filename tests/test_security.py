"""Security regression tests for Phase 0 hardening (SS-01 through SS-14)."""

from __future__ import annotations

import csv
import shlex
import threading
import time
from unittest.mock import MagicMock

import pytest
import requests
from bs4 import BeautifulSoup
from requests import Response

from webscanner.analyzer import VulnerabilityAnalyzer
from webscanner.auth import AuthenticationError, apply_raw_cookies, perform_login
from webscanner.cli import parse_args, validate_cli_options
from webscanner.crawler import WebCrawler
from webscanner.evidence import (
    REDACTED_VALUE,
    build_safe_curl_poc,
    compute_finding_fingerprint,
    redact_headers,
    redact_url_query,
)
from webscanner.report import (
    generate_csv_report,
    generate_html_report,
    sanitize_csv_cell,
)
from webscanner.scope import (
    ScopePolicy,
    ScopeViolationError,
    canonical_endpoint_key,
    is_ip_restricted,
)
from webscanner.transport import (
    RedirectLimitError,
    RequestLimitError,
    RetryExhaustedError,
    SafeHTTPClient,
    ScanCancelledError,
)
from webscanner.verification import verify_time_based_delay

# ---------------------------------------------------------------------------
# SS-01 / SS-02 / SS-07: Scope validation, SSRF, redirects, DNS rebinding
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    "ip",
    [
        "127.0.0.1",
        "10.0.0.5",
        "172.16.0.1",
        "192.168.1.10",
        "169.254.169.254",
        "100.64.0.1",
        "0.0.0.0",
        "::1",
        "fe80::1",
        "::ffff:127.0.0.1",
        "::ffff:169.254.169.254",
    ],
)
def test_private_and_reserved_ips_are_blocked(ip):
    assert is_ip_restricted(ip) is True


def test_public_ip_is_allowed():
    assert is_ip_restricted("93.184.216.34") is False
    assert is_ip_restricted("2606:2800:220:1:248:1893:25c8:1946") is False


def test_scope_policy_blocks_disallowed_schemes_and_embedded_credentials():
    with pytest.raises(ScopeViolationError):
        ScopePolicy.from_target("file:///etc/passwd")
    with pytest.raises(ScopeViolationError):
        ScopePolicy.from_target("gopher://example.com/")
    with pytest.raises(ScopeViolationError):
        ScopePolicy.from_target("http://admin:secret@example.com/")

    policy = ScopePolicy.from_target(
        "https://example.com", resolver=lambda h, p: ["93.184.216.34"]
    )
    with pytest.raises(ScopeViolationError):
        policy.validate_url("https://user:pass@example.com/")
    with pytest.raises(ScopeViolationError):
        policy.validate_url("https://evil.example/")
    with pytest.raises(ScopeViolationError):
        policy.validate_url("javascript:alert(1)")


def test_scope_policy_blocks_dns_resolving_to_metadata_ip():
    policy = ScopePolicy.from_target(
        "https://target.example",
        resolver=lambda host, port: ["169.254.169.254"],
    )
    with pytest.raises(ScopeViolationError):
        policy.validate_url("https://target.example/latest/meta-data/")


def test_crawler_blocks_loopback_by_default():
    session = requests.Session()
    with pytest.raises(ScopeViolationError):
        WebCrawler("http://127.0.0.1:8080/", session)


def test_crawler_skips_external_and_ssrf_sitemap_urls():
    """SS-01: robots.txt pointing to external or metadata sitemap must never be fetched."""
    session = requests.Session()
    policy = ScopePolicy.from_target(
        "https://target.example",
        resolver=lambda h, p: ["169.254.169.254"] if "meta" in h else ["93.184.216.34"],
    )
    requested_urls = []

    fake_client = MagicMock(spec=SafeHTTPClient)
    fake_client.scope_policy = policy
    fake_client.max_reauth_attempts = 2

    def fake_get(url, **kwargs):
        requested_urls.append(url)
        resp = requests.Response()
        resp.status_code = 200
        resp.url = url
        resp.headers["Content-Type"] = "text/plain"
        resp._content = (
            b"Sitemap: http://169.254.169.254/latest/meta-data/\n"
            b"Sitemap: https://evil.example/sitemap.xml\n"
            b"Disallow: /admin\n"
        )
        return resp

    fake_client.get.side_effect = fake_get
    crawler = WebCrawler(
        "https://target.example/",
        session,
        scope_policy=policy,
        http_client=fake_client,
    )
    crawler.seed_from_robots_and_sitemap()

    assert requested_urls == ["https://target.example/robots.txt"]
    assert all("target.example" in u for u in crawler.crawl_queue)


def test_transport_blocks_ssrf_and_out_of_scope_redirects():
    """SS-02: Redirect hops must be validated before connecting."""
    session = requests.Session()
    calls = []
    policy = ScopePolicy.from_target(
        "https://target.example",
        resolver=lambda h, p: ["93.184.216.34"] if h == "target.example" else ["169.254.169.254"],
    )
    client = SafeHTTPClient(session, policy)

    def fake_request(method, url, **kwargs):
        calls.append((method, url, kwargs.get("allow_redirects")))
        resp = requests.Response()
        resp.status_code = 302
        resp.url = url
        resp.headers["Location"] = "http://169.254.169.254/latest/meta-data/"
        resp._content = b""
        return resp

    worker_session = client._get_worker_session()
    worker_session.request = fake_request

    with pytest.raises(ScopeViolationError):
        client.get("https://target.example/redir")

    # Must NEVER follow the redirect to the metadata endpoint.
    assert len(calls) == 1
    assert calls[0][2] is False


def test_transport_enforces_dns_rebinding_protection():
    """Second DNS lookup flipping to 127.0.0.1 must be blocked before connecting."""
    answers = iter([["93.184.216.34"], ["127.0.0.1"]])
    policy = ScopePolicy.from_target(
        "https://rebind.example",
        resolver=lambda h, p: next(answers),
    )
    assert policy.validate_url("https://rebind.example/a")[1] == ["93.184.216.34"]
    with pytest.raises(ScopeViolationError):
        policy.validate_url("https://rebind.example/b")


def test_transport_enforces_redirect_limit():
    session = requests.Session()
    policy = ScopePolicy.from_target(
        "https://target.example", resolver=lambda h, p: ["93.184.216.34"]
    )
    client = SafeHTTPClient(session, policy, max_redirects=2)

    def loop_redirect(method, url, **kwargs):
        resp = requests.Response()
        resp.status_code = 302
        resp.url = url
        resp.headers["Location"] = "https://target.example/loop"
        resp._content = b""
        return resp

    client._get_worker_session().request = loop_redirect
    with pytest.raises(RedirectLimitError):
        client.get("https://target.example/loop")


def test_cli_validation_rejects_private_targets_without_flag():
    args = parse_args(["http://127.0.0.1:8000/"])
    with pytest.raises(ScopeViolationError):
        validate_cli_options(args)

    args_ok = parse_args(["http://127.0.0.1:8000/", "--allow-private-ips"])
    policy = validate_cli_options(args_ok)
    assert policy.allow_private_ips is True


def test_cli_validation_rejects_out_of_scope_login_url():
    args = parse_args(
        [
            "http://127.0.0.1:8000/",
            "--allow-private-ips",
            "--login-url",
            "http://169.254.169.254/login",
        ]
    )
    with pytest.raises(ScopeViolationError):
        validate_cli_options(args)


# ---------------------------------------------------------------------------
# SS-03: Credential redaction and shell-safe cURL PoC generation
# ---------------------------------------------------------------------------


def test_curl_poc_redacts_secrets_and_escapes_shell_metacharacters():
    poc = build_safe_curl_poc(
        "https://target.example/search?token=supersecret&q=test",
        "POST",
        {"q": "'; rm -rf /; $(whoami)", "password": "MySecretPassword!", "csrf_token": "tok999"},
        headers={
            "User-Agent": "ScanSphere/2.1",
            "Authorization": "Bearer eyJhbGciOiJIUzI1NiJ9.secret",
            "X-API-Key": "sk-live-12345",
            "Cookie": "SESSIONID=real-cookie-value",
        },
        has_cookies=True,
        preserve_param="q",
    )

    assert "eyJhbGciOiJIUzI1NiJ9" not in poc
    assert "sk-live-12345" not in poc
    assert "real-cookie-value" not in poc
    assert "MySecretPassword!" not in poc
    assert "tok999" not in poc
    assert "supersecret" not in poc
    assert REDACTED_VALUE in poc

    # Must parse cleanly as shell argv tokens without syntax breakage.
    tokens = shlex.split(poc)
    assert tokens[0] == "curl"
    assert "POST" in tokens


def test_redact_headers_and_query():
    sanitized = redact_headers({"Authorization": "Bearer abc", "Accept": "text/html"})
    assert sanitized["Authorization"] == REDACTED_VALUE
    assert sanitized["Accept"] == "text/html"

    redacted_url = redact_url_query(
        "https://target.example/cb?access_token=xyz&page=2", preserve_param="page"
    )
    assert "xyz" not in redacted_url
    assert "page=2" in redacted_url


def test_analyzer_curl_poc_does_not_leak_session_cookie(live_server, session, local_scope_policy):
    session.cookies.set("session", "TOP_SECRET_SESSION_COOKIE", domain="127.0.0.1")
    session.headers["Authorization"] = "Bearer SUPER_SECRET_BEARER_TOKEN"
    analyzer = VulnerabilityAnalyzer(session, scope_policy=local_scope_policy)
    analyzer.scan_for_sqli(live_server + "/search", "get", {"q": "test"}, "q")
    assert analyzer.findings
    poc = analyzer.findings[0]["curl_poc"]
    assert "TOP_SECRET_SESSION_COOKIE" not in poc
    assert "SUPER_SECRET_BEARER_TOKEN" not in poc
    assert REDACTED_VALUE in poc


# ---------------------------------------------------------------------------
# SS-04 / SS-05: Bounded 429 retries, bounded reauth, budgets, cancellation
# ---------------------------------------------------------------------------


def test_transport_bounds_429_retries():
    session = requests.Session()
    policy = ScopePolicy.from_target(
        "https://target.example", resolver=lambda h, p: ["93.184.216.34"]
    )
    client = SafeHTTPClient(session, policy, max_retries=2, max_backoff=0.01)
    attempts = 0

    def always_429(method, url, **kwargs):
        nonlocal attempts
        attempts += 1
        resp = requests.Response()
        resp.status_code = 429
        resp.url = url
        resp.headers["Retry-After"] = "0"
        resp._content = b"rate limited"
        return resp

    client._get_worker_session().request = always_429
    with pytest.raises(RetryExhaustedError):
        client.get("https://target.example/")

    # Initial attempt + 2 retries = 3 total
    assert attempts == 3


def test_transport_bounds_reauth_attempts():
    session = requests.Session()
    policy = ScopePolicy.from_target(
        "https://target.example", resolver=lambda h, p: ["93.184.216.34"]
    )
    reauth_calls = 0

    def failing_reauth():
        nonlocal reauth_calls
        reauth_calls += 1
        return True

    client = SafeHTTPClient(
        session,
        policy,
        reauth_callback=failing_reauth,
        max_reauth_attempts=2,
    )

    def always_401(method, url, **kwargs):
        resp = requests.Response()
        resp.status_code = 401
        resp.url = url
        resp._content = b"unauthorized"
        return resp

    client._get_worker_session().request = always_401
    client.get("https://target.example/a")
    client.get("https://target.example/b")
    client.get("https://target.example/c")
    assert reauth_calls == 2


def test_transport_enforces_request_budget_and_cancellation():
    session = requests.Session()
    policy = ScopePolicy.from_target(
        "https://target.example", resolver=lambda h, p: ["93.184.216.34"]
    )
    client = SafeHTTPClient(session, policy, max_requests=2)

    def ok_resp(method, url, **kwargs):
        resp = requests.Response()
        resp.status_code = 200
        resp.url = url
        resp._content = b"ok"
        return resp

    client._get_worker_session().request = ok_resp
    assert client.get("https://target.example/1").status_code == 200
    assert client.get("https://target.example/2").status_code == 200
    with pytest.raises(RequestLimitError):
        client.get("https://target.example/3")

    cancel_event = threading.Event()
    cancel_event.set()
    cancelled_client = SafeHTTPClient(session, policy, cancel_event=cancel_event)
    with pytest.raises(ScanCancelledError):
        cancelled_client.get("https://target.example/1")


# ---------------------------------------------------------------------------
# SS-06 / SS-13: Query-parameter endpoint identity & repeated form inputs
# ---------------------------------------------------------------------------


def test_canonical_endpoint_key_preserves_param_names_not_values():
    k1 = canonical_endpoint_key("https://example.com/products?id=1")
    k2 = canonical_endpoint_key("https://example.com/products?id=2")
    k3 = canonical_endpoint_key("https://example.com/products?category=books")
    k4 = canonical_endpoint_key("https://example.com/products?b=1&a=2")
    k5 = canonical_endpoint_key("https://example.com/products?a=99&b=42")

    assert k1 == k2
    assert k1 != k3
    assert k4 == k5


def test_extract_forms_preserves_repeated_inputs_and_select_defaults():
    session = requests.Session()
    policy = ScopePolicy.from_target(
        "https://target.example", resolver=lambda h, p: ["93.184.216.34"]
    )
    crawler = WebCrawler("https://target.example/", session, scope_policy=policy)
    html = """
    <form action="/submit" method="post">
      <input type="checkbox" name="role" value="user" checked>
      <input type="checkbox" name="role" value="admin">
      <select name="country">
        <option value="us">US</option>
        <option value="in" selected>India</option>
      </select>
      <textarea name="bio">hello</textarea>
    </form>
    <form action="https://evil.example/steal" method="post">
      <input type="text" name="secret">
    </form>
    """
    crawler.extract_forms("https://target.example/", BeautifulSoup(html, "html.parser"))
    # Out-of-scope form must be skipped.
    assert len(crawler.discovered_forms) == 1
    inputs = crawler.discovered_forms[0]["inputs"]
    role_inputs = [i for i in inputs if i["name"] == "role"]
    assert len(role_inputs) == 2
    country_input = next(i for i in inputs if i["name"] == "country")
    assert country_input["value"] == "in"
    bio_input = next(i for i in inputs if i["name"] == "bio")
    assert bio_input["value"] == "hello"


# ---------------------------------------------------------------------------
# SS-08: Login form selection & auth error handling (no sys.exit in library)
# ---------------------------------------------------------------------------


def test_perform_login_selects_password_form_over_search_form(session):
    from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
    from urllib.parse import parse_qs

    class LoginHandler(BaseHTTPRequestHandler):
        def log_message(self, format, *args):
            pass

        def do_GET(self):
            if self.path == "/login":
                body = (
                    b'<html><body>'
                    b'<form action="/search" method="get"><input name="q"></form>'
                    b'<form action="/login" method="post" id="login-form">'
                    b'<input type="text" name="user">'
                    b'<input type="password" name="pw">'
                    b'<input type="hidden" name="csrf" value="abc">'
                    b'</form></body></html>'
                )
                self.send_response(200)
                self.send_header("Content-Type", "text/html")
                self.end_headers()
                self.wfile.write(body)
            elif self.path == "/dashboard":
                body = b"<html><body>Welcome Alice</body></html>"
                self.send_response(200)
                self.send_header("Content-Type", "text/html")
                self.end_headers()
                self.wfile.write(body)
            else:
                self.send_response(404)
                self.end_headers()

        def do_POST(self):
            length = int(self.headers.get("Content-Length", "0"))
            raw = self.rfile.read(length).decode("utf-8")
            form = parse_qs(raw)
            if (
                form.get("user") == ["alice"]
                and form.get("pw") == ["secret"]
                and form.get("csrf") == ["abc"]
            ):
                self.send_response(302)
                self.send_header("Location", "/dashboard")
                self.send_header("Set-Cookie", "auth=ok; HttpOnly")
                self.end_headers()
            else:
                self.send_response(401)
                self.end_headers()

    class FastThreadingHTTPServer(ThreadingHTTPServer):
        def server_bind(self):
            # Avoid macOS reverse-DNS stalls inside socket.getfqdn()
            self.socket.bind(self.server_address)
            self.server_address = self.socket.getsockname()
            self.server_name = "127.0.0.1"
            self.server_port = self.server_address[1]

    server = FastThreadingHTTPServer(("127.0.0.1", 0), LoginHandler)
    port = server.server_address[1]
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        base = f"http://127.0.0.1:{port}"
        policy = ScopePolicy.from_target(base, allow_private_ips=True)
        res = perform_login(
            session,
            base + "/login",
            "alice",
            "secret",
            user_field="user",
            pass_field="pw",
            scope_policy=policy,
            success_indicator="Welcome Alice",
        )
        assert res.status_code == 200
        assert "Welcome Alice" in res.text
        assert session.cookies.get("auth") == "ok"
    finally:
        server.shutdown()
        server.server_close()


def test_perform_login_raises_authentication_error_on_scope_violation(session):
    policy = ScopePolicy.from_target("https://example.com", resolver=lambda h, p: ["93.184.216.34"])
    with pytest.raises(AuthenticationError):
        perform_login(
            session,
            "http://169.254.169.254/login",
            "admin",
            "pw",
            scope_policy=policy,
        )


def test_apply_raw_cookies_does_not_log_secret_value(session, caplog):
    import logging

    caplog.set_level(logging.INFO, logger="scanner")
    apply_raw_cookies(session, "https://example.com/", "PHPSESSID=super_secret_val_123")
    assert session.cookies.get("PHPSESSID") == "super_secret_val_123"
    assert all("super_secret_val_123" not in r.message for r in caplog.records)


# ---------------------------------------------------------------------------
# SS-09: Thread-local isolated sessions
# ---------------------------------------------------------------------------


def test_http_client_gives_each_thread_distinct_session():
    base_session = requests.Session()
    policy = ScopePolicy.from_target(
        "https://target.example", resolver=lambda h, p: ["93.184.216.34"]
    )
    client = SafeHTTPClient(base_session, policy)
    sessions = []
    lock = threading.Lock()
    barrier = threading.Barrier(4)

    def worker():
        s = client._get_worker_session()
        with lock:
            sessions.append(s)
        # Keep all threads alive simultaneously so ids cannot be recycled.
        barrier.wait()

    threads = [threading.Thread(target=worker) for _ in range(4)]
    for t in threads:
        t.start()
    for t in threads:
        t.join()

    assert len(sessions) == 4
    assert len({id(s) for s in sessions}) == 4


# ---------------------------------------------------------------------------
# SS-10: CSV formula injection protection & HTML severity class safety
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    "raw,expected",
    [
        ("=CMD|'/C calc'!A0", "'=CMD|'/C calc'!A0"),
        ("+1+1", "'+1+1"),
        ("-2+3", "'-2+3"),
        ("@SUM(A1:A2)", "'@SUM(A1:A2)"),
        ("  =1+1", "'  =1+1"),
        ("\t=1+1", "'\t=1+1"),
        (9.8, 9.8),
        ("normal text", "normal text"),
    ],
)
def test_sanitize_csv_cell(raw, expected):
    assert sanitize_csv_cell(raw) == expected


def test_csv_report_neutralizes_formula_injection(tmp_path):
    findings = [
        {
            "title": "=HYPERLINK(\"http://evil.example\")",
            "severity": "HIGH",
            "cvss_score": 7.0,
            "cvss_vector": "N/A",
            "url": "https://example.com/",
            "method": "GET",
            "parameter": "+cmd",
            "payload": "@SUM(1,2)",
            "description": "-100",
            "remediation": "Escape.",
            "curl_poc": "curl 'https://example.com/'",
        }
    ]
    output = tmp_path / "safe.csv"
    generate_csv_report(findings, "https://example.com", 1, str(output))
    with open(output, newline="", encoding="utf-8") as f:
        row = next(iter(csv.DictReader(f)))
    assert row["title"].startswith("'")
    assert row["parameter"].startswith("'")
    assert row["payload"].startswith("'")
    assert row["description"].startswith("'")
    assert row["cvss_score"] == "7.0"


def test_html_report_sanitizes_severity_css_class(tmp_path):
    findings = [
        {
            "title": "Test",
            "severity": 'HIGH" onclick="alert(1)',
            "url": "https://example.com/",
            "method": "GET",
            "parameter": "q",
            "payload": "x",
            "description": "d",
            "remediation": "r",
        }
    ]
    output = tmp_path / "report.html"
    generate_html_report(findings, "https://example.com", 1, str(output))
    content = output.read_text()
    assert 'onclick="alert(1)' not in content
    assert "badge-INFO" in content


# ---------------------------------------------------------------------------
# SS-11: Multi-sample time-based verification & confidence scoring
# ---------------------------------------------------------------------------


def test_verify_time_based_rejects_transient_slowness_when_control_slow(monkeypatch):
    # First payload slow (5.0s), control ALSO slow (4.0s) -> reject as noise!
    clock = {"t": 0.0}
    durations = iter([5.0, 4.0])

    monkeypatch.setattr(time, "monotonic", lambda: clock["t"])

    def fake_call(_timeout):
        clock["t"] += next(durations)
        return Response()

    baseline = {"samples": [0.05, 0.06, 0.05], "median": 0.05, "min": 0.05, "max": 0.06, "spread": 0.01}
    res = verify_time_based_delay(fake_call, fake_call, baseline, 5.0, confirm=True)
    assert res["detected"] is False
    assert res["reason"] == "control_request_also_delayed"


def test_verify_time_based_marks_unrepeatable_spike_as_low_confidence(monkeypatch):
    # Initial payload slow (5.0s), control fast (0.05s), repeat fast (0.05s)
    clock = {"t": 0.0}
    durations = iter([5.0, 0.05, 0.05])

    monkeypatch.setattr(time, "monotonic", lambda: clock["t"])

    def fake_call(_timeout):
        clock["t"] += next(durations)
        return Response()

    baseline = {"samples": [0.05, 0.05, 0.05], "median": 0.05, "min": 0.05, "max": 0.05, "spread": 0.0}
    res = verify_time_based_delay(fake_call, fake_call, baseline, 5.0, confirm=True)
    assert res["detected"] is True
    assert res["confidence"] == "low"
    assert res["verification_status"] == "needs_verification"


def test_verify_time_based_confirms_repeatable_delay(monkeypatch):
    clock = {"t": 0.0}
    durations = iter([5.1, 0.05, 5.0])

    monkeypatch.setattr(time, "monotonic", lambda: clock["t"])

    def fake_call(_timeout):
        clock["t"] += next(durations)
        return Response()

    baseline = {"samples": [0.05, 0.05, 0.05], "median": 0.05, "min": 0.05, "max": 0.05, "spread": 0.0}
    res = verify_time_based_delay(fake_call, fake_call, baseline, 5.0, confirm=True)
    assert res["detected"] is True
    assert res["confidence"] == "high"
    assert res["verification_status"] == "confirmed"


def test_finding_fingerprint_is_deterministic_and_ignores_query_values():
    f1 = compute_finding_fingerprint("https://example.com/p?id=1", "get", "id", "SQL Injection (SQLi)")
    f2 = compute_finding_fingerprint("https://example.com/p?id=2", "GET", "id", "SQL Injection (SQLi)")
    f3 = compute_finding_fingerprint("https://example.com/p?id=2", "POST", "id", "SQL Injection (SQLi)")
    assert f1 == f2
    assert f1 != f3
