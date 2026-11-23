import socket
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from threading import Thread
from unittest.mock import Mock

import pytest
import requests

from webscanner.analyzer import VulnerabilityAnalyzer
from webscanner.crawler import WebCrawler
from webscanner.security.target_policy import TargetPolicy, TargetRejected
from webscanner.security.transport import (
    PinnedHTTPAdapter,
    ScanCancelled,
    SecureTransport,
)


def test_target_policy_rejects_non_http_and_embedded_credentials():
    policy = TargetPolicy()
    with pytest.raises(TargetRejected):
        policy.validate("file:///etc/passwd")
    with pytest.raises(TargetRejected):
        policy.validate("https://user:password@example.com/")
    with pytest.raises(TargetRejected):
        policy.validate("https://example.com:0/")


def test_target_policy_blocks_loopback_and_private_addresses():
    policy = TargetPolicy()
    with pytest.raises(TargetRejected):
        policy.validate("http://127.0.0.1/")
    with pytest.raises(TargetRejected):
        policy.validate("http://10.0.0.8/")
    with pytest.raises(TargetRejected):
        policy.validate("http://[fd00::5]/")


def test_target_policy_allows_internal_scan_only_when_opted_in():
    assert TargetPolicy(allow_private=True).validate("http://127.0.0.1:8080/") == (
        "127.0.0.1",
        8080,
    )


def test_target_policy_rejects_public_hostname_with_private_dns_answer(monkeypatch):
    monkeypatch.setattr(
        "webscanner.security.target_policy.socket.getaddrinfo",
        lambda host, port, type: [(None, None, None, None, ("10.0.0.5", port))],
    )
    with pytest.raises(TargetRejected):
        TargetPolicy().validate("https://app.example.test/")


def test_target_policy_fails_closed_on_dns_resolution_error(monkeypatch):
    def fail_lookup(*_args, **_kwargs):
        raise socket.gaierror("controlled test failure")

    monkeypatch.setattr(
        "webscanner.security.target_policy.socket.getaddrinfo", fail_lookup
    )
    with pytest.raises(TargetRejected, match="could not be resolved"):
        TargetPolicy().validate("https://app.example.test/")


def test_pinned_adapter_connects_to_approved_ip_and_keeps_tls_hostname(monkeypatch):
    monkeypatch.setattr(
        "webscanner.security.target_policy.socket.getaddrinfo",
        lambda host, port, type: [(None, None, None, None, ("93.184.216.34", port))],
    )
    policy = TargetPolicy(scope_hosts={"app.example.test"})
    adapter = PinnedHTTPAdapter(policy)
    connection = Mock()
    adapter.poolmanager.connection_from_host = Mock(return_value=connection)
    request = requests.Request("GET", "https://app.example.test/private").prepare()

    result = adapter.get_connection_with_tls_context(request, True)

    assert result is connection
    _args, kwargs = adapter.poolmanager.connection_from_host.call_args
    assert kwargs["host"] == "93.184.216.34"
    assert kwargs["port"] == 443
    assert kwargs["pool_kwargs"]["server_hostname"] == "app.example.test"
    assert kwargs["pool_kwargs"]["assert_hostname"] == "app.example.test"
    tls_connection = Mock()
    adapter.cert_verify(tls_connection, request.url, True, None)
    assert tls_connection.cert_reqs == "CERT_REQUIRED"
    assert tls_connection.ca_certs
    monkeypatch.setattr(
        "requests.adapters.HTTPAdapter.send",
        lambda _adapter, prepared, **options: prepared,
    )
    assert adapter.send(request).headers["Host"] == "app.example.test"


def test_transport_connects_to_pinned_local_destination_and_keeps_host(monkeypatch):
    observed = {}

    class Handler(BaseHTTPRequestHandler):
        def do_GET(self):
            observed["host"] = self.headers.get("Host")
            self.send_response(200)
            self.end_headers()
            self.wfile.write(b"ok")

        def log_message(self, *_args):
            pass

    server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    thread = Thread(target=server.serve_forever, daemon=True)
    thread.start()
    host, port = "controlled.example.test", server.server_port
    policy = TargetPolicy(
        allow_private=True,
        scope_hosts={host},
        scope_authorities={(host, port)},
    )
    monkeypatch.setattr(
        policy,
        "_resolve",
        lambda _host, _port: [(None, None, None, None, ("127.0.0.1", port))],
    )
    session = requests.Session()
    try:
        response = SecureTransport(session, policy=policy).request(
            "GET", f"http://{host}:{port}/probe"
        )
        assert response.status_code == 200
        assert response.content == b"ok"
        assert observed["host"] == f"{host}:{port}"
    finally:
        session.close()
        server.shutdown()
        thread.join(timeout=2)
        server.server_close()


def test_pinned_adapter_rejects_rebinding_to_private_address(monkeypatch):
    answers = iter(
        [
            [(None, None, None, None, ("93.184.216.34", 443))],
            [(None, None, None, None, ("10.1.2.3", 443))],
        ]
    )
    monkeypatch.setattr(
        "webscanner.security.target_policy.socket.getaddrinfo",
        lambda host, port, type: next(answers),
    )
    policy = TargetPolicy(scope_hosts={"app.example.test"})
    adapter = PinnedHTTPAdapter(policy)
    request = requests.Request("GET", "https://app.example.test/").prepare()
    with pytest.raises(TargetRejected):
        adapter.get_connection_with_tls_context(request, True)


def test_pinned_adapter_pool_key_changes_when_dns_address_changes(monkeypatch):
    answers = iter(
        [
            [(None, None, None, None, ("93.184.216.34", 443))],
            [(None, None, None, None, ("93.184.216.34", 443))],
            [(None, None, None, None, ("1.1.1.1", 443))],
            [(None, None, None, None, ("1.1.1.1", 443))],
        ]
    )
    monkeypatch.setattr(
        "webscanner.security.target_policy.socket.getaddrinfo",
        lambda host, port, type: next(answers),
    )
    adapter = PinnedHTTPAdapter(TargetPolicy(scope_hosts={"app.example.test"}))
    adapter.poolmanager.connection_from_host = Mock(side_effect=lambda **kwargs: kwargs)
    request = requests.Request("GET", "https://app.example.test/").prepare()

    first = adapter.get_connection_with_tls_context(request, True)
    second = adapter.get_connection_with_tls_context(request, True)

    assert first["host"] != second["host"]
    assert first["pool_kwargs"]["assert_hostname"] == "app.example.test"
    assert second["pool_kwargs"]["assert_hostname"] == "app.example.test"


def test_target_policy_rejects_mixed_public_and_private_dns_answers(monkeypatch):
    monkeypatch.setattr(
        "webscanner.security.target_policy.socket.getaddrinfo",
        lambda host, port, type: [
            (None, None, None, None, ("93.184.216.34", port)),
            (None, None, None, None, ("10.1.2.3", port)),
        ],
    )
    with pytest.raises(TargetRejected):
        TargetPolicy().resolve_pinned_address("https://app.example.test/")


def test_transport_caps_retries_for_rate_limited_response(monkeypatch):
    monkeypatch.setattr("webscanner.security.transport.time.sleep", lambda _delay: None)
    session = Mock()
    session.proxies = {}
    response = requests.Response()
    response.status_code = 429
    response.headers = {}
    response.url = "https://93.184.216.34/"
    response.raw = Mock()
    response.iter_content = lambda chunk_size: iter([b"busy"])
    session.request.return_value = response

    result = SecureTransport(session, policy=TargetPolicy(), max_requests=10).request(
        "GET", "https://93.184.216.34/"
    )

    assert result.status_code == 429
    assert session.request.call_count == 3


def test_transport_rejects_redirect_to_private_address():
    session = Mock()
    session.proxies = {}
    response = requests.Response()
    response.status_code = 302
    response.headers = {"Location": "http://127.0.0.1/admin"}
    response.url = "https://93.184.216.34/"
    response.iter_content = lambda _chunk_size: iter([])
    session.request.return_value = response
    transport = SecureTransport(session, policy=TargetPolicy())

    with pytest.raises(TargetRejected):
        transport.request("GET", "https://93.184.216.34/")
    assert session.request.call_count == 1


def test_transport_rejects_oversized_response():
    session = Mock()
    session.proxies = {}
    response = requests.Response()
    response.status_code = 200
    response.headers = {}
    response.url = "https://93.184.216.34/"
    response.raw = Mock()
    response.iter_content = lambda _chunk_size: iter([b"x" * 8])
    session.request.return_value = response
    transport = SecureTransport(session, policy=TargetPolicy())

    with pytest.raises(requests.RequestException, match="size limit"):
        transport.request("GET", "https://93.184.216.34/", max_bytes=4)


def test_response_limit_stops_stream_after_only_one_byte_over_limit():
    session = Mock()
    session.proxies = {}
    response = requests.Response()
    response.status_code = 200
    response.headers = {}
    response.url = "https://93.184.216.34/"
    response.raw = Mock()
    stream = b"x" * 100
    read_sizes = []
    consumed = []

    def iter_content(chunk_size):
        read_sizes.append(chunk_size)
        consumed.append(stream[:chunk_size])
        yield stream[:chunk_size]
        if chunk_size < len(stream):
            consumed.append(stream[chunk_size : chunk_size * 2])
            yield stream[chunk_size : chunk_size * 2]

    response.iter_content = iter_content
    session.request.return_value = response
    transport = SecureTransport(session, policy=TargetPolicy())

    with pytest.raises(requests.RequestException, match="size limit"):
        transport.request("GET", "https://93.184.216.34/", max_bytes=4)

    assert read_sizes == [5]
    assert b"".join(consumed) == b"x" * 5


def test_browser_requests_consume_shared_request_budget():
    session = Mock()
    session.proxies = {}
    transport = SecureTransport(session, policy=TargetPolicy(), max_requests=1)
    transport.authorize_browser_request("https://93.184.216.34/")
    with pytest.raises(requests.RequestException, match="budget"):
        transport.authorize_browser_request("https://93.184.216.34/image.png")


def test_cancelled_transport_rejects_new_requests():
    session = Mock()
    session.proxies = {}
    transport = SecureTransport(session, policy=TargetPolicy())
    transport.cancel()
    with pytest.raises(ScanCancelled):
        transport.request("GET", "https://93.184.216.34/")


def test_cancellation_stops_crawler_before_page_fetch():
    session = Mock()
    session.proxies = {}
    session.headers = {}
    session._webscanner_transport = None
    session.webscanner_allowed_hosts = set()
    session.webscanner_scope_hosts = set()
    session.webscanner_scope_authorities = set()
    crawler = WebCrawler("https://93.184.216.34/", session)
    crawler.transport.cancel()

    with pytest.raises(ScanCancelled):
        crawler.run()
    session.request.assert_not_called()


def test_cancellation_stops_analyzer_before_next_probe():
    session = Mock()
    session.proxies = {}
    session.headers = {}
    session._webscanner_transport = None
    session.webscanner_allowed_hosts = set()
    session.webscanner_scope_hosts = set()
    session.webscanner_scope_authorities = set()
    analyzer = VulnerabilityAnalyzer(session)
    analyzer.transport.cancel()

    with pytest.raises(ScanCancelled):
        analyzer._send("https://93.184.216.34/", "GET", {})
    session.request.assert_not_called()


class FakeBrowserRequest:
    def __init__(self, url="https://93.184.216.34/resource", resource_type="script"):
        self.method = "GET"
        self.url = url
        self.resource_type = resource_type
        self.post_data_buffer = None
        self.headers = {"accept": "*/*"}


class FakeBrowserRoute:
    def __init__(self):
        self.request = FakeBrowserRequest()
        self.fulfilled = None
        self.aborted = False

    def fulfill(self, **kwargs):
        self.fulfilled = kwargs

    def abort(self):
        self.aborted = True


def _browser_response(body=b"ok", status=200, headers=None):
    response = requests.Response()
    response.status_code = status
    response.headers = headers or {"Content-Type": "application/javascript"}
    response.url = "https://93.184.216.34/resource"
    response._content = body
    response._content_consumed = True
    return response


def test_browser_route_aborts_oversized_response():
    session = Mock()
    session.proxies = {}
    session.request.side_effect = [
        _browser_response(b"x" * 9),
        _browser_response(b"ok"),
    ]
    transport = SecureTransport(session, policy=TargetPolicy())
    route = FakeBrowserRoute()

    transport.fulfill_browser_route(route, max_resource_bytes=8)

    assert route.aborted
    assert route.fulfilled is None
    recovered_route = FakeBrowserRoute()
    transport.fulfill_browser_route(recovered_route, max_resource_bytes=8)
    assert recovered_route.fulfilled["body"] == b"ok"


def test_browser_route_enforces_shared_request_and_byte_budgets():
    session = Mock()
    session.proxies = {}
    session.request.side_effect = [
        _browser_response(b"1234"),
        _browser_response(b"xx"),
    ]
    transport = SecureTransport(
        session, policy=TargetPolicy(), max_requests=2, max_browser_bytes=5
    )
    route = FakeBrowserRoute()

    transport.fulfill_browser_route(route)
    assert route.fulfilled["body"] == b"1234"
    second_route = FakeBrowserRoute()
    transport.fulfill_browser_route(second_route)
    assert second_route.aborted
    assert session.request.call_count == 2
    assert transport._browser_bytes == 4


def test_browser_route_blocks_nonessential_resource_types():
    session = Mock()
    session.proxies = {}
    transport = SecureTransport(session, policy=TargetPolicy())
    route = FakeBrowserRoute()
    route.request.resource_type = "media"

    transport.fulfill_browser_route(route)

    assert route.aborted
    session.request.assert_not_called()


def test_browser_route_aborts_attachment_downloads():
    session = Mock()
    session.proxies = {}
    session.request.return_value = _browser_response(
        b"download", headers={"Content-Disposition": "attachment; filename=x.bin"}
    )
    transport = SecureTransport(session, policy=TargetPolicy())
    route = FakeBrowserRoute()

    transport.fulfill_browser_route(route)

    assert route.aborted
    assert route.fulfilled is None


def test_browser_redirect_is_revalidated_on_next_request():
    session = Mock()
    session.proxies = {}
    session.request.return_value = _browser_response(
        status=302, headers={"Location": "http://127.0.0.1/admin"}
    )
    transport = SecureTransport(session, policy=TargetPolicy())
    route = FakeBrowserRoute()
    transport.fulfill_browser_route(route)
    assert route.fulfilled["status"] == 302
    assert route.fulfilled["headers"]["Location"] == "http://127.0.0.1/admin"

    second_route = FakeBrowserRoute()
    second_route.request = FakeBrowserRequest(url="http://127.0.0.1/admin")
    transport.fulfill_browser_route(second_route)
    assert second_route.aborted
    assert session.request.call_count == 1
