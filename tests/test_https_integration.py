"""Local TLS integration tests for destination pinning and hostname checks."""

from __future__ import annotations

import socket
import ssl
import subprocess
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import pytest
import requests

from webscanner.security.target_policy import TargetPolicy, TargetRejected
from webscanner.security.transport import PinnedHTTPAdapter, SecureTransport


class _TLSHTTPServer(ThreadingHTTPServer):
    daemon_threads = True

    def __init__(self, address, handler):
        super().__init__(address, handler)
        self.sni_names = []
        self.host_headers = []
        self.hits = 0
        self.redirect_to = None

    def handle_error(self, _request, _client_address):
        # Client-side certificate rejection closes the socket before HTTP begins.
        pass


def _make_certificate(tmp_path, name):
    key_path = tmp_path / "server.key"
    cert_path = tmp_path / "server.pem"
    subprocess.run(
        [
            "openssl",
            "req",
            "-x509",
            "-newkey",
            "rsa:2048",
            "-nodes",
            "-days",
            "1",
            "-subj",
            f"/CN={name}",
            "-addext",
            f"subjectAltName=DNS:{name}",
            "-addext",
            "basicConstraints=critical,CA:TRUE",
            "-addext",
            "keyUsage=critical,digitalSignature,keyEncipherment,keyCertSign",
            "-addext",
            "extendedKeyUsage=serverAuth",
            "-keyout",
            str(key_path),
            "-out",
            str(cert_path),
        ],
        check=True,
        capture_output=True,
        text=True,
    )
    return cert_path, key_path


def _start_tls_server(tmp_path, san_name="controlled.example.test"):
    cert_path, key_path = _make_certificate(tmp_path, san_name)

    class Handler(BaseHTTPRequestHandler):
        def do_GET(self):
            self.server.hits += 1
            self.server.host_headers.append(self.headers.get("Host"))
            if self.server.redirect_to:
                self.send_response(302)
                self.send_header("Location", self.server.redirect_to)
                self.end_headers()
                return
            self.send_response(200)
            self.send_header("Content-Length", "2")
            self.end_headers()
            self.wfile.write(b"ok")

        def log_message(self, *_args):
            pass

    server = _TLSHTTPServer(("127.0.0.1", 0), Handler)
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.load_cert_chain(certfile=cert_path, keyfile=key_path)
    context.set_servername_callback(
        lambda _ssl_socket, server_name, _context: server.sni_names.append(server_name)
    )
    server.socket = context.wrap_socket(server.socket, server_side=True)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    return server, thread, cert_path


def _make_transport(host, port, *, verify=True):
    policy = TargetPolicy(
        allow_private=True,
        scope_hosts={host},
        scope_authorities={(host, port)},
    )
    # The test resolver maps only the test authority to this controlled listener.
    policy._resolve = lambda _hostname, _port: [
        (None, None, None, None, ("127.0.0.1", port))
    ]
    session = requests.Session()
    session.verify = verify
    return SecureTransport(session, policy=policy), session, policy


def _stop_server(server, thread, session=None):
    if session is not None:
        session.close()
    server.shutdown()
    thread.join(timeout=2)
    server.server_close()


def test_https_pins_ip_and_preserves_sni_host_and_certificate_verification(
    tmp_path, monkeypatch
):
    host = "controlled.example.test"
    server, thread, cert_path = _start_tls_server(tmp_path, host)
    transport, session, _policy = _make_transport(
        host, server.server_port, verify=str(cert_path)
    )
    original_getaddrinfo = socket.getaddrinfo
    resolved_hosts = []

    def record_socket_resolution(destination, *args, **kwargs):
        resolved_hosts.append(destination)
        if destination == host:
            raise AssertionError("connection attempted an unpinned hostname lookup")
        return original_getaddrinfo(destination, *args, **kwargs)

    monkeypatch.setattr(socket, "getaddrinfo", record_socket_resolution)
    try:
        response = transport.request(
            "GET", f"https://{host}:{server.server_port}/resource"
        )
        assert response.status_code == 200
        assert response.content == b"ok"
        assert server.sni_names == [host]
        assert server.host_headers == [f"{host}:{server.server_port}"]
        assert "127.0.0.1" in resolved_hosts
        assert host not in resolved_hosts
    finally:
        _stop_server(server, thread, session)


def test_https_rejects_certificate_with_wrong_hostname(tmp_path):
    host = "controlled.example.test"
    server, thread, cert_path = _start_tls_server(tmp_path, "different.example.test")
    transport, session, _policy = _make_transport(
        host, server.server_port, verify=str(cert_path)
    )
    try:
        with pytest.raises(requests.exceptions.SSLError, match="doesn't match"):
            transport.request("GET", f"https://{host}:{server.server_port}/")
    finally:
        _stop_server(server, thread, session)


def test_https_rejects_untrusted_certificate(tmp_path):
    host = "controlled.example.test"
    server, thread, _cert_path = _start_tls_server(tmp_path, host)
    transport, session, _policy = _make_transport(host, server.server_port)
    try:
        with pytest.raises(
            requests.exceptions.SSLError, match="CERTIFICATE_VERIFY_FAILED"
        ):
            transport.request("GET", f"https://{host}:{server.server_port}/")
    finally:
        _stop_server(server, thread, session)


def test_https_redirect_to_out_of_scope_ip_is_rejected(tmp_path):
    host = "controlled.example.test"
    server, thread, cert_path = _start_tls_server(tmp_path, host)
    server.redirect_to = f"https://127.0.0.1:{server.server_port}/private"
    transport, session, _policy = _make_transport(
        host, server.server_port, verify=str(cert_path)
    )
    try:
        with pytest.raises(TargetRejected, match="outside the configured scan scope"):
            transport.request("GET", f"https://{host}:{server.server_port}/")
        assert server.hits == 1
    finally:
        _stop_server(server, thread, session)


def test_tls_connection_pools_are_isolated_by_ip_and_hostname():
    policy = TargetPolicy(
        allow_private=True,
        scope_hosts={"one.example.test", "two.example.test"},
    )
    resolutions = {
        "one.example.test": ["127.0.0.1", "127.0.0.1", "127.0.0.2", "127.0.0.2"],
        "two.example.test": ["127.0.0.1", "127.0.0.1"],
    }

    def resolve(host, port):
        address = resolutions[host].pop(0)
        return [(None, None, None, None, (address, port))]

    policy._resolve = resolve
    adapter = PinnedHTTPAdapter(policy)
    try:
        first = requests.Request("GET", "https://one.example.test/").prepare()
        second_host = requests.Request("GET", "https://two.example.test/").prepare()
        changed_ip = requests.Request("GET", "https://one.example.test/").prepare()
        pool_one = adapter.get_connection_with_tls_context(first, True)
        pool_two = adapter.get_connection_with_tls_context(second_host, True)
        pool_three = adapter.get_connection_with_tls_context(changed_ip, True)

        assert pool_one is not pool_two
        assert pool_one is not pool_three
        assert pool_one.host == pool_two.host == "127.0.0.1"
        assert pool_three.host == "127.0.0.2"
        assert pool_one.conn_kw["server_hostname"] == "one.example.test"
        assert pool_two.conn_kw["server_hostname"] == "two.example.test"
    finally:
        adapter.close()


def test_ipv6_loopback_transport_when_available():
    class IPv6Server(ThreadingHTTPServer):
        address_family = socket.AF_INET6
        daemon_threads = True

    class Handler(BaseHTTPRequestHandler):
        def do_GET(self):
            self.send_response(200)
            self.send_header("Content-Length", "2")
            self.end_headers()
            self.wfile.write(b"ok")

        def log_message(self, *_args):
            pass

    try:
        server = IPv6Server(("::1", 0), Handler)
    except OSError as exc:
        pytest.skip(f"IPv6 loopback is unavailable: {exc}")
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    host, port = "::1", server.server_port
    policy = TargetPolicy(
        allow_private=True,
        scope_hosts={host},
        scope_authorities={(host, port)},
    )
    session = requests.Session()
    try:
        response = SecureTransport(session, policy=policy).request(
            "GET", f"http://[{host}]:{port}/"
        )
        assert response.status_code == 200
        assert response.content == b"ok"
    finally:
        _stop_server(server, thread, session)
