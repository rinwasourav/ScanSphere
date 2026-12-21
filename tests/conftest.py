"""Shared pytest fixtures: a live vulnerable Flask app used by every test.

Running the app on a real port (rather than mocking requests) means the
tests exercise the scanner exactly the way it runs in production — real
HTTP round-trips, real HTML parsing, real cookie handling.
"""

import os
import socket
import sys
import threading
import time

import pytest
import requests

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from test_target import app as flask_app
from webscanner.scope import ScopePolicy


def _free_port():
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


@pytest.fixture(scope="session")
def live_server():
    """Starts the vulnerable Flask fixture app in a background thread for
    the whole test session, and tears it down afterwards."""
    port = _free_port()
    base_url = f"http://127.0.0.1:{port}"

    server_thread = threading.Thread(
        target=lambda: flask_app.run(port=port, use_reloader=False),
        daemon=True,
    )
    server_thread.start()

    # Wait for the server to actually accept connections before handing
    # control to tests, rather than a fixed sleep that could flake.
    for _ in range(50):
        try:
            requests.get(base_url, timeout=0.5)
            break
        except requests.RequestException:
            time.sleep(0.1)
    else:
        pytest.fail(f"Test Flask server never came up on {base_url}")

    yield base_url
    # Daemon thread; process exit cleans it up. Flask's dev server has no
    # clean programmatic shutdown hook worth wiring up for a test fixture.


@pytest.fixture
def session():
    """A fresh requests.Session per test so cookie state doesn't leak
    between tests."""
    return requests.Session()


@pytest.fixture
def local_scope_policy(live_server):
    """Explicit opt-in ScopePolicy permitting the loopback test server."""
    return ScopePolicy.from_target(live_server, allow_private_ips=True)
