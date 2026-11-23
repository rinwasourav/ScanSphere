from unittest.mock import Mock

import requests

from webscanner.auth import perform_login


def _response(status, url, body):
    response = requests.Response()
    response.status_code = status
    response.url = url
    response.headers = {}
    response.cookies = requests.cookies.RequestsCookieJar()
    response.iter_content = lambda _size: iter([body.encode()])
    response.raw = Mock()
    return response


def _session(responses):
    session = requests.Session()
    session.request = Mock(side_effect=responses)
    return session


def test_http_200_alone_does_not_verify_login():
    session = _session(
        [
            _response(
                200,
                "https://93.184.216.34/login",
                '<form><input name="csrf" value="t"></form>',
            ),
            _response(200, "https://93.184.216.34/login", "Try again"),
        ]
    )
    assert (
        perform_login(
            session,
            "https://93.184.216.34/login",
            "user",
            "secret",
            "username",
            "password",
        )
        is False
    )


def test_configured_success_marker_verifies_login():
    session = _session(
        [
            _response(
                200,
                "https://93.184.216.34/login",
                '<form><input name="csrf" value="t"></form>',
            ),
            _response(200, "https://93.184.216.34/login", "Welcome, signed in"),
        ]
    )
    assert (
        perform_login(
            session,
            "https://93.184.216.34/login",
            "user",
            "secret",
            "username",
            "password",
            success_indicator="signed in",
        )
        is True
    )


def test_http_auth_failure_is_detected():
    session = _session(
        [
            _response(
                200,
                "https://93.184.216.34/login",
                '<form><input name="csrf" value="t"></form>',
            ),
            _response(401, "https://93.184.216.34/login", "Unauthorized"),
        ]
    )
    assert (
        perform_login(
            session,
            "https://93.184.216.34/login",
            "user",
            "secret",
            "username",
            "password",
        )
        is False
    )
