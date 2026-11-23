"""Authentication helpers: raw cookie injection and generic form-based login."""

import logging
import sys
from urllib.parse import urljoin, urlparse

import requests
from bs4 import BeautifulSoup

from .security.transport import get_transport

log = logging.getLogger("scanner")


def apply_raw_cookies(session, target_url, cookie_string):
    """Parses a 'name=value; name2=value2' string (as copied from a browser's
    devtools) and loads it into the session for the target's domain."""
    domain = urlparse(target_url).hostname
    count = 0
    for part in cookie_string.split(";"):
        part = part.strip()
        if not part or "=" not in part:
            continue
        name, value = part.split("=", 1)
        session.cookies.set(name.strip(), value.strip(), domain=domain)
        count += 1
    log.info(f"[*] Loaded {count} cookie(s) from --cookie into the session.")


def perform_login(
    session,
    login_url,
    username,
    password,
    user_field,
    pass_field,
    success_indicator=None,
    failure_indicator=None,
):
    """Generic form-based login: fetches the login page, auto-detects any
    hidden fields (CSRF tokens, etc.) and submits them alongside the given
    credentials.
    """
    transport = get_transport(session)
    try:
        res = transport.request("GET", login_url, timeout=(5, 10))
    except requests.RequestException:
        log.error(
            "[!] Could not fetch the login page; check the URL and network access."
        )
        sys.exit(1)

    soup = BeautifulSoup(res.text, "html.parser")
    form = soup.find("form")
    if form is None:
        log.error(f"[!] No <form> found on login page {login_url}.")
        sys.exit(1)

    action = form.get("action") or login_url
    post_url = urljoin(login_url, action)
    method = form.get("method", "post").lower()

    data = {}
    for input_tag in form.find_all("input"):
        name = input_tag.get("name")
        if not name:
            continue
        data[name] = input_tag.get("value", "")

    data[user_field] = username
    data[pass_field] = password

    log.info("[*] Submitting login form.")
    try:
        if method == "get":
            login_res = transport.request("GET", post_url, params=data, timeout=(5, 10))
        else:
            login_res = transport.request("POST", post_url, data=data, timeout=(5, 10))
    except requests.RequestException:
        log.error("[!] Login request failed; check the URL and network access.")
        sys.exit(1)

    if login_res.status_code >= 400 or (
        failure_indicator and failure_indicator in login_res.text
    ):
        log.warning(
            f"[!] Login POST returned HTTP {login_res.status_code} — check field names/credentials."
        )
        return False
    if success_indicator:
        if success_indicator not in login_res.text:
            log.warning(
                "[!] Login status is unverified: configured success indicator was not found."
            )
            return False
    elif not (
        urlparse(login_res.url).path.rstrip("/") != urlparse(login_url).path.rstrip("/")
        and bool(session.cookies)
    ):
        log.warning(
            "[!] Login status is unverified: HTTP status alone does not confirm authentication."
        )
        return False
    log.info(
        "[*] Login completed; authentication status should be confirmed against a protected page."
    )
    return True
