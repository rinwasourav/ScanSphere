"""Authentication helpers: raw cookie injection and generic form-based login."""

import logging
import sys
from urllib.parse import urljoin, urlparse

import requests
from bs4 import BeautifulSoup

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


def perform_login(session, login_url, username, password, user_field, pass_field):
    """Generic form-based login: fetches the login page, auto-detects any
    hidden fields (CSRF tokens, etc.) and submits them alongside the given
    credentials.
    """
    try:
        res = session.get(login_url, timeout=5)
    except requests.RequestException as e:
        log.error(f"[!] Could not fetch login page {login_url}: {e}")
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

    log.info(f"[*] Logging in as '{username}' at {post_url} ...")
    try:
        if method == "get":
            login_res = session.get(post_url, params=data, timeout=5)
        else:
            login_res = session.post(post_url, data=data, timeout=5)
    except requests.RequestException as e:
        log.error(f"[!] Login request failed: {e}")
        sys.exit(1)

    if login_res.status_code >= 400:
        log.warning(
            f"[!] Login POST returned HTTP {login_res.status_code} — check field names/credentials."
        )
    else:
        log.info("[*] Login request sent. Continuing with the authenticated session.")
