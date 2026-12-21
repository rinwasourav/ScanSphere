"""Authentication helpers: raw cookie injection and hardened form-based login."""

from __future__ import annotations

import logging
from urllib.parse import urljoin, urlparse

import requests
from bs4 import BeautifulSoup

from .scope import ScopePolicy, ScopeViolationError
from .transport import SafeHTTPClient, parse_cookie_header

log = logging.getLogger("scanner")


class AuthenticationError(RuntimeError):
    """Raised when target authentication fails or violates scope policy."""


def apply_raw_cookies(session: requests.Session, target_url: str, cookie_string: str) -> int:
    """Parses a 'name=value; name2=value2' string and loads it into the session
    for the target's domain without logging sensitive cookie values.
    """
    parsed = urlparse(target_url)
    domain = parsed.hostname
    if not domain:
        raise AuthenticationError("Target URL must include a hostname to apply cookies.")
    if parsed.scheme.lower() == "http":
        log.warning(
            "[!] Applying session cookies over plain HTTP (%s); avoid sending real credentials unencrypted.",
            domain,
        )

    pairs = parse_cookie_header(cookie_string)
    for name, value in pairs:
        session.cookies.set(name, value, domain=domain)
    log.info("[*] Loaded %d cookie(s) into the session for %s.", len(pairs), domain)
    return len(pairs)


def _select_login_form(soup: BeautifulSoup, user_field: str, pass_field: str, form_selector: str | None = None):
    """Selects the most appropriate login form instead of blindly using the first form."""
    if form_selector:
        form = soup.select_one(form_selector)
        if form is not None:
            return form
        return None

    forms = soup.find_all("form")
    if not forms:
        return None

    # 1. Exact match on both user_field and pass_field
    for form in forms:
        names = {tag.get("name") for tag in form.find_all(["input", "textarea", "select"]) if tag.get("name")}
        if user_field in names and pass_field in names:
            return form

    # 2. Match any form containing a password input
    for form in forms:
        if form.find("input", attrs={"type": lambda t: isinstance(t, str) and t.lower() == "password"}):
            return form

    # 3. Fallback to first form only if there's a single form on the page
    if len(forms) == 1:
        return forms[0]
    return None


def _extract_form_defaults(form) -> dict[str, str]:
    """Extracts hidden and default values (CSRF tokens, etc.) from a login form."""
    data: dict[str, str] = {}
    for tag in form.find_all(["input", "textarea", "select"]):
        name = tag.get("name")
        if not name or tag.has_attr("disabled"):
            continue
        tag_name = tag.name.lower()
        if tag_name == "textarea":
            data[name] = tag.get_text()
        elif tag_name == "select":
            selected = tag.find("option", selected=True) or tag.find("option")
            if selected is not None:
                data[name] = selected.get("value", selected.get_text(strip=True))
        else:
            input_type = (tag.get("type") or "text").lower()
            if input_type in ("button", "reset", "image", "file"):
                continue
            if input_type in ("checkbox", "radio") and not tag.has_attr("checked"):
                continue
            data[name] = tag.get("value", "")
    return data


def perform_login(
    session: requests.Session,
    login_url: str,
    username: str,
    password: str,
    user_field: str = "username",
    pass_field: str = "password",
    *,
    scope_policy: ScopePolicy | None = None,
    form_selector: str | None = None,
    success_indicator: str | None = None,
    failure_indicator: str | None = None,
    http_client: SafeHTTPClient | None = None,
    timeout: float = 5.0,
) -> requests.Response:
    """Scope-validated form-based login with CSRF preservation and outcome verification.

    Raises ``AuthenticationError`` on failure instead of terminating the process,
    so both the CLI and library/backend callers can handle errors cleanly.
    """
    policy = scope_policy or ScopePolicy.from_target(login_url, allow_private_ips=False)
    try:
        policy.validate_url(login_url, resolve_dns=True)
    except ScopeViolationError as exc:
        raise AuthenticationError(f"Login URL violates scope policy: {exc}") from exc

    client = http_client or SafeHTTPClient(
        session,
        policy,
        default_timeout=timeout,
    )

    try:
        res = client.get(login_url, timeout=timeout, handle_reauth=False)
    except requests.RequestException as exc:
        raise AuthenticationError(f"Could not fetch login page {login_url}: {exc}") from exc

    soup = BeautifulSoup(res.text, "html.parser")
    form = _select_login_form(soup, user_field, pass_field, form_selector=form_selector)
    if form is None:
        raise AuthenticationError(f"No matching login <form> found on {login_url}.")

    action = form.get("action") or res.url or login_url
    post_url = urljoin(res.url or login_url, action)
    try:
        policy.validate_url(post_url, resolve_dns=True)
    except ScopeViolationError as exc:
        raise AuthenticationError(
            f"Login form action '{post_url}' violates scope policy: {exc}"
        ) from exc

    method = (form.get("method") or "post").lower()
    data = _extract_form_defaults(form)
    data[user_field] = username
    data[pass_field] = password

    log.info("[*] Logging in as '%s' at %s ...", username, post_url)
    try:
        if method == "get":
            login_res = client.get(post_url, params=data, timeout=timeout, handle_reauth=False)
        else:
            login_res = client.post(post_url, data=data, timeout=timeout, handle_reauth=False)
    except requests.RequestException as exc:
        raise AuthenticationError(f"Login request failed: {exc}") from exc

    # Ensure caller's session receives cookies established during login.
    client.sync_to_session(session)
    if http_client is not None:
        http_client.update_auth_from_session(session)

    if login_res.status_code >= 400:
        log.warning(
            "[!] Login submission returned HTTP %d — check field names/credentials.",
            login_res.status_code,
        )
        return login_res

    body = login_res.text or ""
    if failure_indicator and failure_indicator in body:
        log.warning("[!] Login failure indicator '%s' found in response.", failure_indicator)
    elif success_indicator:
        if success_indicator in body:
            log.info("[*] Login verified via success indicator.")
        else:
            log.warning(
                "[!] Login response did not contain expected success indicator '%s'.",
                success_indicator,
            )
    else:
        # Heuristic check: warn if response still shows the same password input form.
        resp_soup = BeautifulSoup(body, "html.parser")
        still_on_login_form = bool(
            resp_soup.find("input", attrs={"name": pass_field})
        )
        if still_on_login_form:
            log.warning(
                "[!] Login response returned HTTP %d but still displays a password field '%s' — "
                "verify credentials or pass a success indicator.",
                login_res.status_code,
                pass_field,
            )
        else:
            log.info("[*] Login request completed (HTTP %d).", login_res.status_code)

    return login_res
