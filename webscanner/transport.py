"""Hardened HTTP transport with DNS pinning, redirect validation, bounded retries,
request budgets, deadlines, cancellation, and thread-local session isolation.
"""

from __future__ import annotations

import logging
import random
import threading
import time
from collections.abc import Callable
from email.utils import parsedate_to_datetime
from http.cookies import SimpleCookie
from urllib.parse import urljoin, urlparse

import requests
from requests.adapters import HTTPAdapter
from requests.cookies import RequestsCookieJar
from urllib3.connection import HTTPConnection, HTTPSConnection
from urllib3.connectionpool import HTTPConnectionPool, HTTPSConnectionPool
from urllib3.poolmanager import PoolManager
from urllib3.util import connection as urllib3_connection

from .scope import (
    ScopePolicy,
    default_port_for_scheme,
    normalize_host,
)

log = logging.getLogger("scanner")

REDIRECT_STATUS_CODES = frozenset({301, 302, 303, 307, 308})
SENSITIVE_REDIRECT_HEADERS = ("Authorization", "Proxy-Authorization", "Cookie")

# Thread-local store for DNS-pinned IPs used strictly during a single _new_conn().
_pinned_ip_tls = threading.local()


class TransportError(requests.RequestException):
    """Base exception for transport-level policy and limit violations."""


class RetryExhaustedError(TransportError):
    """Raised when HTTP 429 retries exceed ``max_retries``."""


class RedirectLimitError(TransportError):
    """Raised when redirect hops exceed ``max_redirects``."""


class RequestLimitError(TransportError):
    """Raised when the scan request budget or wall-clock deadline is exceeded."""


class ScanCancelledError(TransportError):
    """Raised when a scan cancellation event is signaled."""


def _create_pinned_connection(host: str, port: int, timeout, source_address=None, socket_options=None):
    pinned_ip = getattr(_pinned_ip_tls, "ip", None)
    if pinned_ip:
        return urllib3_connection.create_connection(
            (pinned_ip, port),
            timeout=timeout,
            source_address=source_address,
            socket_options=socket_options,
        )
    return urllib3_connection.create_connection(
        (host, port),
        timeout=timeout,
        source_address=source_address,
        socket_options=socket_options,
    )


class _PinnedHTTPConnection(HTTPConnection):
    def _new_conn(self):
        extra_kw = {}
        if self.source_address:
            extra_kw["source_address"] = self.source_address
        if self.socket_options:
            extra_kw["socket_options"] = self.socket_options
        try:
            conn = _create_pinned_connection(
                self._dns_host, self.port, self.timeout, **extra_kw
            )
        except TimeoutError as e:
            raise requests.exceptions.ConnectTimeout(e) from e
        return conn


class _PinnedHTTPSConnection(HTTPSConnection):
    def _new_conn(self):
        extra_kw = {}
        if self.source_address:
            extra_kw["source_address"] = self.source_address
        if self.socket_options:
            extra_kw["socket_options"] = self.socket_options
        try:
            conn = _create_pinned_connection(
                self._dns_host, self.port, self.timeout, **extra_kw
            )
        except TimeoutError as e:
            raise requests.exceptions.ConnectTimeout(e) from e
        return conn


class _PinnedHTTPConnectionPool(HTTPConnectionPool):
    ConnectionCls = _PinnedHTTPConnection


class _PinnedHTTPSConnectionPool(HTTPSConnectionPool):
    ConnectionCls = _PinnedHTTPSConnection


class SafeHTTPAdapter(HTTPAdapter):
    """HTTPAdapter that connects to the DNS-pinned IP while preserving Host & TLS SNI."""

    def init_poolmanager(self, connections, maxsize, block=False, **pool_kwargs):
        pool_kwargs["maxsize"] = maxsize
        pool_kwargs["block"] = block
        manager = PoolManager(num_pools=connections, **pool_kwargs)
        manager.pool_classes_by_scheme = {
            "http": _PinnedHTTPConnectionPool,
            "https": _PinnedHTTPSConnectionPool,
        }
        self.poolmanager = manager


def parse_retry_after(header_value: str | None) -> float | None:
    """Parses HTTP Retry-After header (seconds or HTTP-date). Returns seconds >= 0 or None."""
    if not header_value:
        return None
    text = header_value.strip()
    if not text:
        return None
    try:
        return max(0.0, float(text))
    except ValueError:
        pass
    try:
        target_dt = parsedate_to_datetime(text)
        delta = target_dt.timestamp() - time.time()
        return max(0.0, delta)
    except (TypeError, ValueError, OverflowError):
        return None


def _copy_cookie_jar(source: RequestsCookieJar) -> RequestsCookieJar:
    cloned = RequestsCookieJar()
    for cookie in source:
        cloned.set_cookie(cookie)
    return cloned


def clone_session(base_session: requests.Session) -> requests.Session:
    """Creates an isolated worker-local Session from a base session snapshot."""
    new_session = requests.Session()
    new_session.headers = base_session.headers.copy()
    new_session.cookies = _copy_cookie_jar(base_session.cookies)
    new_session.verify = base_session.verify
    # Prevent ambient HTTP_PROXY/HTTPS_PROXY env vars from bypassing SSRF policy.
    new_session.trust_env = False
    adapter = SafeHTTPAdapter()
    new_session.mount("http://", adapter)
    new_session.mount("https://", adapter)
    return new_session


class SafeHTTPClient:
    """Thread-safe, scope-enforcing HTTP client for crawling and auditing.

    Each thread receives its own ``requests.Session`` instance (preventing
    data races on mutable cookie jars/connection pools) synchronized against a
    versioned auth snapshot when re-authentication succeeds.
    """

    def __init__(
        self,
        base_session: requests.Session,
        scope_policy: ScopePolicy,
        *,
        delay_state: dict | None = None,
        reauth_callback: Callable[[], bool | None] | None = None,
        max_retries: int = 3,
        max_redirects: int = 5,
        max_reauth_attempts: int = 2,
        max_backoff: float = 30.0,
        max_requests: int | None = None,
        max_duration: float | None = None,
        cancel_event: threading.Event | None = None,
        default_timeout: float = 5.0,
    ) -> None:
        self.scope_policy = scope_policy
        self.delay_state = delay_state if delay_state is not None else {"current": 0.0}
        self.reauth_callback = reauth_callback
        self.max_retries = max(0, max_retries)
        self.max_redirects = max(0, max_redirects)
        self.max_reauth_attempts = max(0, max_reauth_attempts)
        self.max_backoff = max(0.5, max_backoff)
        self.max_requests = max_requests
        self.deadline = (
            time.monotonic() + max_duration if max_duration is not None else None
        )
        self.cancel_event = cancel_event
        self.default_timeout = default_timeout

        self._lock = threading.Lock()
        self._tls = threading.local()
        self._auth_version = 0
        self._reauth_attempts = 0
        self._request_count = 0
        self._base_headers = dict(base_session.headers)
        self._base_cookies = _copy_cookie_jar(base_session.cookies)
        self._base_verify = base_session.verify
        self._base_session_ref = base_session

    @property
    def request_count(self) -> int:
        with self._lock:
            return self._request_count

    def get_sanitized_session_snapshot(self) -> tuple[dict[str, str], bool]:
        """Returns a thread-safe snapshot of headers and whether cookies exist."""
        with self._lock:
            return dict(self._base_headers), len(self._base_cookies) > 0

    def update_auth_from_session(self, session: requests.Session) -> None:
        """Publishes updated cookies/headers from a re-authenticated session."""
        with self._lock:
            self._base_headers = dict(session.headers)
            self._base_cookies = _copy_cookie_jar(session.cookies)
            self._auth_version += 1

    def sync_to_session(self, session: requests.Session) -> None:
        """Copies the latest cookie jar back onto a caller-owned session."""
        with self._lock:
            session.cookies = _copy_cookie_jar(self._base_cookies)

    def _get_worker_session(self) -> requests.Session:
        worker_session = getattr(self._tls, "session", None)
        worker_version = getattr(self._tls, "auth_version", -1)
        with self._lock:
            current_version = self._auth_version
            if worker_session is None or worker_version != current_version:
                if worker_session is None:
                    worker_session = requests.Session()
                    worker_session.trust_env = False
                    adapter = SafeHTTPAdapter()
                    worker_session.mount("http://", adapter)
                    worker_session.mount("https://", adapter)
                    self._tls.session = worker_session
                worker_session.headers = requests.structures.CaseInsensitiveDict(
                    self._base_headers
                )
                worker_session.cookies = _copy_cookie_jar(self._base_cookies)
                worker_session.verify = self._base_verify
                self._tls.auth_version = current_version
        return worker_session

    def _check_budget_and_limits(self) -> None:
        if self.cancel_event is not None and self.cancel_event.is_set():
            raise ScanCancelledError("Scan was cancelled.")
        if self.deadline is not None and time.monotonic() >= self.deadline:
            raise RequestLimitError("Maximum scan duration exceeded.")
        with self._lock:
            if self.max_requests is not None and self._request_count >= self.max_requests:
                raise RequestLimitError(
                    f"Maximum request budget ({self.max_requests}) exceeded."
                )
            self._request_count += 1

    def _bounded_sleep(self, seconds: float) -> None:
        if seconds <= 0:
            return
        sleep_time = min(seconds, self.max_backoff)
        if self.deadline is not None:
            remaining = self.deadline - time.monotonic()
            if remaining <= 0:
                raise RequestLimitError("Maximum scan duration exceeded.")
            sleep_time = min(sleep_time, remaining)
        if self.cancel_event is not None:
            if self.cancel_event.wait(timeout=sleep_time):
                raise ScanCancelledError("Scan was cancelled.")
        else:
            time.sleep(sleep_time)

    def _attempt_reauth(self, observed_auth_version: int) -> bool:
        """Runs reauth_callback safely under lock, bounded by max_reauth_attempts."""
        if not self.reauth_callback:
            return False
        with self._lock:
            # Another thread already re-authenticated since our request started.
            if self._auth_version != observed_auth_version:
                return True
            if self._reauth_attempts >= self.max_reauth_attempts:
                log.warning(
                    "[!] Maximum re-authentication attempts (%d) reached; stopping re-auth retries.",
                    self.max_reauth_attempts,
                )
                return False
            self._reauth_attempts += 1
            attempt_no = self._reauth_attempts

        log.info(
            "[*] Session loss detected. Re-authentication attempt %d/%d...",
            attempt_no,
            self.max_reauth_attempts,
        )
        result = self.reauth_callback()
        if result is False:
            return False
        self.update_auth_from_session(self._base_session_ref)
        return True

    def _is_login_redirect(self, original_url: str, final_url: str) -> bool:
        orig_path = urlparse(original_url).path.lower()
        final_path = urlparse(final_url).path.lower()
        return "login" in final_path and "login" not in orig_path

    def request(
        self,
        method: str,
        url: str,
        *,
        params=None,
        data=None,
        headers: dict[str, str] | None = None,
        timeout: float | None = None,
        allow_redirects: bool = True,
        handle_reauth: bool = True,
        check_scope: bool = True,
    ) -> requests.Response:
        """Sends a scope-validated HTTP request with bounded retries and redirects."""
        current_method = method.upper()
        current_url = url
        current_params = params
        current_data = data
        req_headers = dict(headers) if headers else None
        req_timeout = self.default_timeout if timeout is None else timeout

        retries_used = 0
        redirects_used = 0
        reauth_retried_here = False
        orig_parsed = urlparse(url)
        orig_origin = (
            orig_parsed.scheme.lower(),
            normalize_host(orig_parsed.hostname or ""),
            orig_parsed.port or default_port_for_scheme(orig_parsed.scheme),
        )

        while True:
            self._check_budget_and_limits()

            pinned_ip: str | None = None
            if check_scope:
                _, resolved_ips = self.scope_policy.validate_url(
                    current_url, resolve_dns=True
                )
                if resolved_ips:
                    pinned_ip = resolved_ips[0]

            worker_session = self._get_worker_session()
            with self._lock:
                observed_auth_version = self._auth_version

            _pinned_ip_tls.ip = pinned_ip
            try:
                res = worker_session.request(
                    current_method,
                    current_url,
                    params=current_params,
                    data=current_data,
                    headers=req_headers,
                    timeout=req_timeout,
                    allow_redirects=False,
                )
            finally:
                _pinned_ip_tls.ip = None

            # Mirror any newly set server cookies into the snapshot for single-threaded flows
            if res.cookies:
                with self._lock:
                    for cookie in res.cookies:
                        self._base_cookies.set_cookie(cookie)

            # Bounded HTTP 429 retry with Retry-After + exponential backoff + jitter
            if res.status_code == 429:
                if retries_used >= self.max_retries:
                    raise RetryExhaustedError(
                        f"HTTP 429 retry limit ({self.max_retries}) exceeded for {current_url}."
                    )
                retries_used += 1
                retry_after = parse_retry_after(res.headers.get("Retry-After"))
                with self._lock:
                    base_delay = max(self.delay_state.get("current", 0.0) * 2.0, 1.0)
                    base_delay = min(base_delay, self.max_backoff)
                    self.delay_state["current"] = base_delay
                backoff = (
                    retry_after
                    if retry_after is not None
                    else min(base_delay * (2 ** (retries_used - 1)), self.max_backoff)
                )
                jitter = random.uniform(0.0, min(0.5, backoff * 0.25))
                wait_for = min(backoff + jitter, self.max_backoff)
                log.warning(
                    "[!] 429 Too Many Requests (%d/%d). Backing off for %.2fs.",
                    retries_used,
                    self.max_retries,
                    wait_for,
                )
                self._bounded_sleep(wait_for)
                continue

            # Manual hop-by-hop redirect validation
            if allow_redirects and res.status_code in REDIRECT_STATUS_CODES:
                location = res.headers.get("Location")
                if not location:
                    return res
                if redirects_used >= self.max_redirects:
                    raise RedirectLimitError(
                        f"Exceeded maximum redirects ({self.max_redirects}) for {url}."
                    )
                next_url = urljoin(current_url, location)
                if check_scope:
                    # Reject SSRF or out-of-scope redirect targets before connecting
                    self.scope_policy.validate_url(next_url, resolve_dns=True)

                next_parsed = urlparse(next_url)
                next_origin = (
                    next_parsed.scheme.lower(),
                    normalize_host(next_parsed.hostname or ""),
                    next_parsed.port or default_port_for_scheme(next_parsed.scheme),
                )
                if next_origin != orig_origin and req_headers:
                    for sensitive in SENSITIVE_REDIRECT_HEADERS:
                        for key in list(req_headers.keys()):
                            if key.lower() == sensitive.lower():
                                req_headers.pop(key, None)

                # RFC 9110 redirect method preservation rules
                if res.status_code == 303 and current_method not in ("GET", "HEAD") or res.status_code in (301, 302) and current_method == "POST":
                    current_method = "GET"
                    current_data = None

                current_url = next_url
                current_params = None
                redirects_used += 1
                continue

            # Bounded re-authentication on 401/403 or login-page redirect
            if (
                handle_reauth
                and self.reauth_callback
                and not reauth_retried_here
                and (
                    res.status_code in (401, 403)
                    or (allow_redirects and self._is_login_redirect(url, res.url))
                )
                and self._attempt_reauth(observed_auth_version)
            ):
                reauth_retried_here = True
                # Restart from original request after refreshing session snapshot
                current_method = method.upper()
                current_url = url
                current_params = params
                current_data = data
                redirects_used = 0
                continue

            return res

    def get(self, url: str, **kwargs) -> requests.Response:
        return self.request("GET", url, **kwargs)

    def post(self, url: str, **kwargs) -> requests.Response:
        return self.request("POST", url, **kwargs)

    def close(self) -> None:
        worker_session = getattr(self._tls, "session", None)
        if worker_session is not None:
            worker_session.close()
            self._tls.session = None


def parse_cookie_header(cookie_string: str) -> list[tuple[str, str]]:
    """Safely parses a raw Cookie header string into (name, value) pairs."""
    pairs: list[tuple[str, str]] = []
    for part in cookie_string.split(";"):
        part = part.strip()
        if not part or "=" not in part:
            continue
        name, value = part.split("=", 1)
        clean_name = name.strip()
        if not clean_name:
            continue
        # Reject CR/LF to prevent header injection
        if any(ch in clean_name or ch in value for ch in ("\r", "\n", "\x00")):
            continue
        pairs.append((clean_name, value.strip()))
    return pairs


def extract_set_cookie_names(header_value: str) -> list[str]:
    cookie = SimpleCookie()
    try:
        cookie.load(header_value)
    except Exception:  # noqa: BLE001
        return []
    return list(cookie.keys())
