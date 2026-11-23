"""Bounded HTTP transport with URL and redirect scope enforcement."""

from __future__ import annotations

import logging
import secrets
import threading
import time
from datetime import datetime, timezone
from email.utils import parsedate_to_datetime
from urllib.parse import urljoin, urlsplit

import requests
from requests.adapters import HTTPAdapter
from requests.utils import select_proxy

from .target_policy import TargetPolicy

log = logging.getLogger("scanner")
REDIRECT_CODES = {301, 302, 303, 307, 308}
RETRY_CODES = {429, 500, 502, 503, 504}


class RequestBudgetExceeded(requests.RequestException):
    """Raised when the scan's request budget or deadline is exhausted."""


class ScanCancelled(RequestBudgetExceeded):
    """Raised when the operator cancels an active scan."""


class PinnedHTTPAdapter(HTTPAdapter):
    """Connect to a policy-approved IP while preserving hostname TLS checks."""

    def __init__(self, policy):
        super().__init__(max_retries=0)
        self.policy = policy

    def get_connection_with_tls_context(self, request, verify, proxies=None, cert=None):
        if select_proxy(request.url, proxies):
            raise requests.ProxyError("Proxies are unsupported by the scoped transport")
        host, port, address = self.policy.resolve_pinned_address(request.url)
        host_params, pool_kwargs = self.build_connection_pool_key_attributes(
            request, verify, cert
        )
        parsed = requests.utils.urlparse(request.url)
        host_params.update(scheme=parsed.scheme.lower(), host=address, port=port)
        # The socket uses the pinned IP; SNI and certificate matching use the
        # original URL hostname. These values participate in urllib3's pool key.
        if parsed.scheme.lower() == "https":
            pool_kwargs.update(server_hostname=host, assert_hostname=host)
        return self.poolmanager.connection_from_host(
            **host_params, pool_kwargs=pool_kwargs
        )

    def send(self, request, **kwargs):
        parsed = requests.utils.urlparse(request.url)
        host = parsed.hostname or ""
        if ":" in host and not host.startswith("["):
            host = f"[{host}]"
        port = parsed.port
        if port and port != (443 if parsed.scheme.lower() == "https" else 80):
            host = f"{host}:{port}"
        request.headers.setdefault("Host", host)
        return super().send(request, **kwargs)


class SecureTransport:
    """Central request path. Redirects and transient retries are bounded."""

    def __init__(
        self,
        session,
        policy=None,
        max_requests=500,
        deadline_seconds=600,
        max_browser_concurrency=6,
        max_browser_bytes=20_000_000,
    ):
        if not 1 <= max_browser_concurrency <= 20:
            raise ValueError("Browser concurrency must be between 1 and 20")
        if max_browser_bytes <= 0:
            raise ValueError("Browser byte budget must be positive")
        self.session = session
        # Proxy environment variables move DNS resolution outside this policy boundary.
        self.session.trust_env = False
        self.policy = policy or TargetPolicy(
            allow_private=bool(getattr(session, "webscanner_allow_private", False)),
            allowed_hosts=set(getattr(session, "webscanner_allowed_hosts", set())),
            scope_hosts=set(getattr(session, "webscanner_scope_hosts", set())),
            scope_authorities=set(
                getattr(session, "webscanner_scope_authorities", set())
            ),
        )
        # DNS is resolved again at the adapter boundary and the chosen IP is
        # placed directly in the connection pool, closing the validate/connect gap.
        self.adapter = PinnedHTTPAdapter(self.policy)
        self.session.mount("http://", self.adapter)
        self.session.mount("https://", self.adapter)
        self.max_requests = max_requests
        self.deadline = time.monotonic() + deadline_seconds
        self._count = 0
        self.failures = 0
        self._lock = threading.RLock()
        self.cancel_event = threading.Event()
        self._concurrency = threading.BoundedSemaphore(20)
        self._browser_concurrency = threading.BoundedSemaphore(max_browser_concurrency)
        self.max_browser_bytes = max_browser_bytes
        self._browser_bytes = 0

    def request(
        self,
        method,
        url,
        *,
        params=None,
        data=None,
        headers=None,
        allow_redirects=True,
        timeout=(5, 10),
        max_bytes=2_000_000,
    ):
        """Send a request after validating each hop; never auto-follow redirects."""
        if max_bytes < 0:
            raise ValueError("Response byte limit cannot be negative")
        self.check_cancelled()
        current_url = url
        current_method = method.upper()
        current_data = data
        if self.session.proxies:
            raise requests.RequestException(
                "Configured HTTP proxies are unsupported by the scoped transport"
            )
        if not self.policy.scope_hosts:
            initial = urlsplit(url)
            initial_host = initial.hostname
            if initial_host:
                host = initial_host.lower()
                self.policy.scope_hosts.add(host)
                self.policy.scope_authorities.update({(host, 80), (host, 443)})
                if initial.port:
                    self.policy.scope_authorities.add((host, initial.port))
        for redirect_count in range(6):
            self.policy.validate(current_url)
            response = self._request_with_retries(
                current_method,
                current_url,
                params=params,
                data=current_data,
                headers=headers,
                timeout=timeout,
                max_bytes=max_bytes,
            )
            if not allow_redirects or response.status_code not in REDIRECT_CODES:
                return response
            location = response.headers.get("Location")
            if not location:
                return response
            next_url = urljoin(response.url, location)
            self.policy.validate(next_url)
            response.close()
            current_url = next_url
            params = None
            if response.status_code == 303 or (
                response.status_code in (301, 302) and current_method == "POST"
            ):
                current_method, current_data = "GET", None
        raise requests.TooManyRedirects("Redirect limit exceeded")

    def authorize_browser_request(self, url):
        """Apply URL scope, deadline, and shared request-budget checks to a browser request."""
        self.check_cancelled()
        self.policy.validate(url)
        with self._lock:
            if time.monotonic() >= self.deadline:
                self.failures += 1
                raise RequestBudgetExceeded("Scan deadline exceeded in browser request")
            if self._count >= self.max_requests:
                self.failures += 1
                raise RequestBudgetExceeded("Scan request budget exhausted in browser")
            self._count += 1

    def _request_with_retries(
        self, method, url, *, params, data, headers, timeout, max_bytes
    ):
        for attempt in range(3):
            self.check_cancelled()
            if time.monotonic() >= self.deadline:
                self.failures += 1
                raise RequestBudgetExceeded("Scan deadline exceeded")
            with self._lock:
                if self._count >= self.max_requests:
                    self.failures += 1
                    raise RequestBudgetExceeded("Scan request budget exhausted")
                self._count += 1
            try:
                while not self._concurrency.acquire(timeout=0.1):
                    self.check_cancelled()
                try:
                    self.check_cancelled()
                    response = self.session.request(
                        method,
                        url,
                        params=params,
                        data=data,
                        headers=headers,
                        timeout=timeout,
                        allow_redirects=False,
                        stream=True,
                    )
                finally:
                    self._concurrency.release()
            except requests.RequestException:
                if self.cancel_event.is_set():
                    raise ScanCancelled("Scan cancelled")
                if attempt == 2 or method.upper() not in {"GET", "HEAD", "OPTIONS"}:
                    self.failures += 1
                    raise
                jitter = secrets.randbelow(251) / 1000
                wait = min(10.0, 0.5 * 2**attempt + jitter)
                if time.monotonic() + wait >= self.deadline:
                    raise RequestBudgetExceeded(
                        "Scan deadline exceeded during retry backoff"
                    )
                if self.cancel_event.wait(wait):
                    raise ScanCancelled("Scan cancelled")
                continue
            if (
                response.status_code not in RETRY_CODES
                or attempt == 2
                or method.upper() not in {"GET", "HEAD", "OPTIONS"}
            ):
                if response.status_code in RETRY_CODES:
                    self.failures += 1
                try:
                    self._bound_body(response, max_bytes)
                except requests.RequestException:
                    self.failures += 1
                    if self.cancel_event.is_set():
                        raise ScanCancelled("Scan cancelled")
                    raise
                return response
            retry_after = self._retry_after(response.headers.get("Retry-After"))
            response.close()
            wait = min(
                10.0,
                retry_after
                if retry_after is not None
                else (0.5 * 2**attempt + secrets.randbelow(251) / 1000),
            )
            if time.monotonic() + wait >= self.deadline:
                raise RequestBudgetExceeded(
                    "Scan deadline exceeded during retry backoff"
                )
            if self.cancel_event.wait(wait):
                raise ScanCancelled("Scan cancelled")
        raise RequestBudgetExceeded("Retry loop exhausted without a response")

    def check_cancelled(self):
        self.raise_if_cancelled()
        if time.monotonic() >= self.deadline:
            raise RequestBudgetExceeded("Scan deadline exceeded")

    def raise_if_cancelled(self):
        if self.cancel_event.is_set():
            raise ScanCancelled("Scan cancelled")

    def cancel(self):
        """Stop queued work and close pooled connections where possible."""
        self.cancel_event.set()
        self.session.close()

    def fulfill_browser_route(self, route, *, max_resource_bytes=2_000_000):
        """Fetch browser resources through the pinned, size-bounded transport."""
        self.check_cancelled()
        request = route.request
        if request.resource_type in {"font", "media", "other"}:
            route.abort()
            return
        allowed_headers = {
            "accept",
            "accept-language",
            "authorization",
            "content-type",
            "cookie",
            "origin",
            "referer",
            "user-agent",
            "x-requested-with",
        }
        request_headers = (
            request.all_headers()
            if callable(getattr(request, "all_headers", None))
            else request.headers
        )
        headers = {
            key: value
            for key, value in request_headers.items()
            if key.lower() in allowed_headers
        }
        with self._lock:
            remaining_browser_bytes = self.max_browser_bytes - self._browser_bytes
        if remaining_browser_bytes <= 0:
            route.abort()
            return
        try:
            while not self._browser_concurrency.acquire(timeout=0.1):
                self.check_cancelled()
            try:
                response = self.request(
                    request.method,
                    request.url,
                    data=request.post_data_buffer,
                    headers=headers,
                    allow_redirects=False,
                    timeout=(5, 10),
                    max_bytes=min(max_resource_bytes, remaining_browser_bytes),
                )
            finally:
                self._browser_concurrency.release()
            body = response.content
            with self._lock:
                if self._browser_bytes + len(body) > self.max_browser_bytes:
                    raise RequestBudgetExceeded(
                        "Browser total response byte budget exceeded"
                    )
                self._browser_bytes += len(body)
            if "attachment" in response.headers.get("Content-Disposition", "").lower():
                route.abort()
                return
            response_headers = {
                key: value
                for key, value in response.headers.items()
                if key.lower()
                not in {
                    "content-length",
                    "content-encoding",
                    "transfer-encoding",
                    "connection",
                }
            }
            route.fulfill(
                status=response.status_code,
                headers=response_headers,
                body=body,
            )
        except requests.RequestException:
            route.abort()

    @staticmethod
    def _retry_after(value):
        if not value:
            return None
        try:
            return max(0.0, min(10.0, float(value)))
        except ValueError:
            try:
                dt = parsedate_to_datetime(value)
                if dt.tzinfo is None:
                    dt = dt.replace(tzinfo=timezone.utc)
                return max(
                    0.0, min(10.0, (dt - datetime.now(timezone.utc)).total_seconds())
                )
            except (TypeError, ValueError, OverflowError):
                return None

    def _bound_body(self, response, max_bytes):
        chunks, total = [], 0
        chunk_size = min(65536, max_bytes + 1)
        try:
            for chunk in response.iter_content(chunk_size):
                self.check_cancelled()
                total += len(chunk)
                if total > max_bytes:
                    raise requests.RequestException(
                        "Response exceeded configured size limit"
                    )
                chunks.append(chunk)
        except requests.RequestException:
            response.close()
            raise
        response._content = b"".join(chunks)
        response._content_consumed = True


def get_transport(session):
    """Return one shared bounded transport for all scanner components."""
    transport = getattr(session, "_webscanner_transport", None)
    if transport is None:
        transport = SecureTransport(session)
        session._webscanner_transport = transport
    return transport
