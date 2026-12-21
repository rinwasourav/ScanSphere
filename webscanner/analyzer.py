"""Audit phase: hardened active and passive vulnerability checks."""

from __future__ import annotations

import logging
import re
import threading
import urllib.parse
from urllib.parse import urlparse

import requests

from .config import (
    CMDI_PAYLOADS,
    CMDI_SLEEP_SECONDS,
    LFI_PAYLOADS,
    LFI_SIGNATURE,
    OPEN_REDIRECT_PAYLOADS,
    OPEN_REDIRECT_TARGET,
    SECURITY_HEADERS,
    SQL_SIGNATURES,
    SQLI_PAYLOADS,
    SQLI_SLEEP_SECONDS,
    SQLI_TIME_PAYLOADS,
    XSS_PAYLOAD,
    get_cvss,
)
from .evidence import (
    build_evidence_record,
    build_safe_curl_poc,
    compute_finding_fingerprint,
    extract_response_snippet,
)
from .scope import ScopePolicy, ScopeViolationError, install_playwright_scope_guard
from .transport import RequestLimitError, SafeHTTPClient, ScanCancelledError
from .verification import measure_baseline_latency, verify_time_based_delay

log = logging.getLogger("scanner")


class VulnerabilityAnalyzer:
    def __init__(
        self,
        session: requests.Session,
        delay_state: dict | None = None,
        browser=None,
        reauth_callback=None,
        *,
        scope_policy: ScopePolicy | None = None,
        http_client: SafeHTTPClient | None = None,
        scan_profile: str = "low_impact",
        max_retries: int = 3,
        max_redirects: int = 5,
        max_reauth_attempts: int = 2,
        max_requests: int | None = None,
        max_duration: float | None = None,
        cancel_event: threading.Event | None = None,
    ) -> None:
        self.session = session
        self.delay_state = delay_state if delay_state is not None else {"current": 0.0}
        self.browser = browser
        self.reauth_callback = reauth_callback
        self.scan_profile = scan_profile
        self.scope_policy = scope_policy
        self.http_client = http_client
        self._max_retries = max_retries
        self._max_redirects = max_redirects
        self._max_reauth_attempts = max_reauth_attempts
        self._max_requests = max_requests
        self._max_duration = max_duration
        self._cancel_event = cancel_event

        self.findings: list[dict] = []
        self._seen_cookie_issues: set[tuple[str, str]] = set()
        self._seen_header_issues: set[str] = set()
        self._lock = threading.Lock()

    def _client_for(self, url: str) -> SafeHTTPClient:
        if self.http_client is not None:
            return self.http_client
        policy = self.scope_policy or ScopePolicy.from_target(url, allow_private_ips=False)
        with self._lock:
            if self.http_client is None:
                self.http_client = SafeHTTPClient(
                    self.session,
                    policy,
                    delay_state=self.delay_state,
                    reauth_callback=self.reauth_callback,
                    max_retries=self._max_retries,
                    max_redirects=self._max_redirects,
                    max_reauth_attempts=self._max_reauth_attempts,
                    max_requests=self._max_requests,
                    max_duration=self._max_duration,
                    cancel_event=self._cancel_event,
                )
            return self.http_client

    def _generate_curl_poc(self, url: str, method: str, data, *, preserve_param: str | None = None) -> str:
        """Generates a credential-redacted, shell-escaped cURL command."""
        if self.http_client is not None:
            headers, has_cookies = self.http_client.get_sanitized_session_snapshot()
        else:
            headers = dict(self.session.headers)
            has_cookies = len(self.session.cookies) > 0
        return build_safe_curl_poc(
            url,
            method,
            data,
            headers=headers,
            has_cookies=has_cookies,
            preserve_param=preserve_param,
        )

    def _add_finding(
        self,
        finding: dict,
        *,
        confidence: str = "high",
        verification_status: str = "confirmed",
        evidence: dict | None = None,
    ) -> None:
        score, vector = get_cvss(finding["title"], finding["severity"])
        finding["cvss_score"] = score
        finding["cvss_vector"] = vector
        finding["cvss_source"] = "representative"
        finding["confidence"] = confidence
        finding["verification_status"] = verification_status
        finding["fingerprint"] = compute_finding_fingerprint(
            finding["url"],
            finding["method"],
            finding["parameter"],
            finding["title"],
        )
        if evidence is not None:
            finding["evidence"] = evidence
        with self._lock:
            self.findings.append(finding)

    def _send(self, url: str, method: str, data, *, timeout: float | None = None, handle_reauth: bool = True) -> requests.Response:
        client = self._client_for(url)
        if method.lower() == "post":
            return client.post(
                url, data=data, timeout=timeout, allow_redirects=True, handle_reauth=handle_reauth
            )
        return client.get(
            url, params=data, timeout=timeout, allow_redirects=True, handle_reauth=handle_reauth
        )

    def _send_no_redirect(self, url: str, method: str, data) -> requests.Response:
        client = self._client_for(url)
        if method.lower() == "post":
            return client.post(url, data=data, allow_redirects=False)
        return client.get(url, params=data, allow_redirects=False)

    def _is_passive_only(self) -> bool:
        return self.scan_profile == "passive"

    def _session_headers_snapshot(self) -> tuple[dict[str, str], bool]:
        if self.http_client is not None:
            return self.http_client.get_sanitized_session_snapshot()
        return dict(self.session.headers), len(self.session.cookies) > 0

    def _build_payload(self, base_data, param_name: str, value: str) -> dict:
        data_payload = dict(base_data)
        data_payload[param_name] = value
        return data_payload

    def _base_value_str(self, base_data, param_name: str) -> str:
        val = base_data.get(param_name, "")
        if isinstance(val, (list, tuple)):
            return str(val[0]) if val else ""
        return str(val)

    def scan_for_sqli(self, url: str, method: str, base_data, param_name: str) -> bool:
        """Tests for error-based and verified time-based blind SQL Injection."""
        if self._is_passive_only():
            return False

        for payload in SQLI_PAYLOADS:
            data_payload = self._build_payload(base_data, param_name, payload)
            try:
                res = self._send(url, method, data_payload)
            except (ScanCancelledError, RequestLimitError):
                return False
            except (requests.RequestException, ScopeViolationError):
                continue

            for db_engine, patterns in SQL_SIGNATURES.items():
                for regex in patterns:
                    if regex.search(res.text):
                        headers_snap, has_cookies = self._session_headers_snapshot()
                        snippet = extract_response_snippet(res.text, pattern=regex)
                        evidence = build_evidence_record(
                            url=url,
                            method=method,
                            parameter=param_name,
                            payload=payload,
                            indicator=f"{db_engine} SQL error signature",
                            snippet=snippet,
                            request_headers=headers_snap,
                            cookies_present=has_cookies,
                            verification_method="error_signature",
                        )
                        self._add_finding(
                            {
                                "title": "SQL Injection (SQLi)",
                                "severity": "CRITICAL",
                                "url": url,
                                "parameter": param_name,
                                "method": method.upper(),
                                "payload": payload,
                                "description": (
                                    f"Database execution exception matching {db_engine} "
                                    "structural signature detected in HTTP response body."
                                ),
                                "remediation": (
                                    "Use parameterized queries (prepared statements) or an ORM "
                                    "to isolate user input from SQL logic."
                                ),
                                "curl_poc": self._generate_curl_poc(
                                    url, method, data_payload, preserve_param=param_name
                                ),
                            },
                            confidence="medium",
                            verification_status="needs_verification",
                            evidence=evidence,
                        )
                        return True

        # Time-based blind SQLi check with multi-sample baseline & paired control verification
        try:
            baseline = measure_baseline_latency(
                lambda: self._send(url, method, base_data, handle_reauth=False),
                samples=3,
            )
        except (requests.RequestException, ScopeViolationError):
            return False

        base_str = self._base_value_str(base_data, param_name)
        for payload in SQLI_TIME_PAYLOADS:
            data_payload = self._build_payload(base_data, param_name, f"{base_str}{payload}")
            try:
                result = verify_time_based_delay(
                    lambda t, dp=data_payload: self._send(
                        url, method, dp, timeout=t, handle_reauth=False
                    ),
                    lambda t: self._send(
                        url, method, base_data, timeout=t, handle_reauth=False
                    ),
                    baseline,
                    SQLI_SLEEP_SECONDS,
                    confirm=True,
                )
            except (ScanCancelledError, RequestLimitError):
                return False
            except (requests.RequestException, ScopeViolationError):
                continue

            if result["detected"]:
                headers_snap, has_cookies = self._session_headers_snapshot()
                evidence = build_evidence_record(
                    url=url,
                    method=method,
                    parameter=param_name,
                    payload=payload,
                    indicator=f"Time delay >= {result['threshold']}s over baseline",
                    request_headers=headers_snap,
                    cookies_present=has_cookies,
                    verification_method="paired_time_based_control",
                    details=result,
                )
                delta = result["initial_delta"]
                self._add_finding(
                    {
                        "title": "SQL Injection (Blind, time-based)",
                        "severity": "CRITICAL",
                        "url": url,
                        "parameter": param_name,
                        "method": method.upper(),
                        "payload": payload,
                        "description": (
                            f"Injecting a {SQLI_SLEEP_SECONDS}-second sleep payload delayed the response by "
                            f"~{float(delta):.1f}s beyond baseline (verification: {result['verification_status']})."
                        ),
                        "remediation": (
                            "Use parameterized queries (prepared statements) or an ORM "
                            "to isolate user input from SQL logic."
                        ),
                        "curl_poc": self._generate_curl_poc(
                            url, method, data_payload, preserve_param=param_name
                        ),
                    },
                    confidence=str(result["confidence"]),
                    verification_status=str(result["verification_status"]),
                    evidence=evidence,
                )
                return True

        return False

    def scan_for_xss(self, url: str, method: str, base_data, param_name: str) -> bool:
        """Checks if a submitted payload is reflected raw or triggers a DOM dialog."""
        if self._is_passive_only():
            return False

        data_payload = self._build_payload(base_data, param_name, XSS_PAYLOAD)
        try:
            res = self._send(url, method, data_payload)
        except (requests.RequestException, ScopeViolationError):
            return False

        reflected = XSS_PAYLOAD in res.text

        dom_triggered = False
        if self.browser and method.lower() == "get":
            client = self._client_for(url)
            context = self.browser.new_context(
                user_agent=self.session.headers.get("User-Agent")
            )
            try:
                install_playwright_scope_guard(context, client.scope_policy)
                cookies = [
                    {
                        "name": c.name,
                        "value": c.value,
                        "domain": c.domain or urlparse(url).hostname,
                        "path": c.path or "/",
                    }
                    for c in self.session.cookies
                ]
                if cookies:
                    context.add_cookies(cookies)
                page = context.new_page()

                def handle_dialog(dialog):
                    nonlocal dom_triggered
                    dom_triggered = True
                    dialog.dismiss()

                page.on("dialog", handle_dialog)
                query_str = urllib.parse.urlencode(data_payload, doseq=True)
                page.goto(f"{url}?{query_str}", timeout=10000)
            except Exception:  # noqa: BLE001, S110
                pass
            finally:
                context.close()

        if reflected or dom_triggered:
            headers_snap, has_cookies = self._session_headers_snapshot()
            snippet = extract_response_snippet(res.text, needle=XSS_PAYLOAD) if reflected else ""
            confidence = "high" if dom_triggered else "medium"
            status = "confirmed" if dom_triggered else "needs_verification"
            evidence = build_evidence_record(
                url=url,
                method=method,
                parameter=param_name,
                payload=XSS_PAYLOAD,
                indicator="DOM dialog executed" if dom_triggered else "Raw payload reflected in response",
                snippet=snippet,
                request_headers=headers_snap,
                cookies_present=has_cookies,
                verification_method="playwright_dialog" if dom_triggered else "reflection_match",
            )
            self._add_finding(
                {
                    "title": "Reflected Cross-Site Scripting (XSS)",
                    "severity": "HIGH",
                    "url": url,
                    "parameter": param_name,
                    "method": method.upper(),
                    "payload": XSS_PAYLOAD,
                    "description": (
                        "User-supplied input was reflected verbatim in the response body "
                        "without context-aware output encoding."
                    ),
                    "remediation": (
                        "Apply context-aware output encoding on all untrusted input before "
                        "rendering, and enforce a strict Content-Security-Policy."
                    ),
                    "curl_poc": self._generate_curl_poc(
                        url, method, data_payload, preserve_param=param_name
                    ),
                },
                confidence=confidence,
                verification_status=status,
                evidence=evidence,
            )
            return True
        return False

    def scan_for_command_injection(self, url: str, method: str, base_data, param_name: str) -> bool:
        """Verified time-based blind OS command injection detection."""
        if self._is_passive_only():
            return False

        try:
            baseline = measure_baseline_latency(
                lambda: self._send(url, method, base_data, handle_reauth=False),
                samples=3,
            )
        except (requests.RequestException, ScopeViolationError):
            return False

        base_str = self._base_value_str(base_data, param_name)
        for payload in CMDI_PAYLOADS:
            data_payload = self._build_payload(base_data, param_name, f"{base_str}{payload}")
            try:
                result = verify_time_based_delay(
                    lambda t, dp=data_payload: self._send(
                        url, method, dp, timeout=t, handle_reauth=False
                    ),
                    lambda t: self._send(
                        url, method, base_data, timeout=t, handle_reauth=False
                    ),
                    baseline,
                    CMDI_SLEEP_SECONDS,
                    confirm=True,
                )
            except (ScanCancelledError, RequestLimitError):
                return False
            except (requests.RequestException, ScopeViolationError):
                continue

            if result["detected"]:
                headers_snap, has_cookies = self._session_headers_snapshot()
                evidence = build_evidence_record(
                    url=url,
                    method=method,
                    parameter=param_name,
                    payload=payload,
                    indicator=f"Time delay >= {result['threshold']}s over baseline",
                    request_headers=headers_snap,
                    cookies_present=has_cookies,
                    verification_method="paired_time_based_control",
                    details=result,
                )
                delta = result["initial_delta"]
                self._add_finding(
                    {
                        "title": "OS Command Injection (Blind, time-based)",
                        "severity": "CRITICAL",
                        "url": url,
                        "parameter": param_name,
                        "method": method.upper(),
                        "payload": payload,
                        "description": (
                            f"Injecting a {CMDI_SLEEP_SECONDS}-second sleep payload delayed the response by "
                            f"~{float(delta):.1f}s beyond baseline (verification: {result['verification_status']})."
                        ),
                        "remediation": (
                            "Never pass user input to a shell/exec call. Use language-native APIs "
                            "(e.g. subprocess with a list of args and shell=False) or a strict allow-list "
                            "of permitted values instead."
                        ),
                        "curl_poc": self._generate_curl_poc(
                            url, method, data_payload, preserve_param=param_name
                        ),
                    },
                    confidence=str(result["confidence"]),
                    verification_status=str(result["verification_status"]),
                    evidence=evidence,
                )
                return True
        return False

    def scan_for_open_redirect(self, url: str, method: str, base_data, param_name: str) -> bool:
        """Checks whether an off-domain URL placed in a parameter is reflected as a redirect."""
        if self._is_passive_only():
            return False

        for payload in OPEN_REDIRECT_PAYLOADS:
            data_payload = self._build_payload(base_data, param_name, payload)
            try:
                res = self._send_no_redirect(url, method, data_payload)
            except (ScanCancelledError, RequestLimitError):
                return False
            except (requests.RequestException, ScopeViolationError):
                continue

            location = res.headers.get("Location", "")
            redirected_offsite = OPEN_REDIRECT_TARGET in location
            meta_regex = re.compile(
                r'<meta[^>]+http-equiv=["\']refresh["\'][^>]+'
                + re.escape(OPEN_REDIRECT_TARGET),
                re.IGNORECASE,
            )
            meta_refresh = bool(meta_regex.search(res.text))

            if redirected_offsite or meta_refresh:
                headers_snap, has_cookies = self._session_headers_snapshot()
                indicator = (
                    f"Location header: {location}"
                    if redirected_offsite
                    else "Meta-refresh target matched external canary host"
                )
                snippet = location if redirected_offsite else extract_response_snippet(res.text, pattern=meta_regex)
                evidence = build_evidence_record(
                    url=url,
                    method=method,
                    parameter=param_name,
                    payload=payload,
                    indicator=indicator,
                    snippet=snippet,
                    request_headers=headers_snap,
                    cookies_present=has_cookies,
                    verification_method="redirect_location_check" if redirected_offsite else "meta_refresh_check",
                )
                self._add_finding(
                    {
                        "title": "Open Redirect",
                        "severity": "MEDIUM",
                        "url": url,
                        "parameter": param_name,
                        "method": method.upper(),
                        "payload": payload,
                        "description": (
                            "An attacker-controlled, off-domain URL placed in this parameter was reflected "
                            "back as a redirect target, which can be used to send victims from a trusted "
                            "link to a phishing or malware site."
                        ),
                        "remediation": (
                            "Validate redirect targets against an allow-list of known-safe paths/domains "
                            "rather than redirecting to arbitrary user input."
                        ),
                        "curl_poc": self._generate_curl_poc(
                            url, method, data_payload, preserve_param=param_name
                        ),
                    },
                    confidence="high" if redirected_offsite else "medium",
                    verification_status="confirmed" if redirected_offsite else "needs_verification",
                    evidence=evidence,
                )
                return True
        return False

    def scan_for_lfi(self, url: str, method: str, base_data, param_name: str) -> bool:
        """Checks whether path-traversal payloads leak /etc/passwd-shaped content."""
        if self._is_passive_only():
            return False

        for payload in LFI_PAYLOADS:
            data_payload = self._build_payload(base_data, param_name, payload)
            try:
                res = self._send(url, method, data_payload)
            except (ScanCancelledError, RequestLimitError):
                return False
            except (requests.RequestException, ScopeViolationError):
                continue

            if LFI_SIGNATURE.search(res.text):
                headers_snap, has_cookies = self._session_headers_snapshot()
                snippet = extract_response_snippet(res.text, pattern=LFI_SIGNATURE)
                evidence = build_evidence_record(
                    url=url,
                    method=method,
                    parameter=param_name,
                    payload=payload,
                    indicator="/etc/passwd content signature matched",
                    snippet=snippet,
                    request_headers=headers_snap,
                    cookies_present=has_cookies,
                    verification_method="file_signature_match",
                )
                self._add_finding(
                    {
                        "title": "Local File Inclusion / Path Traversal",
                        "severity": "CRITICAL",
                        "url": url,
                        "parameter": param_name,
                        "method": method.upper(),
                        "payload": payload,
                        "description": (
                            "Supplying a path-traversal payload caused what appears to be the contents of "
                            "a sensitive system file (/etc/passwd) to be reflected in the response."
                        ),
                        "remediation": (
                            "Never build file paths directly from user input. Map user-supplied identifiers "
                            "to a fixed allow-list of files server-side instead of accepting raw paths."
                        ),
                        "curl_poc": self._generate_curl_poc(
                            url, method, data_payload, preserve_param=param_name
                        ),
                    },
                    confidence="high",
                    verification_status="confirmed",
                    evidence=evidence,
                )
                return True
        return False

    def scan_page(self, url: str) -> None:
        """Runs passive checks (cookie flags + security headers) against a page."""
        try:
            res = self._client_for(url).get(url, timeout=5, allow_redirects=True)
        except (requests.RequestException, ScopeViolationError):
            return
        self._check_cookie_flags(url, res)
        self._check_security_headers(url, res)

    def _check_cookie_flags(self, url: str, res: requests.Response) -> None:
        headers_snap, has_cookies = self._session_headers_snapshot()
        for cookie in res.cookies:
            rest_keys_lower = {k.lower() for k in getattr(cookie, "_rest", {})}
            has_httponly = "httponly" in rest_keys_lower

            with self._lock:
                report_httponly = (
                    not has_httponly
                    and (cookie.name, "httponly") not in self._seen_cookie_issues
                )
                if report_httponly:
                    self._seen_cookie_issues.add((cookie.name, "httponly"))
            if report_httponly:
                evidence = build_evidence_record(
                    url=url,
                    method="GET",
                    parameter=f"Cookie: {cookie.name}",
                    payload="N/A",
                    indicator="Set-Cookie missing HttpOnly attribute",
                    request_headers=headers_snap,
                    cookies_present=has_cookies,
                    verification_method="passive_cookie_inspection",
                )
                self._add_finding(
                    {
                        "title": "Missing HttpOnly Cookie Flag",
                        "severity": "MEDIUM",
                        "url": url,
                        "parameter": f"Cookie: {cookie.name}",
                        "method": "GET",
                        "payload": "N/A",
                        "description": (
                            f"Cookie '{cookie.name}' lacks the HttpOnly attribute, exposing it "
                            "to theft via client-side script (e.g. XSS)."
                        ),
                        "remediation": "Set the 'HttpOnly' flag on all session/authentication cookies.",
                        "curl_poc": self._generate_curl_poc(url, "GET", {}),
                    },
                    confidence="high",
                    verification_status="confirmed",
                    evidence=evidence,
                )

            with self._lock:
                report_secure = (
                    not cookie.secure
                    and (cookie.name, "secure") not in self._seen_cookie_issues
                )
                if report_secure:
                    self._seen_cookie_issues.add((cookie.name, "secure"))
            if report_secure:
                evidence = build_evidence_record(
                    url=url,
                    method="GET",
                    parameter=f"Cookie: {cookie.name}",
                    payload="N/A",
                    indicator="Set-Cookie missing Secure attribute",
                    request_headers=headers_snap,
                    cookies_present=has_cookies,
                    verification_method="passive_cookie_inspection",
                )
                self._add_finding(
                    {
                        "title": "Missing Secure Cookie Flag",
                        "severity": "MEDIUM",
                        "url": url,
                        "parameter": f"Cookie: {cookie.name}",
                        "method": "GET",
                        "payload": "N/A",
                        "description": (
                            f"Cookie '{cookie.name}' lacks the Secure attribute, allowing it "
                            "to be transmitted over plain HTTP."
                        ),
                        "remediation": "Set the 'Secure' flag on all cookies so they are only sent over HTTPS.",
                        "curl_poc": self._generate_curl_poc(url, "GET", {}),
                    },
                    confidence="high",
                    verification_status="confirmed",
                    evidence=evidence,
                )

    def _check_security_headers(self, url: str, res: requests.Response) -> None:
        headers_snap, has_cookies = self._session_headers_snapshot()
        for header, reason in SECURITY_HEADERS.items():
            with self._lock:
                should_report = (
                    header not in res.headers and header not in self._seen_header_issues
                )
                if should_report:
                    self._seen_header_issues.add(header)
            if not should_report:
                continue
            evidence = build_evidence_record(
                url=url,
                method="GET",
                parameter="N/A",
                payload="N/A",
                indicator=f"Response header '{header}' absent",
                request_headers=headers_snap,
                cookies_present=has_cookies,
                verification_method="passive_header_inspection",
            )
            self._add_finding(
                {
                    "title": f"Missing Security Header: {header}",
                    "severity": "MEDIUM"
                    if header != "Content-Security-Policy"
                    else "HIGH",
                    "url": url,
                    "parameter": "N/A",
                    "method": "GET",
                    "payload": "N/A",
                    "description": f"The '{header}' response header was not observed. {reason}",
                    "remediation": f"Configure the application/server to send an appropriate '{header}' header.",
                    "curl_poc": self._generate_curl_poc(url, "GET", {}),
                },
                confidence="high",
                verification_status="confirmed",
                evidence=evidence,
            )
