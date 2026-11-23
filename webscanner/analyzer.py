"""Audit phase: active and passive vulnerability checks."""

import logging
import re
import shlex
import statistics
import threading
import time
from urllib.parse import urlsplit, urlunsplit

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
from .security.transport import get_transport

log = logging.getLogger("scanner")


class VulnerabilityAnalyzer:
    def __init__(
        self,
        session,
        delay_state=None,
        browser=None,
        reauth_callback=None,
        allow_timing=False,
    ):
        self.session = session
        self.transport = get_transport(session)
        self.delay_state = delay_state or {"current": 0.0}
        self.browser = browser
        self.reauth_callback = reauth_callback
        self.allow_timing = allow_timing
        self.findings = []
        self._seen_cookie_issues = set()
        self._seen_header_issues = set()
        self._lock = threading.Lock()
        self._reauth_lock = threading.Lock()
        self._auth_generation = 0

    def _generate_curl_poc(self, url, method, data):
        import urllib.parse

        # Reproduction snippets must never contain the scanner's credentials.
        safe_url_parts = urlsplit(url)
        safe_url = urlunsplit(
            (safe_url_parts.scheme, safe_url_parts.netloc, safe_url_parts.path, "", "")
        )
        headers = []
        for key, value in self.session.headers.items():
            if not any(
                token in key.lower()
                for token in (
                    "authorization",
                    "cookie",
                    "token",
                    "secret",
                    "api-key",
                    "api_key",
                )
            ):
                headers.extend(["-H", f"{key}: {value}"])
        header_args = " ".join(shlex.quote(value) for value in headers)

        if method.lower() == "post":
            safe_data = {
                k: v
                for k, v in data.items()
                if not any(
                    x in str(k).lower()
                    for x in (
                        "pass",
                        "token",
                        "secret",
                        "cookie",
                        "auth",
                        "session",
                        "csrf",
                    )
                )
            }
            data_str = urllib.parse.urlencode(safe_data)
            return f"curl -X POST {shlex.quote(safe_url)} {header_args} --data {shlex.quote(data_str)}".strip()
        else:
            if data:
                data = {
                    k: v
                    for k, v in data.items()
                    if not any(
                        x in str(k).lower()
                        for x in (
                            "pass",
                            "token",
                            "secret",
                            "cookie",
                            "auth",
                            "session",
                            "csrf",
                        )
                    )
                }
                query_str = "&".join(
                    [
                        f"{urllib.parse.quote(str(k))}={urllib.parse.quote(str(v))}"
                        for k, v in data.items()
                    ]
                )
                url_with_qs = f"{safe_url}?{query_str}"
            else:
                url_with_qs = safe_url
            return f"curl -X GET {shlex.quote(url_with_qs)} {header_args}".strip()

    def _add_finding(self, finding):
        score, vector = get_cvss(finding["title"], finding["severity"])
        finding["cvss_score"] = score
        finding["cvss_vector"] = vector
        finding.setdefault("confidence", "MEDIUM")
        finding.setdefault("evidence", finding.get("description", ""))
        finding.setdefault(
            "methodology",
            "Automated response comparison and signature checks; manual validation is recommended.",
        )
        with self._lock:
            self.findings.append(finding)

    def _send(self, url, method, data):
        return self._do_request(url, method, data, True)

    def _send_no_redirect(self, url, method, data):
        return self._do_request(url, method, data, False)

    def _measure_request(self, url, method, data, timeout=(5, 10)):
        """Measure a response without treating a connection failure as delay evidence."""
        started = time.perf_counter()
        try:
            self._do_request(url, method, data, True, timeout=timeout)
        except requests.exceptions.ConnectTimeout:
            self.transport.raise_if_cancelled()
            return None
        except requests.exceptions.ReadTimeout:
            self.transport.raise_if_cancelled()
            return time.perf_counter() - started
        except requests.exceptions.Timeout:
            self.transport.raise_if_cancelled()
            return None
        except requests.RequestException:
            self.transport.raise_if_cancelled()
            return None
        return time.perf_counter() - started

    def _do_request(self, url, method, data, allow_redirects, timeout=(5, 10)):
        request_generation = self._auth_generation
        is_post = method.lower() == "post"
        res = self.transport.request(
            method,
            url,
            data=data if is_post else None,
            params=data if not is_post else None,
            timeout=timeout,
            allow_redirects=allow_redirects,
        )
        if (
            res.status_code in (401, 403)
            or (allow_redirects and "login" in res.url.lower())
        ) and self.reauth_callback:
            with self._reauth_lock:
                if request_generation == self._auth_generation:
                    refreshed = self.reauth_callback()
                    if refreshed is False:
                        return res
                    self._auth_generation += 1
            res = self.transport.request(
                method,
                url,
                data=data if is_post else None,
                params=data if not is_post else None,
                timeout=timeout,
                allow_redirects=allow_redirects,
            )
        return res

    def scan_for_sqli(self, url, method, base_data, param_name):
        """Fires unexpected syntax elements to test for SQL errors.

        Sends the FULL form payload (not just the target field) so that
        forms with required companion fields or CSRF tokens are exercised
        realistically.
        """
        for payload in SQLI_PAYLOADS:
            data_payload = dict(base_data)
            data_payload[param_name] = payload
            try:
                res = self._send(url, method, data_payload)
            except requests.RequestException:
                self.transport.raise_if_cancelled()
                continue

            for db_engine, patterns in SQL_SIGNATURES.items():
                for regex in patterns:
                    if regex.search(res.text):
                        self._add_finding(
                            {
                                "title": "SQL Injection (SQLi)",
                                "severity": "CRITICAL",
                                "url": url,
                                "parameter": param_name,
                                "method": method.upper(),
                                "payload": payload,
                                "description": f"Database execution exception matching {db_engine} structural signature detected in HTTP response body.",
                                "remediation": "Use parameterized queries (prepared statements) or an ORM to isolate user input from SQL logic.",
                                "curl_poc": self._generate_curl_poc(
                                    url, method, data_payload
                                ),
                            }
                        )
                        return True

        if not self.allow_timing:
            return False

        # Time-based Blind SQLi check
        baseline_samples = [
            self._measure_request(url, method, base_data),
            self._measure_request(url, method, base_data),
        ]
        baseline_samples = [sample for sample in baseline_samples if sample is not None]
        if len(baseline_samples) != 2:
            return False
        baseline_elapsed = statistics.median(baseline_samples)

        for payload in SQLI_TIME_PAYLOADS:
            data_payload = dict(base_data)
            data_payload[param_name] = f"{base_data.get(param_name, '')}{payload}"
            timeout = baseline_elapsed + SQLI_SLEEP_SECONDS + 3
            elapsed = self._measure_request(
                url, method, data_payload, timeout=(5, timeout)
            )
            if elapsed is None or elapsed - baseline_elapsed < SQLI_SLEEP_SECONDS - 1:
                continue
            control_elapsed = self._measure_request(url, method, base_data)
            confirmation_elapsed = self._measure_request(
                url, method, data_payload, timeout=(5, timeout)
            )
            if (
                control_elapsed is not None
                and confirmation_elapsed is not None
                and elapsed - control_elapsed >= SQLI_SLEEP_SECONDS - 1
                and confirmation_elapsed - control_elapsed >= SQLI_SLEEP_SECONDS - 1
            ):
                self._add_finding(
                    {
                        "title": "SQL Injection (Blind, time-based)",
                        "severity": "CRITICAL",
                        "confidence": "HIGH",
                        "url": url,
                        "parameter": param_name,
                        "method": method.upper(),
                        "payload": payload,
                        "description": f"Injecting a {SQLI_SLEEP_SECONDS}-second sleep payload delayed the response by "
                        f"~{elapsed - control_elapsed:.1f}s beyond a control response; a repeat probe showed the same delay.",
                        "methodology": "Two control responses and repeated matching timing probes were compared; manual verification remains necessary.",
                        "remediation": "Use parameterized queries (prepared statements) or an ORM to isolate user input from SQL logic.",
                        "curl_poc": self._generate_curl_poc(url, method, data_payload),
                    }
                )
                return True

        return False

    def scan_for_xss(self, url, method, base_data, param_name):
        """Checks if a submitted string payload is echoed raw inside the DOM."""
        data_payload = dict(base_data)
        data_payload[param_name] = XSS_PAYLOAD
        try:
            res = self._send(url, method, data_payload)
        except requests.RequestException:
            self.transport.raise_if_cancelled()
            return False

        # 1) Check HTTP response reflection
        reflected = XSS_PAYLOAD in res.text

        # 2) Check DOM XSS via Playwright if available
        dom_triggered = False
        if self.browser:
            from urllib.parse import urlparse

            remaining_ms = int((self.transport.deadline - time.monotonic()) * 1000)
            if remaining_ms <= 0:
                self.transport.failures += 1
                log.warning(
                    "[!] Skipping browser DOM check because the scan deadline expired."
                )
                return False

            context = self.browser.new_context(
                user_agent=self.session.headers.get("User-Agent"),
                service_workers="block",
            )
            context.route("**/*", self._guard_browser_route)
            page = context.new_page()
            context.on(
                "page", lambda opened: opened.close() if opened != page else None
            )
            try:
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
                    page.context.add_cookies(cookies)

                def handle_dialog(dialog):
                    nonlocal dom_triggered
                    dom_triggered = True
                    dialog.dismiss()

                page.on("dialog", handle_dialog)

                import urllib.parse

                if method.lower() == "get":
                    query_str = "&".join(
                        [
                            f"{urllib.parse.quote(str(k))}={urllib.parse.quote(str(v))}"
                            for k, v in data_payload.items()
                        ]
                    )
                    page.goto(f"{url}?{query_str}", timeout=min(10000, remaining_ms))
                else:
                    # For POST, we don't easily trigger it via simple page.goto, but we can do a quick JS form submission if needed.
                    # For simplicity, we skip full POST DOM XSS testing or just rely on reflection.
                    pass
            except Exception as exc:  # noqa: BLE001
                log.warning("[!] Browser DOM check failed (%s).", type(exc).__name__)
            finally:
                context.close()

        if reflected or dom_triggered:
            self._add_finding(
                {
                    "title": "Reflected Cross-Site Scripting (XSS)",
                    "severity": "HIGH",
                    "url": url,
                    "parameter": param_name,
                    "method": method.upper(),
                    "payload": XSS_PAYLOAD,
                    "description": "User-supplied input was reflected verbatim in the response body without context-aware output encoding.",
                    "remediation": "Apply context-aware output encoding on all untrusted input before rendering, and enforce a strict Content-Security-Policy.",
                    "curl_poc": self._generate_curl_poc(url, method, data_payload),
                }
            )
            return True
        return False

    def _guard_browser_route(self, route):
        self.transport.fulfill_browser_route(route)

    def scan_for_command_injection(self, url, method, base_data, param_name):
        """Time-based blind OS command injection detection."""
        if not self.allow_timing:
            return False
        baseline_samples = [
            self._measure_request(url, method, base_data),
            self._measure_request(url, method, base_data),
        ]
        baseline_samples = [sample for sample in baseline_samples if sample is not None]
        if len(baseline_samples) != 2:
            return False
        baseline_elapsed = statistics.median(baseline_samples)

        for payload in CMDI_PAYLOADS:
            data_payload = dict(base_data)
            data_payload[param_name] = f"{base_data.get(param_name, '')}{payload}"
            timeout = baseline_elapsed + CMDI_SLEEP_SECONDS + 3
            elapsed = self._measure_request(
                url, method, data_payload, timeout=(5, timeout)
            )
            if elapsed is None or elapsed - baseline_elapsed < CMDI_SLEEP_SECONDS - 1:
                continue
            control_elapsed = self._measure_request(url, method, base_data)
            confirmation_elapsed = self._measure_request(
                url, method, data_payload, timeout=(5, timeout)
            )
            if (
                control_elapsed is not None
                and confirmation_elapsed is not None
                and elapsed - control_elapsed >= CMDI_SLEEP_SECONDS - 1
                and confirmation_elapsed - control_elapsed >= CMDI_SLEEP_SECONDS - 1
            ):
                self._add_finding(
                    {
                        "title": "OS Command Injection (Blind, time-based)",
                        "severity": "CRITICAL",
                        "confidence": "HIGH",
                        "url": url,
                        "parameter": param_name,
                        "method": method.upper(),
                        "payload": payload,
                        "description": f"Injecting a {CMDI_SLEEP_SECONDS}-second sleep payload delayed the response by "
                        f"~{elapsed - control_elapsed:.1f}s beyond a control response; a repeat probe showed the same delay, indicating the input reaches "
                        "a shell/exec context on the server.",
                        "methodology": "Two control responses and repeated matching timing probes were compared; manual verification remains necessary.",
                        "remediation": "Never pass user input to a shell/exec call. Use language-native APIs "
                        "(e.g. subprocess with a list of args and shell=False) or a strict allow-list "
                        "of permitted values instead.",
                        "curl_poc": self._generate_curl_poc(url, method, data_payload),
                    }
                )
                return True
        return False

    def scan_for_open_redirect(self, url, method, base_data, param_name):
        """Checks whether an off-domain URL placed in a parameter is echoed
        back as a redirect target."""
        for payload in OPEN_REDIRECT_PAYLOADS:
            data_payload = dict(base_data)
            data_payload[param_name] = payload
            try:
                res = self._send_no_redirect(url, method, data_payload)
            except requests.RequestException:
                self.transport.raise_if_cancelled()
                continue

            location = res.headers.get("Location", "")
            redirected_offsite = OPEN_REDIRECT_TARGET in location
            meta_refresh = bool(
                re.search(
                    r'<meta[^>]+http-equiv=["\']refresh["\'][^>]+'
                    + re.escape(OPEN_REDIRECT_TARGET),
                    res.text,
                    re.IGNORECASE,
                )
            )

            if redirected_offsite or meta_refresh:
                self._add_finding(
                    {
                        "title": "Open Redirect",
                        "severity": "MEDIUM",
                        "url": url,
                        "parameter": param_name,
                        "method": method.upper(),
                        "payload": payload,
                        "description": "An attacker-controlled, off-domain URL placed in this parameter was reflected "
                        "back as a redirect target, which can be used to send victims from a trusted "
                        "link to a phishing or malware site.",
                        "remediation": "Validate redirect targets against an allow-list of known-safe paths/domains "
                        "rather than redirecting to arbitrary user input.",
                        "curl_poc": self._generate_curl_poc(url, method, data_payload),
                    }
                )
                return True
        return False

    def scan_for_lfi(self, url, method, base_data, param_name):
        """Checks whether path-traversal payloads targeting /etc/passwd
        cause its contents (or a recognizable fragment) to appear in the response."""
        for payload in LFI_PAYLOADS:
            data_payload = dict(base_data)
            data_payload[param_name] = payload
            try:
                res = self._send(url, method, data_payload)
            except requests.RequestException:
                self.transport.raise_if_cancelled()
                continue

            if LFI_SIGNATURE.search(res.text):
                self._add_finding(
                    {
                        "title": "Local File Inclusion / Path Traversal",
                        "severity": "CRITICAL",
                        "url": url,
                        "parameter": param_name,
                        "method": method.upper(),
                        "payload": payload,
                        "description": "Supplying a path-traversal payload caused what appears to be the contents of "
                        "a sensitive system file (/etc/passwd) to be reflected in the response.",
                        "remediation": "Never build file paths directly from user input. Map user-supplied identifiers "
                        "to a fixed allow-list of files server-side instead of accepting raw paths.",
                        "curl_poc": self._generate_curl_poc(url, method, data_payload),
                    }
                )
                return True
        return False

    def scan_page(self, url):
        """Runs passive checks (cookie flags + security headers) against a page."""
        try:
            res = self._do_request(url, "get", None, True)
        except requests.RequestException:
            self.transport.raise_if_cancelled()
            return
        self._check_cookie_flags(url, res)
        self._check_security_headers(url, res)

    def _check_cookie_flags(self, url, res):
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
                self._add_finding(
                    {
                        "title": "Missing HttpOnly Cookie Flag",
                        "severity": "MEDIUM",
                        "url": url,
                        "parameter": f"Cookie: {cookie.name}",
                        "method": "GET",
                        "payload": "N/A",
                        "description": f"Cookie '{cookie.name}' lacks the HttpOnly attribute, exposing it to theft via client-side script (e.g. XSS).",
                        "remediation": "Set the 'HttpOnly' flag on all session/authentication cookies.",
                        "curl_poc": self._generate_curl_poc(url, "GET", {}),
                    }
                )

            with self._lock:
                report_secure = (
                    not cookie.secure
                    and (cookie.name, "secure") not in self._seen_cookie_issues
                )
                if report_secure:
                    self._seen_cookie_issues.add((cookie.name, "secure"))
            if report_secure:
                self._add_finding(
                    {
                        "title": "Missing Secure Cookie Flag",
                        "severity": "MEDIUM",
                        "url": url,
                        "parameter": f"Cookie: {cookie.name}",
                        "method": "GET",
                        "payload": "N/A",
                        "description": f"Cookie '{cookie.name}' lacks the Secure attribute, allowing it to be transmitted over plain HTTP.",
                        "remediation": "Set the 'Secure' flag on all cookies so they are only sent over HTTPS.",
                        "curl_poc": self._generate_curl_poc(url, "GET", {}),
                    }
                )

    def _check_security_headers(self, url, res):
        for header, reason in SECURITY_HEADERS.items():
            with self._lock:
                should_report = (
                    header not in res.headers and header not in self._seen_header_issues
                )
                if should_report:
                    self._seen_header_issues.add(header)
            if not should_report:
                continue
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
                }
            )
