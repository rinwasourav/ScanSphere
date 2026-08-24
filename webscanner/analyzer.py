"""Audit phase: active and passive vulnerability checks."""

import re
import threading
import time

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


class VulnerabilityAnalyzer:
    def __init__(self, session, delay_state=None, browser=None, reauth_callback=None):
        self.session = session
        self.delay_state = delay_state or {"current": 0.0}
        self.browser = browser
        self.reauth_callback = reauth_callback
        self.findings = []
        self._seen_cookie_issues = set()
        self._seen_header_issues = set()
        self._lock = threading.Lock()

    def _generate_curl_poc(self, url, method, data):
        import urllib.parse

        headers = []
        for k, v in self.session.headers.items():
            headers.append(f"-H '{k}: {v}'")
        cookie_str = "; ".join([f"{c.name}={c.value}" for c in self.session.cookies])
        if cookie_str:
            headers.append(f"-H 'Cookie: {cookie_str}'")
        header_str = " ".join(headers)

        if method.lower() == "post":
            data_str = "&".join(
                [
                    f"{urllib.parse.quote(str(k))}={urllib.parse.quote(str(v))}"
                    for k, v in data.items()
                ]
            )
            return f"curl -X POST '{url}' {header_str} -d '{data_str}'"
        else:
            if data:
                query_str = "&".join(
                    [
                        f"{urllib.parse.quote(str(k))}={urllib.parse.quote(str(v))}"
                        for k, v in data.items()
                    ]
                )
                url_with_qs = f"{url}?{query_str}"
            else:
                url_with_qs = url
            return f"curl -X GET '{url_with_qs}' {header_str}"

    def _add_finding(self, finding):
        score, vector = get_cvss(finding["title"], finding["severity"])
        finding["cvss_score"] = score
        finding["cvss_vector"] = vector
        with self._lock:
            self.findings.append(finding)

    def _send(self, url, method, data):
        return self._do_request(url, method, data, True)

    def _send_no_redirect(self, url, method, data):
        return self._do_request(url, method, data, False)

    def _do_request(self, url, method, data, allow_redirects):
        import logging

        log = logging.getLogger("scanner")
        while True:
            if method == "post":
                res = self.session.post(
                    url, data=data, timeout=5, allow_redirects=allow_redirects
                )
            else:
                res = self.session.get(
                    url, params=data, timeout=5, allow_redirects=allow_redirects
                )

            if res.status_code == 429:
                self.delay_state["current"] = max(self.delay_state["current"] * 2, 1.0)
                log.warning(
                    f"[!] 429 Too Many Requests. Increased delay to {self.delay_state['current']}s. Sleeping..."
                )
                time.sleep(self.delay_state["current"])
                continue

            if (
                res.status_code in (401, 403)
                or (allow_redirects and "login" in res.url.lower())
            ) and self.reauth_callback:
                self.reauth_callback()
                continue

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

        # Time-based Blind SQLi check
        try:
            start = time.time()
            self._send(url, method, base_data)
            baseline_elapsed = time.time() - start
        except requests.RequestException:
            return False

        for payload in SQLI_TIME_PAYLOADS:
            data_payload = dict(base_data)
            data_payload[param_name] = f"{base_data.get(param_name, '')}{payload}"
            timeout = baseline_elapsed + SQLI_SLEEP_SECONDS + 3
            start = time.time()
            try:
                if method == "post":
                    self.session.post(url, data=data_payload, timeout=timeout)
                else:
                    self.session.get(url, params=data_payload, timeout=timeout)
                elapsed = time.time() - start
            except requests.exceptions.Timeout:
                elapsed = timeout
            except requests.RequestException:
                continue

            if elapsed - baseline_elapsed >= SQLI_SLEEP_SECONDS - 1:
                self._add_finding(
                    {
                        "title": "SQL Injection (Blind, time-based)",
                        "severity": "CRITICAL",
                        "url": url,
                        "parameter": param_name,
                        "method": method.upper(),
                        "payload": payload,
                        "description": f"Injecting a {SQLI_SLEEP_SECONDS}-second sleep payload delayed the response by "
                        f"~{elapsed - baseline_elapsed:.1f}s beyond baseline, indicating the input is evaluated in a database query.",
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
            return False

        # 1) Check HTTP response reflection
        reflected = XSS_PAYLOAD in res.text

        # 2) Check DOM XSS via Playwright if available
        dom_triggered = False
        if self.browser:
            from urllib.parse import urlparse

            page = self.browser.new_page(
                user_agent=self.session.headers.get("User-Agent")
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
                    page.goto(f"{url}?{query_str}", timeout=10000)
                else:
                    # For POST, we don't easily trigger it via simple page.goto, but we can do a quick JS form submission if needed.
                    # For simplicity, we skip full POST DOM XSS testing or just rely on reflection.
                    pass
            except Exception:  # noqa: BLE001, S110
                pass
            finally:
                page.close()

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

    def scan_for_command_injection(self, url, method, base_data, param_name):
        """Time-based blind OS command injection detection."""
        try:
            start = time.time()
            self._send(url, method, base_data)
            baseline_elapsed = time.time() - start
        except requests.RequestException:
            return False

        for payload in CMDI_PAYLOADS:
            data_payload = dict(base_data)
            data_payload[param_name] = f"{base_data.get(param_name, '')}{payload}"
            timeout = baseline_elapsed + CMDI_SLEEP_SECONDS + 3
            start = time.time()
            try:
                if method == "post":
                    self.session.post(url, data=data_payload, timeout=timeout)
                else:
                    self.session.get(url, params=data_payload, timeout=timeout)
                elapsed = time.time() - start
            except requests.exceptions.Timeout:
                elapsed = timeout
            except requests.RequestException:
                continue

            if elapsed - baseline_elapsed >= CMDI_SLEEP_SECONDS - 1:
                self._add_finding(
                    {
                        "title": "OS Command Injection (Blind, time-based)",
                        "severity": "CRITICAL",
                        "url": url,
                        "parameter": param_name,
                        "method": method.upper(),
                        "payload": payload,
                        "description": f"Injecting a {CMDI_SLEEP_SECONDS}-second sleep payload delayed the response by "
                        f"~{elapsed - baseline_elapsed:.1f}s beyond baseline, indicating the input reaches "
                        "a shell/exec context on the server.",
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
            res = self.session.get(url, timeout=5)
        except requests.RequestException:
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
