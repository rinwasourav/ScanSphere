"""Discovery phase: scope-enforced crawler finding pages, endpoints, and forms."""

from __future__ import annotations

import logging
import threading
import time
from urllib.parse import parse_qsl, urljoin, urlparse

import requests
from bs4 import BeautifulSoup

from .scope import (
    ScopePolicy,
    ScopeViolationError,
    canonical_endpoint_key,
    canonical_url_base,
    extract_query_param_names,
    install_playwright_scope_guard,
)
from .transport import RequestLimitError, SafeHTTPClient, ScanCancelledError

log = logging.getLogger("scanner")


class WebCrawler:
    def __init__(
        self,
        seed_url: str,
        session: requests.Session,
        delay_state: dict | None = None,
        browser=None,
        reauth_callback=None,
        *,
        scope_policy: ScopePolicy | None = None,
        http_client: SafeHTTPClient | None = None,
        max_retries: int = 3,
        max_redirects: int = 5,
        max_reauth_attempts: int = 2,
        max_requests: int | None = None,
        max_duration: float | None = None,
        cancel_event: threading.Event | None = None,
    ) -> None:
        self.scope_policy = scope_policy or ScopePolicy.from_target(
            seed_url, allow_private_ips=False
        )
        # Validate seed URL immediately so invalid/disallowed targets fail fast.
        self.scope_policy.validate_url(seed_url, resolve_dns=False)

        self.seed_url = seed_url
        self.domain = urlparse(seed_url).netloc
        self.session = session
        self.delay_state = delay_state if delay_state is not None else {"current": 0.0}
        self.browser = browser
        self.reauth_callback = reauth_callback
        self.cancel_event = cancel_event
        self.http_client = http_client or SafeHTTPClient(
            session,
            self.scope_policy,
            delay_state=self.delay_state,
            reauth_callback=reauth_callback,
            max_retries=max_retries,
            max_redirects=max_redirects,
            max_reauth_attempts=max_reauth_attempts,
            max_requests=max_requests,
            max_duration=max_duration,
            cancel_event=cancel_event,
        )

        self.visited_urls: set[str] = set()
        self.visited_endpoints: set[str] = set()
        self.queued_endpoints: set[str] = set()
        self.crawl_queue: list[str] = [seed_url]
        self.discovered_forms: list[dict] = []
        self.discovered_endpoints: list[dict] = []

    def normalize_url(self, url: str) -> str:
        """Canonicalizes scheme/host/port/path while stripping fragment and query."""
        return canonical_url_base(url)

    def endpoint_key(self, url: str, method: str = "GET") -> str:
        """Returns a canonical endpoint identity preserving query parameter names."""
        return canonical_endpoint_key(url, method=method)

    def _record_endpoint(self, url: str, method: str = "GET") -> None:
        key = self.endpoint_key(url, method=method)
        if any(ep["key"] == key for ep in self.discovered_endpoints):
            return
        parsed = urlparse(url)
        param_names = list(extract_query_param_names(url))
        query_params = {k: v for k, v in parse_qsl(parsed.query, keep_blank_values=True) if k}
        self.discovered_endpoints.append(
            {
                "key": key,
                "url": url,
                "base_url": self.normalize_url(url),
                "method": method.upper(),
                "param_names": param_names,
                "sample_params": query_params,
            }
        )

    def extract_forms(self, url: str, soup: BeautifulSoup) -> None:
        """Extracts HTML forms preserving repeated input names and control defaults."""
        for form in soup.find_all("form"):
            action = form.get("action") or url
            target_url = urljoin(url, action)
            # Ignore cross-origin / out-of-scope form actions to avoid SSRF fuzzing.
            if not self.scope_policy.is_in_scope(target_url, resolve_dns=False):
                log.warning(
                    "[!] Skipping out-of-scope form action '%s' on %s.",
                    target_url,
                    url,
                )
                continue

            method = (form.get("method") or "get").lower()
            inputs: list[dict] = []

            for tag in form.find_all(["input", "textarea", "select"]):
                name = tag.get("name")
                if not name or tag.has_attr("disabled"):
                    continue

                tag_name = tag.name.lower()
                if tag_name == "textarea":
                    inputs.append(
                        {
                            "name": name,
                            "type": "textarea",
                            "value": tag.get_text() or "test",
                        }
                    )
                elif tag_name == "select":
                    options = tag.find_all("option")
                    option_values = [
                        opt.get("value", opt.get_text(strip=True)) for opt in options
                    ]
                    selected = tag.find("option", selected=True)
                    default_val = (
                        selected.get("value", selected.get_text(strip=True))
                        if selected is not None
                        else (option_values[0] if option_values else "test")
                    )
                    inputs.append(
                        {
                            "name": name,
                            "type": "select",
                            "value": default_val,
                            "multiple": tag.has_attr("multiple"),
                            "options": option_values,
                        }
                    )
                else:
                    input_type = (tag.get("type") or "text").lower()
                    if input_type in ("button", "reset", "image"):
                        continue
                    entry = {
                        "name": name,
                        "type": input_type,
                        "value": tag.get("value", "test"),
                    }
                    if input_type in ("checkbox", "radio"):
                        entry["checked"] = tag.has_attr("checked")
                    inputs.append(entry)

            if not inputs:
                continue

            form_meta = {"action": target_url, "method": method, "inputs": inputs}
            if form_meta not in self.discovered_forms:
                self.discovered_forms.append(form_meta)

    def seed_from_robots_and_sitemap(self) -> None:
        """Pulls extra in-scope starting URLs from /robots.txt and validated sitemaps."""
        parsed_seed = urlparse(self.seed_url)
        base = f"{parsed_seed.scheme}://{parsed_seed.netloc}"
        sitemap_urls: list[str] = []

        robots_url = f"{base}/robots.txt"
        try:
            res = self.http_client.get(robots_url, timeout=5, handle_reauth=False)
            if res.status_code == 200:
                for line in res.text.splitlines():
                    line = line.strip()
                    lower = line.lower()
                    if lower.startswith(("disallow:", "allow:")):
                        path = line.split(":", 1)[1].strip()
                        if path and path != "/":
                            self._queue_if_new(urljoin(base, path))
                    elif lower.startswith("sitemap:"):
                        candidate = line.split(":", 1)[1].strip()
                        if candidate:
                            sitemap_urls.append(candidate)
        except (requests.RequestException, ScopeViolationError):
            pass

        if not sitemap_urls:
            sitemap_urls = [f"{base}/sitemap.xml"]

        for sitemap_url in sitemap_urls:
            # Validate sitemap destination BEFORE sending any outbound request (SS-01).
            try:
                self.scope_policy.validate_url(sitemap_url, resolve_dns=True)
            except ScopeViolationError as exc:
                log.warning("[!] Skipping disallowed sitemap URL '%s': %s", sitemap_url, exc)
                continue

            try:
                res = self.http_client.get(sitemap_url, timeout=5, handle_reauth=False)
                if res.status_code != 200:
                    continue
                try:
                    soup = BeautifulSoup(res.text, "xml")
                except Exception:  # noqa: BLE001
                    soup = BeautifulSoup(res.text, "html.parser")
                for loc in soup.find_all("loc"):
                    self._queue_if_new(loc.get_text(strip=True))
            except (requests.RequestException, ScopeViolationError):
                continue

    def _queue_if_new(self, url: str) -> None:
        if not self.scope_policy.is_in_scope(url, resolve_dns=False):
            return
        ep_key = self.endpoint_key(url)
        if ep_key not in self.visited_endpoints and ep_key not in self.queued_endpoints:
            self.crawl_queue.append(url)
            self.queued_endpoints.add(ep_key)

    def _fetch_static(self, url: str) -> tuple[str, str, str]:
        """Fetches a page via SafeHTTPClient (scope + redirect + bounded retry checks)."""
        response = self.http_client.get(url, timeout=5, allow_redirects=True, handle_reauth=False)
        return response.url, response.headers.get("Content-Type", ""), response.text

    def _fetch_rendered(self, url: str, browser) -> tuple[str, str, str]:
        """Fetches a page through Playwright with an active scope/SSRF route guard."""
        self.scope_policy.validate_url(url, resolve_dns=True)
        context = browser.new_context(user_agent=self.session.headers.get("User-Agent"))
        try:
            install_playwright_scope_guard(context, self.scope_policy)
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
            page.goto(url, timeout=15000, wait_until="networkidle")
            final_url = page.url
            html_text = page.content()
            return final_url, "text/html", html_text
        finally:
            context.close()

    def run(self, max_pages: int = 15) -> tuple[list[str], list[dict]]:
        """Runs the Breadth-First Search (BFS) crawling loop."""
        log.info(
            "[*] Starting crawl on scope: %s%s",
            self.domain,
            " (JS rendering enabled)" if self.browser else "",
        )
        pages_parsed = 0
        self.queued_endpoints.add(self.endpoint_key(self.seed_url))
        self.seed_from_robots_and_sitemap()

        reauth_attempts = 0
        max_crawl_reauth = self.http_client.max_reauth_attempts

        while self.crawl_queue and pages_parsed < max_pages:
            if self.cancel_event is not None and self.cancel_event.is_set():
                log.warning("[!] Crawl cancelled by user/orchestrator.")
                break

            current_url = self.crawl_queue.pop(0)
            normalized = self.normalize_url(current_url)
            ep_key = self.endpoint_key(current_url)

            if ep_key in self.visited_endpoints:
                continue

            try:
                log.info("    -> Crawling: %s", current_url)
                if self.browser:
                    final_url, content_type, html_text = self._fetch_rendered(
                        current_url, self.browser
                    )
                else:
                    final_url, content_type, html_text = self._fetch_static(current_url)

                self.visited_endpoints.add(ep_key)
                self.visited_urls.add(normalized)
                self._record_endpoint(current_url)
                final_path = urlparse(final_url).path.lower()
                requested_path = urlparse(current_url).path.lower()
                if "login" in final_path and "login" not in requested_path:
                    if self.reauth_callback and reauth_attempts < max_crawl_reauth:
                        reauth_attempts += 1
                        self.reauth_callback()
                        self.http_client.update_auth_from_session(self.session)
                        self.visited_endpoints.discard(ep_key)
                        self.crawl_queue.insert(0, current_url)
                        continue
                    log.warning(
                        "[!] %s redirected to %s — your session does not appear to be "
                        "authenticated. Check that --cookie is fresh/still logged-in, or use --login-url instead.",
                        current_url,
                        final_url,
                    )

                pages_parsed += 1

                if "text/html" not in content_type and not self.browser:
                    continue

                soup = BeautifulSoup(html_text, "html.parser")
                # Resolve relative form actions and links against final_url (post-redirect).
                base_for_resolve = final_url if self.scope_policy.is_in_scope(final_url) else current_url
                self.extract_forms(base_for_resolve, soup)

                for link in soup.find_all("a", href=True):
                    absolute_link = urljoin(base_for_resolve, link["href"])
                    self._queue_if_new(absolute_link)

            except (ScanCancelledError, RequestLimitError) as exc:
                log.warning("[!] Stopping crawl: %s", exc)
                break
            except ScopeViolationError as exc:
                log.warning("[!] Blocked out-of-scope URL %s: %s", current_url, exc)
            except requests.RequestException as exc:
                log.warning("[!] Network error fetching %s: %s", current_url, exc)
            except Exception as exc:
                if self.browser:
                    log.warning("[!] Browser error fetching %s: %s", current_url, exc)
                else:
                    raise

            if self.delay_state.get("current"):
                time.sleep(self.delay_state["current"])

        return list(self.visited_urls), self.discovered_forms
