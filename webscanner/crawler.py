"""Discovery phase: crawls a target, finds pages and forms."""

import logging
import time
from urllib.parse import urljoin, urlparse

import requests
from bs4 import BeautifulSoup

log = logging.getLogger("scanner")


class WebCrawler:
    def __init__(
        self, seed_url, session, delay_state=None, browser=None, reauth_callback=None
    ):
        self.seed_url = seed_url
        self.domain = urlparse(seed_url).netloc
        self.session = session
        self.delay_state = delay_state or {"current": 0.0}
        self.browser = browser
        self.reauth_callback = reauth_callback
        self.visited_urls = set()
        self.queued_normalized = set()
        self.crawl_queue = [seed_url]
        self.discovered_forms = []

    def normalize_url(self, url):
        """Strips fragments/query and standardizes paths to maintain a unique map."""
        parsed = urlparse(url)
        path = parsed.path.rstrip("/") or "/"
        return f"{parsed.scheme}://{parsed.netloc}{path}"

    def extract_forms(self, url, soup):
        """Extracts HTML forms, parameters, input fields, and submission methods."""
        for form in soup.find_all("form"):
            action = form.get("action") or url
            target_url = urljoin(url, action)
            method = form.get("method", "get").lower()

            inputs = []
            seen_names = set()
            for input_tag in form.find_all(["input", "textarea", "select"]):
                name = input_tag.get("name")
                if not name or name in seen_names:
                    continue
                seen_names.add(name)
                inputs.append(
                    {
                        "name": name,
                        "type": input_tag.get("type", "text").lower(),
                        "value": input_tag.get("value", "test"),
                    }
                )

            if not inputs:
                continue  # nothing to fuzz

            form_meta = {"action": target_url, "method": method, "inputs": inputs}
            if form_meta not in self.discovered_forms:
                self.discovered_forms.append(form_meta)

    def seed_from_robots_and_sitemap(self):
        """Pulls extra starting URLs from /robots.txt (Disallow/Sitemap
        entries) and any sitemap.xml it points to."""
        base = f"{urlparse(self.seed_url).scheme}://{self.domain}"
        sitemap_urls = []

        try:
            res = self.session.get(f"{base}/robots.txt", timeout=5)
            if res.status_code == 200:
                for line in res.text.splitlines():
                    line = line.strip()
                    if line.lower().startswith("disallow:") or line.lower().startswith(
                        "allow:"
                    ):
                        path = line.split(":", 1)[1].strip()
                        if path and path != "/":
                            self._queue_if_new(urljoin(base, path))
                    elif line.lower().startswith("sitemap:"):
                        sitemap_urls.append(line.split(":", 1)[1].strip())
        except requests.RequestException:
            pass

        if not sitemap_urls:
            sitemap_urls = [f"{base}/sitemap.xml"]

        for sitemap_url in sitemap_urls:
            try:
                res = self.session.get(sitemap_url, timeout=5)
                if res.status_code != 200:
                    continue
                try:
                    soup = BeautifulSoup(res.text, "xml")
                except Exception:  # noqa: BLE001
                    soup = BeautifulSoup(res.text, "html.parser")
                for loc in soup.find_all("loc"):
                    self._queue_if_new(loc.get_text(strip=True))
            except requests.RequestException:
                continue

    def _queue_if_new(self, url):
        if urlparse(url).netloc != self.domain:
            return
        norm = self.normalize_url(url)
        if norm not in self.visited_urls and norm not in self.queued_normalized:
            self.crawl_queue.append(url)
            self.queued_normalized.add(norm)

    def _fetch_static(self, url):
        """Fetches a page with plain HTTP. Returns (final_url, content_type, html_text)."""
        while True:
            response = self.session.get(url, timeout=5, allow_redirects=True)
            if response.status_code == 429:
                self.delay_state["current"] = max(self.delay_state["current"] * 2, 1.0)
                log.warning(
                    f"[!] 429 Too Many Requests. Increased delay to {self.delay_state['current']}s. Sleeping..."
                )
                time.sleep(self.delay_state["current"])
                continue
            return response.url, response.headers.get("Content-Type", ""), response.text

    def _fetch_rendered(self, url, browser):
        """Fetches a page through a real (headless) browser so client-side
        rendered content — SPA frameworks, JS-injected forms/links — shows
        up in the HTML we parse, which plain requests.get can never see.
        """
        page = browser.new_page(user_agent=self.session.headers.get("User-Agent"))
        try:
            # Carry over the requests session's cookies so JS-rendered pages
            # behind the same login work too.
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
            page.goto(url, timeout=15000, wait_until="networkidle")
            final_url = page.url
            html_text = page.content()
            return final_url, "text/html", html_text
        finally:
            page.close()

    def run(self, max_pages=15):
        """Runs the Breadth-First Search (BFS) crawling loop."""
        log.info(
            f"[*] Starting crawl on scope: {self.domain}"
            + (" (JS rendering enabled)" if self.browser else "")
        )
        pages_parsed = 0
        self.queued_normalized.add(self.normalize_url(self.seed_url))
        self.seed_from_robots_and_sitemap()

        try:
            while self.crawl_queue and pages_parsed < max_pages:
                current_url = self.crawl_queue.pop(0)
                normalized = self.normalize_url(current_url)

                if normalized in self.visited_urls:
                    continue

                try:
                    log.info(f"    -> Crawling: {current_url}")
                    if self.browser:
                        final_url, content_type, html_text = self._fetch_rendered(
                            current_url, self.browser
                        )
                    else:
                        final_url, content_type, html_text = self._fetch_static(
                            current_url
                        )

                    self.visited_urls.add(normalized)
                    pages_parsed += 1

                    final_path = urlparse(final_url).path.lower()
                    requested_path = urlparse(current_url).path.lower()
                    if "login" in final_path and "login" not in requested_path:
                        if self.reauth_callback:
                            self.reauth_callback()
                            continue
                        else:
                            log.warning(
                                f"[!] {current_url} redirected to {final_url} — your session does not appear to be "
                                "authenticated. Check that --cookie is fresh/still logged-in, or use --login-url instead."
                            )

                    if "text/html" not in content_type and not self.browser:
                        continue

                    soup = BeautifulSoup(html_text, "html.parser")
                    self.extract_forms(current_url, soup)

                    for link in soup.find_all("a", href=True):
                        absolute_link = urljoin(current_url, link["href"])
                        self._queue_if_new(absolute_link)

                except requests.RequestException as e:
                    log.warning(f"[!] Network error fetching {current_url}: {e}")
                except Exception as e:
                    if self.browser:
                        log.warning(f"[!] Browser error fetching {current_url}: {e}")
                    else:
                        raise

                if self.delay_state["current"]:
                    time.sleep(self.delay_state["current"])
        finally:
            pass

        return list(self.visited_urls), self.discovered_forms
