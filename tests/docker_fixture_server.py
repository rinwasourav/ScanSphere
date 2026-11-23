"""Small controlled HTTP fixture used only by Docker CI smoke tests."""

from __future__ import annotations

import argparse
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path


class Handler(BaseHTTPRequestHandler):
    def do_GET(self):
        if self.path.split("?", 1)[0] == "/slow":
            if self.server.slow_notify:
                Path(self.server.slow_notify).touch()
            time.sleep(8)
        if self.path.split("?", 1)[0] == "/":
            link = b"<a href='/slow'>slow</a>" if self.server.slow_link else b""
            body = (
                b"<!doctype html><html><body><script>"
                b"const link=document.createElement('a');"
                b"link.href='/child';link.textContent='child';"
                b"document.body.append(link);</script>" + link + b"</body></html>"
            )
        else:
            body = b"<!doctype html><html><body>fixture</body></html>"
        self.send_response(200)
        self.send_header("Content-Type", "text/html; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, *_args):
        pass


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--port", type=int, required=True)
    parser.add_argument("--bind", default="127.0.0.1")
    parser.add_argument("--slow-notify")
    parser.add_argument("--slow-link", action="store_true")
    args = parser.parse_args()
    server = ThreadingHTTPServer((args.bind, args.port), Handler)
    server.slow_notify = args.slow_notify
    server.slow_link = args.slow_link
    try:
        server.serve_forever()
    finally:
        server.server_close()


if __name__ == "__main__":
    main()
