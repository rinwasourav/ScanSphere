"""Cancellation latency checks against controlled local HTTP endpoints."""

from __future__ import annotations

import json
import os
import signal
import subprocess
import sys
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from types import SimpleNamespace

import requests

from webscanner import cli
from webscanner.security.target_policy import TargetPolicy
from webscanner.security.transport import ScanCancelled, SecureTransport


def test_cancellation_releases_http_work_waiting_for_a_slot():
    session = requests.Session()
    transport = SecureTransport(session, policy=TargetPolicy())
    attempting_acquire = threading.Event()

    class BusyGate:
        def acquire(self, timeout):
            attempting_acquire.set()
            time.sleep(min(timeout, 0.02))
            return False

        def release(self):
            pass

    transport._concurrency = BusyGate()
    outcome = []

    def make_request():
        try:
            transport.request("GET", "https://93.184.216.34/")
        except requests.RequestException as exc:
            outcome.append(exc)

    worker = threading.Thread(target=make_request)
    worker.start()
    assert attempting_acquire.wait(timeout=1)
    started = time.monotonic()
    transport.cancel()
    worker.join(timeout=0.5)

    assert not worker.is_alive()
    assert time.monotonic() - started < 0.5
    assert len(outcome) == 1 and isinstance(outcome[0], ScanCancelled)


def test_sigterm_during_slow_response_writes_cancelled_report(tmp_path):
    slow_started = threading.Event()

    class Handler(BaseHTTPRequestHandler):
        def do_GET(self):
            path = self.path.split("?", 1)[0]
            if path == "/":
                body = b'<a href="/slow">slow</a>'
            elif path == "/slow":
                body = b"response body"
                self.send_response(200)
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.flush()
                slow_started.set()
                time.sleep(0.75)
                try:
                    self.wfile.write(body)
                    self.wfile.flush()
                except OSError:
                    pass
                return
            else:
                body = b"fixture"
            self.send_response(200)
            self.send_header("Content-Type", "text/html")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def log_message(self, *_args):
            pass

    server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    server_thread = threading.Thread(target=server.serve_forever, daemon=True)
    server_thread.start()
    report = tmp_path / "cancelled.json"
    command = [
        sys.executable,
        "-m",
        "webscanner.cli",
        f"http://127.0.0.1:{server.server_port}/",
        "--allow-private-network",
        "--allow-host",
        "127.0.0.1",
        "--yes",
        "--format",
        "json",
        "--output",
        str(report),
    ]
    process = subprocess.Popen(
        command,
        cwd=str(Path(__file__).resolve().parents[1]),
        stdout=subprocess.PIPE,
        stderr=subprocess.STDOUT,
        text=True,
    )
    try:
        assert slow_started.wait(timeout=10), "scanner did not reach the slow fixture"
        requested_at = time.monotonic()
        process.terminate()
        output, _ = process.communicate(timeout=5)
        latency = time.monotonic() - requested_at
        assert process.returncode == 0, output
        assert latency < 3
        result = json.loads(report.read_text(encoding="utf-8"))
        assert result["scan_status"] == "CANCELLED"
    finally:
        if process.poll() is None:
            process.kill()
            process.wait(timeout=2)
        server.shutdown()
        server_thread.join(timeout=2)
        server.server_close()


def test_sigterm_during_report_generation_finishes_cancelled_report(
    tmp_path, monkeypatch
):
    report_started = threading.Event()
    allow_report_to_finish = threading.Event()
    report_statuses = []
    transport = SimpleNamespace(cancel_event=threading.Event())
    analyzer = SimpleNamespace(
        findings=[], scan_status="completed", transport=transport
    )
    monkeypatch.setattr(cli, "run_scan", lambda _args: (analyzer, []))

    def writer(_findings, _target, _pages, _output, *, scan_status):
        report_statuses.append(scan_status)
        if len(report_statuses) == 1:
            report_started.set()
            assert allow_report_to_finish.wait(timeout=2)

    monkeypatch.setitem(cli.REPORT_WRITERS, "json", writer)
    timer = threading.Thread(
        target=lambda: (
            report_started.wait(timeout=2),
            os.kill(os.getpid(), signal.SIGTERM),
            allow_report_to_finish.set(),
        ),
        daemon=True,
    )
    timer.start()
    started = time.monotonic()
    try:
        cli.main(
            [
                "https://93.184.216.34/",
                "--yes",
                "--format",
                "json",
                "--output",
                str(tmp_path / "report.json"),
            ]
        )
        timer.join(timeout=2)
        assert time.monotonic() - started < 2
        assert report_statuses == ["completed", "CANCELLED"]
        assert analyzer.scan_status == "CANCELLED"
    finally:
        allow_report_to_finish.set()
        timer.join(timeout=2)
