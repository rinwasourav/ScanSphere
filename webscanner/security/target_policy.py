"""URL scope checks used before every scanner initiated network request.

Private and special-use IP ranges are denied by default. Internal scanning
must be enabled explicitly and can be narrowed with ``allowed_hosts``.
"""

from __future__ import annotations

import ipaddress
import queue
import socket
import threading
from dataclasses import dataclass, field
from typing import Any
from urllib.parse import urlsplit

from requests import RequestException

_DNS_LOOKUP_SLOTS = threading.BoundedSemaphore(8)


class TargetRejected(RequestException):
    """Raised when a URL is malformed or outside the configured scan scope."""


@dataclass
class TargetPolicy:
    allow_private: bool = False
    allowed_hosts: set[str] = field(default_factory=set)
    scope_hosts: set[str] = field(default_factory=set)
    scope_authorities: set[tuple[str, int]] = field(default_factory=set)

    def validate(self, url: str) -> tuple[str, int]:
        """Validate a URL and resolve its host before allowing a connection."""
        if not isinstance(url, str) or not url or any(ord(c) < 32 for c in url):
            raise TargetRejected("URL is empty or contains control characters")
        try:
            parsed = urlsplit(url)
            port = parsed.port
        except ValueError as exc:
            raise TargetRejected("URL has an invalid host or port") from exc
        if parsed.scheme.lower() not in {"http", "https"}:
            raise TargetRejected("Only HTTP and HTTPS targets are supported")
        if (
            not parsed.hostname
            or parsed.username is not None
            or parsed.password is not None
        ):
            raise TargetRejected(
                "URL must have a hostname and cannot contain credentials"
            )
        host = parsed.hostname.rstrip(".").lower()
        if port is None:
            port = 443 if parsed.scheme.lower() == "https" else 80
        if not 1 <= port <= 65535:
            raise TargetRejected("URL port is outside the valid range")
        if (
            self.scope_authorities
            and (host, port) not in self.scope_authorities
            and host not in self.allowed_hosts
        ):
            raise TargetRejected(
                "Target host or port is outside the configured scan scope"
            )
        if (
            self.scope_hosts
            and host not in self.scope_hosts
            and host not in self.allowed_hosts
        ):
            raise TargetRejected("Target hostname is outside the configured scan scope")
        if (
            (
                host in {"localhost", "localhost.localdomain"}
                or host.endswith(".localhost")
            )
            and not self.allow_private
            and host not in self.allowed_hosts
        ):
            raise TargetRejected("Loopback and localhost targets are denied by default")
        if host in {
            "169.254.169.254",
            "169.254.170.2",
            "100.100.100.200",
            "metadata.google.internal",
            "metadata.azure.internal",
            "metadata.aws.internal",
            "fd00:ec2::254",
        }:
            raise TargetRejected("Cloud metadata endpoints are denied")
        try:
            literal = ipaddress.ip_address(host)
            addresses = {literal}
        except ValueError:
            answers = self._resolve(host, port)
            addresses = {ipaddress.ip_address(answer[4][0]) for answer in answers}
            if not addresses:
                raise TargetRejected("Target hostname resolved to no addresses")
        allowed = host in self.allowed_hosts
        if not self.allow_private and not allowed:
            for address in addresses:
                if (
                    not address.is_global
                    or address.is_multicast
                    or address.is_unspecified
                ):
                    raise TargetRejected(
                        "Private, loopback, link-local, or reserved targets are denied"
                    )
        if any(
            str(address)
            in {
                "169.254.169.254",
                "169.254.170.2",
                "100.100.100.200",
                "fd00:ec2::254",
            }
            for address in addresses
        ):
            raise TargetRejected("Cloud metadata endpoints are denied")
        return host, port

    def resolve_pinned_address(self, url: str) -> tuple[str, int, str]:
        """Return one approved IP for the transport to connect to directly.

        This lookup happens immediately before pool acquisition. The returned IP
        prevents urllib3 from resolving the original hostname a second time.
        Every answer is checked, so a mixed public/private DNS response is denied.
        """
        host, port = self.validate(url)
        try:
            addresses = [ipaddress.ip_address(host)]
        except ValueError:
            answers = self._resolve(host, port)
            addresses = list(
                dict.fromkeys(ipaddress.ip_address(answer[4][0]) for answer in answers)
            )
        if not addresses:
            raise TargetRejected("Target hostname resolved to no addresses")
        permitted_host = host in self.allowed_hosts
        if not self.allow_private and not permitted_host:
            for address in addresses:
                if (
                    not address.is_global
                    or address.is_multicast
                    or address.is_unspecified
                ):
                    raise TargetRejected(
                        "Private, loopback, link-local, or reserved targets are denied"
                    )
        for address in addresses:
            if str(address) in {
                "169.254.169.254",
                "169.254.170.2",
                "100.100.100.200",
                "fd00:ec2::254",
            }:
                raise TargetRejected("Cloud metadata endpoints are denied")
        # Deterministic selection makes tests and connection pool reuse predictable.
        selected = addresses[0]
        return host, port, str(selected)

    @staticmethod
    def _resolve(host: str, port: int):
        """Bound system resolver wait time so DNS cannot stall a scan indefinitely."""
        if not _DNS_LOOKUP_SLOTS.acquire(timeout=0.1):
            raise TargetRejected("DNS resolver capacity is exhausted")
        result: queue.Queue[Any] = queue.Queue(maxsize=1)

        def lookup():
            try:
                result.put(
                    (True, socket.getaddrinfo(host, port, type=socket.SOCK_STREAM))
                )
            except OSError as exc:
                result.put((False, exc))
            finally:
                _DNS_LOOKUP_SLOTS.release()

        threading.Thread(target=lookup, daemon=True, name="scansphere-dns").start()
        try:
            succeeded, value = result.get(timeout=3)
        except queue.Empty as exc:
            raise TargetRejected("Target hostname resolution timed out") from exc
        if not succeeded:
            raise TargetRejected("Target hostname could not be resolved") from value
        return value
