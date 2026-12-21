"""Centralized URL validation, scope enforcement, and SSRF defense.

This module is the single source of truth for deciding whether ScanSphere is
allowed to contact a given URL or IP address. By default, private, loopback,
link-local (including cloud metadata endpoints like 169.254.169.254),
multicast, CGNAT, reserved, and unspecified IP addresses are blocked.

Self-hosted deployments and local test fixtures may opt in to private network
targets explicitly by setting ``allow_private_ips=True``.
"""

from __future__ import annotations

import ipaddress
import socket
from collections.abc import Callable, Iterable
from dataclasses import dataclass, field
from urllib.parse import parse_qsl, urlparse

# RFC 6598 Carrier-Grade NAT / shared address space
_CGNAT_NETWORK = ipaddress.ip_network("100.64.0.0/10")

DEFAULT_ALLOWED_SCHEMES = frozenset({"http", "https"})

IPAddress = ipaddress.IPv4Address | ipaddress.IPv6Address
ResolverFunc = Callable[[str, int], list[str]]


class ScopeViolationError(ValueError):
    """Raised when a URL or resolved destination violates the active scope policy."""


def normalize_host(host: str) -> str:
    """Normalizes a hostname or IP literal for reliable comparisons."""
    cleaned = host.strip().lower().rstrip(".")
    if cleaned.startswith("[") and cleaned.endswith("]"):
        cleaned = cleaned[1:-1]
    return cleaned


def default_port_for_scheme(scheme: str) -> int:
    return 443 if scheme.lower() == "https" else 80


def format_netloc(host: str, port: int, scheme: str) -> str:
    """Formats host[:port], bracketing IPv6 literals and omitting default ports."""
    norm_host = normalize_host(host)
    if ":" in norm_host:
        host_part = f"[{norm_host}]"
    else:
        host_part = norm_host
    if port == default_port_for_scheme(scheme):
        return host_part
    return f"{host_part}:{port}"


def is_ip_restricted(ip_value: str | IPAddress) -> bool:
    """Returns True if an IP address belongs to any private or reserved range.

    Handles IPv4-mapped IPv6 addresses (e.g. ``::ffff:127.0.0.1``) so they
    cannot bypass IPv4 checks.
    """
    ip = ipaddress.ip_address(ip_value) if isinstance(ip_value, str) else ip_value
    if isinstance(ip, ipaddress.IPv6Address) and ip.ipv4_mapped is not None:
        return is_ip_restricted(ip.ipv4_mapped)

    if (
        ip.is_private
        or ip.is_loopback
        or ip.is_link_local
        or ip.is_multicast
        or ip.is_reserved
        or ip.is_unspecified
    ):
        return True

    return isinstance(ip, ipaddress.IPv4Address) and ip in _CGNAT_NETWORK


def default_dns_resolver(host: str, port: int) -> list[str]:
    """Resolves a hostname to a deduplicated list of IP address strings."""
    # If already an IP literal, validate/return directly without DNS lookup.
    try:
        ip = ipaddress.ip_address(host)
        return [str(ip)]
    except ValueError:
        pass

    try:
        infos = socket.getaddrinfo(
            host,
            port,
            family=socket.AF_UNSPEC,
            type=socket.SOCK_STREAM,
        )
    except socket.gaierror as exc:
        raise ScopeViolationError(f"DNS resolution failed for host '{host}': {exc}") from exc

    seen: set[str] = set()
    addresses: list[str] = []
    for info in infos:
        sockaddr = info[4]
        if not sockaddr:
            continue
        addr = sockaddr[0]
        # Strip IPv6 scope IDs such as fe80::1%eth0 before ipaddress parsing
        addr_clean = addr.split("%", 1)[0]
        if addr_clean not in seen:
            seen.add(addr_clean)
            addresses.append(addr_clean)

    if not addresses:
        raise ScopeViolationError(f"DNS resolution returned no addresses for host '{host}'.")
    return addresses


def canonical_url_base(url: str) -> str:
    """Returns canonical ``scheme://host[:non-default-port]/path`` without query/fragment."""
    parsed = urlparse(url)
    scheme = parsed.scheme.lower()
    host = normalize_host(parsed.hostname or "")
    port = parsed.port or default_port_for_scheme(scheme)
    netloc = format_netloc(host, port, scheme)
    path = parsed.path.rstrip("/") or "/"
    return f"{scheme}://{netloc}{path}"


def extract_query_param_names(url: str) -> tuple[str, ...]:
    """Extracts sorted unique query parameter names from a URL."""
    parsed = urlparse(url)
    if not parsed.query:
        return ()
    names = {k for k, _ in parse_qsl(parsed.query, keep_blank_values=True) if k}
    return tuple(sorted(names))


def canonical_endpoint_key(url: str, method: str = "GET") -> str:
    """Builds a canonical endpoint identity preserving query parameter names.

    Parameter *values* are intentionally discarded so dynamic identifiers
    (``/products?id=1`` vs ``/products?id=2``) map to the same key, while
    distinct parameter sets (``/products?id=1`` vs ``/products?category=books``)
    remain distinct endpoints.
    """
    base = canonical_url_base(url)
    param_names = extract_query_param_names(url)
    norm_method = method.upper()
    if param_names:
        return f"{norm_method} {base}?{'&'.join(param_names)}"
    return f"{norm_method} {base}"


@dataclass(frozen=True)
class ScopePolicy:
    """Immutable scope and egress policy enforced on every outbound request."""

    allowed_hosts: frozenset[str]
    allow_subdomains: bool = False
    path_prefix: str = "/"
    allowed_schemes: frozenset[str] = DEFAULT_ALLOWED_SCHEMES
    allow_private_ips: bool = False
    allowed_ports: frozenset[int] | None = None
    resolver: ResolverFunc = field(default=default_dns_resolver, repr=False, compare=False)

    def __post_init__(self) -> None:
        normalized_hosts = frozenset(normalize_host(h) for h in self.allowed_hosts if h)
        if not normalized_hosts:
            raise ScopeViolationError("ScopePolicy requires at least one allowed host.")
        object.__setattr__(self, "allowed_hosts", normalized_hosts)

        norm_prefix = self.path_prefix or "/"
        if not norm_prefix.startswith("/"):
            norm_prefix = "/" + norm_prefix
        object.__setattr__(self, "path_prefix", norm_prefix)

        norm_schemes = frozenset(s.lower() for s in self.allowed_schemes)
        if not norm_schemes or not norm_schemes.issubset(DEFAULT_ALLOWED_SCHEMES):
            raise ScopeViolationError(
                f"Only http and https schemes are permitted; got {sorted(norm_schemes)}."
            )
        object.__setattr__(self, "allowed_schemes", norm_schemes)

        if self.allowed_ports is not None:
            for port in self.allowed_ports:
                if not (1 <= port <= 65535):
                    raise ScopeViolationError(f"Invalid port in allowed_ports: {port}")

    @classmethod
    def from_target(
        cls,
        target_url: str,
        *,
        extra_hosts: Iterable[str] = (),
        allow_subdomains: bool = False,
        path_prefix: str | None = None,
        allow_private_ips: bool = False,
        allowed_ports: Iterable[int] | None = None,
        resolver: ResolverFunc | None = None,
    ) -> ScopePolicy:
        """Creates a ScopePolicy anchored to a validated target URL."""
        parsed = urlparse(target_url)
        scheme = (parsed.scheme or "").lower()
        if scheme not in DEFAULT_ALLOWED_SCHEMES:
            raise ScopeViolationError(
                f"Unsupported target scheme '{parsed.scheme or ''}'. Only http and https are allowed."
            )
        if parsed.username is not None or parsed.password is not None:
            raise ScopeViolationError("Embedded credentials in target URLs are not allowed.")
        if not parsed.hostname:
            raise ScopeViolationError("Target URL must include a valid hostname or IP address.")

        try:
            port = parsed.port or default_port_for_scheme(scheme)
        except ValueError as exc:
            raise ScopeViolationError(f"Invalid port in target URL: {exc}") from exc

        hosts = {normalize_host(parsed.hostname)}
        for extra in extra_hosts:
            cleaned = normalize_host(extra)
            if cleaned:
                hosts.add(cleaned)

        ports: frozenset[int] | None
        if allowed_ports is not None:
            ports = frozenset(allowed_ports)
        else:
            ports = frozenset({port, 80, 443}) if port in (80, 443) else frozenset({port})

        effective_prefix = path_prefix if path_prefix is not None else "/"

        return cls(
            allowed_hosts=frozenset(hosts),
            allow_subdomains=allow_subdomains,
            path_prefix=effective_prefix,
            allowed_schemes=DEFAULT_ALLOWED_SCHEMES,
            allow_private_ips=allow_private_ips,
            allowed_ports=ports,
            resolver=resolver or default_dns_resolver,
        )

    def _host_allowed(self, host: str) -> bool:
        if host in self.allowed_hosts:
            return True
        if self.allow_subdomains:
            for allowed in self.allowed_hosts:
                # Avoid subdomain matching on IP literals
                try:
                    ipaddress.ip_address(allowed)
                    continue
                except ValueError:
                    pass
                if host.endswith("." + allowed):
                    return True
        return False

    def _path_allowed(self, path: str) -> bool:
        if self.path_prefix == "/":
            return True
        candidate = path or "/"
        prefix = self.path_prefix.rstrip("/")
        return candidate == prefix or candidate.startswith(prefix + "/")

    def validate_url(self, url: str, *, resolve_dns: bool = True) -> tuple[str, list[str]]:
        """Validates URL syntax, scope, port, path, and (optionally) resolved IPs.

        Returns ``(url, resolved_ips)``. When ``resolve_dns`` is False,
        ``resolved_ips`` is empty (or contains the IP literal if host is an IP).
        """
        if not url or not isinstance(url, str):
            raise ScopeViolationError("URL must be a non-empty string.")
        if any(ch in url for ch in ("\r", "\n", "\x00")):
            raise ScopeViolationError("URL contains disallowed control characters.")

        parsed = urlparse(url)
        scheme = (parsed.scheme or "").lower()
        if scheme not in self.allowed_schemes:
            raise ScopeViolationError(
                f"Disallowed URL scheme '{parsed.scheme or ''}': {url}"
            )
        if parsed.username is not None or parsed.password is not None:
            raise ScopeViolationError("Embedded credentials in URLs are not allowed.")
        if not parsed.hostname:
            raise ScopeViolationError(f"URL is missing a hostname: {url}")

        host = normalize_host(parsed.hostname)
        if not self._host_allowed(host):
            raise ScopeViolationError(f"Host '{host}' is outside the authorized scope.")

        try:
            port = parsed.port or default_port_for_scheme(scheme)
        except ValueError as exc:
            raise ScopeViolationError(f"Invalid port in URL '{url}': {exc}") from exc

        if self.allowed_ports is not None and port not in self.allowed_ports:
            raise ScopeViolationError(
                f"Port {port} on host '{host}' is outside the allowed ports {sorted(self.allowed_ports)}."
            )

        if not self._path_allowed(parsed.path or "/"):
            raise ScopeViolationError(
                f"Path '{parsed.path or '/'}' is outside the allowed prefix '{self.path_prefix}'."
            )

        # Always check IP literals immediately, even when resolve_dns=False.
        is_literal = False
        try:
            literal_ip = ipaddress.ip_address(host)
            is_literal = True
        except ValueError:
            literal_ip = None

        if is_literal and literal_ip is not None:
            if not self.allow_private_ips and is_ip_restricted(literal_ip):
                raise ScopeViolationError(
                    f"Target IP '{literal_ip}' is in a restricted/private address range."
                )
            return url, [str(literal_ip)]

        if not resolve_dns:
            return url, []

        resolved_ips = self.resolver(host, port)
        if not self.allow_private_ips:
            for ip_str in resolved_ips:
                if is_ip_restricted(ip_str):
                    raise ScopeViolationError(
                        f"Host '{host}' resolved to restricted/private IP '{ip_str}'."
                    )
        return url, resolved_ips

    def is_in_scope(self, url: str, *, resolve_dns: bool = False) -> bool:
        """Non-raising convenience check for crawler queue filtering."""
        try:
            self.validate_url(url, resolve_dns=resolve_dns)
            return True
        except ScopeViolationError:
            return False


def install_playwright_scope_guard(context, scope_policy: ScopePolicy) -> None:
    """Blocks out-of-scope or restricted-IP requests in a Playwright BrowserContext."""

    def _route_handler(route) -> None:
        req_url = route.request.url
        parsed = urlparse(req_url)
        if parsed.scheme.lower() in ("about", "data", "blob"):
            route.continue_()
            return
        try:
            scope_policy.validate_url(req_url, resolve_dns=True)
            route.continue_()
        except ScopeViolationError:
            route.abort("blockedbyclient")

    context.route("**/*", _route_handler)
