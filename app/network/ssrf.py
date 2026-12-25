"""Strict URL validation and SSRF protection for public-web reconnaissance."""

from __future__ import annotations

from dataclasses import dataclass
import ipaddress
import socket
from typing import Callable
from urllib.parse import urlsplit

ALLOWED_SCHEMES = {"http", "https"}

BLOCKED_HOSTNAMES = {
    "localhost",
    "localhost.localdomain",
    "ip6-localhost",
    "ip6-loopback",
    "metadata.google.internal",
    "metadata.goog",
    "169.254.169.254",
    "0.0.0.0",
}

BLOCKED_SUFFIXES = (
    ".localhost",
    ".local",
    ".internal",
    ".localdomain",
    ".home.arpa",
)

CGNAT_NETWORK = ipaddress.ip_network("100.64.0.0/10")
BENCHMARK_NETWORK = ipaddress.ip_network("198.18.0.0/15")


class SSRFError(ValueError):
    """Raised when a target URL or resolved IP violates SSRF safety rules."""


@dataclass(frozen=True)
class ValidatedTarget:
    """Represents a validated public HTTP(S) URL and its resolved public IPs."""

    url: str
    scheme: str
    hostname: str
    port: int
    resolved_ips: list[str]


ResolverFunc = Callable[[str, int], list[str]]


def default_dns_resolver(hostname: str, port: int) -> list[str]:
    """Resolve a hostname to unique IP strings via the system resolver."""
    infos = socket.getaddrinfo(hostname, port, type=socket.SOCK_STREAM)
    seen: list[str] = []
    for info in infos:
        sockaddr = info[4]
        if not sockaddr:
            continue
        ip_str = str(sockaddr[0])
        if ip_str not in seen:
            seen.append(ip_str)
    return seen


def is_blocked_ip(ip_str: str) -> tuple[bool, str]:
    """Return (blocked, reason) for an IPv4 or IPv6 address string."""
    cleaned = ip_str.strip().split("%", 1)[0]
    try:
        ip_obj = ipaddress.ip_address(cleaned)
    except ValueError as exc:
        return True, f"invalid IP address '{ip_str}': {exc}"

    if isinstance(ip_obj, ipaddress.IPv6Address) and ip_obj.ipv4_mapped is not None:
        return is_blocked_ip(str(ip_obj.ipv4_mapped))

    if ip_obj.is_loopback:
        return True, "loopback address is blocked"
    if ip_obj.is_private:
        return True, "private network address is blocked"
    if ip_obj.is_link_local:
        return True, "link-local address is blocked"
    if ip_obj.is_multicast:
        return True, "multicast address is blocked"
    if ip_obj.is_unspecified:
        return True, "unspecified address is blocked"
    if ip_obj.is_reserved:
        return True, "reserved address is blocked"
    if isinstance(ip_obj, ipaddress.IPv4Address) and (
        ip_obj in CGNAT_NETWORK or ip_obj in BENCHMARK_NETWORK
    ):
        return True, "shared/benchmark address space is blocked"
    if not ip_obj.is_global:
        return True, "non-global IP address is blocked"

    return False, "public"


def _normalize_hostname(raw_host: str) -> str:
    host = raw_host.strip().rstrip(".").lower()
    if not host:
        raise SSRFError("URL is missing a hostname.")
    try:
        return host.encode("idna").decode("ascii")
    except UnicodeError as exc:
        raise SSRFError(f"Invalid internationalized hostname '{raw_host}': {exc}") from exc


def _is_ip_literal(host: str) -> bool:
    try:
        ipaddress.ip_address(host.split("%", 1)[0])
        return True
    except ValueError:
        return False


def _looks_like_obfuscated_ip(host: str) -> bool:
    """Detect decimal/hex/octal IPv4 encodings such as 2130706433 or 0x7f000001."""
    if host.isdigit():
        return True
    if host.startswith("0x"):
        return True
    parts = host.split(".")
    if len(parts) <= 4 and all(
        p.startswith("0x") or (p.startswith("0") and len(p) > 1 and p.isdigit()) or p.isdigit()
        for p in parts
        if p
    ):
        # Standard dotted decimal is handled by ip_address; anything else here is non-standard
        return not _is_ip_literal(host)
    return False


def validate_host(
    hostname: str,
    port: int = 443,
    *,
    allow_onion: bool = False,
    skip_dns: bool = False,
    resolver: ResolverFunc | None = None,
) -> list[str]:
    """Validate a hostname and ensure all resolved IPs are public."""
    host = _normalize_hostname(hostname)

    if host.endswith(".onion"):
        if allow_onion:
            return []
        raise SSRFError("Onion (.onion) targets require Tor mode (--tor or OSINT_USE_TOR=1).")

    if host in BLOCKED_HOSTNAMES or any(host.endswith(suffix) for suffix in BLOCKED_SUFFIXES):
        raise SSRFError(f"Blocked internal/reserved hostname: {host}")

    if _looks_like_obfuscated_ip(host):
        raise SSRFError(f"Blocked obfuscated or non-standard IP literal: {host}")

    if _is_ip_literal(host):
        blocked, reason = is_blocked_ip(host)
        if blocked:
            raise SSRFError(f"Blocked IP literal {host}: {reason}")
        return [host.split("%", 1)[0]]

    if "." not in host:
        raise SSRFError(f"Blocked single-label/non-public hostname: {host}")

    if skip_dns:
        return []

    resolve_fn = resolver or default_dns_resolver
    try:
        resolved_ips = resolve_fn(host, port)
    except socket.gaierror as exc:
        raise SSRFError(f"DNS resolution failed for '{host}': {exc}") from exc

    if not resolved_ips:
        raise SSRFError(f"DNS resolution returned no addresses for '{host}'.")

    for ip_str in resolved_ips:
        blocked, reason = is_blocked_ip(ip_str)
        if blocked:
            raise SSRFError(f"Blocked non-public IP {ip_str} resolved for '{host}': {reason}")

    return resolved_ips


def validate_url(
    url: str,
    *,
    allow_onion: bool = False,
    skip_dns: bool = False,
    resolver: ResolverFunc | None = None,
) -> ValidatedTarget:
    """Validate an HTTP(S) URL against SSRF and scheme rules."""
    if not url or not isinstance(url, str):
        raise SSRFError("Target URL must be a non-empty string.")

    cleaned = url.strip()
    parsed = urlsplit(cleaned)
    scheme = parsed.scheme.lower()
    if scheme not in ALLOWED_SCHEMES:
        raise SSRFError(f"Unsupported URL scheme '{parsed.scheme}'. Only http and https are allowed.")

    if not parsed.netloc or not parsed.hostname:
        raise SSRFError(f"Malformed URL (missing host): {cleaned}")

    if parsed.username is not None or parsed.password is not None:
        raise SSRFError("URLs containing embedded credentials are not permitted.")

    try:
        port = parsed.port or (443 if scheme == "https" else 80)
    except ValueError as exc:
        raise SSRFError(f"Invalid port in URL '{cleaned}': {exc}") from exc

    host = _normalize_hostname(parsed.hostname)
    resolved_ips = validate_host(host, port, allow_onion=allow_onion, skip_dns=skip_dns, resolver=resolver)

    return ValidatedTarget(
        url=cleaned,
        scheme=scheme,
        hostname=host,
        port=port,
        resolved_ips=resolved_ips,
    )
