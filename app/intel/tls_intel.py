"""Passive TLS/SSL certificate and expiry inspector."""

from __future__ import annotations

from datetime import datetime, timezone
import hashlib
import socket
import ssl
from typing import Any, Callable
from urllib.parse import urlsplit

from app.network.ssrf import ResolverFunc, validate_host

_CERT_TIME_FORMATS = (
    "%b %d %H:%M:%S %Y %Z",
    "%b  %d %H:%M:%S %Y %Z",
)


def _extract_host(target: str) -> tuple[str, int | None]:
    raw = (target or "").strip()
    if not raw:
        raise ValueError("Host target must not be empty.")
    candidate = raw if "://" in raw else f"https://{raw}"
    parsed = urlsplit(candidate)
    if not parsed.hostname:
        raise ValueError(f"Could not extract host from '{target}'.")
    try:
        parsed_port = parsed.port
    except ValueError as exc:
        raise ValueError(f"Invalid port in target '{target}': {exc}") from exc
    return parsed.hostname, parsed_port


def _parse_cert_datetime(value: str | None) -> datetime | None:
    if not value:
        return None
    normalized = " ".join(value.split())
    for fmt in ("%b %d %H:%M:%S %Y %Z", "%b %d %H:%M:%S %Y"):
        try:
            dt = datetime.strptime(normalized, fmt)
            return dt.replace(tzinfo=timezone.utc)
        except ValueError:
            continue
    return None


def _flatten_rdn(rdn_sequence: Any) -> dict[str, str]:
    out: dict[str, str] = {}
    if not rdn_sequence:
        return out
    for rdn in rdn_sequence:
        for pair in rdn:
            if len(pair) == 2:
                out[str(pair[0])] = str(pair[1])
    return out


def parse_certificate_dict(
    cert: dict[str, Any],
    *,
    host: str,
    port: int,
    tls_version: str | None = None,
    cipher: tuple[str, str, int] | None = None,
    der_bytes: bytes | None = None,
    now: datetime | None = None,
) -> dict[str, Any]:
    """Parse Python `ssl` `getpeercert()` metadata into a normalized dictionary."""
    reference_now = now or datetime.now(timezone.utc)
    not_before_dt = _parse_cert_datetime(cert.get("notBefore"))
    not_after_dt = _parse_cert_datetime(cert.get("notAfter"))

    days_remaining: int | None = None
    is_expired = False
    expiring_soon = False
    if not_after_dt is not None:
        delta = not_after_dt - reference_now
        days_remaining = int(delta.total_seconds() // 86400)
        is_expired = not_after_dt < reference_now
        expiring_soon = 0 <= days_remaining <= 30

    san_dns = [
        val for kind, val in cert.get("subjectAltName", ()) if str(kind).upper() == "DNS"
    ]

    fingerprint = hashlib.sha256(der_bytes).hexdigest() if der_bytes else None

    return {
        "status": "ok",
        "host": host,
        "port": port,
        "subject": _flatten_rdn(cert.get("subject")),
        "issuer": _flatten_rdn(cert.get("issuer")),
        "san_dns": san_dns,
        "serial_number": cert.get("serialNumber"),
        "version": cert.get("version"),
        "not_before": not_before_dt.isoformat() if not_before_dt else cert.get("notBefore"),
        "not_after": not_after_dt.isoformat() if not_after_dt else cert.get("notAfter"),
        "days_remaining": days_remaining,
        "is_expired": is_expired,
        "expiring_soon": expiring_soon,
        "tls_version": tls_version,
        "cipher": cipher[0] if cipher else None,
        "cipher_bits": cipher[2] if cipher and len(cipher) >= 3 else None,
        "sha256_fingerprint": fingerprint,
    }


TlsProbeFunc = Callable[[str, int, float], tuple[dict[str, Any], str | None, tuple[str, str, int] | None, bytes | None]]


def _default_tls_probe(
    host: str,
    port: int,
    timeout: float,
) -> tuple[dict[str, Any], str | None, tuple[str, str, int] | None, bytes | None]:
    ctx = ssl.create_default_context()
    with socket.create_connection((host, port), timeout=timeout) as raw_sock:
        with ctx.wrap_socket(raw_sock, server_hostname=host) as tls_sock:
            cert = tls_sock.getpeercert() or {}
            der = tls_sock.getpeercert(binary_form=True)
            return cert, tls_sock.version(), tls_sock.cipher(), der


def inspect_tls(
    target: str,
    port: int | None = None,
    *,
    timeout: float = 8.0,
    use_tor: bool = False,
    resolver: ResolverFunc | None = None,
    probe_fn: TlsProbeFunc | None = None,
    now: datetime | None = None,
) -> dict[str, Any]:
    """
    Inspect the public TLS certificate and expiry status of a host.
    Enforces SSRF validation before opening any socket connection.
    """
    host, extracted_port = _extract_host(target)
    resolved_port = port if port is not None else (extracted_port if extracted_port is not None else 443)
    if not isinstance(resolved_port, int) or not (1 <= resolved_port <= 65535):
        raise ValueError(f"TLS port must be between 1 and 65535, got {resolved_port!r}")

    validate_host(
        host,
        resolved_port,
        allow_onion=use_tor,
        skip_dns=use_tor,
        resolver=resolver,
    )

    if use_tor and probe_fn is None:
        return {
            "status": "skipped",
            "host": host,
            "port": resolved_port,
            "reason": "Direct TLS socket probe skipped in Tor mode to prevent IP leakage.",
        }

    probe = probe_fn or _default_tls_probe
    cert, tls_version, cipher, der_bytes = probe(host, resolved_port, timeout)
    return parse_certificate_dict(
        cert,
        host=host,
        port=resolved_port,
        tls_version=tls_version,
        cipher=cipher,
        der_bytes=der_bytes,
        now=now,
    )
