"""Passive DNS and mail-posture (SPF/DMARC/MX/NS/CAA) intelligence extractor."""

from __future__ import annotations

import logging
import socket
from typing import Any, Callable
from urllib.parse import urlsplit

try:
    import dns.exception  # type: ignore
    import dns.resolver  # type: ignore
except ImportError:  # pragma: no cover - optional dependency
    dns = None  # type: ignore

logger = logging.getLogger(__name__)


def normalize_domain(target: str) -> str:
    """Extract and normalize a domain/hostname (IDNA ASCII) from a raw domain or URL."""
    raw = (target or "").strip()
    if not raw:
        raise ValueError("Domain target must not be empty.")
    candidate = raw if "://" in raw else f"https://{raw}"
    parsed = urlsplit(candidate)
    host = (parsed.hostname or "").strip().rstrip(".").lower()
    if not host:
        raise ValueError(f"Could not extract domain from '{target}'.")
    try:
        return host.encode("idna").decode("ascii")
    except UnicodeError:
        return host


def parse_spf_record(txt_records: list[str]) -> dict[str, Any] | None:
    """Extract and summarize SPF policy from TXT records."""
    for record in txt_records:
        cleaned = record.strip()
        if cleaned.lower().startswith("v=spf1"):
            tokens = cleaned.split()
            all_mech = next((t for t in tokens if t.endswith("all") and len(t) <= 4), None)
            policy_map = {
                "-all": "strict-fail",
                "~all": "softfail",
                "?all": "neutral",
                "+all": "permissive-unsafe",
            }
            return {
                "record": cleaned,
                "mechanisms": tokens[1:],
                "all_qualifier": all_mech,
                "policy": policy_map.get(all_mech or "", "unspecified"),
            }
    return None


def parse_dmarc_record(txt_records: list[str]) -> dict[str, Any] | None:
    """Extract and summarize DMARC policy from _dmarc TXT records."""
    for record in txt_records:
        cleaned = record.strip()
        if cleaned.lower().startswith("v=dmarc1"):
            tags: dict[str, str] = {}
            for part in cleaned.split(";"):
                part = part.strip()
                if "=" in part:
                    k, v = part.split("=", 1)
                    tags[k.strip().lower()] = v.strip()
            return {
                "record": cleaned,
                "policy": tags.get("p", "unspecified"),
                "subdomain_policy": tags.get("sp"),
                "pct": tags.get("pct"),
                "rua": tags.get("rua"),
                "tags": tags,
            }
    return None


def _query_dnspython(domain: str, rtype: str, timeout: float = 5.0) -> list[str]:
    if dns is None:
        return []
    resolver = dns.resolver.Resolver()
    resolver.lifetime = timeout
    resolver.timeout = timeout
    try:
        answers = resolver.resolve(domain, rtype)
    except Exception:
        return []

    results: list[str] = []
    for rdata in answers:
        if rtype == "MX":
            results.append(f"{rdata.preference} {str(rdata.exchange).rstrip('.')}")
        elif rtype == "TXT":
            joined = "".join(
                s.decode("utf-8", errors="replace") if isinstance(s, (bytes, bytearray)) else str(s)
                for s in getattr(rdata, "strings", [rdata.to_text()])
            )
            results.append(joined.strip('"'))
        else:
            results.append(str(rdata).rstrip("."))
    return results


def _query_socket_ips(domain: str) -> tuple[list[str], list[str]]:
    a_records: list[str] = []
    aaaa_records: list[str] = []
    try:
        infos = socket.getaddrinfo(domain, None, type=socket.SOCK_STREAM)
    except socket.gaierror:
        return a_records, aaaa_records

    for info in infos:
        addr = str(info[4][0]).split("%", 1)[0]
        if info[0] == socket.AF_INET and addr not in a_records:
            a_records.append(addr)
        elif info[0] == socket.AF_INET6 and addr not in aaaa_records:
            aaaa_records.append(addr)
    return a_records, aaaa_records


DnsQueryFunc = Callable[[str, str], list[str]]


def lookup_dns(
    target: str,
    *,
    query_fn: DnsQueryFunc | None = None,
    timeout: float = 5.0,
) -> dict[str, Any]:
    """
    Perform passive DNS & mail-posture lookup for a domain.
    Accepts an optional `query_fn(domain, rtype) -> list[str]` for deterministic offline tests.
    """
    domain = normalize_domain(target)
    record_types = ("A", "AAAA", "MX", "NS", "TXT", "CNAME", "SOA", "CAA")
    records: dict[str, list[str]] = {}

    if query_fn is not None:
        backend = "custom"
        for rtype in record_types:
            records[rtype] = list(query_fn(domain, rtype))
        dmarc_txt = list(query_fn(f"_dmarc.{domain}", "TXT"))
    elif dns is not None:
        backend = "dnspython"
        for rtype in record_types:
            records[rtype] = _query_dnspython(domain, rtype, timeout=timeout)
        dmarc_txt = _query_dnspython(f"_dmarc.{domain}", "TXT", timeout=timeout)
    else:
        backend = "socket-fallback"
        a_recs, aaaa_recs = _query_socket_ips(domain)
        for rtype in record_types:
            records[rtype] = []
        records["A"] = a_recs
        records["AAAA"] = aaaa_recs
        dmarc_txt = []

    spf = parse_spf_record(records.get("TXT", []))
    dmarc = parse_dmarc_record(dmarc_txt)

    notes: list[str] = []
    if backend == "socket-fallback":
        notes.append("dnspython not installed; MX/NS/TXT/DMARC lookups skipped in socket fallback.")
    if not spf:
        notes.append("No SPF TXT record detected.")
    elif spf["policy"] == "permissive-unsafe":
        notes.append("SPF uses permissive '+all' policy.")
    if not dmarc:
        notes.append("No DMARC record detected at _dmarc subdomain.")
    if not records["CAA"] and backend != "socket-fallback":
        notes.append("No CAA record detected.")

    return {
        "domain": domain,
        "backend": backend,
        "records": records,
        "spf": spf,
        "dmarc": dmarc,
        "mail_posture": {
            "has_mx": bool(records["MX"]),
            "has_spf": spf is not None,
            "spf_policy": spf["policy"] if spf else "missing",
            "has_dmarc": dmarc is not None,
            "dmarc_policy": dmarc["policy"] if dmarc else "missing",
            "has_ipv6": bool(records["AAAA"]),
            "has_caa": bool(records["CAA"]),
            "notes": notes,
        },
    }
