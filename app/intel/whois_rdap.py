"""Public RDAP domain registration metadata lookup (technical/registrar fields only)."""

from __future__ import annotations

import json
import logging
from typing import Any

from app.intel.dns_intel import normalize_domain
from app.network.ssrf import ResolverFunc
from app.pipeline.stream import StreamInterceptor

logger = logging.getLogger(__name__)

RDAP_BASE_URL = "https://rdap.org/domain/"


def _extract_registrar(entities: list[dict[str, Any]]) -> str | None:
    for entity in entities:
        roles = [str(r).lower() for r in entity.get("roles", [])]
        if "registrar" not in roles:
            continue
        vcard = entity.get("vcardArray")
        if isinstance(vcard, list) and len(vcard) >= 2 and isinstance(vcard[1], list):
            for entry in vcard[1]:
                if isinstance(entry, list) and len(entry) >= 4 and entry[0] == "fn":
                    return str(entry[3])
        if entity.get("handle"):
            return str(entity["handle"])
    return None


def parse_rdap_payload(payload: dict[str, Any], domain: str) -> dict[str, Any]:
    """
    Normalize an RDAP domain JSON response into non-PII technical/registrar metadata.
    Personal registrant contact details (addresses, emails, phone numbers) are intentionally omitted.
    """
    events: dict[str, str] = {}
    for ev in payload.get("events", []) or []:
        action = ev.get("eventAction")
        date = ev.get("eventDate")
        if action and date:
            events[str(action)] = str(date)

    nameservers = [
        str(ns.get("ldhName")).lower().rstrip(".")
        for ns in (payload.get("nameservers", []) or [])
        if ns.get("ldhName")
    ]

    secure_dns = payload.get("secureDNS") or {}
    registrar = _extract_registrar(payload.get("entities", []) or [])

    return {
        "domain": str(payload.get("ldhName") or domain).lower().rstrip("."),
        "unicode_name": payload.get("unicodeName"),
        "handle": payload.get("handle"),
        "status": [str(s) for s in (payload.get("status", []) or [])],
        "registrar": registrar,
        "nameservers": nameservers,
        "events": events,
        "dnssec_signed": bool(secure_dns.get("delegationSigned", False)),
        "rdap_conformance": [str(c) for c in (payload.get("rdapConformance", []) or [])],
    }


def lookup_rdap(
    target: str,
    *,
    fetcher: StreamInterceptor | None = None,
    use_tor: bool = False,
    resolver: ResolverFunc | None = None,
) -> dict[str, Any]:
    """Fetch and parse public RDAP domain metadata via an SSRF-protected StreamInterceptor."""
    domain = normalize_domain(target)
    rdap_url = f"{RDAP_BASE_URL}{domain}"

    owns_fetcher = fetcher is None
    client = fetcher or StreamInterceptor(use_tor=use_tor, resolver=resolver, respect_robots=False)
    try:
        res = client.fetch_response(rdap_url, check_robots=False)
        payload = json.loads(res.body.decode("utf-8", errors="strict"))
        if not isinstance(payload, dict):
            raise ValueError("RDAP response was not a JSON object.")
        parsed = parse_rdap_payload(payload, domain)
        parsed["rdap_url"] = res.final_url
        return parsed
    finally:
        if owns_fetcher:
            client.close()
