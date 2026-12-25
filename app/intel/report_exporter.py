"""Sanitized JSON and Markdown report exporters."""

from __future__ import annotations

from datetime import datetime, timezone
import json
from pathlib import Path
from typing import Any

from app.pipeline.sanitizer import Sanitizer


def sanitize_structure(value: Any, *, _depth: int = 0, max_depth: int = 50) -> Any:
    """Recursively sanitize all strings within dicts/lists up to `max_depth` before export."""
    if _depth >= max_depth:
        return "[truncated-max-depth]"
    if isinstance(value, str):
        return Sanitizer.sanitize(value)
    if isinstance(value, dict):
        return {
            sanitize_structure(str(k), _depth=_depth + 1, max_depth=max_depth): sanitize_structure(
                v, _depth=_depth + 1, max_depth=max_depth
            )
            for k, v in value.items()
        }
    if isinstance(value, (list, tuple)):
        return [sanitize_structure(item, _depth=_depth + 1, max_depth=max_depth) for item in value]
    return value


def export_json(report: dict[str, Any], output_path: str | Path | None = None) -> str:
    """Serialize a sanitized intelligence report as formatted JSON."""
    clean_report = sanitize_structure(report)
    rendered = json.dumps(clean_report, indent=2, ensure_ascii=False, sort_keys=False)
    if output_path is not None:
        dest = Path(output_path)
        dest.parent.mkdir(parents=True, exist_ok=True)
        dest.write_text(rendered + "\n", encoding="utf-8")
    return rendered


def export_markdown(report: dict[str, Any], output_path: str | Path | None = None) -> str:
    """Render a sanitized intelligence report as structured Markdown."""
    data = sanitize_structure(report)
    lines: list[str] = []

    target = str(data.get("target") or data.get("url") or data.get("domain") or "unknown").replace("`", "'").replace("\n", " ")
    kind = str(data.get("kind", "osint-report")).upper()
    generated_at = data.get("generated_at") or datetime.now(timezone.utc).isoformat()

    lines.append(f"# Passive OSINT Report: `{target}`")
    lines.append("")
    lines.append(f"- **Report Type**: {kind}")
    lines.append(f"- **Generated (UTC)**: {generated_at}")
    if data.get("network_mode"):
        lines.append(f"- **Network Mode**: `{data['network_mode']}`")
    lines.append("")

    if data.get("summary"):
        lines.append("## Executive Summary")
        lines.append("")
        lines.append(str(data["summary"]))
        lines.append("")

    dns_data = data.get("dns")
    if isinstance(dns_data, dict):
        lines.append("## DNS & Mail Posture")
        lines.append("")
        posture = dns_data.get("mail_posture") or {}
        lines.append(f"- **Domain**: `{dns_data.get('domain', '')}`")
        lines.append(f"- **MX Present**: {posture.get('has_mx', False)}")
        lines.append(f"- **SPF Policy**: `{posture.get('spf_policy', 'missing')}`")
        lines.append(f"- **DMARC Policy**: `{posture.get('dmarc_policy', 'missing')}`")
        lines.append(f"- **IPv6 (AAAA)**: {posture.get('has_ipv6', False)}")
        lines.append(f"- **CAA Present**: {posture.get('has_caa', False)}")
        records = dns_data.get("records") or {}
        for rtype in ("A", "AAAA", "MX", "NS", "TXT", "CAA"):
            vals = records.get(rtype) or []
            if vals:
                lines.append(f"- **{rtype}**: " + ", ".join(f"`{v}`" for v in vals[:8]))
        lines.append("")

    tls_data = data.get("tls")
    if isinstance(tls_data, dict):
        lines.append("## TLS / SSL Certificate")
        lines.append("")
        if tls_data.get("status") != "ok":
            lines.append(f"- **Status**: {tls_data.get('status')} ({tls_data.get('reason', tls_data.get('error', ''))})")
        else:
            subject = tls_data.get("subject") or {}
            issuer = tls_data.get("issuer") or {}
            lines.append(f"- **Subject CN**: `{subject.get('commonName', 'N/A')}`")
            lines.append(f"- **Issuer**: `{issuer.get('organizationName', issuer.get('commonName', 'N/A'))}`")
            lines.append(f"- **TLS Version / Cipher**: `{tls_data.get('tls_version')}` / `{tls_data.get('cipher')}`")
            lines.append(f"- **Valid Until**: `{tls_data.get('not_after')}` ({tls_data.get('days_remaining')} days remaining)")
            lines.append(f"- **Expired**: {tls_data.get('is_expired')} | **Expiring Soon**: {tls_data.get('expiring_soon')}")
            if tls_data.get("san_dns"):
                lines.append("- **SANs**: " + ", ".join(f"`{s}`" for s in tls_data["san_dns"][:10]))
        lines.append("")

    rdap_data = data.get("rdap")
    if isinstance(rdap_data, dict):
        lines.append("## Public RDAP Registration")
        lines.append("")
        if rdap_data.get("error"):
            lines.append(f"- **Error**: {rdap_data['error']}")
        else:
            lines.append(f"- **Registrar**: {rdap_data.get('registrar') or 'N/A'}")
            lines.append(f"- **DNSSEC Signed**: {rdap_data.get('dnssec_signed', False)}")
            if rdap_data.get("status"):
                lines.append("- **Status**: " + ", ".join(f"`{s}`" for s in rdap_data["status"]))
            if rdap_data.get("nameservers"):
                lines.append("- **Nameservers**: " + ", ".join(f"`{ns}`" for ns in rdap_data["nameservers"]))
            for ev_name, ev_date in (rdap_data.get("events") or {}).items():
                lines.append(f"- **Event ({ev_name})**: `{ev_date}`")
        lines.append("")

    web_data = data.get("web") or (data if "sanitized_text" in data else None)
    if isinstance(web_data, dict):
        lines.append("## Public Webpage Extraction")
        lines.append("")
        lines.append(f"- **Title**: {web_data.get('title') or 'N/A'}")
        if web_data.get("canonical_url"):
            lines.append(f"- **Canonical URL**: {web_data['canonical_url']}")
        stats = web_data.get("stats") or {}
        if stats:
            lines.append(
                f"- **Stats**: {stats.get('word_count', 0)} words, "
                f"{stats.get('internal_link_count', 0)} internal links, "
                f"{stats.get('external_link_count', 0)} external links, "
                f"{stats.get('feed_count', 0)} feeds"
            )
        tech = web_data.get("tech_fingerprint") or {}
        if tech.get("technologies"):
            lines.append("- **Tech Signals**: " + ", ".join(tech["technologies"]))
        if tech.get("missing_security_headers"):
            lines.append(
                "- **Missing Security Headers**: " + ", ".join(f"`{h}`" for h in tech["missing_security_headers"])
            )
        preview = (web_data.get("sanitized_text") or "")[:1200].replace("```", "` ` `")
        if preview:
            lines.append("")
            lines.append("### Sanitized Text Preview")
            lines.append("")
            lines.append("```text")
            lines.append(preview)
            lines.append("```")
        lines.append("")

    rendered = "\n".join(lines).rstrip() + "\n"
    if output_path is not None:
        dest = Path(output_path)
        dest.parent.mkdir(parents=True, exist_ok=True)
        dest.write_text(rendered, encoding="utf-8")
    return rendered
