"""Offline tests for DNS, TLS, RDAP, robots/sitemap, and webpage intel extractors."""

from __future__ import annotations

from datetime import datetime, timedelta, timezone
import json
from pathlib import Path
import httpx
import pytest

from app.intel.dns_intel import lookup_dns
from app.intel.sitemap_robots import inspect_robots_and_sitemaps, parse_robots_txt, parse_sitemap_xml
from app.intel.tls_intel import inspect_tls, parse_certificate_dict
from app.intel.web_scraper import extract_webpage_intel
from app.intel.whois_rdap import lookup_rdap, parse_rdap_payload
from app.network.ssrf import SSRFError
from app.pipeline.stream import StreamInterceptor


def _public_resolver(hostname: str, port: int) -> list[str]:
    return ["93.184.216.34"]


def test_dns_intel_spf_and_dmarc_parsing():
    mock_records = {
        ("example.org", "A"): ["93.184.216.34"],
        ("example.org", "AAAA"): ["2606:2800:220:1:248:1893:25c8:1946"],
        ("example.org", "MX"): ["10 mail.example.org"],
        ("example.org", "NS"): ["ns1.example.org", "ns2.example.org"],
        ("example.org", "TXT"): ["v=spf1 include:_spf.example.org -all"],
        ("example.org", "CNAME"): [],
        ("example.org", "SOA"): ["ns1.example.org hostmaster.example.org 1 7200 900 1209600 86400"],
        ("example.org", "CAA"): ['0 issue "letsencrypt.org"'],
        ("_dmarc.example.org", "TXT"): ["v=DMARC1; p=reject; sp=quarantine; pct=100; rua=mailto:dmarc@example.org"],
    }

    res = lookup_dns("https://example.org/docs", query_fn=lambda d, rt: mock_records.get((d, rt), []))
    assert res["domain"] == "example.org"
    assert res["spf"]["policy"] == "strict-fail"
    assert res["dmarc"]["policy"] == "reject"
    assert res["mail_posture"]["has_mx"] is True
    assert res["mail_posture"]["has_ipv6"] is True
    assert res["mail_posture"]["has_caa"] is True


def test_tls_intel_expiry_and_ssrf_guard():
    now = datetime(2026, 6, 1, 0, 0, 0, tzinfo=timezone.utc)
    future = (now + timedelta(days=15)).strftime("%b %d %H:%M:%S %Y GMT")
    past = (now - timedelta(days=5)).strftime("%b %d %H:%M:%S %Y GMT")

    cert = {
        "subject": ((("commonName", "example.org"),),),
        "issuer": ((("organizationName", "Example CA"), ("commonName", "R10")),),
        "subjectAltName": (("DNS", "example.org"), ("DNS", "www.example.org")),
        "serialNumber": "04ABCDEF",
        "version": 3,
        "notBefore": "Jan 01 00:00:00 2026 GMT",
        "notAfter": future,
    }

    parsed = inspect_tls(
        "https://example.org",
        resolver=_public_resolver,
        probe_fn=lambda h, p, t: (cert, "TLSv1.3", ("TLS_AES_256_GCM_SHA384", "TLSv1.3", 256), b"DERBYTES"),
        now=now,
    )
    assert parsed["status"] == "ok"
    assert parsed["subject"]["commonName"] == "example.org"
    assert parsed["expiring_soon"] is True
    assert parsed["is_expired"] is False
    assert parsed["sha256_fingerprint"] is not None
    assert "www.example.org" in parsed["san_dns"]

    expired_cert = dict(cert, notAfter=past)
    expired_parsed = parse_certificate_dict(expired_cert, host="example.org", port=443, now=now)
    assert expired_parsed["is_expired"] is True

    with pytest.raises(SSRFError):
        inspect_tls("127.0.0.1")


def test_whois_rdap_omits_personal_pii():
    rdap_sample = {
        "ldhName": "EXAMPLE.ORG",
        "handle": "D12345-ORG",
        "status": ["client transfer prohibited"],
        "rdapConformance": ["rdap_level_0"],
        "secureDNS": {"delegationSigned": True},
        "nameservers": [{"ldhName": "NS1.EXAMPLE.ORG"}, {"ldhName": "NS2.EXAMPLE.ORG"}],
        "events": [
            {"eventAction": "registration", "eventDate": "1995-08-14T04:00:00Z"},
            {"eventAction": "expiration", "eventDate": "2027-08-13T04:00:00Z"},
        ],
        "entities": [
            {
                "roles": ["registrar"],
                "handle": "REG-99",
                "vcardArray": ["vcard", [["fn", {}, "text", "Example Registrar Inc."]]],
            },
            {
                "roles": ["registrant"],
                "vcardArray": [
                    "vcard",
                    [
                        ["fn", {}, "text", "Private Person"],
                        ["email", {}, "text", "private@example.org"],
                        ["tel", {}, "text", "+1-555-0199"],
                    ],
                ],
            },
        ],
    }

    parsed = parse_rdap_payload(rdap_sample, "example.org")
    assert parsed["domain"] == "example.org"
    assert parsed["registrar"] == "Example Registrar Inc."
    assert parsed["dnssec_signed"] is True
    assert parsed["nameservers"] == ["ns1.example.org", "ns2.example.org"]
    serialized = json.dumps(parsed)
    assert "private@example.org" not in serialized
    assert "+1-555-0199" not in serialized

    def handler(req: httpx.Request) -> httpx.Response:
        return httpx.Response(200, json=rdap_sample)

    client = httpx.Client(transport=httpx.MockTransport(handler))
    fetcher = StreamInterceptor(rate_limit_seconds=0.0, respect_robots=False, resolver=_public_resolver, client=client)
    fetched = lookup_rdap("example.org", fetcher=fetcher)
    assert fetched["registrar"] == "Example Registrar Inc."
    client.close()


def test_robots_and_sitemap_parsing():
    robots_txt = (
        "User-agent: *\n"
        "Disallow: /admin\n"
        "Allow: /docs\n"
        "Crawl-delay: 2\n"
        "Sitemap: https://example.org/sitemap.xml\n"
    )
    parsed_robots = parse_robots_txt(robots_txt, target_url="https://example.org/docs/intro")
    assert parsed_robots["target_allowed"] is True
    assert "https://example.org/sitemap.xml" in parsed_robots["sitemaps"]
    assert parsed_robots["crawl_delays"]["*"] == "2"

    sitemap_xml = b"""<?xml version="1.0" encoding="UTF-8"?>
    <urlset xmlns="http://www.sitemaps.org/schemas/sitemap/0.9">
      <url><loc>https://example.org/</loc><lastmod>2026-01-01</lastmod></url>
      <url><loc>https://example.org/docs</loc><priority>0.8</priority></url>
    </urlset>
    """
    parsed_sm = parse_sitemap_xml(sitemap_xml)
    assert parsed_sm["kind"] == "urlset"
    assert parsed_sm["url_count"] == 2
    assert parsed_sm["urls"][1]["loc"] == "https://example.org/docs"

    def handler(req: httpx.Request) -> httpx.Response:
        if str(req.url).endswith("/robots.txt"):
            return httpx.Response(200, text=robots_txt)
        if str(req.url).endswith("/sitemap.xml"):
            return httpx.Response(200, content=sitemap_xml)
        return httpx.Response(404)

    client = httpx.Client(transport=httpx.MockTransport(handler))
    fetcher = StreamInterceptor(rate_limit_seconds=0.0, respect_robots=False, resolver=_public_resolver, client=client)
    disc = inspect_robots_and_sitemaps("https://example.org", fetcher=fetcher)
    assert disc["robots"]["found"] is True
    assert len(disc["sitemaps"]) == 1
    client.close()


def test_web_scraper_extracts_metadata_links_feeds_jsonld_and_tech():
    fixture_path = Path(__file__).parent / "fixtures" / "sample_site.html"
    raw_bytes = fixture_path.read_bytes()
    headers = {
        "Server": "nginx/1.25",
        "Strict-Transport-Security": "max-age=31536000",
        "X-Content-Type-Options": "nosniff",
    }
    intel = extract_webpage_intel(raw_bytes, "https://example.org/", headers=headers)
    assert intel["title"] == "Example Public Research Portal"
    assert intel["canonical_url"] == "https://example.org/docs/"
    assert intel["meta"]["generator"] == "StaticSiteGen 2.4"
    assert intel["opengraph"]["og:title"] == "Example Public Research Portal"
    assert intel["twitter"]["twitter:card"] == "summary"
    assert len(intel["feeds"]) == 1
    assert intel["feeds"][0]["url"] == "https://example.org/feed.xml"
    assert len(intel["json_ld"]) == 1
    assert intel["json_ld"][0]["name"] == "Example Org"
    assert "Example Research Portal" in intel["headings"]["h1"]
    assert any(l["url"] == "https://example.org/about" for l in intel["links"]["internal"])
    assert any(l["url"] == "https://status.example.org/" for l in intel["links"]["internal"])
    assert any(l["url"] == "https://iana.org/domains" for l in intel["links"]["external"])
    assert any("Next.js" in t for t in intel["tech_fingerprint"]["technologies"])
    assert "content-security-policy" in intel["tech_fingerprint"]["missing_security_headers"]
    assert "console.log" not in intel["sanitized_text"]
    assert "Security Posture Overview" in intel["sanitized_text"]
