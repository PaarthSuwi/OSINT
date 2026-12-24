"""Polite robots.txt and sitemap.xml parser/fetcher using XXE-safe XML parsing."""

from __future__ import annotations

import logging
from typing import Any
from urllib.parse import urlsplit
from urllib.robotparser import RobotFileParser

try:
    import defusedxml.ElementTree as SafeET  # type: ignore
except ImportError:  # pragma: no cover - fallback
    import xml.etree.ElementTree as SafeET  # type: ignore

from app.pipeline.stream import StreamInterceptor

logger = logging.getLogger(__name__)


def _origin_from_url(url_or_domain: str) -> str:
    raw = url_or_domain.strip()
    if "://" not in raw:
        raw = f"https://{raw}"
    parts = urlsplit(raw)
    if not parts.netloc:
        raise ValueError(f"Could not determine origin from '{url_or_domain}'.")
    return f"{parts.scheme.lower()}://{parts.netloc.lower()}"


def parse_robots_txt(
    content: str,
    *,
    target_url: str = "/",
    user_agent: str = "SecureOSINT-PassiveInspector/1.0",
) -> dict[str, Any]:
    """Parse robots.txt directives, sitemaps, crawl-delay, and allow status."""
    lines = content.splitlines()
    rp = RobotFileParser()
    rp.parse(lines)

    user_agents: list[str] = []
    disallow: list[str] = []
    allow: list[str] = []
    sitemaps: list[str] = []
    crawl_delays: dict[str, str] = {}
    current_ua = "*"

    for raw_line in lines:
        line = raw_line.split("#", 1)[0].strip()
        if not line or ":" not in line:
            continue
        key, val = line.split(":", 1)
        k = key.strip().lower()
        v = val.strip()
        if k == "user-agent":
            current_ua = v
            if v not in user_agents:
                user_agents.append(v)
        elif k == "disallow" and v:
            disallow.append(f"[{current_ua}] {v}")
        elif k == "allow" and v:
            allow.append(f"[{current_ua}] {v}")
        elif k == "sitemap" and v:
            if v not in sitemaps:
                sitemaps.append(v)
        elif k == "crawl-delay" and v:
            crawl_delays[current_ua] = v

    return {
        "found": True,
        "user_agents": user_agents,
        "disallow": disallow[:100],
        "allow": allow[:100],
        "sitemaps": sitemaps,
        "crawl_delays": crawl_delays,
        "target_allowed": rp.can_fetch(user_agent, target_url),
        "line_count": len(lines),
    }


def _strip_ns(tag: str) -> str:
    return tag.rsplit("}", 1)[-1].lower()


def parse_sitemap_xml(xml_bytes: bytes, *, max_urls: int = 200) -> dict[str, Any]:
    """Parse XML sitemap (<urlset> or <sitemapindex>) safely."""
    text = xml_bytes.decode("utf-8", errors="strict").strip()
    if not text:
        raise ValueError("Sitemap XML payload is empty.")

    root = SafeET.fromstring(text.encode("utf-8"))
    root_name = _strip_ns(root.tag)

    urls: list[dict[str, str | None]] = []
    nested_sitemaps: list[dict[str, str | None]] = []

    if root_name == "urlset":
        for child in root:
            if _strip_ns(child.tag) != "url":
                continue
            entry: dict[str, str | None] = {"loc": None, "lastmod": None, "changefreq": None, "priority": None}
            for sub in child:
                name = _strip_ns(sub.tag)
                if name in entry and sub.text:
                    entry[name] = sub.text.strip()
            if entry["loc"]:
                urls.append(entry)
                if len(urls) >= max_urls:
                    break
    elif root_name == "sitemapindex":
        for child in root:
            if _strip_ns(child.tag) != "sitemap":
                continue
            entry = {"loc": None, "lastmod": None}
            for sub in child:
                name = _strip_ns(sub.tag)
                if name in entry and sub.text:
                    entry[name] = sub.text.strip()
            if entry["loc"]:
                nested_sitemaps.append(entry)
                if len(nested_sitemaps) >= max_urls:
                    break
    else:
        raise ValueError(f"Unsupported sitemap root element '<{root_name}>'.")

    return {
        "kind": root_name,
        "url_count": len(urls),
        "urls": urls,
        "sitemap_count": len(nested_sitemaps),
        "sitemaps": nested_sitemaps,
    }


def inspect_robots_and_sitemaps(
    target: str,
    *,
    fetcher: StreamInterceptor | None = None,
    use_tor: bool = False,
    max_urls: int = 100,
) -> dict[str, Any]:
    """Fetch and parse robots.txt and discovered sitemap.xml (or /sitemap.xml fallback)."""
    origin = _origin_from_url(target)
    owns_fetcher = fetcher is None
    client = fetcher or StreamInterceptor(use_tor=use_tor, respect_robots=False)

    try:
        robots_url = f"{origin}/robots.txt"
        robots_data: dict[str, Any] = {"found": False, "url": robots_url, "sitemaps": []}
        try:
            res = client.fetch_response(robots_url, check_robots=False)
            robots_data = parse_robots_txt(
                res.body.decode("utf-8", errors="replace"),
                target_url=target if "://" in target else origin,
                user_agent=client.user_agent,
            )
            robots_data["url"] = res.final_url
        except Exception as exc:
            robots_data["error"] = str(exc)

        sitemap_candidates = list(robots_data.get("sitemaps") or [])
        default_sitemap = f"{origin}/sitemap.xml"
        if default_sitemap not in sitemap_candidates:
            sitemap_candidates.append(default_sitemap)

        sitemaps_parsed: list[dict[str, Any]] = []
        for sm_url in sitemap_candidates[:3]:
            try:
                sm_res = client.fetch_response(sm_url, check_robots=False)
                parsed_sm = parse_sitemap_xml(sm_res.body, max_urls=max_urls)
                parsed_sm["url"] = sm_res.final_url
                sitemaps_parsed.append(parsed_sm)
                break  # Stop once a primary sitemap succeeds
            except Exception as exc:
                logger.debug("Sitemap fetch failed for %s: %s", sm_url, exc)

        return {
            "origin": origin,
            "robots": robots_data,
            "sitemaps": sitemaps_parsed,
        }
    finally:
        if owns_fetcher:
            client.close()
