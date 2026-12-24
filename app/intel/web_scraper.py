"""Passive public webpage structure, metadata, link, feed, and tech-stack extractor."""

from __future__ import annotations

from html.parser import HTMLParser
import json
import re
from typing import Any
from urllib.parse import urljoin, urlsplit

try:
    from bs4 import BeautifulSoup, Comment  # type: ignore
except ImportError:  # pragma: no cover - stdlib fallback
    BeautifulSoup = None  # type: ignore
    Comment = None  # type: ignore

from app.pipeline.parser import SafeParser
from app.pipeline.sanitizer import Sanitizer

SECURITY_HEADERS = (
    "strict-transport-security",
    "content-security-policy",
    "x-frame-options",
    "x-content-type-options",
    "referrer-policy",
    "permissions-policy",
)


class _FallbackDomExtractor(HTMLParser):
    """Lightweight stdlib HTMLParser fallback when BeautifulSoup is unavailable."""

    def __init__(self):
        super().__init__(convert_charrefs=True)
        self.title_parts: list[str] = []
        self._in_title = False
        self._in_heading: str | None = None
        self._heading_buf: list[str] = []
        self._in_json_ld = False
        self._json_ld_buf: list[str] = []

        self.meta_tags: list[dict[str, str]] = []
        self.links_tags: list[dict[str, str]] = []
        self.anchors: list[dict[str, str]] = []
        self.headings: dict[str, list[str]] = {"h1": [], "h2": [], "h3": []}
        self.json_ld_raw: list[str] = []
        self.comments: list[str] = []
        self.script_srcs: list[str] = []
        self._current_anchor_href: str | None = None
        self._current_anchor_text: list[str] = []

    def handle_starttag(self, tag: str, attrs):
        t = tag.lower()
        attr_map = {k.lower(): (v or "") for k, v in attrs}
        if t == "title":
            self._in_title = True
        elif t in ("h1", "h2", "h3"):
            self._in_heading = t
            self._heading_buf = []
        elif t == "meta":
            self.meta_tags.append(attr_map)
        elif t == "link":
            self.links_tags.append(attr_map)
        elif t == "a" and "href" in attr_map:
            self._current_anchor_href = attr_map["href"]
            self._current_anchor_text = []
        elif t == "script":
            if attr_map.get("src"):
                self.script_srcs.append(attr_map["src"])
            if attr_map.get("type", "").lower().strip() == "application/ld+json":
                self._in_json_ld = True
                self._json_ld_buf = []

    def handle_endtag(self, tag: str):
        t = tag.lower()
        if t == "title":
            self._in_title = False
        elif t == self._in_heading and self._in_heading:
            txt = " ".join("".join(self._heading_buf).split())
            if txt and len(self.headings[self._in_heading]) < 30:
                self.headings[self._in_heading].append(txt)
            self._in_heading = None
            self._heading_buf = []
        elif t == "a" and self._current_anchor_href is not None:
            self.anchors.append(
                {
                    "href": self._current_anchor_href,
                    "text": " ".join("".join(self._current_anchor_text).split()),
                }
            )
            self._current_anchor_href = None
            self._current_anchor_text = []
        elif t == "script" and self._in_json_ld:
            raw = "".join(self._json_ld_buf).strip()
            if raw:
                self.json_ld_raw.append(raw)
            self._in_json_ld = False
            self._json_ld_buf = []

    def handle_data(self, data: str):
        if self._in_title:
            self.title_parts.append(data)
        if self._in_heading:
            self._heading_buf.append(data)
        if self._current_anchor_href is not None:
            self._current_anchor_text.append(data)
        if self._in_json_ld:
            self._json_ld_buf.append(data)

    def handle_comment(self, data: str):
        cleaned = " ".join(data.split())
        if cleaned and len(self.comments) < 30:
            self.comments.append(cleaned)


def _normalize_headers(headers: dict[str, str] | None) -> dict[str, str]:
    return {k.lower(): v for k, v in (headers or {}).items()}


def _detect_tech_stack(
    html_text: str,
    headers: dict[str, str],
    generator: str | None,
    script_srcs: list[str],
) -> dict[str, Any]:
    detected: list[str] = []
    lower_html = html_text.lower()
    joined_scripts = " ".join(script_srcs).lower()

    server = headers.get("server")
    powered_by = headers.get("x-powered-by")
    if server:
        detected.append(f"Server: {server}")
    if powered_by:
        detected.append(f"X-Powered-By: {powered_by}")
    if generator:
        detected.append(f"Generator: {generator}")

    if "cf-ray" in headers or "cloudflare" in (server or "").lower():
        detected.append("Cloudflare")
    if "/wp-content/" in lower_html or "/wp-includes/" in lower_html:
        detected.append("WordPress")
    if "/_next/" in lower_html or "__next_data__" in lower_html:
        detected.append("Next.js")
    if "data-reactroot" in lower_html or "react-dom" in joined_scripts:
        detected.append("React")
    if "vue" in joined_scripts or "data-v-" in lower_html:
        detected.append("Vue.js")
    if "bootstrap" in lower_html or "bootstrap" in joined_scripts:
        detected.append("Bootstrap")
    if "tailwindcss" in lower_html or "tailwind" in joined_scripts:
        detected.append("Tailwind CSS")

    security_headers = {
        hdr: headers.get(hdr) for hdr in SECURITY_HEADERS
    }
    missing_security = [hdr for hdr, val in security_headers.items() if not val]

    return {
        "technologies": list(dict.fromkeys(detected)),
        "security_headers": security_headers,
        "missing_security_headers": missing_security,
    }


def _classify_links(
    anchors: list[dict[str, str]],
    base_url: str,
) -> tuple[list[dict[str, str]], list[dict[str, str]]]:
    base_host = (urlsplit(base_url).hostname or "").lower()
    internal: list[dict[str, str]] = []
    external: list[dict[str, str]] = []
    seen_internal: set[str] = set()
    seen_external: set[str] = set()

    for anchor in anchors:
        href = (anchor.get("href") or "").strip()
        if not href or href.startswith(("#", "javascript:", "mailto:", "tel:", "data:")):
            continue
        abs_url = urljoin(base_url, href)
        parts = urlsplit(abs_url)
        if parts.scheme.lower() not in ("http", "https") or not parts.hostname:
            continue

        clean_url = abs_url.split("#", 1)[0]
        label = Sanitizer.sanitize(anchor.get("text") or "")[:120]
        host = parts.hostname.lower()
        is_internal = host == base_host or (base_host and host.endswith(f".{base_host}"))

        if is_internal:
            if clean_url not in seen_internal and len(internal) < 100:
                seen_internal.add(clean_url)
                internal.append({"url": Sanitizer.sanitize(clean_url), "text": label})
        else:
            if clean_url not in seen_external and len(external) < 100:
                seen_external.add(clean_url)
                external.append({"url": Sanitizer.sanitize(clean_url), "text": label})

    return internal, external


def _parse_json_ld_blocks(raw_blocks: list[str]) -> list[Any]:
    parsed_items: list[Any] = []
    for raw in raw_blocks[:10]:
        try:
            obj = json.loads(raw)
            parsed_items.append(obj)
        except json.JSONDecodeError:
            continue
    return parsed_items


def extract_webpage_intel(
    raw_bytes: bytes,
    url: str,
    *,
    headers: dict[str, str] | None = None,
    parser: SafeParser | None = None,
) -> dict[str, Any]:
    """
    Extract structured public metadata, links, feeds, JSON-LD, passive tech fingerprint,
    and sanitized visible text from a validated HTML/text payload.
    """
    safe_parser = parser or SafeParser()
    html_text = safe_parser.decode_strict_utf8(raw_bytes)
    norm_headers = _normalize_headers(headers)

    title = ""
    meta_tags: list[dict[str, str]] = []
    links_tags: list[dict[str, str]] = []
    anchors: list[dict[str, str]] = []
    headings: dict[str, list[str]] = {"h1": [], "h2": [], "h3": []}
    json_ld_raw: list[str] = []
    comments: list[str] = []
    script_srcs: list[str] = []

    if BeautifulSoup is not None:
        soup = BeautifulSoup(html_text, "html.parser")
        if soup.title and soup.title.string:
            title = " ".join(soup.title.string.split())

        for tag in soup.find_all("meta"):
            meta_tags.append({str(k).lower(): str(v) for k, v in tag.attrs.items() if isinstance(v, str)})

        for tag in soup.find_all("link"):
            attrs_clean: dict[str, str] = {}
            for k, v in tag.attrs.items():
                if isinstance(v, list):
                    attrs_clean[str(k).lower()] = " ".join(str(x) for x in v)
                elif isinstance(v, str):
                    attrs_clean[str(k).lower()] = v
            links_tags.append(attrs_clean)

        for level in ("h1", "h2", "h3"):
            for h_tag in soup.find_all(level):
                txt = " ".join(h_tag.get_text(" ", strip=True).split())
                if txt and len(headings[level]) < 30:
                    headings[level].append(Sanitizer.sanitize(txt))

        for a_tag in soup.find_all("a", href=True):
            anchors.append(
                {
                    "href": str(a_tag["href"]),
                    "text": " ".join(a_tag.get_text(" ", strip=True).split()),
                }
            )

        for s_tag in soup.find_all("script"):
            if s_tag.get("src"):
                script_srcs.append(str(s_tag["src"]))
            stype = s_tag.get("type", "")
            if isinstance(stype, str) and stype.lower().strip() == "application/ld+json":
                raw = (s_tag.string or s_tag.get_text() or "").strip()
                if raw:
                    json_ld_raw.append(raw)

        if Comment is not None:
            for comment in soup.find_all(string=lambda text: isinstance(text, Comment)):
                cleaned = " ".join(str(comment).split())
                if cleaned and len(comments) < 30:
                    comments.append(Sanitizer.sanitize(cleaned)[:250])
    else:
        ext = _FallbackDomExtractor()
        ext.feed(html_text)
        ext.close()
        title = " ".join("".join(ext.title_parts).split())
        meta_tags = ext.meta_tags
        links_tags = ext.links_tags
        anchors = ext.anchors
        headings = {
            k: [Sanitizer.sanitize(item) for item in vals]
            for k, vals in ext.headings.items()
        }
        json_ld_raw = ext.json_ld_raw
        comments = [Sanitizer.sanitize(c)[:250] for c in ext.comments]
        script_srcs = ext.script_srcs

    meta_standard: dict[str, str] = {}
    opengraph: dict[str, str] = {}
    twitter: dict[str, str] = {}
    for m in meta_tags:
        content = Sanitizer.sanitize(m.get("content", "").strip())
        if not content:
            continue
        name = m.get("name", "").lower().strip()
        prop = m.get("property", "").lower().strip()
        if prop.startswith("og:"):
            opengraph[prop] = content
        elif name.startswith("twitter:") or prop.startswith("twitter:"):
            twitter[name or prop] = content
        elif name in ("description", "keywords", "author", "robots", "generator", "viewport"):
            meta_standard[name] = content

    canonical_url: str | None = None
    feeds: list[dict[str, str]] = []
    for lt in links_tags:
        rel = lt.get("rel", "").lower()
        href = lt.get("href", "").strip()
        if not href:
            continue
        abs_href = Sanitizer.sanitize(urljoin(url, href))
        if "canonical" in rel.split() and canonical_url is None:
            canonical_url = abs_href
        ltype = lt.get("type", "").lower()
        if "alternate" in rel.split() and ("rss+xml" in ltype or "atom+xml" in ltype):
            feeds.append(
                {
                    "url": abs_href,
                    "type": ltype,
                    "title": Sanitizer.sanitize(lt.get("title", "")),
                }
            )

    internal_links, external_links = _classify_links(anchors, url)
    json_ld = _parse_json_ld_blocks(json_ld_raw)
    tech = _detect_tech_stack(
        html_text,
        norm_headers,
        meta_standard.get("generator"),
        script_srcs,
    )

    safe_text = Sanitizer.sanitize(safe_parser.extract_safe_text(html_text))
    words = re.findall(r"\S+", safe_text)

    return {
        "url": Sanitizer.sanitize(url),
        "title": Sanitizer.sanitize(title),
        "canonical_url": canonical_url,
        "meta": meta_standard,
        "opengraph": opengraph,
        "twitter": twitter,
        "feeds": feeds,
        "json_ld": json_ld,
        "headings": headings,
        "links": {
            "internal": internal_links,
            "external": external_links,
        },
        "comments": comments,
        "tech_fingerprint": tech,
        "sanitized_text": safe_text,
        "stats": {
            "raw_bytes": len(raw_bytes),
            "text_chars": len(safe_text),
            "word_count": len(words),
            "internal_link_count": len(internal_links),
            "external_link_count": len(external_links),
            "feed_count": len(feeds),
            "json_ld_count": len(json_ld),
        },
    }
