"""Local Ollama LLM client with deterministic offline intelligence summarization fallback."""

from __future__ import annotations

import logging
import os
import re
from typing import Any
import httpx

from app.pipeline.sanitizer import Sanitizer

logger = logging.getLogger(__name__)


def _default_ollama_url() -> str:
    if os.getenv("OLLAMA_URL"):
        return os.environ["OLLAMA_URL"]
    if os.path.exists("/.dockerenv"):
        return "http://host.docker.internal:11434"
    return "http://127.0.0.1:11434"


OLLAMA_URL = _default_ollama_url()
OLLAMA_MODEL = os.getenv("OLLAMA_MODEL", "llama3")
MAX_AI_CONTEXT_SIZE = 10000


class LocalAIClient:
    """Summarizes sanitized OSINT data via local Ollama, falling back cleanly offline."""

    def __init__(
        self,
        *,
        base_url: str | None = None,
        model: str | None = None,
        offline_only: bool = False,
        client: httpx.Client | None = None,
    ):
        self.base_url = (base_url or _default_ollama_url()).rstrip("/")
        self.model = model or os.getenv("OLLAMA_MODEL", "llama3")
        self.offline_only = offline_only
        self._owns_client = client is None
        self.client = client or httpx.Client(
            timeout=httpx.Timeout(30.0, connect=2.0),
            trust_env=False,
        )

    def close(self) -> None:
        if self._owns_client and self.client is not None:
            self.client.close()

    def ping(self) -> bool:
        """Check whether the local Ollama instance is reachable."""
        if self.offline_only:
            return False
        try:
            r = self.client.get(f"{self.base_url}/api/version")
            r.raise_for_status()
            logger.info("Connected to local Ollama AI: %s", r.json())
            return True
        except Exception as exc:
            logger.info("Local Ollama unavailable (%s); offline fallback active.", exc)
            return False

    @staticmethod
    def summarize_offline(
        sanitized_data: str,
        structured_context: dict[str, Any] | None = None,
    ) -> str:
        """Generate a deterministic, factual intelligence brief without requiring an LLM."""
        clean_text = Sanitizer.sanitize(sanitized_data or "")
        lines = [ln.strip() for ln in clean_text.splitlines() if ln.strip()]
        words = re.findall(r"\S+", clean_text)

        bullets: list[str] = [
            "[Offline Deterministic Summary]",
            f"- Content volume: {len(words)} words across {len(lines)} non-empty lines ({len(clean_text)} chars).",
        ]

        ctx = structured_context or {}
        web = ctx.get("web") if isinstance(ctx.get("web"), dict) else ctx
        if isinstance(web, dict):
            if web.get("title"):
                bullets.append(f"- Page title: {Sanitizer.sanitize(str(web['title']))}")
            headings = web.get("headings") or {}
            h1s = headings.get("h1") or []
            if h1s:
                bullets.append(f"- Primary H1: {', '.join(h1s[:3])}")
            tech = web.get("tech_fingerprint") or {}
            if tech.get("technologies"):
                bullets.append(f"- Tech signals: {', '.join(tech['technologies'][:6])}")
            missing_hdrs = tech.get("missing_security_headers") or []
            if missing_hdrs:
                bullets.append(f"- Missing HTTP security headers: {', '.join(missing_hdrs[:6])}")
            stats = web.get("stats") or {}
            if stats:
                bullets.append(
                    f"- Links & schemas: {stats.get('internal_link_count', 0)} internal links, "
                    f"{stats.get('external_link_count', 0)} external links, "
                    f"{stats.get('feed_count', 0)} feeds, {stats.get('json_ld_count', 0)} JSON-LD blocks."
                )

        dns_data = ctx.get("dns")
        if isinstance(dns_data, dict):
            posture = dns_data.get("mail_posture") or {}
            bullets.append(
                f"- DNS/Mail posture: MX={posture.get('has_mx', False)}, "
                f"SPF={posture.get('spf_policy', 'missing')}, "
                f"DMARC={posture.get('dmarc_policy', 'missing')}, "
                f"IPv6={posture.get('has_ipv6', False)}."
            )

        tls_data = ctx.get("tls")
        if isinstance(tls_data, dict) and tls_data.get("status") == "ok":
            bullets.append(
                f"- TLS posture: {tls_data.get('tls_version')} ({tls_data.get('cipher')}), "
                f"expires in {tls_data.get('days_remaining')} days "
                f"(expired={tls_data.get('is_expired')})."
            )

        rdap_data = ctx.get("rdap")
        if isinstance(rdap_data, dict) and not rdap_data.get("error"):
            bullets.append(
                f"- RDAP registration: registrar={rdap_data.get('registrar') or 'N/A'}, "
                f"DNSSEC={rdap_data.get('dnssec_signed', False)}."
            )

        if lines:
            excerpt = " | ".join(lines[:3])[:260]
            bullets.append(f"- Key text excerpt: {excerpt}")

        return "\n".join(bullets)

    def summarize_with_mode(
        self,
        sanitized_data: str,
        structured_context: dict[str, Any] | None = None,
    ) -> tuple[str, str]:
        """Return (summary, backend_mode) using Ollama when available or offline fallback otherwise."""
        if not sanitized_data and not structured_context:
            return "No data provided.", "empty"

        if self.offline_only:
            return self.summarize_offline(sanitized_data, structured_context), "offline-fallback"

        payload_text = Sanitizer.sanitize(sanitized_data or "")
        if len(payload_text) > MAX_AI_CONTEXT_SIZE:
            logger.warning(
                "Truncating AI payload from %d to %d bytes.",
                len(payload_text),
                MAX_AI_CONTEXT_SIZE,
            )
            payload_text = payload_text[:MAX_AI_CONTEXT_SIZE] + "...[TRUNCATED]"

        payload = {
            "model": self.model,
            "prompt": (
                "You are a defensive passive OSINT analyst. "
                "Provide a concise technical summary of the public domain posture, metadata, "
                "technologies, security headers, and key facts found in this sanitized data.\n\n"
                f"DATA:\n{payload_text}"
            ),
            "stream": False,
        }

        try:
            response = self.client.post(f"{self.base_url}/api/generate", json=payload)
            response.raise_for_status()
            result = response.json()
            text = Sanitizer.sanitize(str(result.get("response", "")).strip())
            if text:
                return text, "ollama"
        except Exception as exc:
            logger.info("Ollama unreachable or failed (%s); falling back to offline summary.", exc)

        return self.summarize_offline(sanitized_data, structured_context), "offline-fallback"

    def summarize(
        self,
        sanitized_data: str,
        structured_context: dict[str, Any] | None = None,
    ) -> str:
        """Generate a summary using local Ollama or deterministic offline fallback."""
        summary, _ = self.summarize_with_mode(sanitized_data, structured_context)
        return summary
