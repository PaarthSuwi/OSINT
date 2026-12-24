"""Strict UTF-8 decoding and safe HTML-to-text parsing."""

from __future__ import annotations

from html.parser import HTMLParser
import logging

try:
    from bs4 import BeautifulSoup  # type: ignore
except ImportError:  # pragma: no cover - stdlib fallback
    BeautifulSoup = None  # type: ignore

logger = logging.getLogger(__name__)


class _FallbackTextExtractor(HTMLParser):
    """Stdlib HTMLParser fallback when BeautifulSoup is unavailable."""

    VOID_TAGS = {
        "area",
        "base",
        "br",
        "col",
        "embed",
        "hr",
        "img",
        "input",
        "link",
        "meta",
        "param",
        "source",
        "track",
        "wbr",
    }

    def __init__(self, skip_tags: set[str]):
        super().__init__(convert_charrefs=True)
        self.skip_tags = skip_tags
        self._skip_stack: list[str] = []
        self._chunks: list[str] = []

    def handle_starttag(self, tag: str, attrs):
        t = tag.lower()
        if t in self.skip_tags and t not in self.VOID_TAGS:
            self._skip_stack.append(t)

    def handle_startendtag(self, tag: str, attrs):
        # Self-closing tags have no body to skip
        return

    def handle_endtag(self, tag: str):
        t = tag.lower()
        if t in self._skip_stack:
            # Pop back to matching open skipped tag
            while self._skip_stack:
                popped = self._skip_stack.pop()
                if popped == t:
                    break

    def handle_data(self, data: str):
        if not self._skip_stack:
            stripped = data.strip()
            if stripped:
                self._chunks.append(stripped)

    def get_text(self) -> str:
        return "\n".join(self._chunks)


class SafeParser:
    """
    Parses validated binary data into clean text explicitly.
    Enforces strict UTF-8 and strips executable/embedded HTML tags.
    """

    BAD_TAGS = [
        "script",
        "style",
        "object",
        "embed",
        "applet",
        "iframe",
        "meta",
        "link",
        "form",
        "noscript",
    ]

    @staticmethod
    def decode_strict_utf8(data: bytes) -> str:
        """Decode bytes strictly as UTF-8, rejecting malformed byte sequences."""
        try:
            return data.decode("utf-8", errors="strict")
        except UnicodeDecodeError as exc:
            raise ValueError(
                f"FATAL: Malformed/mixed encoding detected. Strict UTF-8 enforcement failed. {exc}"
            ) from exc

    @staticmethod
    def extract_safe_text(html_content: str) -> str:
        """Parse HTML and extract visible text while stripping active/embedded tags."""
        if not html_content:
            return ""

        if BeautifulSoup is not None:
            soup = BeautifulSoup(html_content, "html.parser")
            for element in soup.find_all(SafeParser.BAD_TAGS):
                element.decompose()
            lines = (line.strip() for line in soup.stripped_strings)
            return "\n".join(line for line in lines if line)

        extractor = _FallbackTextExtractor(set(SafeParser.BAD_TAGS))
        extractor.feed(html_content)
        extractor.close()
        return extractor.get_text()

    def process(self, raw_data: bytes) -> str:
        text = self.decode_strict_utf8(raw_data)
        safe_text = self.extract_safe_text(text)
        logger.debug("Successfully parsed and purged unsafe HTML tags.")
        return safe_text
