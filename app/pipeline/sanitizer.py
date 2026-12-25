"""Final-layer output sanitization for terminal display, report export, and database storage."""

from __future__ import annotations

import html
import re
import unicodedata


class Sanitizer:
    """
    The absolute final layer before any string touches the Terminal, Report, or Database.
    Removes ANSI/OSC escape codes, terminal control sequences, dangerous XSS constructs,
    and normalizes Unicode.
    """

    # Matches CSI, OSC, and 7-bit C1 ANSI sequences
    ANSI_ESCAPE = re.compile(
        r"""
        \x1B
        (?:
            \] [^\x07\x1B]* (?:\x07|\x1B\\)  # OSC sequence (e.g. title / hyperlink)
        |   [@-Z\\-_]                        # 7-bit C1 Fe (except CSI/OSC)
        |   \[ [0-?]* [ -/]* [@-~]           # CSI sequence
        )
        """,
        re.VERBOSE,
    )

    # Control characters (keep newline and tab, remove everything else below 32 and DEL)
    CONTROL_CHARS = re.compile(r"[\x00-\x08\x0b-\x0c\x0e-\x1f\x7f]")

    # Dangerous HTML/XSS tag blocks and inline vectors
    DANGEROUS_BLOCKS = re.compile(
        r"<\s*(script|style|iframe|object|embed|applet|svg|math)\b[^>]*>.*?<\s*/\s*\1\s*>",
        re.IGNORECASE | re.DOTALL,
    )
    DANGEROUS_SINGLE_TAGS = re.compile(
        r"<\s*/?\s*(script|style|iframe|object|embed|applet|svg|math|img|body|meta|link|form|details)\b[^>]*(?:>|$)",
        re.IGNORECASE,
    )
    EVENT_HANDLERS = re.compile(
        r"""\bon[a-z]+\s*=\s*(?:"[^"]*"|'[^']*'|[^\s>]+)""",
        re.IGNORECASE,
    )
    DANGEROUS_SCHEMES = re.compile(
        r"(?:j\s*a\s*v\s*a\s*s\s*c\s*r\s*i\s*p\s*t|v\s*b\s*s\s*c\s*r\s*i\s*p\s*t)\s*:|d\s*a\s*t\s*a\s*:\s*text/html\b",
        re.IGNORECASE,
    )

    @classmethod
    def strip_ansi(cls, text: str) -> str:
        """Remove all ANSI and OSC escape sequences."""
        return cls.ANSI_ESCAPE.sub("", text)

    @classmethod
    def strip_controls(cls, text: str) -> str:
        """Remove non-printable control characters except standard whitespace."""
        return cls.CONTROL_CHARS.sub("", text)

    @classmethod
    def normalize_unicode(cls, text: str) -> str:
        """Normalize Unicode via NFKC to reduce homoglyph/encoding manipulation."""
        return unicodedata.normalize("NFKC", text)

    @classmethod
    def strip_xss(cls, text: str) -> str:
        """Strip active HTML/XSS blocks, inline event handlers, and dangerous URI schemes."""
        unescaped = html.unescape(text)
        cleaned = cls.DANGEROUS_BLOCKS.sub("", unescaped)
        cleaned = cls.DANGEROUS_SINGLE_TAGS.sub("", cleaned)
        cleaned = cls.EVENT_HANDLERS.sub("", cleaned)
        cleaned = cls.DANGEROUS_SCHEMES.sub("[blocked-uri]:", cleaned)
        return cleaned

    @classmethod
    def sanitize(cls, text: str) -> str:
        """
        Run the full sanitization pipeline.
        Must be run directly before display, export, or storage.
        """
        if not text:
            return ""
        text = text.replace("\r\n", "\n").replace("\r", "\n")
        text = cls.strip_ansi(text)
        text = cls.strip_controls(text)
        text = cls.normalize_unicode(text)
        text = cls.strip_xss(text)
        return text
