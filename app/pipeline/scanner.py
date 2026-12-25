"""Magic-byte validation, YARA (with deterministic Python fallback), and optional ClamAV scanning."""

from __future__ import annotations

import logging
import os
from pathlib import Path
import re
from typing import Iterable

try:
    import magic as _libmagic  # type: ignore
except Exception:  # pragma: no cover - optional native dependency
    _libmagic = None

try:
    import yara as _yara  # type: ignore
except Exception:  # pragma: no cover - optional native dependency
    _yara = None

try:
    import pyclamd as _pyclamd  # type: ignore
except Exception:  # pragma: no cover - optional native dependency
    _pyclamd = None

logger = logging.getLogger(__name__)

_DEFAULT_YARA_PATH = Path(__file__).resolve().parents[2] / "rules" / "malicious_patterns.yar"
YARA_RULES_PATH = os.getenv("YARA_RULES_PATH", str(_DEFAULT_YARA_PATH))

_HEX_ESC_RE = re.compile(rb"\\x[0-9a-fA-F]{2}")
_UNICODE_ESC_RE = re.compile(rb"\\u[0-9a-fA-F]{4}")


def detect_mime_fallback(data: bytes) -> str:
    """Pure-Python magic-byte and text-signature MIME detector."""
    if not data:
        return "application/x-empty"

    if data.startswith(b"MZ"):
        return "application/x-dosexec"
    if data.startswith(b"\x7fELF"):
        return "application/x-executable"
    if data[:4] in (b"\xca\xfe\xba\xbe", b"\xfe\xed\xfa\xce", b"\xfe\xed\xfa\xcf", b"\xcf\xfa\xed\xfe"):
        return "application/x-mach-binary"
    if data.startswith(b"%PDF-"):
        return "application/pdf"
    if data.startswith(b"PK\x03\x04"):
        return "application/zip"
    if data.startswith(b"\x1f\x8b\x08"):
        return "application/gzip"
    if data.startswith(b"\x89PNG\r\n\x1a\n"):
        return "image/png"
    if data.startswith(b"\xff\xd8\xff"):
        return "image/jpeg"
    if data.startswith((b"GIF87a", b"GIF89a")):
        return "image/gif"
    if data.startswith(b"\x00asm"):
        return "application/wasm"
    if data.startswith(b"SQLite format 3\x00"):
        return "application/vnd.sqlite3"
    if data.startswith(b"#!/bin/"):
        return "text/x-shellscript"

    if b"\x00" in data:
        return "application/octet-stream"

    sample = data[:4096]
    try:
        decoded = sample.decode("utf-8", errors="strict")
    except UnicodeDecodeError:
        # Allow partial multi-byte UTF-8 sequence cut at 4096 boundary
        try:
            decoded = data[:8192].decode("utf-8", errors="ignore")
            non_printable = sum(1 for ch in decoded if ord(ch) < 32 and ch not in "\n\r\t")
            if decoded and (non_printable / len(decoded)) > 0.05:
                return "application/octet-stream"
        except Exception:
            return "application/octet-stream"

    lowered = decoded.lstrip("\ufeff").lstrip().lower()
    if lowered.startswith(("<!doctype html", "<html", "<head", "<body")):
        return "text/html"
    if lowered.startswith(("<?xml", "<urlset", "<sitemapindex", "<rss", "<feed")):
        return "text/xml"
    if lowered.startswith(("{", "[")):
        return "application/json"
    return "text/plain"


def scan_yara_fallback(data: bytes) -> list[str]:
    """Deterministic Python fallback implementing rules/malicious_patterns.yar."""
    matched: list[str] = []

    is_pe = data.startswith(b"MZ") and (b"PE\x00\x00" in data or len(data) < 512)
    is_elf = data.startswith(b"\x7fELF")
    is_macho = data.startswith((b"\xca\xfe\xba\xbe", b"\xfe\xed\xfa\xce", b"\xfe\xed\xfa\xcf", b"\xcf\xfa\xed\xfe"))
    is_sh = data.startswith(b"#!/bin/")
    if is_pe or is_elf or is_macho or is_sh:
        matched.append("malicious_binary")

    obf_literals = (
        b"eval(",
        b"setTimeout(",
        b"String.fromCharCode(",
        b"atob(",
        b"btoa(",
    )
    literal_hits = sum(1 for token in obf_literals if token in data)
    hex_hits = len(_HEX_ESC_RE.findall(data))
    unicode_hits = len(_UNICODE_ESC_RE.findall(data))
    total_distinct = literal_hits + (1 if hex_hits > 0 else 0) + (1 if unicode_hits > 0 else 0)
    if total_distinct >= 3 or hex_hits > 20 or unicode_hits > 50:
        matched.append("obfuscated_payload")

    return matched


class SecurityScanner:
    """Enforces Magic Byte, YARA (or built-in rule fallback), and optional ClamAV checks."""

    def __init__(self, yara_rules_path: str | None = None, enable_clamav: bool = True):
        rules_path = yara_rules_path or YARA_RULES_PATH
        self.yara_rules = None
        self.yara_backend = "fallback"

        if _yara is not None and os.path.exists(rules_path):
            try:
                self.yara_rules = _yara.compile(filepath=rules_path)
                self.yara_backend = "yara-python"
                logger.info("YARA rules compiled via yara-python from %s.", rules_path)
            except Exception as exc:
                logger.warning("Failed to compile YARA rules with yara-python (%s); using fallback.", exc)
        else:
            logger.info("Using built-in YARA-compatible pattern scanner.")

        self.magic_backend = "python-magic" if _libmagic is not None else "fallback"

        self.clamd = None
        if enable_clamav and _pyclamd is not None:
            try:
                sock_path = os.getenv("CLAMD_SOCKET", "/var/run/clamav/clamd.sock")
                if os.path.exists(sock_path):
                    clam = _pyclamd.ClamdUnixSocket(sock_path)
                    if clam.ping():
                        self.clamd = clam
                        logger.info("ClamAV daemon connected.")
            except Exception as exc:
                logger.debug("ClamAV unavailable (%s); continuing without clamd.", exc)

    def detect_mime(self, data: bytes) -> str:
        """Detect payload MIME type via python-magic or built-in signature scanner."""
        if _libmagic is not None:
            try:
                return str(_libmagic.from_buffer(data, mime=True))
            except Exception:
                pass
        return detect_mime_fallback(data)

    def validate_magic_bytes(
        self,
        data: bytes,
        expected_prefix: str | Iterable[str] = ("text/", "application/xml", "application/json"),
    ) -> bool:
        """Verify that the actual payload signature matches an expected MIME prefix."""
        mime = self.detect_mime(data)
        prefixes = (expected_prefix,) if isinstance(expected_prefix, str) else tuple(expected_prefix)
        if not any(mime.startswith(prefix) for prefix in prefixes):
            raise ValueError(
                f"FATAL: Magic Byte Validation Failed. Expected {prefixes}, got {mime}"
            )
        return True

    def scan_yara(self, data: bytes) -> None:
        """Scan raw bytes in memory using compiled YARA rules or the built-in pattern fallback."""
        if self.yara_rules is not None:
            matches = self.yara_rules.match(data=data)
            if matches:
                rule_names = [m.rule for m in matches]
                raise ValueError(f"FATAL: YARA Match Detected! Rules matched: {rule_names}")
            return

        matched = scan_yara_fallback(data)
        if matched:
            raise ValueError(f"FATAL: YARA Match Detected! Rules matched: {matched}")

    def scan_clamav(self, data: bytes) -> None:
        """Stream in-memory data to ClamAV daemon if connected."""
        if not self.clamd:
            return
        result = self.clamd.instream(data)
        if result and result.get("stream") and result["stream"][0] == "FOUND":
            virus_name = result["stream"][1]
            raise ValueError(f"FATAL: ClamAV Virus Detected! Signature: {virus_name}")

    def enforce_pipeline(
        self,
        data: bytes,
        expected_mime: str | Iterable[str] = ("text/", "application/xml", "application/json"),
    ) -> bytes:
        """Enforce Magic Byte -> YARA -> ClamAV scanning order."""
        self.validate_magic_bytes(data, expected_prefix=expected_mime)
        self.scan_yara(data)
        self.scan_clamav(data)
        return data
