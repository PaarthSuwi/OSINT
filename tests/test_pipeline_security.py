"""Tests for SecurityScanner (magic bytes + YARA fallback), SafeParser, and Sanitizer."""

from __future__ import annotations

import pytest

from app.pipeline.parser import SafeParser
from app.pipeline.sanitizer import Sanitizer
from app.pipeline.scanner import SecurityScanner, detect_mime_fallback, scan_yara_fallback


def test_magic_byte_fallback_blocks_binaries_and_allows_text():
    assert detect_mime_fallback(b"MZ\x90\x00PE\x00\x00") == "application/x-dosexec"
    assert detect_mime_fallback(b"\x7fELF\x02\x01") == "application/x-executable"
    assert detect_mime_fallback(b"%PDF-1.7\n") == "application/pdf"
    assert detect_mime_fallback(b"<!doctype html><html><body>hi</body></html>") == "text/html"
    assert detect_mime_fallback(b'{"ok": true}') == "application/json"

    scanner = SecurityScanner(enable_clamav=False)
    with pytest.raises(ValueError, match="Magic Byte Validation Failed"):
        scanner.validate_magic_bytes(b"\x7fELF\x02\x01\x01\x00", expected_prefix="text/")

    assert scanner.validate_magic_bytes(b"<html><body>clean</body></html>", expected_prefix=("text/",))


def test_yara_fallback_detects_binary_and_obfuscated_payloads():
    assert "malicious_binary" in scan_yara_fallback(b"MZ\x90\x00" + b"\x00" * 16 + b"PE\x00\x00")
    assert "malicious_binary" in scan_yara_fallback(b"#!/bin/sh\nid\n")

    obf = b"<script>eval(atob(String.fromCharCode(65)))</script>"
    assert "obfuscated_payload" in scan_yara_fallback(obf)

    hex_spam = b"var x = '" + (b"\\x41" * 25) + b"';"
    assert "obfuscated_payload" in scan_yara_fallback(hex_spam)

    scanner = SecurityScanner(enable_clamav=False)
    with pytest.raises(ValueError, match="YARA Match Detected"):
        scanner.enforce_pipeline(obf)

    clean = b"<!doctype html><html><body><p>Public advisory</p></body></html>"
    assert scanner.enforce_pipeline(clean) == clean


def test_safe_parser_rejects_bad_utf8_and_strips_active_tags():
    parser = SafeParser()
    with pytest.raises(ValueError, match="Strict UTF-8"):
        parser.decode_strict_utf8(b"\xff\xfe\x00\x00invalid")

    html = (
        "<html><head><style>body{color:red}</style>"
        "<script>alert('xss')</script></head>"
        "<body><h1>Title</h1><iframe src='http://evil'></iframe>"
        "<p>Safe content</p></body></html>"
    )
    extracted = parser.extract_safe_text(html)
    assert "Title" in extracted
    assert "Safe content" in extracted
    assert "alert" not in extracted
    assert "color:red" not in extracted


def test_sanitizer_strips_ansi_controls_and_xss():
    dirty = (
        "\x1b[31mRED\x1b[0m \x1b]0;WindowTitle\x07"
        "Hello\x00\x07World\n"
        "<script>alert(1)</script>"
        "<img src=x onerror=\"alert(2)\"> "
        "javascript:alert(3) "
        "\uff21\uff22\uff23"
    )
    clean = Sanitizer.sanitize(dirty)
    assert "\x1b" not in clean
    assert "\x00" not in clean
    assert "\x07" not in clean
    assert "<script" not in clean.lower()
    assert "onerror" not in clean.lower()
    assert "javascript:" not in clean.lower()
    assert "RED" in clean
    assert "HelloWorld" in clean
    assert "ABC" in clean
