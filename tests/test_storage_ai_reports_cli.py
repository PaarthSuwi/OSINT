"""Tests for SQLite storage, secure burn, AI offline fallback, report export, and CLI commands."""

from __future__ import annotations

import json
from pathlib import Path
import httpx

from app.ai.ollama_client import LocalAIClient
from app.intel.report_exporter import export_json, export_markdown
from app.main import main as cli_main
from app.storage.database import SecureStorage


def test_storage_history_and_secure_burn(tmp_path: Path):
    db_file = tmp_path / "osint_test.db"
    db = SecureStorage(db_path=db_file)
    row_id = db.store_data(
        "https://example.org",
        "Sample sanitized text \x1b[31mRED\x1b[0m",
        scan_type="scrape",
        metadata={"title": "Example"},
    )
    assert row_id > 0

    rows = db.get_all_data()
    assert len(rows) == 1
    assert rows[0][1] == "https://example.org"

    rec = db.get_record(row_id)
    assert rec is not None
    assert "\x1b" not in rec["sanitized_data"]
    assert rec["metadata"]["title"] == "Example"

    db.secure_burn()
    assert not db_file.exists()
    assert not Path(f"{db_file}-wal").exists()
    assert not Path(f"{db_file}-shm").exists()


def test_ai_offline_fallback_and_mocked_ollama():
    ai_off = LocalAIClient(offline_only=True)
    assert ai_off.ping() is False
    summary, mode = ai_off.summarize_with_mode(
        "Public advisory overview.\nSecond line of text.",
        structured_context={"web": {"title": "Portal", "headings": {"h1": ["Main Heading"]}, "stats": {"internal_link_count": 3, "external_link_count": 1, "feed_count": 1, "json_ld_count": 0}}},
    )
    assert mode == "offline-fallback"
    assert "[Offline Deterministic Summary]" in summary
    assert "Portal" in summary
    ai_off.close()

    mock_client = httpx.Client(
        transport=httpx.MockTransport(
            lambda req: httpx.Response(200, json={"version": "0.5.0"} if req.url.path.endswith("/version") else {"response": "Concise AI brief."})
        )
    )
    ai_on = LocalAIClient(base_url="http://127.0.0.1:11434", client=mock_client)
    assert ai_on.ping() is True
    txt, on_mode = ai_on.summarize_with_mode("Some sanitized findings")
    assert on_mode == "ollama"
    assert txt == "Concise AI brief."
    mock_client.close()


def test_report_exporter_sanitizes_json_and_markdown(tmp_path: Path):
    report = {
        "kind": "audit",
        "target": "https://example.org",
        "summary": "Summary with \x1b[31mANSI\x1b[0m and <script>alert(1)</script>",
        "dns": {
            "domain": "example.org",
            "records": {"A": ["93.184.216.34"]},
            "mail_posture": {"has_mx": True, "spf_policy": "strict-fail", "dmarc_policy": "reject", "has_ipv6": False, "has_caa": True},
        },
        "web": {
            "title": "Example Title",
            "sanitized_text": "Clean body text",
            "stats": {"word_count": 3, "internal_link_count": 1, "external_link_count": 0, "feed_count": 0},
        },
    }
    json_path = tmp_path / "report.json"
    md_path = tmp_path / "report.md"

    j_str = export_json(report, json_path)
    m_str = export_markdown(report, md_path)

    parsed = json.loads(j_str)
    assert "\x1b" not in parsed["summary"]
    assert "<script" not in parsed["summary"].lower()
    assert "# Passive OSINT Report: `https://example.org`" in m_str
    assert json_path.exists()
    assert md_path.exists()


def test_cli_offline_analyze_history_export_burn_and_ssrf_block(tmp_path: Path, capsys):
    db_file = tmp_path / "cli_test.db"
    json_out = tmp_path / "out.json"
    md_out = tmp_path / "out.md"
    fixture = Path(__file__).parent / "fixtures" / "sample_site.html"

    rc = cli_main([
        "analyze-file",
        str(fixture),
        "--url",
        "https://example.org/",
        "--offline-ai",
        "--save",
        "--db",
        str(db_file),
        "--export-json",
        str(json_out),
        "--export-md",
        str(md_out),
        "--json",
    ])
    assert rc == 0
    out_data = json.loads(capsys.readouterr().out)
    assert out_data["web"]["title"] == "Example Public Research Portal"
    rec_id = out_data["record_id"]
    assert json_out.exists()
    assert md_out.exists()

    assert cli_main(["history", "--db", str(db_file), "--json"]) == 0
    hist = json.loads(capsys.readouterr().out)
    assert len(hist["records"]) == 1
    assert hist["records"][0]["id"] == rec_id

    exported_md = tmp_path / "exported_from_db.md"
    assert cli_main(["export", str(rec_id), "--format", "md", "--out", str(exported_md), "--db", str(db_file)]) == 0
    capsys.readouterr()
    assert exported_md.exists()

    # SSRF target blocked cleanly via CLI
    ssrf_rc = cli_main(["scrape", "http://127.0.0.1/admin", "--db", str(db_file)])
    assert ssrf_rc == 2
    capsys.readouterr()

    # Burn requires --yes
    assert cli_main(["burn", "--db", str(db_file)]) == 1
    capsys.readouterr()
    assert db_file.exists()

    assert cli_main(["burn", "--yes", "--db", str(db_file)]) == 0
    capsys.readouterr()
    assert not db_file.exists()


def test_controller_tui_commands_and_audit_with_mocks(tmp_path: Path):
    import asyncio
    from app.main import OsintController

    db_file = tmp_path / "ctrl.db"
    ctrl = OsintController(use_tor=False, db_path=str(db_file), offline_ai=True)
    try:
        help_out = asyncio.run(ctrl.execute_command("help"))
        assert "scrape <url>" in help_out
        assert "audit <domain|url>" in help_out

        ping_out = asyncio.run(ctrl.execute_command("ping-ai"))
        assert "OFFLINE" in ping_out

        rot_out = asyncio.run(ctrl.execute_command("rotate"))
        assert "Tor mode is disabled" in rot_out

        hist_out = asyncio.run(ctrl.execute_command("history"))
        assert "No saved intelligence records" in hist_out

        burn_out = asyncio.run(ctrl.execute_command("burn"))
        assert "SECURE BURN COMPLETE" in burn_out
    finally:
        ctrl.close()
