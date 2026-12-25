"""Main CLI and TUI controller for the Secure Passive OSINT & Public Web Analyzer."""

from __future__ import annotations

import argparse
import asyncio
from datetime import datetime, timezone
import logging
from pathlib import Path
import sys
from typing import Any, Sequence

from app.ai.ollama_client import LocalAIClient
from app.intel.dns_intel import lookup_dns, normalize_domain
from app.intel.report_exporter import export_json, export_markdown, sanitize_structure
from app.intel.sitemap_robots import inspect_robots_and_sitemaps
from app.intel.tls_intel import inspect_tls
from app.intel.web_scraper import extract_webpage_intel
from app.intel.whois_rdap import lookup_rdap
from app.network.kill_switch import is_tor_enabled, verify_network_posture
from app.network.ssrf import SSRFError
from app.network.tor_client import jitter_delay, rotate_tor_identity
from app.pipeline.parser import SafeParser
from app.pipeline.sanitizer import Sanitizer
from app.pipeline.scanner import SecurityScanner
from app.pipeline.stream import StreamInterceptor
from app.storage.database import SecureStorage, resolve_default_db_path
from app.tui.app import OsintSecureApp

logger = logging.getLogger(__name__)


class OsintController:
    """Central orchestrator connecting passive extractors, zero-trust pipeline, storage, AI, CLI, and TUI."""

    def __init__(
        self,
        *,
        use_tor: bool = False,
        db_path: str | None = None,
        ephemeral: bool = False,
        rate_limit_seconds: float = 0.5,
        timeout: float = 15.0,
        respect_robots: bool = True,
        offline_ai: bool = False,
    ):
        self.use_tor = use_tor
        self.respect_robots = respect_robots
        self.scanner = SecurityScanner()
        self.streamer = StreamInterceptor(
            use_tor=use_tor,
            rate_limit_seconds=rate_limit_seconds,
            respect_robots=respect_robots,
            timeout=timeout,
        )
        self.parser = SafeParser()
        self.db = SecureStorage(db_path=db_path, ephemeral_mode=ephemeral)
        self.ai = LocalAIClient(offline_only=offline_ai)

    def close(self) -> None:
        self.streamer.close()
        self.ai.close()
        self.db.close()

    def scrape_url(self, url: str, *, save: bool = True) -> dict[str, Any]:
        """Fetch, scan, parse, extract metadata, sanitize, summarize, and optionally store a public URL."""
        if self.use_tor:
            jitter_delay()

        fetch_res = self.streamer.fetch_response(url)
        self.scanner.enforce_pipeline(
            fetch_res.body,
            expected_mime=("text/", "application/xml", "application/json"),
        )
        web_intel = extract_webpage_intel(
            fetch_res.body,
            fetch_res.final_url,
            headers=fetch_res.headers,
            parser=self.parser,
        )
        summary, ai_mode = self.ai.summarize_with_mode(
            web_intel["sanitized_text"],
            structured_context={"web": web_intel},
        )

        report: dict[str, Any] = {
            "kind": "scrape",
            "target": url,
            "final_url": fetch_res.final_url,
            "status_code": fetch_res.status_code,
            "redirects": fetch_res.redirects,
            "network_mode": "tor" if self.use_tor else "public-passive",
            "generated_at": datetime.now(timezone.utc).isoformat(),
            "ai_mode": ai_mode,
            "summary": summary,
            "web": web_intel,
        }

        if save:
            row_id = self.db.store_data(
                fetch_res.final_url,
                web_intel["sanitized_text"] or web_intel.get("title") or "(empty text)",
                scan_type="scrape",
                metadata=sanitize_structure(report),
            )
            report["record_id"] = row_id

        return sanitize_structure(report)

    def analyze_local_file(
        self,
        file_path: str | Path,
        *,
        url_hint: str = "https://fixture.invalid/",
        save: bool = False,
    ) -> dict[str, Any]:
        """Run the full zero-trust scanner + webpage extractor on a local HTML/text file offline."""
        path = Path(file_path)
        raw_bytes = path.read_bytes()
        self.scanner.enforce_pipeline(
            raw_bytes,
            expected_mime=("text/", "application/xml", "application/json"),
        )
        web_intel = extract_webpage_intel(raw_bytes, url_hint, parser=self.parser)
        summary, ai_mode = self.ai.summarize_with_mode(
            web_intel["sanitized_text"],
            structured_context={"web": web_intel},
        )
        report: dict[str, Any] = {
            "kind": "local-file",
            "target": str(path),
            "url": url_hint,
            "network_mode": "offline-file",
            "generated_at": datetime.now(timezone.utc).isoformat(),
            "ai_mode": ai_mode,
            "summary": summary,
            "web": web_intel,
        }
        if save:
            row_id = self.db.store_data(
                str(path),
                web_intel["sanitized_text"] or web_intel.get("title") or "(empty text)",
                scan_type="local-file",
                metadata=sanitize_structure(report),
            )
            report["record_id"] = row_id
        return sanitize_structure(report)

    def dns_lookup(self, target: str, *, save: bool = False) -> dict[str, Any]:
        domain = normalize_domain(target)
        if self.use_tor:
            result: dict[str, Any] = {
                "domain": domain,
                "status": "skipped",
                "reason": "Direct DNS resolver lookup skipped in Tor mode to prevent clearnet DNS leakage.",
            }
        else:
            result = lookup_dns(domain)
        report: dict[str, Any] = {
            "kind": "dns",
            "target": domain,
            "network_mode": "tor" if self.use_tor else "public-passive",
            "generated_at": datetime.now(timezone.utc).isoformat(),
            "dns": result,
        }
        if save:
            report["record_id"] = self.db.store_data(
                result["domain"],
                export_markdown(report),
                scan_type="dns",
                metadata=sanitize_structure(report),
            )
        return sanitize_structure(report)

    def tls_inspect(self, target: str, port: int = 443, *, save: bool = False) -> dict[str, Any]:
        result = inspect_tls(target, port=port, use_tor=self.use_tor)
        report: dict[str, Any] = {
            "kind": "tls",
            "target": result.get("host", target),
            "network_mode": "tor" if self.use_tor else "public-passive",
            "generated_at": datetime.now(timezone.utc).isoformat(),
            "tls": result,
        }
        if save:
            report["record_id"] = self.db.store_data(
                str(report["target"]),
                export_markdown(report),
                scan_type="tls",
                metadata=sanitize_structure(report),
            )
        return sanitize_structure(report)

    def rdap_lookup(self, target: str, *, save: bool = False) -> dict[str, Any]:
        result = lookup_rdap(target, fetcher=self.streamer, use_tor=self.use_tor)
        report: dict[str, Any] = {
            "kind": "rdap",
            "target": result["domain"],
            "network_mode": "tor" if self.use_tor else "public-passive",
            "generated_at": datetime.now(timezone.utc).isoformat(),
            "rdap": result,
        }
        if save:
            report["record_id"] = self.db.store_data(
                result["domain"],
                export_markdown(report),
                scan_type="rdap",
                metadata=sanitize_structure(report),
            )
        return sanitize_structure(report)

    def sitemap_inspect(self, target: str, *, max_urls: int = 100) -> dict[str, Any]:
        result = inspect_robots_and_sitemaps(
            target,
            fetcher=self.streamer,
            use_tor=self.use_tor,
            max_urls=max_urls,
        )
        return sanitize_structure(
            {
                "kind": "sitemap",
                "target": target,
                "network_mode": "tor" if self.use_tor else "public-passive",
                "generated_at": datetime.now(timezone.utc).isoformat(),
                "site_discovery": result,
            }
        )

    def audit_target(self, target: str, *, save: bool = True) -> dict[str, Any]:
        """Run a comprehensive passive technical audit (DNS + TLS + RDAP + robots/sitemap + webpage)."""
        raw_url = target if "://" in target else f"https://{target}"
        domain = normalize_domain(raw_url)
        from urllib.parse import urlsplit, urlunsplit
        parts = urlsplit(raw_url)
        # Strip any embedded user:pass@ before storing/displaying or fetching
        if parts.username is not None or parts.password is not None:
            raise ValueError("Target URLs containing embedded credentials are not permitted.")
        url = urlunsplit((parts.scheme, parts.netloc, parts.path, parts.query, parts.fragment))

        dns_data: dict[str, Any]
        if self.use_tor:
            dns_data = {
                "domain": domain,
                "status": "skipped",
                "reason": "Direct DNS resolver lookup skipped in Tor mode to prevent clearnet DNS leakage.",
            }
        else:
            try:
                dns_data = lookup_dns(domain)
            except Exception as exc:
                dns_data = {"domain": domain, "error": str(exc)}

        tls_data: dict[str, Any]
        try:
            tls_data = inspect_tls(url, use_tor=self.use_tor)
        except Exception as exc:
            tls_data = {"status": "error", "host": domain, "error": str(exc)}

        rdap_data: dict[str, Any]
        try:
            rdap_data = lookup_rdap(domain, fetcher=self.streamer, use_tor=self.use_tor)
        except Exception as exc:
            rdap_data = {"domain": domain, "error": str(exc)}

        discovery_data: dict[str, Any]
        try:
            discovery_data = inspect_robots_and_sitemaps(url, fetcher=self.streamer, use_tor=self.use_tor)
        except Exception as exc:
            discovery_data = {"origin": url, "error": str(exc)}

        web_data: dict[str, Any]
        try:
            fetch_res = self.streamer.fetch_response(url)
            self.scanner.enforce_pipeline(
                fetch_res.body,
                expected_mime=("text/", "application/xml", "application/json"),
            )
            web_data = extract_webpage_intel(
                fetch_res.body,
                fetch_res.final_url,
                headers=fetch_res.headers,
                parser=self.parser,
            )
        except Exception as exc:
            web_data = {"url": url, "error": str(exc), "sanitized_text": ""}

        context = {
            "dns": dns_data,
            "tls": tls_data,
            "rdap": rdap_data,
            "site_discovery": discovery_data,
            "web": web_data,
        }
        summary, ai_mode = self.ai.summarize_with_mode(
            web_data.get("sanitized_text", ""),
            structured_context=context,
        )

        report: dict[str, Any] = {
            "kind": "audit",
            "target": url,
            "domain": domain,
            "network_mode": "tor" if self.use_tor else "public-passive",
            "generated_at": datetime.now(timezone.utc).isoformat(),
            "ai_mode": ai_mode,
            "summary": summary,
            **context,
        }

        if save:
            row_id = self.db.store_data(
                url,
                web_data.get("sanitized_text") or summary,
                scan_type="audit",
                metadata=sanitize_structure(report),
            )
            report["record_id"] = row_id

        return sanitize_structure(report)

    def _run_tui_sync(self, action: str, args: list[str]) -> str:
        try:
            if action == "scrape":
                if not args:
                    return "Usage: scrape <url>"
                return export_markdown(self.scrape_url(args[0]))
            if action == "audit":
                if not args:
                    return "Usage: audit <domain-or-url>"
                return export_markdown(self.audit_target(args[0]))
            if action == "dns":
                if not args:
                    return "Usage: dns <domain>"
                return export_markdown(self.dns_lookup(args[0]))
            if action == "tls":
                if not args:
                    return "Usage: tls <host> [port]"
                port = int(args[1]) if len(args) > 1 else 443
                return export_markdown(self.tls_inspect(args[0], port=port))
            if action == "rdap":
                if not args:
                    return "Usage: rdap <domain>"
                return export_markdown(self.rdap_lookup(args[0]))
            if action == "sitemap":
                if not args:
                    return "Usage: sitemap <url-or-domain>"
                return export_json(self.sitemap_inspect(args[0]))
            if action == "history":
                records = self.db.list_records(limit=15)
                if not records:
                    return "No saved intelligence records yet."
                lines = ["Saved Intelligence Records:"]
                for rec in records:
                    lines.append(f"#{rec['id']} [{rec['scan_type']}] {rec['source']} ({rec['timestamp']})")
                return "\n".join(lines)
        except (ValueError, SSRFError) as ve:
            err = f"SECURITY/VALIDATION FAILED: {ve}"
            logger.error(err)
            return f"[!!!] {err}"
        except Exception as exc:
            logger.error("PIPELINE ERROR: %s", exc)
            return f"[-] ERROR: {exc}"
        return ""

    async def execute_command(self, cmd: str) -> str:
        """Entrypoint for interactive TUI commands."""
        parts = cmd.split()
        if not parts:
            return ""
        action = parts[0].lower()
        args = parts[1:]

        if action == "help":
            return (
                "Available Commands:\n"
                "  scrape <url>          - Fetch, scan, sanitize, and extract webpage intelligence\n"
                "  audit <domain|url>    - Full passive audit (DNS + TLS + RDAP + robots/sitemap + web)\n"
                "  dns <domain>          - Passive DNS & SPF/DMARC mail posture\n"
                "  tls <host> [port]     - TLS certificate & expiry inspection\n"
                "  rdap <domain>         - Public RDAP domain registration lookup\n"
                "  sitemap <url|domain>  - Fetch robots.txt and sitemap.xml\n"
                "  history               - List recent saved scans\n"
                "  ping-ai               - Check local Ollama connectivity\n"
                "  rotate                - Request new Tor circuit (when Tor ControlPort is active)\n"
                "  burn --yes            - Securely wipe the local SQLite database"
            )
        if action == "burn":
            if "--yes" not in args:
                return "[!] Confirm database destruction by running: burn --yes"
            self.db.secure_burn()
            # Re-open fresh clean DB state so subsequent TUI commands still work.
            self.db = SecureStorage(db_path=self.db.db_path, ephemeral_mode=self.db.ephemeral)
            return "[+] SECURE BURN COMPLETE. FRESH DATABASE READY."
        if action == "rotate":
            if not self.use_tor:
                return "[!] Tor mode is disabled. Start with --tor to enable Tor circuit rotation."
            try:
                rotate_tor_identity()
                return "[+] Tor identity rotation requested."
            except Exception as exc:
                return f"[!] Tor rotation failed: {exc}"
        if action == "ping-ai":
            status = self.ai.ping()
            return f"[+] AI Status: {'ONLINE' if status else 'OFFLINE (deterministic fallback active)'}"
        if action in {"scrape", "audit", "dns", "tls", "rdap", "sitemap", "history"}:
            loop = asyncio.get_running_loop()
            return await loop.run_in_executor(None, self._run_tui_sync, action, args)

        return f"[!] Unknown command: {action}. Type 'help' for available commands."


def _build_parser() -> argparse.ArgumentParser:
    common = argparse.ArgumentParser(add_help=False)
    common.add_argument("--tor", action="store_true", default=False, help="Route traffic through Tor and enforce IP kill switch.")
    common.add_argument("--db", default=None, help="Path to SQLite database file.")
    common.add_argument("--ephemeral", action="store_true", default=False, help="Use in-memory SQLite (no disk writes).")
    common.add_argument("--rate-limit", type=float, default=0.5, help="Minimum seconds between HTTP requests (default: 0.5).")
    common.add_argument("--timeout", type=float, default=15.0, help="HTTP request timeout in seconds (default: 15.0).")
    common.add_argument("--offline-ai", action="store_true", default=False, help="Force deterministic offline summary without contacting Ollama.")
    common.add_argument("--ignore-robots", action="store_true", default=False, help="Bypass robots.txt disallow check (use only with authorization).")

    common_sub = argparse.ArgumentParser(add_help=False, argument_default=argparse.SUPPRESS)
    common_sub.add_argument("--tor", action="store_true", help=argparse.SUPPRESS)
    common_sub.add_argument("--db", help=argparse.SUPPRESS)
    common_sub.add_argument("--ephemeral", action="store_true", help=argparse.SUPPRESS)
    common_sub.add_argument("--rate-limit", type=float, help=argparse.SUPPRESS)
    common_sub.add_argument("--timeout", type=float, help=argparse.SUPPRESS)
    common_sub.add_argument("--offline-ai", action="store_true", help=argparse.SUPPRESS)
    common_sub.add_argument("--ignore-robots", action="store_true", help=argparse.SUPPRESS)

    output_flags = argparse.ArgumentParser(add_help=False)
    output_flags.add_argument("--json", action="store_true", dest="as_json", help="Print JSON report to stdout.")
    output_flags.add_argument("--export-json", default=None, help="Write JSON report to path.")
    output_flags.add_argument("--export-md", default=None, help="Write Markdown report to path.")

    parser = argparse.ArgumentParser(
        prog="python -m app.main",
        parents=[common],
        description="Secure Passive OSINT & Public Web Intelligence Suite (strictly lawful passive reconnaissance).",
    )
    sub = parser.add_subparsers(dest="command")

    sub.add_parser("tui", parents=[common_sub], help="Launch the interactive Textual TUI.")

    p_scrape = sub.add_parser("scrape", parents=[common_sub, output_flags], help="Scrape and sanitize a public HTTP(S) page.")
    p_scrape.add_argument("url", help="Public HTTP/HTTPS URL to scrape.")
    p_scrape.add_argument("--no-save", action="store_true", help="Do not persist result to SQLite.")

    p_audit = sub.add_parser("audit", parents=[common_sub, output_flags], help="Run full passive audit (DNS, TLS, RDAP, robots/sitemap, web).")
    p_audit.add_argument("target", help="Public domain or URL to audit.")
    p_audit.add_argument("--no-save", action="store_true", help="Do not persist result to SQLite.")

    p_dns = sub.add_parser("dns", parents=[common_sub, output_flags], help="Inspect DNS records and SPF/DMARC mail posture.")
    p_dns.add_argument("domain", help="Domain or URL.")
    p_dns.add_argument("--save", action="store_true", help="Persist result to SQLite.")

    p_tls = sub.add_parser("tls", parents=[common_sub, output_flags], help="Inspect TLS certificate and expiry.")
    p_tls.add_argument("host", help="Hostname or URL.")
    p_tls.add_argument("--port", type=int, default=443, help="TLS port (default: 443).")
    p_tls.add_argument("--save", action="store_true", help="Persist result to SQLite.")

    p_rdap = sub.add_parser("rdap", parents=[common_sub, output_flags], help="Query public RDAP domain registration metadata.")
    p_rdap.add_argument("domain", help="Domain or URL.")
    p_rdap.add_argument("--save", action="store_true", help="Persist result to SQLite.")

    p_sm = sub.add_parser("sitemap", parents=[common_sub, output_flags], help="Fetch and parse robots.txt and sitemap.xml.")
    p_sm.add_argument("target", help="Origin URL or domain.")
    p_sm.add_argument("--max-urls", type=int, default=100, help="Maximum sitemap URLs to return.")

    p_file = sub.add_parser("analyze-file", parents=[common_sub, output_flags], help="Run offline zero-trust scan and HTML extraction on a local file.")
    p_file.add_argument("path", help="Path to local HTML/XML/text file.")
    p_file.add_argument("--url", default="https://fixture.invalid/", help="Reference base URL for resolving relative links.")
    p_file.add_argument("--save", action="store_true", help="Persist result to SQLite.")

    p_hist = sub.add_parser("history", parents=[common_sub], help="List saved intelligence records in SQLite.")
    p_hist.add_argument("--limit", type=int, default=20, help="Maximum records to list.")
    p_hist.add_argument("--json", action="store_true", dest="as_json", help="Output JSON.")

    p_exp = sub.add_parser("export", parents=[common_sub], help="Export a saved record by ID.")
    p_exp.add_argument("record_id", type=int, help="Database record ID.")
    p_exp.add_argument("--format", choices=["json", "md"], default="md", help="Export format.")
    p_exp.add_argument("--out", default=None, help="Optional output file path.")

    p_burn = sub.add_parser("burn", parents=[common_sub], help="Securely overwrite and delete the local SQLite database.")
    p_burn.add_argument("--yes", action="store_true", help="Confirm destructive database wipe.")

    sub.add_parser("ping-ai", parents=[common_sub], help="Check local Ollama availability.")
    return parser


def _emit_report(report: dict[str, Any], args: argparse.Namespace) -> None:
    if getattr(args, "export_json", None):
        export_json(report, args.export_json)
    if getattr(args, "export_md", None):
        export_markdown(report, args.export_md)

    if getattr(args, "as_json", False):
        print(export_json(report))
    else:
        print(export_markdown(report))


def main(argv: Sequence[str] | None = None) -> int:
    logging.basicConfig(
        level=logging.WARNING,
        format="%(asctime)s [%(levelname)s] %(name)s: %(message)s",
    )
    parser = _build_parser()
    args = parser.parse_args(list(argv) if argv is not None else None)
    command = args.command or "tui"
    use_tor = is_tor_enabled(args.tor)

    # Local-only commands that don't make outbound network connections
    offline_only_commands = {"analyze-file", "history", "export", "burn", "ping-ai"}
    if command not in offline_only_commands:
        try:
            verify_network_posture(use_tor=use_tor)
        except Exception as exc:
            print(f"[!!!] PRE-FLIGHT CHECK FAILED: {exc}", file=sys.stderr)
            return 1

    # Pre-validate burn confirmation and DB file presence before initializing SQLite on disk.
    if command == "burn" and not args.yes:
        print("[!] Refusing to wipe database without --yes confirmation.", file=sys.stderr)
        return 1
    if command in {"burn", "export"} and not args.ephemeral:
        target_db = Path(args.db or resolve_default_db_path())
        if not target_db.exists():
            print(f"[!] Database file not found: {target_db}", file=sys.stderr)
            return 1

    controller = OsintController(
        use_tor=use_tor,
        db_path=args.db,
        ephemeral=args.ephemeral,
        rate_limit_seconds=args.rate_limit,
        timeout=args.timeout,
        respect_robots=not args.ignore_robots,
        offline_ai=args.offline_ai,
    )

    try:
        if command == "tui":
            app = OsintSecureApp(controller.execute_command)
            app.run()
            return 0

        if command == "scrape":
            report = controller.scrape_url(args.url, save=not args.no_save)
            _emit_report(report, args)
            return 0

        if command == "audit":
            report = controller.audit_target(args.target, save=not args.no_save)
            _emit_report(report, args)
            return 0

        if command == "dns":
            report = controller.dns_lookup(args.domain, save=args.save)
            _emit_report(report, args)
            return 0

        if command == "tls":
            report = controller.tls_inspect(args.host, port=args.port, save=args.save)
            _emit_report(report, args)
            return 0

        if command == "rdap":
            report = controller.rdap_lookup(args.domain, save=args.save)
            _emit_report(report, args)
            return 0

        if command == "sitemap":
            report = controller.sitemap_inspect(args.target, max_urls=args.max_urls)
            _emit_report(report, args)
            return 0

        if command == "analyze-file":
            report = controller.analyze_local_file(args.path, url_hint=args.url, save=args.save)
            _emit_report(report, args)
            return 0

        if command == "history":
            records = controller.db.list_records(limit=args.limit)
            if args.as_json:
                print(export_json({"records": records}))
            else:
                if not records:
                    print("No saved intelligence records found.")
                for rec in records:
                    print(f"#{rec['id']} [{rec['scan_type']}] {rec['source']} ({rec['timestamp']})")
            return 0

        if command == "export":
            rec = controller.db.get_record(args.record_id)
            if rec is None:
                print(f"[!] Record #{args.record_id} not found.", file=sys.stderr)
                return 1
            payload = rec.get("metadata") or {
                "kind": rec["scan_type"],
                "target": rec["source"],
                "generated_at": rec["timestamp"],
                "sanitized_text": rec["sanitized_data"],
            }
            if args.format == "json":
                rendered = export_json(payload, args.out)
            else:
                rendered = export_markdown(payload, args.out)
            if not args.out:
                print(rendered)
            else:
                print(f"[+] Exported record #{args.record_id} to {args.out}")
            return 0

        if command == "burn":
            if not args.yes:
                print("[!] Refusing to wipe database without --yes confirmation.", file=sys.stderr)
                return 1
            controller.db.secure_burn()
            print("[+] SECURE BURN COMPLETE. DATABASE DESTROYED.")
            return 0

        if command == "ping-ai":
            online = controller.ai.ping()
            print(f"AI Status: {'ONLINE' if online else 'OFFLINE (deterministic fallback active)'}")
            return 0

        parser.print_help()
        return 1
    except (ValueError, SSRFError, FileNotFoundError) as exc:
        print(f"[!] Error: {Sanitizer.sanitize(str(exc))}", file=sys.stderr)
        return 2
    except Exception as exc:
        print(f"[!] Unexpected error: {Sanitizer.sanitize(str(exc))}", file=sys.stderr)
        return 1
    finally:
        controller.close()


if __name__ == "__main__":
    raise SystemExit(main())
