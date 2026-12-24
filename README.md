# 🛡️ Secure Passive OSINT & Public Web Intelligence Suite

A self-contained, locally hosted passive web intelligence, domain posture audit, and public webpage analysis toolkit built with a **Zero-Trust** ingestion pipeline.

> [!IMPORTANT]
> **Ethical & Lawful Scope**: This project is strictly designed for **passive, lawful, public technical OSINT** (DNS/SPF/DMARC posture, TLS certificate inspection, public RDAP metadata, `robots.txt` / `sitemap.xml` discovery, and public webpage structure extraction). It intentionally excludes credential/breach scrapers, personal PII harvesting, and authentication or anti-bot bypasses.

---

## 🧱 Security & Privacy Boundaries

- **Strict SSRF Protection (`app/network/ssrf.py`)**: Blocks `localhost`, loopback (`127.0.0.0/8`, `::1`), RFC1918 private networks (`10.0.0.0/8`, `172.16.0.0/12`, `192.168.0.0/16`), link-local / cloud metadata IPs (`169.254.0.0/16`, `metadata.google.internal`), CGNAT (`100.64.0.0/10`), IPv4-mapped IPv6 addresses, obfuscated IP literals, embedded credentials, non-HTTP(S) schemes, and unsafe HTTP redirects.
- **Polite Public Reconnaissance by Default**: Uses an explicit `User-Agent`, configurable request rate-limiting (`--rate-limit`), and respects `robots.txt` by default.
- **Optional Strict Tor Mode (`--tor` / `OSINT_USE_TOR=1`)**: Routes traffic over Tor SOCKS5h (`127.0.0.1:9050`) and enforces the pre-flight IP Leak Kill Switch (`app/network/kill_switch.py`). Inside the hardened Docker container (`docker/entrypoint.sh`), `OSINT_USE_TOR=1` is enabled automatically.
- **Zero-Trust Ingestion Pipeline**:
  1. **Chunked Stream Interception (`app/pipeline/stream.py`)**: Enforces `Content-Length`, streaming size caps (10 MB max), and timeouts.
  2. **Magic-Byte, YARA & Optional ClamAV Scanning (`app/pipeline/scanner.py`)**: Validates file signatures and scans against `rules/malicious_patterns.yar` (with a built-in pure-Python fallback on Windows/minimal installs, plus `python-magic`/`yara-python`/`clamd` on Linux/Docker).
  3. **Strict UTF-8 & Safe HTML Parsing (`app/pipeline/parser.py`)**: Strips `<script>`, `<style>`, `<iframe>`, `<object>`, `<embed>`, `<form>`, and active tags.
  4. **Final Output Sanitization (`app/pipeline/sanitizer.py`)**: Strips ANSI/OSC escape sequences, control characters, residual XSS vectors, and normalizes Unicode (NFKC).
- **Local AI with Deterministic Offline Fallback (`app/ai/ollama_client.py`)**: Connects to a local **Ollama** instance when available (`OLLAMA_URL`), or falls back cleanly to a deterministic offline summary (`--offline-ai` or when Ollama is absent).
- **Local SQLite Persistence & Secure Burn (`app/storage/database.py`)**: Stores sanitized records in WAL-mode SQLite (`data/db/osint_secure.db` locally, `/data/db/osint_secure.db` in Docker) and provides a multi-pass `burn` command to overwrite and delete database files.

---

## 🔍 Capabilities

- **DNS & Mail Posture (`dns`)**: Queries `A`, `AAAA`, `MX`, `NS`, `TXT`, `CNAME`, `SOA`, `CAA`, plus SPF (`v=spf1`) and `_dmarc` (`v=DMARC1`) policies.
- **TLS / SSL Inspector (`tls`)**: Inspects certificate subject, issuer, SANs, TLS version/cipher, SHA-256 fingerprint, and expiration status.
- **Public RDAP Lookup (`rdap`)**: Fetches domain registration status, registrar, nameservers, lifecycle events, and DNSSEC status via `rdap.org` (omitting personal registrant PII).
- **Site Discovery (`sitemap`)**: Parses `robots.txt` directives and `sitemap.xml` (`<urlset>` / `<sitemapindex>`) using XXE-safe XML parsing (`defusedxml`).
- **Webpage Structure & Metadata Scraper (`scrape` / `analyze-file`)**: Extracts `<title>`, meta tags, OpenGraph, Twitter cards, JSON-LD schemas, canonical URLs, RSS/Atom feeds, headings, internal/external links, HTML comments, HTTP security headers, passive tech-stack signals, and sanitized visible text.
- **Unified Passive Audit & Reporting (`audit` / `export`)**: Combines all modules into sanitized JSON and Markdown reports.

---

## ⚡ Quick Start (Local Windows / Linux)

1. **Create and activate a virtual environment** and install dependencies:
   ```bash
   python -m venv .venv
   # Windows PowerShell:
   .venv\Scripts\Activate.ps1
   # Linux/macOS:
   # source .venv/bin/activate
   pip install -r requirements.txt
   ```

2. **Inspect CLI options**:
   ```bash
   python -m app.main --help
   ```

3. **Run an offline zero-trust analysis on the included HTML fixture**:
   ```bash
   python -m app.main analyze-file tests/fixtures/sample_site.html --url https://example.org/ --offline-ai
   ```

4. **Run passive public OSINT commands**:
   ```bash
   python -m app.main dns example.org
   python -m app.main tls example.org
   python -m app.main rdap example.org
   python -m app.main sitemap https://example.org
   python -m app.main scrape https://example.org --export-md report.md --export-json report.json
   python -m app.main audit example.org --export-md audit.md
   python -m app.main history
   python -m app.main burn --yes
   ```

5. **Launch the interactive Textual TUI**:
   ```bash
   python -m app.main tui
   ```
   Inside the TUI, enter commands such as `help`, `scrape https://example.org`, `audit example.org`, `dns example.org`, `tls example.org`, `rdap example.org`, `history`, `ping-ai`, or `burn`.

---

## 🐳 Docker (Hardened Tor + ClamAV Container)

```bash
docker compose run --rm -it osint_app
```

Docker runs as non-root user `10000:10001` with `cap_drop: ALL`, `read_only: true`, Tor (`OSINT_USE_TOR=1`), and ClamAV enabled.

---

## 🧪 Running Tests

All unit and integration tests run completely offline using mocked network/DNS/TLS fixtures:

```bash
pytest -v
```

---

## 🤝 Contributing & Security

- Please read [CONTRIBUTING.md](./CONTRIBUTING.md) for contribution guidelines.
- Report security vulnerabilities privately via [SECURITY.md](./SECURITY.md).

## ⚖️ License

Distributed under the **MIT License**. See [LICENSE](./LICENSE).
