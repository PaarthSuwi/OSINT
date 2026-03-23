# 🛡️ Secure OSINT Terminal

A fully self-contained, locally hosted, terminal-based OSINT aggregation and analysis system. Hardened against hostile data, environmental escape, and network leakage.

Built with a **Zero-Trust** philosophy: all external data is treated as a potential exploit vector until proven otherwise.

---

## 🚀 Vision
In the modern adversarial landscape, OSINT researchers are often targets of the very systems they investigate. This project provides a "sterile room" environment for scraping and analyzing data from the surface web and darknet (.onion) without compromising the host machine or revealing the researcher's identity.

## 🧱 Key Security Boundaries
- **Container Isolation**: Runs in a rootless Docker container with all capabilities dropped.
- **Network Enforcement**: 100% of traffic is forced through Tor. A built-in IP Kill Switch prevents execution if any leak is detected.
- **Zero-Trust Pipeline**: Every byte goes through:
    1. Chunk Interception (Size limits & Timeout guards)
    2. Magic Byte Validation
    3. In-memory YARA Scan
    4. ClamAV Malware Scan
    5. Strict UTF-8 Validation
    6. Safe HTML Parsing (Script/Object stripping)
    7. Final TUI Sanitization (ANSI/Control character removal)
- **Local AI Analysis**: Connects to a local **Ollama** instance for summarization, ensuring no data ever leaves your machine for processing.
- **Encrypted Storage**: Persistent data is stored in SQLCipher-ready SQLite with a "Secure Burn" command for multi-pass disk wiping.

---

## 🛠️ Requirements
- [Docker Desktop](https://www.docker.com/products/docker-desktop/)
- [Ollama](https://ollama.com/) (for AI features)
- Support for Linux containers (WSL2 on Windows)

## ⚡ Quick Start

1. **Clone the repository**:
   ```bash
   git clone https://github.com/PaarthSuwi/OSINT.git
   cd OSINT
   ```

2. **Launch the environment**:
   ```bash
   docker compose run --rm -it osint_app
   ```

3. **Start Investigating**:
   Once the TUI starts, type commands in the bottom entry bar:
   - `scrape <URL>`: Securely fetch and analyze a target.
   - `ping-ai`: Verify connection to your local Ollama instance.
   - `rotate`: Request a new Tor identity/circuit.
   - `burn`: Irreversibly wipe the database from disk.

---

## 🤝 Contributing
This is an open-source project designed for high-security environments. Contributions are welcome! 
- Please read [CONTRIBUTING.md](./CONTRIBUTING.md) for guidelines.
- Report security vulnerabilities via the process in [SECURITY.md](./SECURITY.md).

## ⚖️ License
Distributed under the **MIT License**. See `LICENSE` for more information.
