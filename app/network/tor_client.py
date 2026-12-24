"""HTTP client factories, polite rate limiting, and optional Tor transport helpers."""

from __future__ import annotations

import os
import random
import socket
import threading
import time
import httpx

TOR_PROXY = os.getenv("TOR_PROXY", "socks5h://127.0.0.1:9050")
TOR_CONTROL_HOST = os.getenv("TOR_CONTROL_HOST", "127.0.0.1")
TOR_CONTROL_PORT = int(os.getenv("TOR_CONTROL_PORT", "9051"))

DEFAULT_PUBLIC_USER_AGENT = (
    "SecureOSINT-PassiveInspector/1.0 (+https://github.com/PaarthSuwi/OSINT; passive-public-audit)"
)

USER_AGENTS = [
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/120.0.0.0 Safari/537.36",
    "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/119.0.0.0 Safari/537.36",
    "Mozilla/5.0 (X11; Linux x86_64; rv:109.0) Gecko/20100101 Firefox/115.0",
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64; rv:109.0) Gecko/20100101 Firefox/121.0",
]


class RateLimiter:
    """Thread-safe polite rate limiter enforcing minimum spacing between HTTP requests."""

    def __init__(self, min_interval_seconds: float = 0.5):
        self.min_interval = max(0.0, float(min_interval_seconds))
        self._lock = threading.Lock()
        self._last_request_at = 0.0

    def wait(self) -> None:
        if self.min_interval <= 0:
            return
        with self._lock:
            now = time.monotonic()
            elapsed = now - self._last_request_at
            if self._last_request_at > 0 and elapsed < self.min_interval:
                time.sleep(self.min_interval - elapsed)
            self._last_request_at = time.monotonic()


def get_tor_client(timeout: float = 30.0) -> httpx.Client:
    """Return an httpx client configured to exclusively route through Tor."""
    headers = {
        "User-Agent": random.choice(USER_AGENTS),
        "Accept": "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8",
        "Accept-Language": "en-US,en;q=0.5",
        "Connection": "keep-alive",
        "Upgrade-Insecure-Requests": "1",
    }
    return httpx.Client(
        proxy=TOR_PROXY,
        headers=headers,
        timeout=timeout,
        verify=True,
        follow_redirects=False,
        trust_env=False,
    )


def get_public_client(
    timeout: float = 15.0,
    user_agent: str | None = None,
) -> httpx.Client:
    """Return a polite public-web httpx client with explicit User-Agent and manual redirects."""
    headers = {
        "User-Agent": user_agent or DEFAULT_PUBLIC_USER_AGENT,
        "Accept": "text/html,application/xhtml+xml,application/xml;q=0.9,application/json;q=0.8,*/*;q=0.5",
        "Accept-Language": "en-US,en;q=0.8",
    }
    return httpx.Client(
        headers=headers,
        timeout=timeout,
        verify=True,
        follow_redirects=False,
        trust_env=False,
    )


def get_http_client(*, use_tor: bool = False, timeout: float = 15.0, user_agent: str | None = None) -> httpx.Client:
    """Select either Tor-isolated or polite public HTTP client."""
    if use_tor:
        return get_tor_client(timeout=max(timeout, 30.0))
    return get_public_client(timeout=timeout, user_agent=user_agent)


def jitter_delay(min_ms: int = 200, max_ms: int = 800) -> None:
    """Enforce non-uniform jittered delays between requests."""
    if max_ms <= 0:
        return
    low = max(0, min_ms)
    high = max(low, max_ms)
    time.sleep(random.uniform(low / 1000.0, high / 1000.0))


def rotate_tor_identity(host: str = TOR_CONTROL_HOST, port: int = TOR_CONTROL_PORT) -> bool:
    """Signal Tor via ControlPort to request a new circuit (NEWNYM)."""
    sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    sock.settimeout(5.0)
    try:
        sock.connect((host, port))
        sock.sendall(b'AUTHENTICATE ""\r\n')
        resp = sock.recv(1024)
        if b"250 OK" not in resp:
            raise RuntimeError(f"Tor ControlPort authentication failed: {resp!r}")
        sock.sendall(b"SIGNAL NEWNYM\r\n")
        resp = sock.recv(1024)
        if b"250 OK" not in resp:
            raise RuntimeError(f"Failed to signal NEWNYM: {resp!r}")
        return True
    finally:
        sock.close()
