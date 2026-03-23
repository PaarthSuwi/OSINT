import httpx
import random
import time

TOR_PROXY = "socks5h://127.0.0.1:9050"
TOR_CONTROL_PORT = 9051

USER_AGENTS = [
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/120.0.0.0 Safari/537.36",
    "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/119.0.0.0 Safari/537.36",
    "Mozilla/5.0 (X11; Linux x86_64; rv:109.0) Gecko/20100101 Firefox/115.0", # Tor Browser baseline
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64; rv:109.0) Gecko/20100101 Firefox/121.0"
]

def get_tor_client() -> httpx.Client:
    """Returns an httpx client configured to exclusively route through Tor."""
    headers = {
        "User-Agent": random.choice(USER_AGENTS),
        "Accept": "text/html,application/xhtml+xml,application/xml;q=0.9,image/avif,image/webp,*/*;q=0.8",
        "Accept-Language": "en-US,en;q=0.5",
        "Connection": "keep-alive",
        "Upgrade-Insecure-Requests": "1"
    }
    
    return httpx.Client(
        proxy="socks5h://127.0.0.1:9050",
        headers=headers,
        timeout=30.0,
        verify=True  # Always verify TLS
    )

def jitter_delay(min_ms: int = 500, max_ms: int = 2500):
    """Enforces non-uniform jittered delays between requests."""
    delay = random.uniform(min_ms / 1000.0, max_ms / 1000.0)
    time.sleep(delay)

def rotate_tor_identity():
    """Signals Tor via ControlPort to request a new circuit (NEWNYM)."""
    # Note: Requires stem library or raw socket connection to 9051
    # Simple socket implementation to avoid extra dependencies:
    import socket
    try:
        s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        s.connect(("127.0.0.1", TOR_CONTROL_PORT))
        # No authentication if cookie auth works locally, else need to implement auth
        s.sendall(b'AUTHENTICATE ""\r\n') 
        resp = s.recv(1024)
        if b"250 OK" in resp:
            s.sendall(b'SIGNAL NEWNYM\r\n')
            resp = s.recv(1024)
            if b"250 OK" not in resp:
                raise RuntimeError("Failed to signal NEWNYM")
        s.close()
    except Exception as e:
        print(f"[!] Warning: Could not rotate Tor identity - {e}")
