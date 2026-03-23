import httpx
import logging
from .tor_client import get_tor_client

logger = logging.getLogger(__name__)

# Primary validation IP
CHECK_URL = "https://api.ipify.org"

def verify_tor_routing():
    """
    CRITICAL PRE-EXECUTION CHECK.
    Fetches IP via Tor. Attempts direct IP fetch.
    If direct IP fetch succeeds and matches Tor IP, execution HALTS immediately.
    """
    logger.info("Initializing IP Kill Switch routine...")
    
    # 1. Attempt Tor IP fetch
    tor_client = get_tor_client()
    try:
        tor_response = tor_client.get(CHECK_URL, timeout=15.0)
        tor_response.raise_for_status()
        tor_ip = tor_response.text.strip()
    except Exception as e:
        raise RuntimeError(f"FATAL: Tor routing is failing! Error: {e}")
        
    # 2. Attempt Direct IP fetch
    # This *should* fail if our Docker-level firewall/isolation is working
    direct_client = httpx.Client(timeout=10.0)
    try:
        direct_response = direct_client.get(CHECK_URL)
        direct_ip = direct_response.text.strip()
    except httpx.RequestError:
        # Expected behavior: Direct traffic is blocked
        direct_ip = "FAILED_DIRECT_BLOCKED"
        logger.info("Direct connection correctly blocked by environment.")
        
    # 3. Rule Enforcement
    if direct_ip == tor_ip:
        raise RuntimeError(
            f"FATAL SECURITY BREACH: IP Leak detected! "
            f"Tor IP ({tor_ip}) matches Direct IP ({direct_ip}). "
            f"Halting immediately to prevent exposure."
        )
        
    logger.info(f"Kill Switch Passed. Tor IP: {tor_ip[:5]}***. Direct IP status: {direct_ip}")
    return True
