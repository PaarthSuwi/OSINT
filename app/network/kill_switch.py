"""Tor IP kill-switch and network posture verification."""

from __future__ import annotations

import logging
import os
from typing import Any
import httpx
from .tor_client import get_tor_client

logger = logging.getLogger(__name__)

CHECK_URL = "https://api.ipify.org"


def is_tor_enabled(cli_tor: bool = False) -> bool:
    """Return True when Tor isolation mode is explicitly requested via flag or env."""
    if cli_tor:
        return True
    return os.getenv("OSINT_USE_TOR", "").strip().lower() in {"1", "true", "yes", "on"}


def verify_tor_routing(
    tor_client: httpx.Client | None = None,
    direct_client: httpx.Client | None = None,
) -> bool:
    """
    CRITICAL PRE-EXECUTION CHECK when Tor mode is active.
    Fetches IP via Tor, verifies direct IP fetch does not match Tor IP.
    Halts immediately if Tor fails or an IP leak is detected.
    """
    logger.info("Initializing Tor IP Kill Switch routine...")

    own_tor = tor_client is None
    own_direct = direct_client is None
    t_client = tor_client or get_tor_client()
    d_client = direct_client or httpx.Client(timeout=10.0, trust_env=False)

    try:
        try:
            tor_response = t_client.get(CHECK_URL, timeout=15.0)
            tor_response.raise_for_status()
            tor_ip = tor_response.text.strip()
        except Exception as exc:
            raise RuntimeError(f"FATAL: Tor routing is failing! Error: {exc}") from exc

        try:
            direct_response = d_client.get(CHECK_URL)
            direct_ip = direct_response.text.strip()
        except httpx.RequestError:
            direct_ip = "FAILED_DIRECT_BLOCKED"
            logger.info("Direct connection blocked by environment.")

        if direct_ip == tor_ip:
            raise RuntimeError(
                "FATAL SECURITY BREACH: IP Leak detected! "
                f"Tor IP ({tor_ip}) matches Direct IP ({direct_ip}). "
                "Halting immediately to prevent exposure."
            )

        logger.info("Kill Switch Passed. Tor IP: %s***. Direct IP status: %s", tor_ip[:5], direct_ip)
        return True
    finally:
        if own_tor:
            t_client.close()
        if own_direct:
            d_client.close()


def verify_network_posture(use_tor: bool = False) -> dict[str, Any]:
    """Verify the active network mode: strict Tor kill-switch or polite SSRF-guarded public mode."""
    if use_tor:
        verify_tor_routing()
        return {"mode": "tor", "tor_enforced": True, "ssrf_protection": True}
    logger.info("Running in passive public-web reconnaissance mode (SSRF guard + rate limit active).")
    return {"mode": "public-passive", "tor_enforced": False, "ssrf_protection": True}
