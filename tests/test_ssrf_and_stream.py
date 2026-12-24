"""Tests for SSRF protection, StreamInterceptor, and Tor kill-switch behavior."""

from __future__ import annotations

import httpx
import pytest

from app.network.kill_switch import is_tor_enabled, verify_network_posture, verify_tor_routing
from app.network.ssrf import SSRFError, is_blocked_ip, validate_url
from app.pipeline.stream import RobotsDisallowedError, StreamInterceptor


def _public_resolver(hostname: str, port: int) -> list[str]:
    return ["93.184.216.34"]


@pytest.mark.parametrize(
    "bad_url",
    [
        "http://localhost/admin",
        "http://127.0.0.1:8080/",
        "http://[::1]/",
        "http://10.0.0.1/internal",
        "http://172.16.5.4/",
        "http://192.168.1.10/",
        "http://169.254.169.254/latest/meta-data/",
        "http://100.64.0.1/",
        "http://[::ffff:127.0.0.1]/",
        "http://[::ffff:169.254.169.254]/",
        "http://metadata.google.internal/computeMetadata/v1/",
        "http://2130706433/",
        "http://0x7f000001/",
        "file:///etc/passwd",
        "ftp://example.org/file",
        "javascript:alert(1)",
        "http://user:pass@example.org/",
        "http://example.onion/",
    ],
)
def test_ssrf_blocks_unsafe_targets(bad_url: str):
    with pytest.raises(SSRFError):
        validate_url(bad_url, allow_onion=False, resolver=_public_resolver)


def test_ssrf_blocks_domain_resolving_to_private_ip():
    def bad_dns(host: str, port: int) -> list[str]:
        return ["93.184.216.34", "10.20.30.40"]

    with pytest.raises(SSRFError, match="Blocked non-public IP"):
        validate_url("https://rebind.example.org/test", resolver=bad_dns)


def test_ssrf_allows_public_url_and_optional_onion():
    res = validate_url("https://example.org/path", resolver=_public_resolver)
    assert res.hostname == "example.org"
    assert res.resolved_ips == ["93.184.216.34"]

    onion = validate_url("http://duckduckgogg42xjoc72x3sjasowoarfbgcmvfimaftt6twagswzczad.onion/", allow_onion=True)
    assert onion.hostname.endswith(".onion")

    blocked, _ = is_blocked_ip("8.8.8.8")
    assert blocked is False


def test_stream_interceptor_blocks_ssrf_redirect():
    def handler(request: httpx.Request) -> httpx.Response:
        if str(request.url) == "https://public.example.org/robots.txt":
            return httpx.Response(200, text="User-agent: *\nAllow: /\n")
        if str(request.url) == "https://public.example.org/redir":
            return httpx.Response(302, headers={"Location": "http://169.254.169.254/latest"})
        return httpx.Response(404)

    client = httpx.Client(transport=httpx.MockTransport(handler))
    streamer = StreamInterceptor(rate_limit_seconds=0.0, resolver=_public_resolver, client=client)
    with pytest.raises(SSRFError):
        streamer.fetch_response("https://public.example.org/redir")
    client.close()


def test_stream_interceptor_enforces_robots_and_size_limit():
    def handler(request: httpx.Request) -> httpx.Response:
        url = str(request.url)
        if url == "https://example.org/robots.txt":
            return httpx.Response(200, text="User-agent: *\nDisallow: /private/\n")
        if url == "https://example.org/public":
            return httpx.Response(200, text="<html><body>Hello public</body></html>", headers={"Content-Type": "text/html"})
        if url == "https://example.org/huge":
            return httpx.Response(200, content=b"A" * 2048, headers={"Content-Length": "2048"})
        return httpx.Response(404)

    client = httpx.Client(transport=httpx.MockTransport(handler))
    streamer = StreamInterceptor(
        rate_limit_seconds=0.0,
        max_payload_size=1024,
        resolver=_public_resolver,
        client=client,
    )

    with pytest.raises(RobotsDisallowedError):
        streamer.fetch_response("https://example.org/private/secret")

    ok = streamer.fetch_response("https://example.org/public")
    assert b"Hello public" in ok.body

    with pytest.raises(ValueError, match="Content-Length"):
        streamer.fetch_response("https://example.org/huge", check_robots=False)
    client.close()


def test_kill_switch_and_public_posture(monkeypatch):
    monkeypatch.delenv("OSINT_USE_TOR", raising=False)
    assert is_tor_enabled(False) is False
    assert is_tor_enabled(True) is True
    assert verify_network_posture(use_tor=False)["mode"] == "public-passive"

    tor_ok = httpx.Client(
        transport=httpx.MockTransport(lambda req: httpx.Response(200, text="185.220.101.1"))
    )
    direct_leak = httpx.Client(
        transport=httpx.MockTransport(lambda req: httpx.Response(200, text="185.220.101.1"))
    )
    with pytest.raises(RuntimeError, match="IP Leak detected"):
        verify_tor_routing(tor_client=tor_ok, direct_client=direct_leak)

    direct_diff = httpx.Client(
        transport=httpx.MockTransport(lambda req: httpx.Response(200, text="203.0.113.5"))
    )
    assert verify_tor_routing(tor_client=tor_ok, direct_client=direct_diff) is True
    tor_ok.close()
    direct_leak.close()
    direct_diff.close()
