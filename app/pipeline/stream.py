"""Chunked HTTP stream interceptor with SSRF protection, redirect validation, and robots.txt checks."""

from __future__ import annotations

from dataclasses import dataclass, field
import logging
from urllib.parse import urljoin, urlsplit
from urllib.robotparser import RobotFileParser
import httpx

from app.network.ssrf import ResolverFunc, validate_url
from app.network.tor_client import DEFAULT_PUBLIC_USER_AGENT, RateLimiter, get_http_client

logger = logging.getLogger(__name__)

MAX_PAYLOAD_SIZE = 10 * 1024 * 1024  # 10 MB limit
CHUNK_SIZE = 8192  # 8 KB chunks
MAX_REDIRECTS = 5
REDIRECT_STATUSES = {301, 302, 303, 307, 308}


class RobotsDisallowedError(ValueError):
    """Raised when a target URL is disallowed by the site's robots.txt policy."""


@dataclass
class FetchResult:
    """Structured result of a guarded HTTP fetch."""

    url: str
    final_url: str
    status_code: int
    headers: dict[str, str]
    content_type: str
    body: bytes
    redirects: list[str] = field(default_factory=list)
    robots_allowed: bool = True


class StreamInterceptor:
    """
    Downloads public HTTP(S) resources safely with:
    - SSRF validation on initial URL and every redirect hop
    - Polite rate limiting and explicit User-Agent
    - Optional robots.txt enforcement
    - Strict Content-Length and streaming byte limits
    """

    def __init__(
        self,
        *,
        use_tor: bool = False,
        rate_limit_seconds: float = 0.5,
        respect_robots: bool = True,
        max_payload_size: int = MAX_PAYLOAD_SIZE,
        timeout: float = 15.0,
        user_agent: str | None = None,
        resolver: ResolverFunc | None = None,
        client: httpx.Client | None = None,
    ):
        self.use_tor = use_tor
        self.respect_robots = respect_robots
        self.max_payload_size = max_payload_size
        self.timeout = timeout
        self.user_agent = user_agent or DEFAULT_PUBLIC_USER_AGENT
        self.resolver = resolver
        self.rate_limiter = RateLimiter(min_interval_seconds=rate_limit_seconds)
        self._owns_client = client is None
        self.client = client or get_http_client(
            use_tor=use_tor,
            timeout=timeout,
            user_agent=self.user_agent,
        )
        self._robots_cache: dict[str, RobotFileParser | None] = {}

    def close(self) -> None:
        if self._owns_client and self.client is not None:
            self.client.close()

    def _origin(self, url: str) -> str:
        parts = urlsplit(url)
        return f"{parts.scheme.lower()}://{parts.netloc.lower()}"

    def _fetch_robots_parser(self, origin: str) -> RobotFileParser | None:
        if origin in self._robots_cache:
            return self._robots_cache[origin]

        robots_url = f"{origin}/robots.txt"
        try:
            res = self._stream_once(robots_url, max_bytes=512 * 1024)
            if res.status_code == 200:
                rp = RobotFileParser()
                rp.parse(res.body.decode("utf-8", errors="replace").splitlines())
                self._robots_cache[origin] = rp
                return rp
        except Exception as exc:
            logger.debug("robots.txt unavailable at %s (%s); treating as unrestricted.", robots_url, exc)

        self._robots_cache[origin] = None
        return None

    def is_allowed_by_robots(self, url: str) -> bool:
        """Check whether fetching `url` is allowed by the origin's robots.txt."""
        parts = urlsplit(url)
        if parts.path == "/robots.txt":
            return True
        rp = self._fetch_robots_parser(self._origin(url))
        if rp is None:
            return True
        return rp.can_fetch(self.user_agent, url)

    def _stream_once(self, url: str, *, max_bytes: int | None = None) -> FetchResult:
        limit = max_bytes if max_bytes is not None else self.max_payload_size
        validate_url(
            url, allow_onion=self.use_tor, skip_dns=self.use_tor, resolver=self.resolver
        )
        self.rate_limiter.wait()

        downloaded = 0
        chunks: list[bytes] = []
        try:
            with self.client.stream("GET", url, timeout=self.timeout) as response:
                declared_len = response.headers.get("Content-Length")
                if declared_len is not None:
                    try:
                        if int(declared_len) > limit:
                            raise ValueError(
                                f"FATAL: Declared Content-Length ({declared_len}) exceeds max allowed ({limit})"
                            )
                    except ValueError as exc:
                        if "FATAL:" in str(exc):
                            raise

                for chunk in response.iter_bytes(chunk_size=CHUNK_SIZE):
                    downloaded += len(chunk)
                    if downloaded > limit:
                        raise ValueError(
                            f"FATAL: Payload exceeded max size limit of {limit} bytes."
                        )
                    chunks.append(chunk)

                headers = {k: v for k, v in response.headers.items()}
                content_type = response.headers.get("Content-Type", "")
                return FetchResult(
                    url=url,
                    final_url=str(response.url),
                    status_code=response.status_code,
                    headers=headers,
                    content_type=content_type,
                    body=b"".join(chunks),
                )
        except httpx.TimeoutException as exc:
            logger.error("Timeout occurred during fetch of %s.", url)
            raise RuntimeError("Fetch aborted due to timeout.") from exc

    def fetch_response(self, url: str, *, check_robots: bool = True) -> FetchResult:
        """Fetch an HTTP(S) URL with SSRF checks, safe redirect following, and optional robots.txt enforcement."""
        current_url = url
        redirects: list[str] = []
        robots_allowed = True

        for hop in range(MAX_REDIRECTS + 1):
            validate_url(
                current_url,
                allow_onion=self.use_tor,
                skip_dns=self.use_tor,
                resolver=self.resolver,
            )

            if check_robots and self.respect_robots:
                if not self.is_allowed_by_robots(current_url):
                    raise RobotsDisallowedError(
                        f"Blocked by robots.txt policy for {current_url} (User-Agent: {self.user_agent})."
                    )

            result = self._stream_once(current_url)
            if result.status_code in REDIRECT_STATUSES and "location" in {
                k.lower() for k in result.headers
            }:
                location = next(
                    v for k, v in result.headers.items() if k.lower() == "location"
                )
                next_url = urljoin(current_url, location)
                if hop >= MAX_REDIRECTS:
                    raise ValueError(f"Exceeded maximum redirects ({MAX_REDIRECTS}) starting at {url}.")
                redirects.append(next_url)
                current_url = next_url
                continue

            if result.status_code >= 400:
                raise httpx.HTTPStatusError(
                    f"HTTP {result.status_code} fetching {current_url}",
                    request=httpx.Request("GET", current_url),
                    response=httpx.Response(result.status_code, headers=result.headers, content=result.body),
                )

            result.url = url
            result.final_url = current_url
            result.redirects = redirects
            result.robots_allowed = robots_allowed
            return result

        raise ValueError(f"Redirect loop detected for {url}.")

    def secure_fetch(self, url: str, *, check_robots: bool = True) -> bytes:
        """Fetch raw response bytes securely (backward-compatible helper)."""
        return self.fetch_response(url, check_robots=check_robots).body
