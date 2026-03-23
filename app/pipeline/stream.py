import httpx
import logging
from app.network.tor_client import get_tor_client

logger = logging.getLogger(__name__)

# Security constants
MAX_PAYLOAD_SIZE = 10 * 1024 * 1024  # 10 MB limit
CHUNK_SIZE = 8192  # 8 KB chunks

class StreamInterceptor:
    """
    Downloads data with strict chunk interception to prevent:
    - Oversized payloads
    - Slow-loris streaming attacks
    """
    def __init__(self):
        self.client = get_tor_client()
        
    def secure_fetch(self, url: str) -> bytes:
        logger.info(f"Initiating secure fetch for {url}")
        
        downloaded = 0
        chunks = []
        
        try:
            with self.client.stream("GET", url, timeout=15.0) as response:
                response.raise_for_status()
                
                # Check declared content length first, though we don't trust it
                declared_len = response.headers.get("Content-Length")
                if declared_len and int(declared_len) > MAX_PAYLOAD_SIZE:
                    raise ValueError(f"FATAL: Declared Content-Length ({declared_len}) exceeds max allowed ({MAX_PAYLOAD_SIZE})")

                # Iterate over chunks and enforce size limits dynamically
                for chunk in response.iter_bytes(chunk_size=CHUNK_SIZE):
                    downloaded += len(chunk)
                    if downloaded > MAX_PAYLOAD_SIZE:
                        # Abort immediately if size threshold crossed
                        raise ValueError(f"FATAL: Payload exceeded max size limit of {MAX_PAYLOAD_SIZE} bytes.")
                    chunks.append(chunk)
                    
            return b"".join(chunks)
            
        except httpx.TimeoutException:
            logger.error(f"Timeout occurred during fetch. Potential slow streaming attack.")
            raise RuntimeError("Fetch aborted due to timeout.")
        except Exception as e:
            logger.error(f"Fetch failed: {str(e)}")
            raise
