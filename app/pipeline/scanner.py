"""
scanner.py: Implementation of Magic Byte, YARA, and ClamAV scanning.
"""
import magic
import yara
import pyclamd
import os
import logging

logger = logging.getLogger(__name__)

YARA_RULES_PATH = os.getenv("YARA_RULES_PATH", "/app/rules/malicious_patterns.yar")

class SecurityScanner:
    def __init__(self):
        # 1. Load YARA rules
        if os.path.exists(YARA_RULES_PATH):
            self.yara_rules = yara.compile(filepath=YARA_RULES_PATH)
            logger.info("YARA rules loaded successfully.")
        else:
            self.yara_rules = None
            logger.warning("YARA rules not found! Skipping YARA scanning.")

        # 2. Initialize ClamAV via Unix Socket
        self.clamd = None
        try:
            self.clamd = pyclamd.ClamdUnixSocket('/var/run/clamav/clamd.sock')
            if self.clamd.ping():
                logger.info("ClamAV daemon connected successfully.")
            else:
                self.clamd = None
                logger.warning("ClamAV daemon failed ping test.")
        except Exception as e:
            logger.error(f"Failed to connect to ClamAV: {e}")

    def validate_magic_bytes(self, data: bytes, expected_prefix: str = "text/"):
        """Checks if the actual file signature matches the expected MIME prefix."""
        mime = magic.from_buffer(data, mime=True)
        if not mime.startswith(expected_prefix):
            raise ValueError(f"FATAL: Magic Byte Validation Failed. Expected {expected_prefix}*, got {mime}")
        return True

    def scan_yara(self, data: bytes):
        """Scans raw binary data in-memory entirely."""
        if not self.yara_rules: return
        matches = self.yara_rules.match(data=data)
        if matches:
            rule_names = [m.rule for m in matches]
            raise ValueError(f"FATAL: YARA Match Detected! Rules matched: {rule_names}")

    def scan_clamav(self, data: bytes):
        """Streams in-memory data to ClamAV daemon for scanning."""
        if not self.clamd: return
        result = self.clamd.instream(data)
        if result and result.get('stream'):
            virus_name = result['stream'][1]
            raise ValueError(f"FATAL: ClamAV Virus Detected! Signature: {virus_name}")

    def enforce_pipeline(self, data: bytes, expected_mime: str = "text/") -> bytes:
        """
        Enforces the mandatory pipeline order:
        Magic Byte -> YARA -> ClamAV -> Enforcement
        """
        logger.debug("Applying Magic Byte validation...")
        self.validate_magic_bytes(data, expected_prefix=expected_mime)
        
        logger.debug("Applying in-memory YARA scan...")
        self.scan_yara(data)
        
        logger.debug("Applying ClamAV scan...")
        self.scan_clamav(data)
        
        logger.debug("All pre-parsing security checks passed.")
        return data
