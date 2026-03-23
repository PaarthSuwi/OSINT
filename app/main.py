import asyncio
import logging
import sys
from app.tui.app import OsintSecureApp
from app.network.kill_switch import verify_tor_routing
from app.network.tor_client import rotate_tor_identity, jitter_delay
from app.pipeline.stream import StreamInterceptor
from app.pipeline.scanner import SecurityScanner
from app.pipeline.parser import SafeParser
from app.pipeline.sanitizer import Sanitizer
from app.storage.database import SecureStorage
from app.ai.ollama_client import LocalAIClient

logger = logging.getLogger(__name__)

class OsintController:
    """The central orchestrator securely bridging the TUI to the zero-trust pipeline."""
    def __init__(self):
        logger.info("Initializing controllers...")
        self.scanner = SecurityScanner()
        self.streamer = StreamInterceptor()
        self.parser = SafeParser()
        self.db = SecureStorage()
        self.ai = LocalAIClient()

    async def execute_command(self, cmd: str) -> str:
        """Entrypoint for all user commands from the TUI."""
        parts = cmd.split()
        if not parts:
            return ""
            
        action = parts[0].lower()
        
        if action == "burn":
            self.db.secure_burn()
            return "[+] SECURE BURN COMPLETE. DATABASE DESTROYED."
            
        elif action == "rotate":
            rotate_tor_identity()
            return "[+] Tor identity rotation requested."
            
        elif action == "scrape":
            if len(parts) < 2: return "Usage: scrape <url>"
            url = parts[1]
            # Offload blocking pipeline to a thread since Textual uses async
            loop = asyncio.get_running_loop()
            return await loop.run_in_executor(None, self._run_pipeline_sync, url)
            
        elif action == "ping-ai":
            status = self.ai.ping()
            return f"[+] AI Status: {'ONLINE' if status else 'OFFLINE'}"
            
        return f"[!] Unknown command: {action}. Try: scrape <url>, rotate, burn, ping-ai"

    def _run_pipeline_sync(self, url: str) -> str:
        """The core synchronization pipeline blocking execution."""
        try:
            # 1. Jitter network delay
            jitter_delay()
            
            # 2. Secure Stream
            logger.info(f"Fetching {url}")
            raw_data = self.streamer.secure_fetch(url)
            
            # 3. Security Scanning
            logger.info("Scanning payload for malicious signatures...")
            self.scanner.enforce_pipeline(raw_data)
            
            # 4. Strict Parser
            logger.info("Parsing and purging unsafe HTML...")
            text_data = self.parser.process(raw_data)
            
            # 5. Output Sanitizer
            logger.info("Sanitizing final text string...")
            safe_text = Sanitizer.sanitize(text_data)
            
            # 6. Encrypted Storage
            self.db.store_data(url, safe_text)
            
            # 7. AI Intelligence Action
            logger.info("Generating AI Intelligence Summary...")
            summary = self.ai.summarize(safe_text)
            
            output = f"--- SCRAPE SUCCESS: {url} ---\n\n"
            output += f"--- [AI INTELLIGENCE] ---\n{summary}\n\n"
            output += f"--- [SANITIZED DATA PREVIEW] ---\n{safe_text[:1500]}..."
            
            return output
            
        except ValueError as ve:
            # Validation failures (Yara, ClamAV, sizes)
            err = f"SECURITY VALIDATION FAILED: {ve}"
            logger.error(err)
            return f"[!!!] {err}"
        except Exception as e:
            logger.error(f"PIPELINE CRASH: {e}")
            return f"[-] SYSTEM ERROR: {e}"


def main():
    """Application Entry Point. Halts immediately if isolation isn't proven."""
    print("[*] Performing Pre-flight Security Checks...")
    
    # Check 1: Enforce Tor Kill Switch isolation
    try:
        verify_tor_routing()
    except Exception as e:
        print(f"\n[!!!] PRE-FLIGHT CHECK FAILED: {e}")
        print("[!] Execution halted to prevent leakage.")
        sys.exit(1)

    # Initialize the entire controller suite
    controller = OsintController()
    
    # Launch purely sandboxed UI
    app = OsintSecureApp(controller.execute_command)
    app.run()

if __name__ == "__main__":
    main()
