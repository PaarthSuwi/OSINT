import httpx
import logging
import os

logger = logging.getLogger(__name__)

# This connects to the host's normal network, bypassing Tor, 
# because Ollama runs locally on the host machine.
# host.docker.internal works in Docker Desktop
OLLAMA_URL = os.getenv("OLLAMA_URL", "http://host.docker.internal:11434")

# MAX 10KB context window sent to local AI model to prevent buffer explosion
MAX_AI_CONTEXT_SIZE = 10000 

class LocalAIClient:
    def __init__(self):
        # We explicitly DO NOT use the Tor client here.
        # This is a direct localhost bound connection restricted entirely to 11434.
        self.client = httpx.Client(timeout=120.0)

    def ping(self) -> bool:
        try:
            r = self.client.get(f"{OLLAMA_URL}/api/version")
            r.raise_for_status()
            logger.info(f"Connected to local Ollama AI: {r.json()}")
            return True
        except Exception as e:
            logger.warning(f"Failed to connect to local Ollama instance: {e}")
            return False

    def summarize(self, sanitized_data: str) -> str:
        """
        Generates a summary using a locally hosted LLM.
        Input MUST be sanitized Strings only.
        """
        if not sanitized_data:
            return "No data provided."

        # Size enforce prior to submission
        if len(sanitized_data) > MAX_AI_CONTEXT_SIZE:
            logger.warning(f"Truncating AI payload from {len(sanitized_data)} to {MAX_AI_CONTEXT_SIZE} bytes.")
            sanitized_data = sanitized_data[:MAX_AI_CONTEXT_SIZE] + "...[TRUNCATED]"

        payload = {
            "model": "llama3",  # Configurable model
            "prompt": (
                "You are an OSINT Intelligence Analyst. "
                "Provide a concise summary of the key entities, indicators, and events found in this data. "
                "Focus on actionable facts.\n\n"
                f"DATA:\n{sanitized_data}"
            ),
            "stream": False
        }

        try:
            logger.info(f"Submitting {len(sanitized_data)} bytes to Local AI for summarization.")
            response = self.client.post(f"{OLLAMA_URL}/api/generate", json=payload)
            response.raise_for_status()
            result = response.json()
            return result.get("response", "AI returned empty response.")
        except Exception as e:
            logger.error(f"Local AI Summarization failed: {e}")
            return f"[!] Summarization failed: {e}"
