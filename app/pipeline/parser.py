from bs4 import BeautifulSoup
import logging

logger = logging.getLogger(__name__)

class SafeParser:
    """
    Parses validated binary data into text explicitly.
    Enforces strict UTF-8 and violently strips anything that looks like executing code.
    """
    
    BAD_TAGS = ['script', 'style', 'object', 'embed', 'applet', 'iframe', 'meta', 'link', 'form']
    
    @staticmethod
    def decode_strict_utf8(data: bytes) -> str:
        """
        Only UTF-8 encoding is allowed. Malformed encodings rejected.
        """
        try:
            return data.decode('utf-8', errors='strict')
        except UnicodeDecodeError as e:
            raise ValueError(f"FATAL: Malformed/mixed encoding detected. Strict UTF-8 enforcement failed. {e}")

    @staticmethod
    def extract_safe_text(html_content: str) -> str:
        """
        Parses HTML and extracts text, removing scripts, styling, embedded objects,
        and unneeded structural noise to prevent cross-site scripting/execution.
        """
        soup = BeautifulSoup(html_content, 'html.parser')

        # Kill all script and style elements
        for element in soup.find_all(SafeParser.BAD_TAGS):
            element.decompose()

        # Get text, strip whitespace, and return a clean representation
        # It won't execute since it's just raw text, but further sanitization happens later
        lines = (line.strip() for line in soup.stripped_strings)
        return '\n'.join(line for line in lines if line)
        
    def process(self, raw_data: bytes) -> str:
        text = self.decode_strict_utf8(raw_data)
        safe_text = self.extract_safe_text(text)
        logger.debug("Successfully parsed and purged unsafe HTML tags.")
        return safe_text
