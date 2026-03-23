import re
import unicodedata

class Sanitizer:
    """
    The absolute final layer before any string touches the Terminal or Database.
    Removes ANSI escape codes, terminal manipulation sequences, and normalizes Unicode.
    """
    
    # Matches 7-bit and 8-bit C1 ANSI sequences
    ANSI_ESCAPE = re.compile(r"""
        \x1B  # ESC
        (?:   # 7-bit C1 Fe (except CSI)
            [@-Z\\-_]
        |     # or [ for CSI, followed by a control sequence
            \[
            [0-?]*  # Parameter bytes
            [ -/]*  # Intermediate bytes
            [@-~]   # Final byte
        )
    """, re.VERBOSE)

    # Control characters (keep newline and tab, remove everything else below 32)
    CONTROL_CHARS = re.compile(r'[\x00-\x08\x0b-\x0c\x0e-\x1f\x7f]')

    @classmethod
    def strip_ansi(cls, text: str) -> str:
        """Removes all ANSI escape sequences"""
        return cls.ANSI_ESCAPE.sub('', text)

    @classmethod
    def strip_controls(cls, text: str) -> str:
        """Removes non-printable control characters except standard whitespace"""
        return cls.CONTROL_CHARS.sub('', text)

    @classmethod
    def normalize_unicode(cls, text: str) -> str:
        """Normalizes Unicode to prevent homoglyph/encoding manipulation attacks"""
        return unicodedata.normalize('NFKC', text)

    @classmethod
    def sanitize(cls, text: str) -> str:
        """
        Runs the full sanitization pipeline.
        Must be run directly before display or storage.
        """
        if not text:
            return ""
        text = cls.strip_ansi(text)
        text = cls.strip_controls(text)
        text = cls.normalize_unicode(text)
        return text
