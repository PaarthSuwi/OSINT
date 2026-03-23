from textual.app import App, ComposeResult
from textual.widgets import Header, Footer, Input, Log, Static
from textual.containers import Horizontal, Vertical
from textual.css.query import NoMatches
import logging
import sys

logger = logging.getLogger(__name__)

class TuiLogHandler(logging.Handler):
    """Custom standard logging handler that routes messages directly to the Textual Log widget."""
    def __init__(self, log_widget: Log):
        super().__init__()
        self.log_widget = log_widget
        self.setFormatter(logging.Formatter("%(asctime)s - [%(levelname)s] - %(message)s", "%H:%M:%S"))

    def emit(self, record):
        msg = self.format(record)
        # Call from thread safe method in textual if needed
        self.log_widget.app.call_from_thread(self.log_widget.write_line, msg)


class OsintSecureApp(App):
    """The central strictly-split TUI application."""
    
    CSS = """
    Screen {
        layout: vertical;
    }
    #main_container {
        height: 1fr;
    }
    #sidebar {
        width: 30;
        dock: left;
        border-right: solid green;
    }
    #viewer {
        height: 1fr;
        padding: 1;
        overflow-y: auto;
        border-bottom: solid green;
    }
    #command_input {
        dock: bottom;
    }
    Log {
        height: 1fr;
        color: lime;
    }
    """

    BINDINGS = [
        ("d", "toggle_dark", "Toggle dark mode"),
        ("q", "quit", "Quit System")
    ]

    def __init__(self, command_callback):
        super().__init__()
        self.command_callback = command_callback

    def compose(self) -> ComposeResult:
        yield Header(show_clock=True)
        with Horizontal(id="main_container"):
            with Vertical(id="sidebar"):
                yield Log(id="security_log", highlight=True)
            with Vertical():
                yield Static("System Ready. All strict execution environments enforced.", id="viewer")
                yield Input(placeholder="COMMAND> (e.g., scrape http://example.onion, burn, summarize)", id="command_input")
        yield Footer()

    def on_mount(self) -> None:
        """Called when app starts."""
        self.title = "OSINT Zero-Trust Terminal"
        self.theme = "textual-dark"
        
        # Attach our custom logging handler to the root logger
        sec_log = self.query_one("#security_log", Log)
        handler = TuiLogHandler(sec_log)
        logging.getLogger().addHandler(handler)
        logging.getLogger().setLevel(logging.INFO)
        
        logger.info("Initializing Zero-Trust boundaries...")
        
    async def on_input_submitted(self, message: Input.Submitted) -> None:
        """Handles command ingestion."""
        command_str = message.value.strip()
        if not command_str:
            return
            
        # Clear input box
        inp = self.query_one("#command_input", Input)
        inp.value = ""
        
        logger.info(f"USER_EXEC: {command_str}")
        
        # Pass to external controller asynchronously
        viewer = self.query_one("#viewer", Static)
        try:
            # We treat the text returned as strictly safe (already passed pipeline)
            safe_result = await self.command_callback(command_str)
            viewer.update(safe_result)
        except Exception as e:
            logger.error(f"COMMAND FAILED: {str(e)}")
            viewer.update(f"[!] SYSTEM HALT ON COMMAND: {e}")
