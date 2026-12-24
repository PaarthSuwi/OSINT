"""Textual TUI frontend with safe Rich-text rendering and thread-safe logging."""

from __future__ import annotations

import logging
import threading
from typing import Awaitable, Callable

try:
    from rich.text import Text
    from textual.app import App, ComposeResult
    from textual.containers import Horizontal, Vertical
    from textual.widgets import Footer, Header, Input, Log, Static

    TEXTUAL_AVAILABLE = True
except ImportError:  # pragma: no cover - optional TUI dependency
    TEXTUAL_AVAILABLE = False
    App = object  # type: ignore
    ComposeResult = object  # type: ignore
    Text = None  # type: ignore

logger = logging.getLogger(__name__)


class TuiLogHandler(logging.Handler):
    """Thread-safe logging handler routing logs to the Textual Log widget."""

    def __init__(self, log_widget: "Log", app_thread_id: int):
        super().__init__()
        self.log_widget = log_widget
        self.app_thread_id = app_thread_id
        self.setFormatter(logging.Formatter("%(asctime)s - [%(levelname)s] - %(message)s", "%H:%M:%S"))

    def emit(self, record: logging.LogRecord) -> None:
        msg = self.format(record)
        try:
            if threading.get_ident() == self.app_thread_id:
                self.log_widget.write_line(msg)
            else:
                self.log_widget.app.call_from_thread(self.log_widget.write_line, msg)
        except Exception:
            pass


if TEXTUAL_AVAILABLE:

    class OsintSecureApp(App):
        """Strictly-split TUI application for passive OSINT inspection."""

        CSS = """
        Screen {
            layout: vertical;
        }
        #main_container {
            height: 1fr;
        }
        #sidebar {
            width: 34;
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
            ("q", "quit", "Quit System"),
        ]

        def __init__(self, command_callback: Callable[[str], Awaitable[str]]):
            super().__init__()
            self.command_callback = command_callback
            self._app_thread_id = threading.get_ident()

        def compose(self) -> ComposeResult:
            yield Header(show_clock=True)
            with Horizontal(id="main_container"):
                with Vertical(id="sidebar"):
                    yield Log(id="security_log", highlight=True)
                with Vertical():
                    yield Static(
                        "System Ready. Passive public OSINT & zero-trust pipeline active.\n"
                        "Type 'help' for commands.",
                        id="viewer",
                    )
                    yield Input(
                        placeholder="COMMAND> scrape <url> | audit <domain> | dns <domain> | tls <host> | rdap <domain> | history | help",
                        id="command_input",
                    )
            yield Footer()

        def on_mount(self) -> None:
            self.title = "OSINT Zero-Trust Terminal"
            self.theme = "textual-dark"
            self._app_thread_id = threading.get_ident()

            sec_log = self.query_one("#security_log", Log)
            handler = TuiLogHandler(sec_log, self._app_thread_id)
            logging.getLogger().addHandler(handler)
            logging.getLogger().setLevel(logging.INFO)
            logger.info("Zero-Trust passive OSINT boundaries initialized.")

        async def on_input_submitted(self, message: Input.Submitted) -> None:
            command_str = message.value.strip()
            if not command_str:
                return

            inp = self.query_one("#command_input", Input)
            inp.value = ""

            logger.info("USER_EXEC: %s", command_str)
            viewer = self.query_one("#viewer", Static)
            try:
                safe_result = await self.command_callback(command_str)
                # Render as plain Text so untrusted square brackets cannot trigger Rich markup parsing
                viewer.update(Text(safe_result))
            except Exception as exc:
                logger.error("COMMAND FAILED: %s", exc)
                viewer.update(Text(f"[!] SYSTEM HALT ON COMMAND: {exc}"))

else:

    class OsintSecureApp:  # type: ignore
        """Placeholder when textual is not installed."""

        def __init__(self, command_callback):
            raise RuntimeError(
                "Textual is not installed. Install requirements (pip install textual) or use CLI subcommands."
            )
