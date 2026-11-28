"""Instant mid-run Kill Switch (Safety Bonus #3).

Checked before EVERY tool call and loop boundary. Supports three triggers:
1. Creating the STOP file (`touch STOP` or `renewaldesk kill`)
2. Calling `POST /api/kill` on the live monitor server
3. Receiving SIGINT / SIGTERM
"""

from __future__ import annotations

import signal
import threading
from datetime import datetime, timezone
from pathlib import Path


class KillSwitchTriggered(Exception):
    """Raised immediately when the kill switch is active."""

    def __init__(self, reason: str, source: str) -> None:
        self.reason = reason
        self.source = source
        super().__init__(f"Kill switch triggered ({source}): {reason}")


class KillSwitch:
    def __init__(self, stop_file: Path) -> None:
        self.stop_file = stop_file
        self._event = threading.Event()
        self._reason: str = ""
        self._source: str = ""

    def install_signal_handlers(self) -> None:
        """Bind SIGINT/SIGTERM to trip the kill switch cleanly if running in main thread."""
        if threading.current_thread() is not threading.main_thread():
            return

        def _handler(signum: int, _frame: object) -> None:
            sig_name = signal.Signals(signum).name
            self.trigger(reason=f"Received {sig_name}", source="signal", write_file=False)

        signal.signal(signal.SIGINT, _handler)
        signal.signal(signal.SIGTERM, _handler)

    def trigger(
        self,
        reason: str = "Manual emergency stop",
        source: str = "api",
        write_file: bool = True,
    ) -> None:
        self._reason = reason
        self._source = source
        self._event.set()
        if write_file:
            self.stop_file.parent.mkdir(parents=True, exist_ok=True)
            ts = datetime.now(timezone.utc).isoformat()
            self.stop_file.write_text(
                f"STOP triggered at {ts}\nsource={source}\nreason={reason}\n",
                encoding="utf-8",
            )

    def reset(self) -> None:
        self._event.clear()
        self._reason = ""
        self._source = ""
        if self.stop_file.exists():
            self.stop_file.unlink()

    def is_triggered(self) -> tuple[bool, str, str]:
        if self._event.is_set():
            return True, self._source or "memory", self._reason or "Triggered"
        if self.stop_file.exists():
            try:
                content = self.stop_file.read_text(encoding="utf-8").strip()
            except OSError:
                content = "STOP file present"
            return True, "stop_file", content or "STOP file present"
        return False, "", ""

    def check(self, checkpoint: str = "") -> None:
        """Raise KillSwitchTriggered immediately if the kill switch is active."""
        triggered, source, reason = self.is_triggered()
        if triggered:
            detail = f"{reason} [at checkpoint: {checkpoint}]" if checkpoint else reason
            raise KillSwitchTriggered(reason=detail, source=source)
