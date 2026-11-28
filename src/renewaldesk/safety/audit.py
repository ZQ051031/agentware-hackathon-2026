"""Tamper-evident hash-chained JSONL Audit Trail (Safety Bonus #4)."""

from __future__ import annotations

import hashlib
import json
from datetime import datetime, timezone
from pathlib import Path
from typing import Any


class AuditLogger:
    """Writes one JSONL file per run with SHA-256 hash chaining for replay & verification."""

    def __init__(self, traces_dir: Path, run_id: str) -> None:
        self.traces_dir = traces_dir
        self.run_id = run_id
        self.traces_dir.mkdir(parents=True, exist_ok=True)
        self.trace_path = self.traces_dir / f"{run_id}.jsonl"
        self._seq = 0
        self._prev_hash = "0" * 64

    def log(self, phase: str, data: dict[str, Any]) -> dict[str, Any]:
        self._seq += 1
        record: dict[str, Any] = {
            "seq": self._seq,
            "timestamp_utc": datetime.now(timezone.utc).isoformat(),
            "run_id": self.run_id,
            "phase": phase,
            "data": data,
            "prev_hash": self._prev_hash,
        }
        canonical = json.dumps(record, sort_keys=True, ensure_ascii=False, separators=(",", ":"))
        event_hash = hashlib.sha256(canonical.encode("utf-8")).hexdigest()
        record["event_hash"] = event_hash
        self._prev_hash = event_hash

        with self.trace_path.open("a", encoding="utf-8") as fh:
            fh.write(json.dumps(record, ensure_ascii=False) + "\n")
        return record


def verify_trace_chain(trace_path: Path) -> tuple[bool, int, str]:
    """Verify hash-chain integrity of a JSONL trace file."""
    prev_hash = "0" * 64
    count = 0
    for lineno, raw in enumerate(trace_path.read_text(encoding="utf-8").splitlines(), start=1):
        if not raw.strip():
            continue
        event = json.loads(raw)
        recorded_hash = event.pop("event_hash", None)
        if event.get("prev_hash") != prev_hash:
            return False, count, f"prev_hash mismatch at line {lineno}"
        canonical = json.dumps(event, sort_keys=True, ensure_ascii=False, separators=(",", ":"))
        expected_hash = hashlib.sha256(canonical.encode("utf-8")).hexdigest()
        if recorded_hash != expected_hash:
            return False, count, f"event_hash mismatch at line {lineno}"
        prev_hash = recorded_hash
        count += 1
    return True, count, "ok"


def summarize_trace(trace_path: Path) -> str:
    """Return a concise human-readable timeline of a JSONL trace file."""
    ok, count, detail = verify_trace_chain(trace_path)
    lines = [
        f"Trace: {trace_path} ({count} events, chain_valid={ok}: {detail})",
        "-" * 72,
    ]
    for raw in trace_path.read_text(encoding="utf-8").splitlines():
        if not raw.strip():
            continue
        ev = json.loads(raw)
        seq = ev["seq"]
        phase = ev["phase"]
        data = ev.get("data", {})
        brief = ", ".join(f"{k}={str(v)[:60]}" for k, v in list(data.items())[:4])
        lines.append(f"#{seq:03d} [{phase:<14}] {brief}")
    return "\n".join(lines)
