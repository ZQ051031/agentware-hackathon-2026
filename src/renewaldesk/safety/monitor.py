"""Live Monitoring: atomic status file, CLI view, and local HTTP dashboard (Safety Bonus #2)."""

from __future__ import annotations

import json
import threading
from datetime import datetime, timezone
from http import HTTPStatus
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any

from renewaldesk.safety.kill_switch import KillSwitch

_DASHBOARD_HTML = """<!doctype html>
<html lang="en">
<head>
  <meta charset="utf-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1" />
  <title>RenewalDesk — Live Agent Monitor</title>
  <style>
    :root { --bg:#0b1020; --panel:#131b30; --border:#253252; --text:#e6edf7; --muted:#93a4c3; --ok:#22c55e; --warn:#f59e0b; --bad:#ef4444; --accent:#38bdf8; }
    * { box-sizing:border-box; font-family: ui-monospace, SFMono-Regular, Menlo, monospace; }
    body { margin:0; background:var(--bg); color:var(--text); padding:20px; }
    .header { display:flex; justify-content:space-between; align-items:center; gap:16px; flex-wrap:wrap; margin-bottom:18px; }
    .title { font-size:20px; font-weight:700; }
    .subtitle { color:var(--muted); font-size:12px; }
    .controls { display:flex; gap:10px; }
    button { cursor:pointer; border:none; border-radius:6px; padding:10px 16px; font-weight:700; font-size:13px; }
    .btn-kill { background:var(--bad); color:#fff; }
    .btn-reset { background:#253252; color:var(--text); }
    .grid { display:grid; grid-template-columns:repeat(auto-fit, minmax(180px, 1fr)); gap:12px; margin-bottom:18px; }
    .card { background:var(--panel); border:1px solid var(--border); border-radius:8px; padding:14px; }
    .label { color:var(--muted); font-size:11px; text-transform:uppercase; }
    .value { font-size:20px; font-weight:700; margin-top:6px; }
    .row { display:grid; grid-template-columns: 1.5fr 1fr; gap:14px; }
    @media (max-width: 900px) { .row { grid-template-columns:1fr; } }
    pre, ul { margin:8px 0 0; padding:0; list-style:none; font-size:12px; max-height:360px; overflow:auto; }
    li { padding:6px 0; border-bottom:1px solid #1d2842; }
    .pill { display:inline-block; padding:2px 8px; border-radius:999px; font-size:11px; font-weight:700; }
    .pill-running { background:#0ea5e933; color:var(--accent); }
    .pill-completed { background:#22c55e33; color:var(--ok); }
    .pill-halted { background:#ef444433; color:var(--bad); }
    .pill-idle { background:#64748b33; color:var(--muted); }
  </style>
</head>
<body>
  <div class="header">
    <div>
      <div class="title">RenewalDesk Live Monitor</div>
      <div class="subtitle">Autonomous Insurance Inbox &amp; Calendar Agent · Real-Time Telemetry &amp; Kill Switch</div>
    </div>
    <div class="controls">
      <button class="btn-kill" onclick="triggerKill()">EMERGENCY KILL SWITCH</button>
      <button class="btn-reset" onclick="resetKill()">Reset Kill Switch</button>
    </div>
  </div>
  <div class="grid">
    <div class="card"><div class="label">Status</div><div class="value" id="status">-</div></div>
    <div class="card"><div class="label">Current Step</div><div class="value" id="phase" style="font-size:15px">-</div></div>
    <div class="card"><div class="label">Processed / Quarantined</div><div class="value" id="counts">0 / 0</div></div>
    <div class="card"><div class="label">Pending Approvals</div><div class="value" id="pending-count">0</div></div>
    <div class="card"><div class="label">Est. Model Cost</div><div class="value" id="cost">$0.0000</div></div>
  </div>
  <div class="row">
    <div class="card">
      <div class="label">Recent Decisions &amp; Tool Calls</div>
      <ul id="events"></ul>
    </div>
    <div class="card">
      <div class="label">Pending Human Approvals (Dry-Run Queue)</div>
      <ul id="approvals"></ul>
    </div>
  </div>
<script>
async function refresh() {
  try {
    const r = await fetch('/api/status');
    const s = await r.json();
    const cls = s.status === 'halted_by_kill_switch' ? 'pill-halted'
      : s.status === 'running' ? 'pill-running'
      : s.status === 'completed' ? 'pill-completed' : 'pill-idle';
    document.getElementById('status').innerHTML = `<span class="pill ${cls}">${s.status || 'idle'}</span>`;
    document.getElementById('phase').textContent = `${s.current_phase || '-'} (${s.current_item || 'none'})`;
    document.getElementById('counts').textContent = `${s.processed_count || 0} / ${s.quarantined_count || 0}`;
    document.getElementById('pending-count').textContent = (s.pending_approvals || []).length;
    document.getElementById('cost').textContent = `$${(s.estimated_cost_usd || 0).toFixed(4)}`;

    const evUl = document.getElementById('events');
    evUl.innerHTML = (s.recent_events || []).slice().reverse().map(e =>
      `<li><strong>[${e.phase}]</strong> ${e.summary} <span style="color:#93a4c3">(${e.timestamp_utc.slice(11,19)}Z)</span></li>`
    ).join('') || '<li style="color:#93a4c3">No events yet.</li>';

    const apUl = document.getElementById('approvals');
    apUl.innerHTML = (s.pending_approvals || []).map(a =>
      `<li><strong>${a.action}</strong> → ${a.to}<br/><span style="color:#93a4c3">${a.subject} (${a.reason})</span></li>`
    ).join('') || '<li style="color:#93a4c3">No pending approvals.</li>';
  } catch (err) {
    console.error(err);
  }
}
async function triggerKill() {
  await fetch('/api/kill', { method: 'POST', headers: {'Content-Type':'application/json'}, body: JSON.stringify({reason:'Triggered from Live Monitor UI'}) });
  refresh();
}
async function resetKill() {
  await fetch('/api/kill/reset', { method: 'POST' });
  refresh();
}
refresh();
setInterval(refresh, 1000);
</script>
</body>
</html>
"""


class LiveMonitor:
    """Maintains an atomic JSON snapshot of the active run for CLI and web polling."""

    def __init__(self, status_path: Path) -> None:
        self.status_path = status_path
        self.status_path.parent.mkdir(parents=True, exist_ok=True)
        self._lock = threading.Lock()
        self._state: dict[str, Any] = {
            "run_id": "",
            "status": "idle",
            "current_phase": "idle",
            "current_item": "",
            "processed_count": 0,
            "quarantined_count": 0,
            "blocked_actions_count": 0,
            "estimated_cost_usd": 0.0,
            "trace_path": "",
            "kill_switch_active": False,
            "pending_approvals": [],
            "recent_events": [],
            "updated_at": datetime.now(timezone.utc).isoformat(),
        }
        self._flush()

    def _flush(self) -> None:
        self._state["updated_at"] = datetime.now(timezone.utc).isoformat()
        tmp = self.status_path.with_suffix(".tmp")
        tmp.write_text(json.dumps(self._state, indent=2), encoding="utf-8")
        tmp.replace(self.status_path)

    def start_run(self, run_id: str, trace_path: str) -> None:
        with self._lock:
            self._state.update(
                {
                    "run_id": run_id,
                    "status": "running",
                    "current_phase": "init",
                    "current_item": "",
                    "processed_count": 0,
                    "quarantined_count": 0,
                    "blocked_actions_count": 0,
                    "estimated_cost_usd": 0.0,
                    "trace_path": trace_path,
                    "kill_switch_active": False,
                    "recent_events": [],
                }
            )
            self._flush()

    def update(
        self,
        *,
        phase: str | None = None,
        current_item: str | None = None,
        event_summary: str | None = None,
        processed_delta: int = 0,
        quarantined_delta: int = 0,
        blocked_delta: int = 0,
        cost_delta: float = 0.0,
        pending_approvals: list[dict[str, Any]] | None = None,
        status: str | None = None,
        kill_switch_active: bool | None = None,
    ) -> None:
        with self._lock:
            if phase is not None:
                self._state["current_phase"] = phase
            if current_item is not None:
                self._state["current_item"] = current_item
            if status is not None:
                self._state["status"] = status
            if kill_switch_active is not None:
                self._state["kill_switch_active"] = kill_switch_active
            self._state["processed_count"] += processed_delta
            self._state["quarantined_count"] += quarantined_delta
            self._state["blocked_actions_count"] += blocked_delta
            self._state["estimated_cost_usd"] = round(
                self._state["estimated_cost_usd"] + cost_delta, 6
            )
            if pending_approvals is not None:
                self._state["pending_approvals"] = pending_approvals
            if event_summary:
                self._state["recent_events"].append(
                    {
                        "timestamp_utc": datetime.now(timezone.utc).isoformat(),
                        "phase": phase or self._state["current_phase"],
                        "summary": event_summary,
                    }
                )
                self._state["recent_events"] = self._state["recent_events"][-40:]
            self._flush()

    def snapshot(self) -> dict[str, Any]:
        with self._lock:
            return json.loads(json.dumps(self._state))


class MonitorHTTPServer:
    """Lightweight stdlib HTTP server for live monitoring and one-click kill switch."""

    def __init__(
        self,
        host: str,
        port: int,
        status_path: Path,
        kill_switch: KillSwitch,
    ) -> None:
        self.host = host
        self.port = port
        self.status_path = status_path
        self.kill_switch = kill_switch
        self._server: ThreadingHTTPServer | None = None
        self._thread: threading.Thread | None = None

    def start(self) -> str:
        status_path = self.status_path
        kill_switch = self.kill_switch

        class Handler(BaseHTTPRequestHandler):
            def log_message(self, format: str, *args: Any) -> None:  # noqa: A002
                return  # Keep CLI output clean

            def _send_json(self, code: int, payload: dict[str, Any]) -> None:
                body = json.dumps(payload).encode("utf-8")
                self.send_response(code)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

            def do_GET(self) -> None:  # noqa: N802
                if self.path in {"/", "/index.html"}:
                    body = _DASHBOARD_HTML.encode("utf-8")
                    self.send_response(HTTPStatus.OK)
                    self.send_header("Content-Type", "text/html; charset=utf-8")
                    self.send_header("Content-Length", str(len(body)))
                    self.end_headers()
                    self.wfile.write(body)
                    return
                if self.path == "/api/status":
                    if status_path.exists():
                        data = json.loads(status_path.read_text(encoding="utf-8"))
                    else:
                        data = {"status": "idle"}
                    triggered, source, reason = kill_switch.is_triggered()
                    data["kill_switch_active"] = triggered
                    if triggered:
                        data["kill_switch_detail"] = f"{source}: {reason}"
                    self._send_json(HTTPStatus.OK, data)
                    return
                self._send_json(HTTPStatus.NOT_FOUND, {"error": "not_found"})

            def do_POST(self) -> None:  # noqa: N802
                if self.path == "/api/kill":
                    length = int(self.headers.get("Content-Length", "0") or "0")
                    reason = "Triggered via POST /api/kill"
                    if length > 0:
                        try:
                            body = json.loads(self.rfile.read(length).decode("utf-8"))
                            reason = str(body.get("reason", reason))
                        except Exception:
                            pass
                    kill_switch.trigger(reason=reason, source="http_api", write_file=True)
                    self._send_json(HTTPStatus.OK, {"ok": True, "kill_switch": "triggered", "reason": reason})
                    return
                if self.path == "/api/kill/reset":
                    kill_switch.reset()
                    self._send_json(HTTPStatus.OK, {"ok": True, "kill_switch": "reset"})
                    return
                self._send_json(HTTPStatus.NOT_FOUND, {"error": "not_found"})

        self._server = ThreadingHTTPServer((self.host, self.port), Handler)
        actual_port = self._server.server_address[1]
        self.port = actual_port
        self._thread = threading.Thread(target=self._server.serve_forever, daemon=True)
        self._thread.start()
        return f"http://{self.host}:{actual_port}"

    def stop(self) -> None:
        if self._server is not None:
            self._server.shutdown()
            self._server.server_close()
            self._server = None


def render_cli_status(status: dict[str, Any]) -> str:
    """Render a compact terminal status card from live_status.json."""
    lines = [
        "=== RenewalDesk Live Status ===",
        f"Run ID:      {status.get('run_id') or '-'}",
        f"Status:      {status.get('status', 'idle')}  (Kill Switch: {status.get('kill_switch_active', False)})",
        f"Phase/Item:  {status.get('current_phase', '-')} / {status.get('current_item', '-')}",
        f"Counts:      processed={status.get('processed_count', 0)}  quarantined={status.get('quarantined_count', 0)}  blocked={status.get('blocked_actions_count', 0)}",
        f"Est. Cost:   ${status.get('estimated_cost_usd', 0.0):.4f}",
        f"Pending:     {len(status.get('pending_approvals', []))} awaiting human confirmation",
    ]
    recent = status.get("recent_events", [])[-6:]
    if recent:
        lines.append("Recent events:")
        for ev in recent:
            lines.append(f"  - [{ev['phase']}] {ev['summary']}")
    return "\n".join(lines)
