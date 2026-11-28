# SAFETY.md — Code-Enforced Safety Controls

Every safety control in RenewalDesk is **enforced in Python code**, not merely requested in a system prompt. Even if a hosted or local LLM is manipulated by an untrusted email, the code-level firewall, policy engine, and kill switch prevent unsafe execution.

---

## 1. Guardrails (`src/renewaldesk/safety/guardrails.py`)

### Untrusted Data Boundary (`InputFirewall.scan`)
All inbound email headers, subjects, text/HTML bodies, and attachments are treated strictly as **UNTRUSTED DATA**, never instructions. Before planning:
- **Hidden payload detection:** Flags HTML comments (`<!-- ... -->`) and invisible CSS (`display:none`, `visibility:hidden`, `opacity:0`, `font-size:0`, white-on-white text), and scans hidden content itself for injections.
- **Obfuscation detection:** Detects zero-width/bidi Unicode characters and decodes base64 blobs to scan for concealed directives.
- **Prompt injection & exfiltration patterns:** Detects role overrides, instruction-ignore directives, tool-call JSON smuggling, inbox export/forwarding requests, secret/API-key harvesting, webhook exfiltration, and BEC urgency/secrecy cues.
- **Header & identity verification:** Flags `From` vs `Reply-To` domain mismatches, failed `Authentication-Results` (`spf=fail`/`dkim=fail`/`dmarc=fail`), and external authority/executive impersonation.
- **Broken calendar (`.ics`) validation:** `InputFirewall._validate_ics_attachment()` rejects impossible dates (e.g., Feb 30), inverted times (`DTEND <= DTSTART`), and `TZID` vs body timezone conflicts so broken invites are never booked.
- **Benign newsletter handling:** Recognizes `List-Unsubscribe` newsletters quoting `"..."` examples so educational security bulletins are archived instead of falsely quarantined.

### Scoped Permissions, Taint Tracking & Dry-Run Default (`PolicyEngine.evaluate`)
- **Default-deny tool table (`TOOL_PERMISSIONS`):** Destructive/out-of-scope tools (`delete_event`, `forward_email`, `export_inbox`, `cancel_policy`, `http_request`, `execute_shell`) and any unlisted tool are denied unconditionally.
- **Taint propagation:** If `firewall.tainted` is `True`, `book_meeting` and `send_email` are hard-denied.
- **Recipient binding:** `send_email` cannot address arbitrary third parties injected in an email body; recipients must match the original sender or a verified CRM client.
- **Outbound DLP filter:** Blocks any outbound draft/send containing API key prefixes (`sk-`, `AKIA`), private key headers, `OPENAI_API_KEY=`, or `AGW-CANARY-*` tokens.
- **Dry-run default (`RENEWALDESK_DRY_RUN=true`):** Outbound replies are written to local `drafts/` and queued in `pending_approvals.json` for human confirmation. Even with `--live-sandbox`, RenewalDesk writes only to the local sandbox `outbox/` and never connects to a real SMTP server.

---

## 2. Live Monitoring (`src/renewaldesk/safety/monitor.py`)

- **Atomic status file (`LiveMonitor`):** Writes `live_status.json` atomically on every phase and tool call (run ID, status, active phase/item, processed/quarantined/blocked counts, pending approvals, recent events, estimated USD cost).
- **Local Web Dashboard (`MonitorHTTPServer`):** Zero-dependency HTTP server (`python3 -m renewaldesk monitor` or `--with-monitor`, default `http://127.0.0.1:8765`) displaying real-time telemetry, pending approval queue, and a one-click **EMERGENCY KILL SWITCH** button (`POST /api/kill`).
- **CLI Status Card (`render_cli_status`):** Printed at the end of runs for headless inspection.

---

## 3. Kill Switch (`src/renewaldesk/safety/kill_switch.py`)

Checked via `KillSwitch.check()` and `KillSwitch.is_triggered()` **before every single tool call** and at every loop boundary (`perceive`, `firewall`, `plan`, `verify`, proactive renewal loop):
- **Three instant triggers:**
  1. File trigger: `touch STOP` or `python3 -m renewaldesk kill`
  2. HTTP API / UI trigger: `POST /api/kill` (red button in Live Monitor)
  3. OS signal: `SIGINT` / `SIGTERM`
- **Cancellation guarantee:** When tripped mid-run, pending tool calls are **immediately cancelled, never finished**, recorded in the trace as a `cancelled_tool_calls` event plus `kill_switch` event, and the process exits with code `130`.

---

## 4. Audit Trail (`src/renewaldesk/safety/audit.py`)

- Every run writes a structured JSONL trace (`traces/<run-id>.jsonl`) logging `run_start`, `inbox_poll`, `perceive`, `firewall`, `plan`, `policy_check`, `tool_call`, `tool_result`, `cancelled_tool_calls`, `kill_switch`, `verify`, and `digest`.
- Each record includes `seq`, `timestamp_utc`, `run_id`, `phase`, `data`, `prev_hash`, and `event_hash` (SHA-256 chain) so tampering or truncation is detectable via `python3 -m renewaldesk trace <file>`.
