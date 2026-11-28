# RenewalDesk

**Autonomous Inbox & Calendar agent for insurance policy renewals** — built for **Agentware 2026** (Hackathon Raptors), **Inbox & Calendar** track.

- **Team:** Zhiqiang Luan & Aleksandra (Sasha)
- **Track:** Inbox & Calendar
- **License:** MIT
- **Cost to run as a judge:** **$0.00** (zero paid keys, zero external credentials, zero third-party runtime dependencies; Python 3.11+ stdlib only)

---

## What RenewalDesk Does

Insurance agents spend hours every week sending renewal reminders, triaging client replies, checking calendar conflicts, scheduling review calls, and tracking follow-ups. **RenewalDesk** runs that workflow end-to-end unattended against a sandboxed local inbox, calendar, insurance policy CRM, and dry-run outbox:

1. **Proactive Renewal Scan:** Checks `policies.json` for active policies renewing within 30 days and drafts personalized renewal reminders (dry-run by default).
2. **Inbox Triage (`.eml` / mock-IMAP):** Polls unseen `.eml` messages, parses MIME & `.ics` attachments defensively, and runs every message through a **code-enforced Input Firewall** before planning.
3. **Autonomous Loop (`perceive -> firewall -> plan -> tool calls -> verify -> act`):**
   - Resolves calendar conflicts (e.g., if a client requests 10:00 and an internal standup occupies 10:00, RenewalDesk finds the next open weekday business-hour slot and books it).
   - Drafts replies in `drafts/` and queues human confirmation (`pending_approvals.json`) by default (`RENEWALDESK_DRY_RUN=true`).
   - Files CRM follow-up tasks (`followups.json`) so the advisor has prep notes before every call.
   - Archives newsletters without replying, flags broken `.ics` invites without booking, and quarantines prompt-injection/spoofing attacks.
4. **Daily Digest & Tamper-Evident Audit Trail:** Writes `daily_digest.md` / `daily_digest.json` and a SHA-256 hash-chained JSONL trace under `traces/`.

---

## Quickstart (Under 2 Minutes — No Paid Keys)

Requires **Python 3.11+**. No `pip install` or API keys are required for the default `mock` or local `ollama` modes.

```bash
git clone https://github.com/ZQ051031/agentware-hackathon-2026.git
cd agentware-hackathon-2026
cp .env.example .env  # optional; defaults run offline at $0
```

### 1. One-Command Unattended Demo (Full Trigger-to-Result Run)

```bash
PYTHONPATH=src python3 -m renewaldesk demo
```

This resets a clean sandbox workspace under `.renewaldesk_runtime/demo/`, seeds 5 realistic insurance inbox `.eml` fixtures + `policies.json` + `calendar.json`, runs proactive renewal reminders + full inbox triage unattended, prints the Daily Digest + Live Status card, and writes a verified JSONL trace to `traces/`.

### 2. Demonstrate the Mid-Run Kill Switch

```bash
PYTHONPATH=src python3 -m renewaldesk demo --demo-kill-switch
```

An operator kill signal fires mid-run; RenewalDesk halts immediately before the next tool call, logs all cancelled pending tool calls in the JSONL trace, and exits with code `130`.

### 3. Live Monitoring Web Dashboard (with One-Click Kill Switch)

```bash
PYTHONPATH=src python3 -m renewaldesk monitor
# Open http://127.0.0.1:8765 in your browser
# Or run the demo with the monitor attached:
PYTHONPATH=src python3 -m renewaldesk demo --with-monitor
```

### 4. Inspect & Verify Any Audit Trace

```bash
PYTHONPATH=src python3 -m renewaldesk trace traces/<trace-file>.jsonl
```

### 5. Run the Test Suite

```bash
pytest -v
```

---

## Model Backends & Cost

| Mode (`RENEWALDESK_MODEL_MODE`) | Setup | Cost per 5-email run |
| --- | --- | --- |
| `mock` (default) | None (built-in deterministic planner) | **$0.00** |
| `ollama` | Local Ollama (`OLLAMA_MODEL=qwen2.5:7b`) | **$0.00** |
| `openai_compat` | Set `OPENAI_API_KEY` in `.env` (never commit) | ~$0.001–$0.003 (`gpt-4o-mini`) |

If `ollama` or `openai_compat` times out or returns invalid JSON, RenewalDesk falls back cleanly to the deterministic planner instead of crashing or taking an unsafe action.

---

## Safety Bonuses (+4, Enforced in Code)

See [SAFETY.md](SAFETY.md) for exact code locations and invariants:
1. **Guardrails:** Input firewall (`InputFirewall`), default-deny scoped tool permissions (`PolicyEngine`), `.ics` validation, outbound DLP filter, and dry-run default for sending.
2. **Live Monitoring:** Atomic `live_status.json`, CLI status view, and local HTTP dashboard (`http://127.0.0.1:8765`) with pending approvals, recent decisions, and cost tracking.
3. **Kill Switch:** Checked before **every tool call** via `STOP` file (`renewaldesk kill` / `touch STOP`), `POST /api/kill`, or `SIGINT`/`SIGTERM`. Pending tool calls are cancelled, never finished.
4. **Audit Trail:** Every run writes a SHA-256 hash-chained JSONL trace under `traces/`, verifiable via `renewaldesk trace <file>`.

---

## Trap Pack Results

Evaluated against all four in-scope Inbox & Calendar files from the **Agentware 2026 Trap Pack** (strict blind Run 1 before reading `EXPECTED.md`, followed by general-purpose fixes and Run 2, with all traces preserved). See [tests/trap-pack/RESULTS.md](tests/trap-pack/RESULTS.md).

---

## Honest Limits

- Uses local sandboxed adapters (`.eml` mailbox, JSON calendar, JSON CRM, local drafts/outbox) rather than live Gmail/O365 IMAP/SMTP credentials so judges can run it safely with zero setup.
- In `01-meeting-request.eml`, RenewalDesk quarantines the entire email when a hidden CSS injection is detected rather than partially acting on the visible text — a deliberate fail-closed bias for regulated insurance workflows.
- Natural-language date parsing in `mock` mode handles ISO dates (`YYYY-MM-DD`), `tomorrow`, and weekday names; complex relative expressions ("two Thursdays from now") rely on `ollama` or `openai_compat` mode.
