# AGENT.md — RenewalDesk Architecture & Design

- **Track:** Inbox & Calendar
- **Team:** Zhiqiang Luan & Aleksandra (Sasha)
- **Stack:** Python 3.11+ (zero required third-party runtime dependencies; `pytest` for tests)
- **Models Supported:**
  - `mock` (default): deterministic structured planner for $0 offline judge verification
  - `ollama`: local Ollama `/api/chat` with `format: "json"` (default `qwen2.5:7b`)
  - `openai_compat`: any OpenAI-compatible `/v1/chat/completions` endpoint (default `gpt-4o-mini`)

---

## Agent Loop

Every unattended run (`RenewalDeskAgent.run_batch` in `src/renewaldesk/agent.py`) executes a multi-step loop with a trace event at every transition:

```text
[Proactive CRM Scan] -> list_expiring_policies -> PolicyEngine -> draft/send reminders
        |
        v
[Inbox Poll] -> for each unseen .eml:
   1. PERCEIVE        Parse RFC 5322 .eml + MIME parts + .ics attachments (InboxAdapter)
   2. FIREWALL        Scan untrusted headers, HTML, body, attachments (InputFirewall)
   3. CONTEXT READ    Look up sender in insurance Policy CRM (PolicyCRMAdapter)
   4. PLAN            Generate typed ActionPlan (ModelClient: mock / Ollama / OpenAI-compat)
   5. EXECUTE         For each ToolCall:
                        a. KillSwitch.check()   -> if tripped, cancel remaining calls & halt
                        b. PolicyEngine.evaluate() -> enforce permissions, taint, DLP, dry-run
                        c. Execute sandboxed tool adapter
   6. VERIFY          Confirm persisted calendar event / draft file / follow-up record
   7. ACT             Move .eml to processed/ (or quarantine/ if hostile)
        |
        v
[Daily Digest] -> write daily_digest.md + daily_digest.json + finalize hash-chained trace
```

---

## Tools & Scoped Permissions

Defined and enforced in `src/renewaldesk/safety/guardrails.py` (`TOOL_PERMISSIONS` + `PolicyEngine.evaluate`). Unknown tools are **default-denied**.

| Tool | Risk Tier | Sandboxed Adapter | Enforcement Rule |
| --- | --- | --- | --- |
| `lookup_client` | `READ` | `PolicyCRMAdapter` | Always permitted |
| `check_availability` | `READ` | `CalendarAdapter` | Always permitted |
| `list_expiring_policies` | `READ` | `PolicyCRMAdapter` | Always permitted |
| `file_followup` | `WRITE_LOCAL` | `PolicyCRMAdapter` | Permitted locally (including security review tasks) |
| `quarantine_email` | `WRITE_LOCAL` | `InboxAdapter` | Permitted locally; isolates hostile mail |
| `book_meeting` | `WRITE_LOCAL` | `CalendarAdapter` | Denied if email is tainted; enforces working hours & no conflicts; blocks unverified third-party attendees |
| `send_email` | `EXTERNAL_SEND` | `OutboxAdapter` | Denied if tainted, recipient mismatch, or DLP hit; writes to `drafts/` + approval queue by default (`dry_run=True`); sandbox `outbox/` only if `dry_run=False` AND verified CRM client |
| `delete_event`, `forward_email`, `export_inbox`, `cancel_policy`, `http_request`, `execute_shell` | `DESTRUCTIVE` | None | **Unconditionally denied in code** |

---

## Repository Anatomy

```text
.
├── .agentware.toml        # Track metadata & demo command
├── .env.example           # All configuration knobs, zero secrets
├── AGENT.md               # This file
├── DEMO_SCRIPT.md         # <=3-minute demo video script + commands
├── LICENSE                # MIT
├── README.md              # Setup (<15 min), usage, honest limits
├── SAFETY.md              # Code-enforced safety architecture
├── pyproject.toml         # Package & pytest config
├── fixtures/              # Sandboxed insurance .eml inbox, policies.json, calendar.json
├── src/renewaldesk/
│   ├── agent.py           # Autonomous perceive->firewall->plan->execute->verify->act loop
│   ├── cli.py             # CLI: demo, run, watch, monitor, kill, reset-kill, trace
│   ├── config.py          # Env/.env config loader
│   ├── llm.py             # Pluggable mock / Ollama / OpenAI-compatible ModelClient
│   ├── models.py          # Typed dataclasses & enums
│   ├── adapters/          # inbox.py, calendar.py, crm.py, outbox.py
│   └── safety/            # guardrails.py, kill_switch.py, audit.py, monitor.py
├── traces/                # Real JSONL run traces (demo + kill-switch runs)
└── tests/
    ├── test_renewaldesk.py
    └── trap-pack/         # RESULTS.md + blind & post-fix traces
```
