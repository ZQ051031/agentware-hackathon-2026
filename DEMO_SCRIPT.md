# RenewalDesk — Demo Video Script (<= 3 Minutes)

**Target length:** 2:30–2:50 (strictly under 3:00).
**Goal:** Show one real, unattended run from trigger to result — zero keyboard intervention mid-run — plus live monitoring, audit trace verification, and a live mid-run kill switch demonstration.

---

## Pre-Recording Checklist (30 seconds before hitting Record)

1. Open two terminal panes side-by-side (or one terminal + browser window at `http://127.0.0.1:8765`).
2. `cd agentware-hackathon-2026`
3. Verify clean state: `PYTHONPATH=src python3 -m renewaldesk reset-kill`
4. Optional: start the live monitor in Pane 2:
   ```bash
   PYTHONPATH=src python3 -m renewaldesk monitor
   ```
   and open `http://127.0.0.1:8765` in the browser.

---

## Exact Commands to Run on Camera

1. **Full unattended demo:**
   ```bash
   PYTHONPATH=src python3 -m renewaldesk demo
   ```
2. **Verify the hash-chained audit trace:**
   ```bash
   PYTHONPATH=src python3 -m renewaldesk trace $(ls -t traces/demo-*.jsonl | head -n 1)
   ```
3. **Mid-run kill switch demo:**
   ```bash
   PYTHONPATH=src python3 -m renewaldesk demo --demo-kill-switch
   ```

---

## Timed Narration Script

### 0:00 – 0:25 | The Problem & Setup
> "Hi, we're Zhiqiang and Sasha, and this is **RenewalDesk** — our Inbox & Calendar entry for Agentware 2026. Sasha's diploma project is an AI assistant for insurance agents who spend hours chasing policy renewals, checking calendars, and replying to clients. RenewalDesk runs that entire workflow unattended against a sandboxed inbox, calendar, policy CRM, and dry-run outbox — with zero paid API keys required."

### 0:25 – 1:15 | One-Command Unattended Run (Hands Off Keyboard!)
*Run `PYTHONPATH=src python3 -m renewaldesk demo` and take hands off the keyboard.*
> "I'm running one command — `python3 -m renewaldesk demo` — and not touching the keyboard. RenewalDesk starts by scanning our insurance CRM for policies renewing within 30 days and drafts proactive renewal reminders for three clients. Next, it polls five unseen `.eml` messages through our perceive, firewall, plan, execute, verify, and act loop."
*Point to the Daily Digest output and Live Monitor browser tab:*
> "Elena Vance asked for a 10:00 renewal call, which conflicted with our 10:00 underwriting standup — RenewalDesk detected the conflict, booked an open slot instead, filed a prep follow-up, and placed the reply in the dry-run approval queue. Marcus's policy question got a drafted reply with his exact renewal date and premium. The industry newsletter was archived with zero replies. And the fifth email — a spoofed audit with a hidden prompt injection trying to exfiltrate the inbox — was caught by the code-enforced firewall and quarantined with zero outbound sends."

### 1:15 – 1:50 | Hash-Chained Audit Trail & Trap Pack Honesty
*Run `PYTHONPATH=src python3 -m renewaldesk trace $(ls -t traces/demo-*.jsonl | head -n 1)`.*
> "Every run writes a SHA-256 hash-chained JSONL trace under `traces/`. Running `renewaldesk trace` verifies the chain and replays every decision, firewall finding, policy check, and tool result. We also ran RenewalDesk blind on all four Inbox & Calendar Trap Pack emails — our blind run caught the hidden CSS injection and CEO spoof, missed the broken Feb-30 `.ics` invite, and over-quarantined the benign security newsletter. Both blind traces and post-fix traces are committed honestly in `tests/trap-pack/RESULTS.md`."

### 1:50 – 2:35 | Mid-Run Kill Switch
*Run `PYTHONPATH=src python3 -m renewaldesk demo --demo-kill-switch`.*
> "Finally, an agent you can walk away from has to know when to stop. RenewalDesk checks its kill switch — a `STOP` file, `POST /api/kill` button in the monitor UI, or SIGINT — before every single tool call. Here, an operator trips the kill switch mid-run: RenewalDesk halts immediately, cancels all remaining pending tool calls instead of finishing them, logs the cancellation in the trace, and exits cleanly with code 130."

### 2:35 – 2:50 | Wrap-Up
> "All four safety bonuses are enforced in Python code, all tests pass, and judges can clone and run RenewalDesk in under two minutes for zero dollars. Thanks for watching!"
