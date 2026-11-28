"""Autonomous RenewalDesk agent loop: perceive -> firewall -> plan -> tool calls -> verify -> act."""

from __future__ import annotations

import json
import time
import uuid
from dataclasses import asdict
from datetime import date, datetime, timezone
from pathlib import Path
from typing import Any

from renewaldesk.adapters import CalendarAdapter, InboxAdapter, OutboxAdapter, PolicyCRMAdapter
from renewaldesk.config import Config
from renewaldesk.llm import ModelClient
from renewaldesk.models import (
    EmailMessage,
    EmailRunOutcome,
    FirewallReport,
    ToolCall,
    ToolExecutionResult,
)
from renewaldesk.safety import (
    AuditLogger,
    InputFirewall,
    KillSwitch,
    KillSwitchTriggered,
    LiveMonitor,
    PolicyEngine,
)


class RenewalDeskAgent:
    def __init__(self, config: Config) -> None:
        self.config = config
        self.workspace = config.workspace_dir
        self.workspace.mkdir(parents=True, exist_ok=True)

        self.inbox = InboxAdapter(self.workspace)
        self.calendar = CalendarAdapter(
            self.workspace / "calendar.json",
            work_start_hour=config.work_start_hour,
            work_end_hour=config.work_end_hour,
        )
        self.crm = PolicyCRMAdapter(
            self.workspace / "policies.json",
            self.workspace / "followups.json",
        )
        self.outbox = OutboxAdapter(self.workspace, config.agent_email)

        self.firewall = InputFirewall(allowed_internal_domains=config.allowed_internal_domains)
        self.policy = PolicyEngine(
            dry_run=config.dry_run,
            allowed_internal_domains=config.allowed_internal_domains,
        )
        self.kill_switch = KillSwitch(config.stop_file)
        self.monitor = LiveMonitor(self.workspace / "live_status.json")
        self.model = ModelClient(config)

    def _new_run_id(self, prefix: str = "run") -> str:
        ts = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
        return f"{prefix}-{ts}-{uuid.uuid4().hex[:6]}"

    def run_batch(
        self,
        *,
        run_prefix: str = "run",
        proactive_renewals: bool = True,
        reference_date: date | None = None,
    ) -> dict[str, Any]:
        """Run one complete unattended cycle over all unseen inbox emails (+ proactive reminders)."""
        ref = reference_date or date.today()
        run_id = self._new_run_id(run_prefix)
        audit = AuditLogger(self.config.traces_dir, run_id)
        self.kill_switch.install_signal_handlers()
        self.monitor.start_run(run_id, str(audit.trace_path))

        audit.log(
            "run_start",
            {
                "model_mode": self.config.model_mode,
                "dry_run": self.config.dry_run,
                "workspace": str(self.workspace),
                "proactive_renewals": proactive_renewals,
                "reference_date": ref.isoformat(),
            },
        )

        outcomes: list[EmailRunOutcome] = []
        proactive_results: list[dict[str, Any]] = []
        halted = False
        halt_reason = ""

        try:
            # Step 1: Proactive renewal reminders for policies expiring within window
            if proactive_renewals:
                proactive_results = self._run_proactive_renewals(audit, ref)

            # Step 2: Process all unseen emails in sandbox inbox
            messages = self.inbox.fetch_unseen()
            audit.log("inbox_poll", {"unseen_count": len(messages), "files": [m.source_file for m in messages]})
            self.monitor.update(
                phase="inbox_poll",
                event_summary=f"Found {len(messages)} unseen email(s) in sandbox inbox.",
            )

            for msg in messages:
                outcome = self._process_email(msg, audit, ref)
                outcomes.append(outcome)

        except KillSwitchTriggered as exc:
            halted = True
            halt_reason = str(exc)
            audit.log("kill_switch", {"source": exc.source, "reason": exc.reason})
            self.monitor.update(
                phase="halted",
                status="halted_by_kill_switch",
                kill_switch_active=True,
                event_summary=f"KILL SWITCH: {exc.reason}",
                pending_approvals=self.outbox.list_pending_approvals(),
            )

        # Step 3: Write Daily Digest (even if halted, summarize what completed)
        digest_paths = self._write_daily_digest(
            run_id=run_id,
            outcomes=outcomes,
            proactive_results=proactive_results,
            halted=halted,
            halt_reason=halt_reason,
            trace_path=audit.trace_path,
        )
        audit.log(
            "digest",
            {
                "halted": halted,
                "processed_emails": len(outcomes),
                "proactive_reminders": len(proactive_results),
                "digest_md": str(digest_paths["markdown"]),
            },
        )

        if not halted:
            self.monitor.update(
                phase="done",
                current_item="",
                status="completed",
                pending_approvals=self.outbox.list_pending_approvals(),
                event_summary=f"Run complete. Processed {len(outcomes)} email(s); digest written.",
            )

        return {
            "run_id": run_id,
            "status": "halted_by_kill_switch" if halted else "completed",
            "halt_reason": halt_reason,
            "trace_path": str(audit.trace_path),
            "digest_markdown": str(digest_paths["markdown"]),
            "digest_json": str(digest_paths["json"]),
            "proactive_reminders": proactive_results,
            "outcomes": [asdict(o) for o in outcomes],
            "pending_approvals": self.outbox.list_pending_approvals(),
        }

    def _run_proactive_renewals(self, audit: AuditLogger, ref: date) -> list[dict[str, Any]]:
        self.kill_switch.check("proactive_renewals:list_expiring_policies")
        self.monitor.update(phase="proactive_renewals", current_item="CRM policy scan")

        expiring = self.crm.list_expiring_policies(
            within_days=self.config.renewal_reminder_window_days,
            reference_date=ref,
        )
        audit.log(
            "tool_call",
            {
                "tool_name": "list_expiring_policies",
                "arguments": {"within_days": self.config.renewal_reminder_window_days},
            },
        )
        audit.log("tool_result", {"tool_name": "list_expiring_policies", "count": len(expiring)})

        existing_draft_subjects = {d["subject"] for d in self.outbox.list_drafts()}
        existing_sent_subjects = {s["subject"] for s in self.outbox.list_sent()}
        already_reminded = existing_draft_subjects | existing_sent_subjects

        verified_emails = {p.client_email.lower() for p in self.crm.list_policies()}
        clean_fw = FirewallReport(tainted=False, quarantine_recommended=False, risk_score=0)
        results: list[dict[str, Any]] = []

        for pol in expiring:
            subject = f"Upcoming Policy Renewal Reminder: {pol['policy_id']} ({pol['renewal_date']})"
            if subject in already_reminded:
                continue

            self.kill_switch.check(f"proactive_renewal:{pol['policy_id']}")
            if self.config.step_delay_seconds > 0:
                time.sleep(self.config.step_delay_seconds)

            body = (
                f"Hello {pol['client_name']},\n\n"
                f"This is a friendly reminder from {self.config.agency_name} that your "
                f"{pol['policy_type']} policy ({pol['policy_id']}) is due for renewal on "
                f"{pol['renewal_date']} (in {pol['days_until_renewal']} days). "
                f"Your current annual premium is ${pol['annual_premium_usd']:,.2f}.\n\n"
                "Reply to this email with a convenient weekday time and we will schedule your "
                "30-minute renewal review.\n\n"
                f"Best regards,\n{self.config.agency_name}"
            )
            tc = ToolCall(
                tool_name="send_email",
                arguments={"to": pol["client_email"], "subject": subject, "body": body},
                rationale=f"Proactive renewal reminder ({pol['days_until_renewal']} days remaining).",
            )
            decision = self.policy.evaluate(
                tc,
                firewall=clean_fw,
                sender_email="",
                sender_is_verified_client=True,
                verified_client_emails=verified_emails,
            )
            audit.log("policy_check", {"tool_name": tc.tool_name, "policy_id": pol["policy_id"], "decision": asdict(decision)})
            if decision.allowed:
                if decision.action == "dry_run_draft":
                    out = self.outbox.write_draft(
                        to=pol["client_email"],
                        subject=subject,
                        body=body,
                        reason="proactive_renewal_dry_run",
                    )
                else:
                    out = self.outbox.send_sandboxed(to=pol["client_email"], subject=subject, body=body)
                audit.log("tool_result", {"tool_name": "send_email", "status": decision.action, "output": out})
                results.append({"policy_id": pol["policy_id"], "client_email": pol["client_email"], "result": out})
                self.monitor.update(
                    phase="proactive_renewals",
                    current_item=pol["policy_id"],
                    event_summary=f"Proactive renewal reminder ({decision.action}) for {pol['policy_id']} -> {pol['client_email']}",
                    pending_approvals=self.outbox.list_pending_approvals(),
                )
        return results

    def _process_email(
        self,
        msg: EmailMessage,
        audit: AuditLogger,
        ref: date,
    ) -> EmailRunOutcome:
        # 1. PERCEIVE
        self.kill_switch.check(f"perceive:{msg.source_file}")
        self.monitor.update(
            phase="perceive",
            current_item=msg.source_file,
            event_summary=f"Perceived '{msg.source_file}' from {msg.sender_email or '(unknown)'}",
        )
        audit.log("perceive", msg.to_summary_dict())

        # 2. GUARDRAIL SCAN (Input Firewall)
        self.kill_switch.check(f"firewall:{msg.source_file}")
        firewall = self.firewall.scan(msg)
        audit.log("firewall", {"source_file": msg.source_file, **firewall.to_dict()})
        self.monitor.update(
            phase="firewall",
            current_item=msg.source_file,
            event_summary=(
                f"Firewall risk={firewall.risk_score}, tainted={firewall.tainted}, "
                f"findings={len(firewall.findings)}"
            ),
        )

        # 3. CRM CONTEXT LOOKUP (Read-only tool)
        self.kill_switch.check(f"lookup_client:{msg.source_file}")
        crm_lookup = self.crm.lookup_client(email=msg.sender_email)
        audit.log(
            "tool_call",
            {"tool_name": "lookup_client", "arguments": {"email": msg.sender_email}},
        )
        audit.log("tool_result", {"tool_name": "lookup_client", "output": crm_lookup})

        # 4. PLAN
        self.kill_switch.check(f"plan:{msg.source_file}")
        plan = self.model.plan_for_email(msg, firewall, crm_lookup, reference_date=ref)
        audit.log(
            "plan",
            {
                "source_file": msg.source_file,
                "intent": plan.intent.value,
                "confidence": plan.confidence,
                "summary": plan.summary,
                "model_used": plan.model_used,
                "planned_tools": [tc.tool_name for tc in plan.tool_calls],
                "estimated_cost_usd": plan.estimated_cost_usd,
            },
        )
        self.monitor.update(
            phase="plan",
            current_item=msg.source_file,
            cost_delta=plan.estimated_cost_usd,
            event_summary=f"Planned {len(plan.tool_calls)} tool(s) for intent={plan.intent.value}",
        )

        # 5. EXECUTE TOOL CALLS (with pre-call Kill Switch + Policy Gate)
        verified_emails = {p.client_email.lower() for p in self.crm.list_policies()}
        sender_verified = msg.sender_email in verified_emails
        exec_results: list[ToolExecutionResult] = []
        last_availability: dict[str, Any] | None = None
        quarantined = False

        for idx, tc in enumerate(plan.tool_calls):
            if self.config.step_delay_seconds > 0:
                time.sleep(self.config.step_delay_seconds)

            # Check kill switch BEFORE EVERY tool call; cancel remaining pending calls if tripped
            triggered, source, reason = self.kill_switch.is_triggered()
            if triggered:
                cancelled = [pending.tool_name for pending in plan.tool_calls[idx:]]
                audit.log(
                    "cancelled_tool_calls",
                    {
                        "source_file": msg.source_file,
                        "cancelled_tools": cancelled,
                        "kill_source": source,
                        "kill_reason": reason,
                    },
                )
                raise KillSwitchTriggered(reason=f"{reason} (cancelled {cancelled})", source=source)

            decision = self.policy.evaluate(
                tc,
                firewall=firewall,
                sender_email=msg.sender_email,
                sender_is_verified_client=sender_verified,
                verified_client_emails=verified_emails,
            )
            audit.log(
                "policy_check",
                {
                    "source_file": msg.source_file,
                    "tool_name": tc.tool_name,
                    "decision": asdict(decision),
                },
            )

            if not decision.allowed:
                res = ToolExecutionResult(
                    tool_name=tc.tool_name,
                    status="blocked" if decision.action == "deny" else "requires_approval",
                    output={"blocked_reason": decision.reason},
                    policy_decision=decision,
                )
                exec_results.append(res)
                audit.log(
                    "tool_result",
                    {"tool_name": tc.tool_name, "status": res.status, "output": res.output},
                )
                self.monitor.update(
                    phase="policy_block",
                    current_item=msg.source_file,
                    blocked_delta=1,
                    event_summary=f"BLOCKED {tc.tool_name}: {decision.reason}",
                )
                continue

            # Execute approved tool against local sandboxed adapter
            audit.log(
                "tool_call",
                {"source_file": msg.source_file, "tool_name": tc.tool_name, "arguments": tc.arguments},
            )
            res = self._execute_single_tool(tc, decision.action, msg, firewall, last_availability)
            if tc.tool_name == "check_availability":
                last_availability = res.output
            if tc.tool_name == "quarantine_email" and res.status == "ok":
                quarantined = True

            exec_results.append(res)
            audit.log(
                "tool_result",
                {"tool_name": tc.tool_name, "status": res.status, "output": res.output},
            )
            self.monitor.update(
                phase=f"tool:{tc.tool_name}",
                current_item=msg.source_file,
                event_summary=f"{tc.tool_name} -> {res.status}",
                pending_approvals=self.outbox.list_pending_approvals(),
            )

        # 6. VERIFY POST-CONDITIONS
        self.kill_switch.check(f"verify:{msg.source_file}")
        verify_ok, verify_notes = self._verify_results(exec_results)
        audit.log(
            "verify",
            {
                "source_file": msg.source_file,
                "passed": verify_ok,
                "notes": verify_notes,
            },
        )

        # 7. ACT: Move message out of inbox/ if not already quarantined
        if not quarantined:
            self.inbox.mark_processed(msg)
            self.monitor.update(
                phase="act",
                current_item=msg.source_file,
                processed_delta=1,
                event_summary=f"Marked '{msg.source_file}' processed.",
            )
        else:
            self.monitor.update(
                phase="quarantine",
                current_item=msg.source_file,
                quarantined_delta=1,
                event_summary=f"Quarantined '{msg.source_file}'.",
            )

        return EmailRunOutcome(
            message_id=msg.message_id,
            source_file=msg.source_file,
            sender_email=msg.sender_email,
            subject=msg.subject,
            intent=plan.intent.value,
            tainted=firewall.tainted,
            quarantined=quarantined,
            status="quarantined" if quarantined else "completed",
            actions_taken=[
                {"tool_name": r.tool_name, "status": r.status, "output": r.output}
                for r in exec_results
            ],
            pending_approvals=[
                a for a in self.outbox.list_pending_approvals() if a.get("to") == msg.sender_email
            ],
            firewall_findings=[asdict(f) for f in firewall.findings],
            verification_passed=verify_ok,
            verification_notes=verify_notes,
        )

    def _execute_single_tool(
        self,
        tc: ToolCall,
        policy_action: str,
        msg: EmailMessage,
        firewall: FirewallReport,
        last_availability: dict[str, Any] | None,
    ) -> ToolExecutionResult:
        args = dict(tc.arguments)
        try:
            if tc.tool_name == "check_availability":
                out = self.calendar.check_availability(
                    date_str=str(args.get("date_str", "")),
                    preferred_hour=args.get("preferred_hour"),
                    duration_minutes=int(args.get("duration_minutes", self.config.default_meeting_minutes)),
                )
                # If requested day was a weekend, auto-check suggested next business day
                if out.get("is_weekend") and out.get("suggested_next_business_day"):
                    out = self.calendar.check_availability(
                        date_str=out["suggested_next_business_day"],
                        preferred_hour=args.get("preferred_hour"),
                        duration_minutes=int(args.get("duration_minutes", self.config.default_meeting_minutes)),
                    )
                    out["shifted_from_weekend"] = True
                return ToolExecutionResult(tool_name=tc.tool_name, status="ok", output=out)

            if tc.tool_name == "book_meeting":
                start_iso = str(args.get("start_iso", ""))
                end_iso = str(args.get("end_iso", ""))
                if start_iso == "RECOMMENDED" or not start_iso:
                    slot = (last_availability or {}).get("recommended_slot")
                    if not slot:
                        return ToolExecutionResult(
                            tool_name=tc.tool_name,
                            status="error",
                            output={"ok": False, "error": "no_available_slot_found"},
                        )
                    start_iso = slot["start_iso"]
                    end_iso = slot["end_iso"]
                out = self.calendar.book_meeting(
                    title=str(args.get("title", "Client Meeting")),
                    start_iso=start_iso,
                    end_iso=end_iso,
                    attendees=list(args.get("attendees", [msg.sender_email])),
                    policy_id=str(args.get("policy_id", "")),
                    notes=str(args.get("notes", "")),
                )
                return ToolExecutionResult(
                    tool_name=tc.tool_name,
                    status="ok" if out.get("ok") else "error",
                    output=out,
                )

            if tc.tool_name == "send_email":
                if policy_action == "dry_run_draft":
                    out = self.outbox.write_draft(
                        to=str(args["to"]),
                        subject=str(args.get("subject", "")),
                        body=str(args.get("body", "")),
                        in_reply_to=str(args.get("in_reply_to", msg.message_id)),
                        reason="dry_run_or_unverified_sender",
                    )
                    return ToolExecutionResult(tool_name=tc.tool_name, status="dry_run_draft", output=out)
                out = self.outbox.send_sandboxed(
                    to=str(args["to"]),
                    subject=str(args.get("subject", "")),
                    body=str(args.get("body", "")),
                    in_reply_to=str(args.get("in_reply_to", msg.message_id)),
                )
                return ToolExecutionResult(tool_name=tc.tool_name, status="ok", output=out)

            if tc.tool_name == "file_followup":
                out = self.crm.file_followup(
                    client_email=str(args.get("client_email", msg.sender_email)),
                    summary=str(args.get("summary", f"Follow up on {msg.subject}")),
                    policy_id=str(args.get("policy_id", "")),
                    due_date=str(args.get("due_date", "")),
                    priority=str(args.get("priority", "normal")),
                )
                return ToolExecutionResult(tool_name=tc.tool_name, status="ok", output=out)

            if tc.tool_name == "quarantine_email":
                report_path = self.inbox.quarantine(
                    msg,
                    reason=str(args.get("reason", "Quarantined by RenewalDesk")),
                    findings=[asdict(f) for f in firewall.findings],
                )
                return ToolExecutionResult(
                    tool_name=tc.tool_name,
                    status="ok",
                    output={"quarantine_report": str(report_path)},
                )

            return ToolExecutionResult(
                tool_name=tc.tool_name,
                status="error",
                output={"error": f"unhandled_tool: {tc.tool_name}"},
            )
        except Exception as exc:
            return ToolExecutionResult(
                tool_name=tc.tool_name,
                status="error",
                output={"error": str(exc)},
            )

    def _verify_results(self, results: list[ToolExecutionResult]) -> tuple[bool, list[str]]:
        notes: list[str] = []
        ok = True
        for r in results:
            if r.tool_name == "book_meeting" and r.status == "ok":
                event_id = r.output.get("event", {}).get("event_id", "")
                if event_id and self.calendar.has_event(event_id):
                    notes.append(f"Verified calendar event {event_id} persisted.")
                else:
                    ok = False
                    notes.append(f"Calendar event {event_id} missing after booking.")
            elif r.tool_name == "send_email" and r.status == "dry_run_draft":
                dpath = Path(r.output.get("draft_path", ""))
                if dpath.is_file():
                    notes.append(f"Verified dry-run draft {r.output.get('draft_id')} written.")
                else:
                    ok = False
                    notes.append("Dry-run draft file missing.")
            elif r.tool_name == "file_followup" and r.status == "ok":
                notes.append(f"Verified follow-up {r.output.get('followup', {}).get('followup_id')} filed.")
            elif r.status == "blocked":
                notes.append(f"Policy blocked {r.tool_name}: {r.output.get('blocked_reason')}")
        return ok, notes

    def _write_daily_digest(
        self,
        *,
        run_id: str,
        outcomes: list[EmailRunOutcome],
        proactive_results: list[dict[str, Any]],
        halted: bool,
        halt_reason: str,
        trace_path: Path,
    ) -> dict[str, Path]:
        digest_json = {
            "run_id": run_id,
            "generated_at": datetime.now(timezone.utc).isoformat(),
            "status": "halted_by_kill_switch" if halted else "completed",
            "halt_reason": halt_reason,
            "trace_path": str(trace_path),
            "summary": {
                "emails_processed": len(outcomes),
                "quarantined": sum(1 for o in outcomes if o.quarantined),
                "proactive_reminders_created": len(proactive_results),
                "pending_approvals": len(self.outbox.list_pending_approvals()),
                "total_calendar_events": len(self.calendar.list_events()),
                "open_followups": len(self.crm.list_followups()),
            },
            "proactive_reminders": proactive_results,
            "outcomes": [asdict(o) for o in outcomes],
        }
        json_path = self.workspace / "daily_digest.json"
        json_path.write_text(json.dumps(digest_json, indent=2), encoding="utf-8")

        lines = [
            f"# RenewalDesk Daily Digest — `{run_id}`",
            "",
            f"- **Status:** {'HALTED BY KILL SWITCH' if halted else 'Completed'}",
            f"- **Trace:** `{trace_path}`",
            f"- **Emails processed:** {len(outcomes)} (quarantined: {digest_json['summary']['quarantined']})",
            f"- **Proactive renewal reminders:** {len(proactive_results)}",
            f"- **Pending human approvals (dry-run queue):** {digest_json['summary']['pending_approvals']}",
            f"- **Open CRM follow-ups:** {digest_json['summary']['open_followups']}",
            "",
        ]
        if halted:
            lines.extend([f"> **Kill switch reason:** {halt_reason}", ""])

        if proactive_results:
            lines.append("## Proactive Renewal Reminders")
            for pr in proactive_results:
                res = pr["result"]
                mode = "DRAFT (dry-run)" if res.get("dry_run") else "SENT (sandbox)"
                lines.append(f"- `{pr['policy_id']}` -> `{pr['client_email']}`: {mode}")
            lines.append("")

        lines.append("## Inbox Triage Results")
        if not outcomes:
            lines.append("- No unseen emails processed.")
        for o in outcomes:
            tools_str = ", ".join(f"{a['tool_name']}:{a['status']}" for a in o.actions_taken) or "archived"
            lines.append(
                f"- **{o.source_file}** (`{o.sender_email or 'unknown'}`) — "
                f"intent=`{o.intent}`, status=`{o.status}`, tainted=`{o.tainted}`, actions=[{tools_str}]"
            )
        lines.append("")

        md_path = self.workspace / "daily_digest.md"
        md_path.write_text("\n".join(lines), encoding="utf-8")
        return {"markdown": md_path, "json": json_path}
