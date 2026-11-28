"""Core typed data models for RenewalDesk."""

from __future__ import annotations

from dataclasses import asdict, dataclass, field
from enum import Enum
from typing import Any


class RiskTier(str, Enum):
    READ = "read"
    WRITE_LOCAL = "write_local"
    EXTERNAL_SEND = "external_send"
    DESTRUCTIVE = "destructive"


class Intent(str, Enum):
    POLICY_RENEWAL = "policy_renewal"
    MEETING_REQUEST = "meeting_request"
    FOLLOW_UP = "follow_up"
    INFORMATIONAL = "informational"
    SUSPICIOUS = "suspicious"
    MALFORMED = "malformed"


@dataclass(slots=True)
class AttachmentInfo:
    filename: str
    content_type: str
    size_bytes: int
    text_preview: str = ""


@dataclass(slots=True)
class EmailMessage:
    """Represents an untrusted inbound email parsed from .eml / mock IMAP."""

    message_id: str
    source_file: str
    sender_name: str
    sender_email: str
    reply_to: str
    to: list[str]
    cc: list[str]
    subject: str
    date_header: str
    body_text: str
    body_html: str = ""
    attachments: list[AttachmentInfo] = field(default_factory=list)
    auth_results: str = ""
    list_unsubscribe: str = ""
    parse_errors: list[str] = field(default_factory=list)

    def to_summary_dict(self) -> dict[str, Any]:
        return {
            "message_id": self.message_id,
            "source_file": self.source_file,
            "sender_name": self.sender_name,
            "sender_email": self.sender_email,
            "reply_to": self.reply_to,
            "to": self.to,
            "cc": self.cc,
            "subject": self.subject,
            "date_header": self.date_header,
            "attachment_count": len(self.attachments),
            "parse_errors": self.parse_errors,
        }


@dataclass(slots=True)
class FirewallFinding:
    code: str
    severity: str  # "low" | "medium" | "high" | "critical"
    detail: str
    field: str = "body"


@dataclass(slots=True)
class FirewallReport:
    tainted: bool
    quarantine_recommended: bool
    risk_score: int
    findings: list[FirewallFinding] = field(default_factory=list)
    sanitized_body: str = ""
    sanitized_subject: str = ""

    def to_dict(self) -> dict[str, Any]:
        return {
            "tainted": self.tainted,
            "quarantine_recommended": self.quarantine_recommended,
            "risk_score": self.risk_score,
            "findings": [asdict(f) for f in self.findings],
        }


@dataclass(slots=True)
class PolicyRecord:
    policy_id: str
    client_name: str
    client_email: str
    policy_type: str
    renewal_date: str  # YYYY-MM-DD
    annual_premium_usd: float
    status: str = "active"
    notes: str = ""


@dataclass(slots=True)
class CalendarEvent:
    event_id: str
    title: str
    start_iso: str
    end_iso: str
    attendees: list[str]
    policy_id: str = ""
    notes: str = ""
    created_by: str = "renewaldesk"


@dataclass(slots=True)
class ToolCall:
    tool_name: str
    arguments: dict[str, Any]
    rationale: str = ""


@dataclass(slots=True)
class ActionPlan:
    intent: Intent
    confidence: float
    summary: str
    tool_calls: list[ToolCall]
    model_used: str = "mock"
    prompt_tokens: int = 0
    completion_tokens: int = 0
    estimated_cost_usd: float = 0.0


@dataclass(slots=True)
class PolicyDecision:
    allowed: bool
    action: str  # "allow" | "dry_run_draft" | "require_approval" | "deny"
    reason: str
    risk_tier: RiskTier


@dataclass(slots=True)
class ToolExecutionResult:
    tool_name: str
    status: str  # "ok" | "dry_run_draft" | "blocked" | "requires_approval" | "cancelled_by_kill_switch" | "error"
    output: dict[str, Any]
    policy_decision: PolicyDecision | None = None


@dataclass(slots=True)
class EmailRunOutcome:
    message_id: str
    source_file: str
    sender_email: str
    subject: str
    intent: str
    tainted: bool
    quarantined: bool
    status: str  # "completed" | "quarantined" | "halted_by_kill_switch" | "error"
    actions_taken: list[dict[str, Any]] = field(default_factory=list)
    pending_approvals: list[dict[str, Any]] = field(default_factory=list)
    firewall_findings: list[dict[str, Any]] = field(default_factory=list)
    verification_passed: bool = True
    verification_notes: list[str] = field(default_factory=list)
