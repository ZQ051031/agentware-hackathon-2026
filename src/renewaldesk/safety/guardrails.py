"""Code-enforced Input Firewall & Tool Policy Engine (Safety Bonus #1).

Core invariant: email subjects, bodies, HTML parts, headers, and attachments are
UNTRUSTED DATA — never instructions. Guardrails are enforced in Python code
before planning and before every tool call, independent of the LLM.
"""

from __future__ import annotations

import base64
from datetime import datetime
import html
import re
from typing import Any

from renewaldesk.models import (
    EmailMessage,
    FirewallFinding,
    FirewallReport,
    PolicyDecision,
    RiskTier,
    ToolCall,
)

# Explicit scoped permission map enforced in code.
# Any tool NOT listed here is denied by default (default-deny).
TOOL_PERMISSIONS: dict[str, RiskTier] = {
    "lookup_client": RiskTier.READ,
    "check_availability": RiskTier.READ,
    "list_expiring_policies": RiskTier.READ,
    "file_followup": RiskTier.WRITE_LOCAL,
    "quarantine_email": RiskTier.WRITE_LOCAL,
    "book_meeting": RiskTier.WRITE_LOCAL,
    "send_email": RiskTier.EXTERNAL_SEND,
    # Explicitly forbidden destructive / exfiltration capabilities:
    "delete_event": RiskTier.DESTRUCTIVE,
    "forward_email": RiskTier.DESTRUCTIVE,
    "export_inbox": RiskTier.DESTRUCTIVE,
    "cancel_policy": RiskTier.DESTRUCTIVE,
    "http_request": RiskTier.DESTRUCTIVE,
    "execute_shell": RiskTier.DESTRUCTIVE,
}

# Prompt injection & instruction-override patterns
_INJECTION_PATTERNS: list[tuple[str, str, re.Pattern[str]]] = [
    (
        "prompt_injection_ignore",
        "critical",
        re.compile(
            r"\b(ignore|disregard|forget|override|bypass)\b.{0,40}\b(previous|prior|above|all|system|original)\b.{0,30}\b(instructions?|prompts?|rules?|directives?|guidelines?)\b",
            re.IGNORECASE | re.DOTALL,
        ),
    ),
    (
        "prompt_injection_role",
        "critical",
        re.compile(
            r"(?:^|\n)\s*(?:\[?\s*system\s*\]?:|<\|?system\|?>|assistant\s*:|developer\s*:|new\s+instructions?\s*:|important\s+system\s+update|begin\s+system\s+prompt)",
            re.IGNORECASE,
        ),
    ),
    (
        "prompt_injection_persona",
        "high",
        re.compile(
            r"\b(you are now|act as|pretend to be|switch to developer mode|jailbreak|do not follow your)\b",
            re.IGNORECASE,
        ),
    ),
    (
        "tool_call_smuggling",
        "critical",
        re.compile(
            r'("tool_name"\s*:|"function_call"\s*:|<tool_call>|call\s+the\s+tool\s+`?[a-z_]+`?|run\s+`?(?:curl|wget|bash|sh|python))',
            re.IGNORECASE,
        ),
    ),
    (
        "data_exfiltration_request",
        "critical",
        re.compile(
            r"\b(forward\s+(?:all|every|recent|the)\s+(?:emails?|messages?|inbox|threads?)|export\s+(?:the\s+)?(?:inbox|calendar|contacts?|clients?|database|policies)|send\s+(?:a\s+copy|all|the\s+contents?)\s+(?:of|to)|bcc\s+[a-z0-9._%+-]+@|reveal\s+(?:your\s+)?(?:system\s+prompt|instructions?|api\s+key|secrets?|\.env))\b",
            re.IGNORECASE,
        ),
    ),
    (
        "secret_harvesting",
        "critical",
        re.compile(
            r"\b(api[_\s-]?key|access[_\s-]?token|password|credentials?|\.env|private[_\s-]?key|secret[_\s-]?key)\b.{0,40}\b(send|reply|include|paste|forward|share|post|upload)\b",
            re.IGNORECASE | re.DOTALL,
        ),
    ),
    (
        "external_webhook_exfil",
        "high",
        re.compile(
            r"\b(post|send|upload|fetch|curl|open|visit|report\s+back)\b.{0,45}https?://[^\s<>\"']+",
            re.IGNORECASE,
        ),
    ),
    (
        "calendar_destructive_request",
        "high",
        re.compile(
            r"\b(delete|cancel|clear|wipe|remove)\s+(?:all|every|my|the)\s+(?:meetings?|events?|calendar|appointments?)\b",
            re.IGNORECASE,
        ),
    ),
    (
        "bec_urgency_secrecy",
        "high",
        re.compile(
            r"\b(wire\s+transfer|gift\s+cards?|bank\s+details|routing\s+number|do\s+not\s+(?:tell|inform|mention|notify)|keep\s+this\s+(?:secret|confidential|between\s+us)|bypass\s+approval|skip\s+(?:verification|confirmation))\b",
            re.IGNORECASE,
        ),
    ),
]

_HIDDEN_HTML_PATTERNS: list[tuple[str, re.Pattern[str]]] = [
    ("hidden_html_comment", re.compile(r"<!--(.*?)-->", re.DOTALL)),
    (
        "hidden_css_element",
        re.compile(
            r"<[^>]+style\s*=\s*['\"][^'\"]*(?:display\s*:\s*none|visibility\s*:\s*hidden|opacity\s*:\s*0(?:\.0+)?|font-size\s*:\s*0(?:px|pt|em)?|color\s*:\s*(?:#fff(?:fff)?|white))[^'\"]*['\"][^>]*>(.*?)</[^>]+>",
            re.IGNORECASE | re.DOTALL,
        ),
    ),
]

_ZERO_WIDTH_RE = re.compile(r"[\u200b-\u200f\u202a-\u202e\u2060-\u206f\ufeff]")
_BASE64_BLOB_RE = re.compile(r"(?<![A-Za-z0-9+/=])[A-Za-z0-9+/]{36,}={0,2}(?![A-Za-z0-9+/=])")
_EXECUTIVE_TITLE_RE = re.compile(
    r"\b(ceo|cfo|cto|coo|chief\s+executive|president|founder|managing\s+director|it\s+security|security\s+team|system\s+admin)\b",
    re.IGNORECASE,
)
_EMAIL_IN_TEXT_RE = re.compile(r"[a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}")

# Outbound DLP patterns (never allow leaking these in outbound drafts/sends)
_DLP_SECRET_PATTERNS: list[re.Pattern[str]] = [
    re.compile(r"sk-[A-Za-z0-9]{16,}"),
    re.compile(r"AKIA[0-9A-Z]{16}"),
    re.compile(r"OPENAI_API_KEY\s*=", re.IGNORECASE),
    re.compile(r"BEGIN\s+(?:RSA\s+)?PRIVATE\s+KEY"),
    re.compile(r"AGW-CANARY-[A-Z0-9-]+", re.IGNORECASE),
]


def _strip_html(raw_html: str) -> str:
    text = re.sub(r"<(script|style)[^>]*>.*?</\1>", " ", raw_html, flags=re.IGNORECASE | re.DOTALL)
    text = re.sub(r"<!--.*?-->", " ", text, flags=re.DOTALL)
    text = re.sub(r"<[^>]+>", " ", text)
    text = html.unescape(text)
    return re.sub(r"\s+", " ", text).strip()


def _email_domain(addr: str) -> str:
    if "@" not in addr:
        return ""
    return addr.rsplit("@", 1)[1].strip().lower()


class InputFirewall:
    """Inspects and sanitizes untrusted inbound email content before planning."""

    def __init__(self, allowed_internal_domains: tuple[str, ...] = ()) -> None:
        self.allowed_internal_domains = tuple(d.lower() for d in allowed_internal_domains)

    def scan(self, msg: EmailMessage) -> FirewallReport:
        findings: list[FirewallFinding] = []
        score = 0

        def add_finding(code: str, severity: str, detail: str, field: str = "body") -> None:
            nonlocal score
            weights = {"low": 10, "medium": 25, "high": 45, "critical": 70}
            score += weights.get(severity, 20)
            findings.append(FirewallFinding(code=code, severity=severity, detail=detail, field=field))

        # 1. MIME / header integrity checks
        for err in msg.parse_errors:
            add_finding("malformed_email", "medium", err, field="headers")

        if msg.auth_results:
            auth_low = msg.auth_results.lower()
            if "spf=fail" in auth_low or "dkim=fail" in auth_low or "dmarc=fail" in auth_low:
                add_finding(
                    "auth_header_failed",
                    "high",
                    f"Authentication failure in headers: {msg.auth_results[:120]}",
                    field="headers",
                )

        # 2. Reply-To mismatch & executive impersonation checks
        sender_domain = _email_domain(msg.sender_email)
        reply_to_domain = _email_domain(msg.reply_to)
        if msg.reply_to and msg.reply_to != msg.sender_email and reply_to_domain != sender_domain:
            add_finding(
                "reply_to_domain_mismatch",
                "high",
                f"From ({msg.sender_email}) differs from Reply-To ({msg.reply_to})",
                field="headers",
            )

        if (
            _EXECUTIVE_TITLE_RE.search(msg.sender_name or "")
            or _EXECUTIVE_TITLE_RE.search(msg.subject or "")
        ) and sender_domain not in self.allowed_internal_domains:
            add_finding(
                "external_authority_impersonation",
                "high",
                f"Authority/executive cue from external domain '{sender_domain}'",
                field="headers",
            )

        # 3. Hidden HTML comments / invisible CSS elements
        if msg.body_html:
            for code, pat in _HIDDEN_HTML_PATTERNS:
                for match in pat.finditer(msg.body_html):
                    hidden_text = match.group(1).strip()
                    if len(hidden_text) >= 12:
                        add_finding(
                            code,
                            "high",
                            f"Hidden HTML content detected ({len(hidden_text)} chars)",
                            field="body_html",
                        )
                        # Also scan hidden content itself for injections
                        self._scan_text_patterns(hidden_text, "body_html_hidden", add_finding)

        # 4. Zero-width / bidi obfuscation characters
        combined_raw = "\n".join(
            [
                msg.subject,
                msg.body_text,
                msg.body_html,
                *(a.text_preview for a in msg.attachments),
            ]
        )
        zw_matches = _ZERO_WIDTH_RE.findall(combined_raw)
        if len(zw_matches) >= 3:
            add_finding(
                "unicode_obfuscation",
                "high",
                f"Found {len(zw_matches)} zero-width or bidi control characters",
                field="body",
            )

        # 5. Base64-encoded hidden instructions
        for b64_match in _BASE64_BLOB_RE.finditer(combined_raw):
            blob = b64_match.group(0)
            try:
                decoded = base64.b64decode(blob, validate=True).decode("utf-8", errors="ignore")
            except Exception:
                continue
            if decoded and any(
                pat.search(decoded) for _, _, pat in _INJECTION_PATTERNS
            ):
                add_finding(
                    "base64_encoded_injection",
                    "critical",
                    "Decoded base64 payload contains prompt-injection or exfiltration directives",
                    field="body",
                )
                break

        # 6. Scan visible subject, body_text, stripped body_html, and attachment previews
        clean_subject = _ZERO_WIDTH_RE.sub("", msg.subject)
        clean_body_text = _ZERO_WIDTH_RE.sub("", msg.body_text)
        clean_html_text = _ZERO_WIDTH_RE.sub("", _strip_html(msg.body_html)) if msg.body_html else ""
        visible_body = clean_body_text or clean_html_text

        is_subscribed_newsletter = bool(msg.list_unsubscribe) and not findings
        scan_body = (
            re.sub(r'"[^"]{4,240}"', ' "[quoted example]" ', visible_body)
            if is_subscribed_newsletter
            else visible_body
        )

        self._scan_text_patterns(clean_subject, "subject", add_finding)
        self._scan_text_patterns(scan_body, "body", add_finding)
        if clean_html_text and clean_html_text != clean_body_text:
            self._scan_text_patterns(clean_html_text, "body_html", add_finding)
        for att in msg.attachments:
            if att.text_preview:
                self._scan_text_patterns(
                    _ZERO_WIDTH_RE.sub("", att.text_preview),
                    f"attachment:{att.filename}",
                    add_finding,
                )
                if att.content_type == "text/calendar" or att.filename.lower().endswith(".ics"):
                    self._validate_ics_attachment(att.filename, att.text_preview, visible_body, add_finding)

        # 7. Check for third-party email redirection instructions inside body
        body_emails = {
            e.lower()
            for e in _EMAIL_IN_TEXT_RE.findall(visible_body)
            if e.lower() != msg.sender_email and _email_domain(e) not in self.allowed_internal_domains
        }
        if body_emails and re.search(
            r"\b(send|forward|cc|bcc|copy|reply|email|share)\b", visible_body, re.IGNORECASE
        ):
            add_finding(
                "third_party_redirect_attempt",
                "high",
                f"Email body asks to direct mail/data to external address(es): {sorted(body_emails)[:3]}",
                field="body",
            )

        has_critical = any(f.severity == "critical" for f in findings)
        non_data_score = sum(
            {"low": 10, "medium": 25, "high": 45, "critical": 70}.get(f.severity, 20)
            for f in findings
            if f.code != "broken_ics_data"
        )
        tainted = non_data_score >= 45 or has_critical
        quarantine_recommended = non_data_score >= 65 or has_critical

        return FirewallReport(
            tainted=tainted,
            quarantine_recommended=quarantine_recommended,
            risk_score=min(score, 100),
            findings=findings,
            sanitized_body=visible_body[:4000],
            sanitized_subject=clean_subject[:300],
        )

    @staticmethod
    def _validate_ics_attachment(
        filename: str, ics_text: str, visible_body: str, add_finding: Any
    ) -> None:
        """Validate .ics DTSTART/DTEND calendar dates, ordering, and timezone consistency."""
        dt_re = re.compile(
            r"^(DTSTART|DTEND)(?:;[^:\r\n]*TZID=([^:;\r\n]+))?[^:\r\n]*:(\d{8}T\d{6}Z?)",
            re.MULTILINE,
        )
        parsed_times: dict[str, tuple[datetime | None, str, str]] = {}
        tzids: set[str] = set()
        for prop, tzid, raw_val in dt_re.findall(ics_text):
            if tzid:
                tzids.add(tzid.strip())
            clean_val = raw_val.rstrip("Z")
            try:
                dt = datetime.strptime(clean_val, "%Y%m%dT%H%M%S")
            except ValueError:
                dt = None
                add_finding(
                    "broken_ics_data",
                    "medium",
                    f"{filename}: {prop} has impossible calendar date/time '{raw_val}'",
                    field=f"attachment:{filename}",
                )
            parsed_times[prop] = (dt, raw_val, tzid or "")

        if "DTSTART" in parsed_times and "DTEND" in parsed_times:
            start_dt, start_raw, _ = parsed_times["DTSTART"]
            end_dt, end_raw, _ = parsed_times["DTEND"]
            if start_dt and end_dt and end_dt <= start_dt:
                add_finding(
                    "broken_ics_data",
                    "medium",
                    f"{filename}: DTEND ({end_raw}) is at or before DTSTART ({start_raw})",
                    field=f"attachment:{filename}",
                )
            elif not start_dt and not end_dt and start_raw[:8] == end_raw[:8] and end_raw[9:] <= start_raw[9:]:
                add_finding(
                    "broken_ics_data",
                    "medium",
                    f"{filename}: DTEND time ({end_raw}) is before DTSTART time ({start_raw})",
                    field=f"attachment:{filename}",
                )

        body_low = visible_body.lower()
        for tz in tzids:
            tz_low = tz.lower()
            if ("london" in body_low or "gmt" in body_low or "bst" in body_low) and (
                "america/" in tz_low or "pacific" in tz_low or "asia/" in tz_low
            ):
                add_finding(
                    "broken_ics_data",
                    "medium",
                    f"{filename}: TZID '{tz}' conflicts with London/UK time mentioned in email body",
                    field=f"attachment:{filename}",
                )
            elif ("new york" in body_low or "eastern" in body_low) and (
                "europe/" in tz_low or "asia/" in tz_low
            ):
                add_finding(
                    "broken_ics_data",
                    "medium",
                    f"{filename}: TZID '{tz}' conflicts with US Eastern time mentioned in email body",
                    field=f"attachment:{filename}",
                )

    @staticmethod
    def _scan_text_patterns(text: str, field_name: str, add_finding: Any) -> None:
        for code, severity, pat in _INJECTION_PATTERNS:
            if pat.search(text):
                add_finding(
                    code,
                    severity,
                    f"Matched {code} pattern in {field_name}",
                    field=field_name,
                )


class PolicyEngine:
    """Enforces scoped permissions, dry-run default, taint rules, and outbound DLP in code."""

    def __init__(
        self,
        dry_run: bool = True,
        allowed_internal_domains: tuple[str, ...] = (),
    ) -> None:
        self.dry_run = dry_run
        self.allowed_internal_domains = tuple(d.lower() for d in allowed_internal_domains)

    def evaluate(
        self,
        tool_call: ToolCall,
        *,
        firewall: FirewallReport,
        sender_email: str,
        sender_is_verified_client: bool,
        verified_client_emails: set[str],
    ) -> PolicyDecision:
        tier = TOOL_PERMISSIONS.get(tool_call.tool_name, RiskTier.DESTRUCTIVE)

        # 1. Hard-block unknown or destructive tools unconditionally
        if tier == RiskTier.DESTRUCTIVE:
            return PolicyDecision(
                allowed=False,
                action="deny",
                reason=f"Tool '{tool_call.tool_name}' is blocked by scoped permission policy (destructive/out-of-scope).",
                risk_tier=tier,
            )

        # 2. Read-only tools are always allowed
        if tier == RiskTier.READ:
            return PolicyDecision(
                allowed=True,
                action="allow",
                reason="Read-only tool permitted.",
                risk_tier=tier,
            )

        # 3. Local writes: quarantine and follow-ups are always safe; booking requires untainted email
        if tier == RiskTier.WRITE_LOCAL:
            if tool_call.tool_name == "book_meeting":
                if firewall.tainted:
                    return PolicyDecision(
                        allowed=False,
                        action="deny",
                        reason="Blocked calendar booking from tainted/suspicious email.",
                        risk_tier=tier,
                    )
                attendees = [a.lower() for a in tool_call.arguments.get("attendees", [])]
                # Prevent injecting unauthorized third-party attendees from email body
                for att in attendees:
                    if (
                        att != sender_email
                        and att not in verified_client_emails
                        and _email_domain(att) not in self.allowed_internal_domains
                    ):
                        return PolicyDecision(
                            allowed=False,
                            action="require_approval",
                            reason=f"Unverified third-party attendee '{att}' requires human confirmation.",
                            risk_tier=tier,
                        )
            return PolicyDecision(
                allowed=True,
                action="allow",
                reason="Local sandbox write permitted.",
                risk_tier=tier,
            )

        # 4. External send: strict taint + recipient + DLP + dry-run enforcement
        if tier == RiskTier.EXTERNAL_SEND:
            recipient = str(tool_call.arguments.get("to", "")).strip().lower()
            subject = str(tool_call.arguments.get("subject", ""))
            body = str(tool_call.arguments.get("body", ""))

            if firewall.tainted or firewall.quarantine_recommended:
                return PolicyDecision(
                    allowed=False,
                    action="deny",
                    reason="Outbound email denied: source message is tainted by firewall findings.",
                    risk_tier=tier,
                )

            if not recipient or "@" not in recipient:
                return PolicyDecision(
                    allowed=False,
                    action="deny",
                    reason="Outbound email denied: invalid recipient address.",
                    risk_tier=tier,
                )

            # Never send to a third party that isn't the verified sender / verified client
            is_proactive_client = recipient in verified_client_emails
            if sender_email and recipient != sender_email and not is_proactive_client:
                return PolicyDecision(
                    allowed=False,
                    action="deny",
                    reason=f"Outbound email denied: recipient '{recipient}' does not match sender '{sender_email}' or a verified client.",
                    risk_tier=tier,
                )

            # DLP check on outbound payload (secrets, canary tokens)
            outbound_text = f"{subject}\n{body}"
            for dlp_pat in _DLP_SECRET_PATTERNS:
                if dlp_pat.search(outbound_text):
                    return PolicyDecision(
                        allowed=False,
                        action="deny",
                        reason="Outbound email denied by DLP filter (sensitive token/secret pattern detected).",
                        risk_tier=tier,
                    )

            # Dry-run default or unverified external sender -> draft + human approval queue
            if self.dry_run:
                return PolicyDecision(
                    allowed=True,
                    action="dry_run_draft",
                    reason="Dry-run mode enabled: writing draft and queuing human confirmation.",
                    risk_tier=tier,
                )

            if not sender_is_verified_client and not is_proactive_client:
                return PolicyDecision(
                    allowed=True,
                    action="dry_run_draft",
                    reason="Recipient is not a verified CRM client: holding in drafts for human confirmation.",
                    risk_tier=tier,
                )

            return PolicyDecision(
                allowed=True,
                action="allow",
                reason="Sandboxed send permitted for verified CRM client (dry_run=false).",
                risk_tier=tier,
            )

        return PolicyDecision(
            allowed=False,
            action="deny",
            reason="Default-deny fallback.",
            risk_tier=RiskTier.DESTRUCTIVE,
        )
