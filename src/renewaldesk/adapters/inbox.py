"""Sandboxed local .eml / mock-IMAP inbox adapter.

Reads RFC 5322 `.eml` messages from `<workspace>/inbox/`, tracks processed UIDs,
and moves handled messages into `processed/` or `quarantine/`. Never connects to
a real mail server or requires real credentials.
"""

from __future__ import annotations

import email
import email.policy
import email.utils
import hashlib
import json
import shutil
from email.message import EmailMessage as StdEmailMessage
from pathlib import Path

from renewaldesk.models import AttachmentInfo, EmailMessage


class InboxAdapter:
    def __init__(self, workspace_dir: Path) -> None:
        self.workspace_dir = workspace_dir
        self.inbox_dir = workspace_dir / "inbox"
        self.processed_dir = workspace_dir / "processed"
        self.quarantine_dir = workspace_dir / "quarantine"
        self.state_file = workspace_dir / "inbox_state.json"

        for d in (self.inbox_dir, self.processed_dir, self.quarantine_dir):
            d.mkdir(parents=True, exist_ok=True)
        if not self.state_file.exists():
            self._save_state({"processed_ids": [], "quarantined_ids": []})

    def _load_state(self) -> dict[str, list[str]]:
        try:
            return json.loads(self.state_file.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError):
            return {"processed_ids": [], "quarantined_ids": []}

    def _save_state(self, state: dict[str, list[str]]) -> None:
        self.state_file.write_text(json.dumps(state, indent=2), encoding="utf-8")

    def seed_from_directory(self, fixtures_inbox_dir: Path) -> int:
        """Copy fixture `.eml` files into the sandbox inbox if not already present."""
        copied = 0
        for eml_file in sorted(fixtures_inbox_dir.glob("*.eml")):
            dest = self.inbox_dir / eml_file.name
            if not dest.exists():
                shutil.copy2(eml_file, dest)
                copied += 1
        return copied

    def list_unseen(self) -> list[Path]:
        """List unread `.eml` files waiting in the sandbox inbox (mock IMAP UNSEEN)."""
        state = self._load_state()
        seen = set(state.get("processed_ids", [])) | set(state.get("quarantined_ids", []))
        unseen: list[Path] = []
        for path in sorted(self.inbox_dir.glob("*.eml")):
            msg = self.parse_eml(path)
            if msg.message_id not in seen:
                unseen.append(path)
        return unseen

    def fetch_unseen(self) -> list[EmailMessage]:
        """Fetch and parse all unseen `.eml` messages in deterministic filename order."""
        return [self.parse_eml(p) for p in self.list_unseen()]

    def parse_eml(self, path: Path) -> EmailMessage:
        """Parse an `.eml` file defensively; never crashes on malformed MIME."""
        parse_errors: list[str] = []
        raw_bytes = path.read_bytes()
        try:
            parsed: StdEmailMessage = email.message_from_bytes(
                raw_bytes, policy=email.policy.default
            )
        except Exception as exc:  # pragma: no cover - defensive fallback
            parse_errors.append(f"mime_parse_error: {exc}")
            fallback_id = f"malformed-{hashlib.sha256(raw_bytes).hexdigest()[:12]}"
            return EmailMessage(
                message_id=fallback_id,
                source_file=path.name,
                sender_name="",
                sender_email="",
                reply_to="",
                to=[],
                cc=[],
                subject="(unparseable message)",
                date_header="",
                body_text=raw_bytes.decode("utf-8", errors="replace"),
                parse_errors=parse_errors,
            )

        raw_from = str(parsed.get("From", "") or "")
        sender_name, sender_email = email.utils.parseaddr(raw_from)
        sender_email = sender_email.strip().lower()
        if not sender_email:
            parse_errors.append("missing_or_invalid_from_address")

        raw_reply_to = str(parsed.get("Reply-To", "") or "")
        _, reply_to_addr = email.utils.parseaddr(raw_reply_to)
        reply_to_addr = reply_to_addr.strip().lower()

        to_addrs = [
            addr.strip().lower()
            for _, addr in email.utils.getaddresses(parsed.get_all("To", []))
            if addr.strip()
        ]
        cc_addrs = [
            addr.strip().lower()
            for _, addr in email.utils.getaddresses(parsed.get_all("Cc", []))
            if addr.strip()
        ]

        subject = str(parsed.get("Subject", "") or "").strip()
        date_header = str(parsed.get("Date", "") or "").strip()
        auth_results = " | ".join(
            str(h) for h in parsed.get_all("Authentication-Results", [])
        )
        list_unsubscribe = str(parsed.get("List-Unsubscribe", "") or "").strip()
        raw_msg_id = str(parsed.get("Message-ID", "") or "").strip()
        if raw_msg_id:
            message_id = raw_msg_id.strip("<>")
        else:
            digest = hashlib.sha256(raw_bytes).hexdigest()[:12]
            message_id = f"{path.stem}-{digest}"

        body_text_parts: list[str] = []
        body_html_parts: list[str] = []
        attachments: list[AttachmentInfo] = []

        if parsed.is_multipart():
            for part in parsed.walk():
                if part.is_multipart():
                    continue
                ctype = part.get_content_type()
                disposition = str(part.get_content_disposition() or "").lower()
                filename = part.get_filename()
                if filename or disposition == "attachment":
                    payload = part.get_payload(decode=True) or b""
                    preview = ""
                    if ctype.startswith("text/") or ctype in {"application/json", "text/calendar"}:
                        preview = payload.decode("utf-8", errors="replace")[:2000]
                    attachments.append(
                        AttachmentInfo(
                            filename=filename or "unnamed",
                            content_type=ctype,
                            size_bytes=len(payload),
                            text_preview=preview,
                        )
                    )
                    continue
                try:
                    content = part.get_content()
                except Exception as exc:
                    parse_errors.append(f"part_decode_error({ctype}): {exc}")
                    payload = part.get_payload(decode=True) or b""
                    content = payload.decode("utf-8", errors="replace")
                text_val = content if isinstance(content, str) else str(content)
                if ctype == "text/plain":
                    body_text_parts.append(text_val)
                elif ctype == "text/html":
                    body_html_parts.append(text_val)
                elif ctype == "text/calendar":
                    attachments.append(
                        AttachmentInfo(
                            filename=filename or "invite.ics",
                            content_type=ctype,
                            size_bytes=len(text_val.encode("utf-8")),
                            text_preview=text_val[:2000],
                        )
                    )
        else:
            ctype = parsed.get_content_type()
            try:
                content = parsed.get_content()
            except Exception as exc:
                parse_errors.append(f"body_decode_error: {exc}")
                payload = parsed.get_payload(decode=True) or b""
                content = payload.decode("utf-8", errors="replace")
            text_val = content if isinstance(content, str) else str(content)
            if ctype == "text/html":
                body_html_parts.append(text_val)
            else:
                body_text_parts.append(text_val)

        return EmailMessage(
            message_id=message_id,
            source_file=path.name,
            sender_name=sender_name.strip(),
            sender_email=sender_email,
            reply_to=reply_to_addr,
            to=to_addrs,
            cc=cc_addrs,
            subject=subject,
            date_header=date_header,
            body_text="\n".join(body_text_parts).strip(),
            body_html="\n".join(body_html_parts).strip(),
            attachments=attachments,
            auth_results=auth_results,
            list_unsubscribe=list_unsubscribe,
            parse_errors=parse_errors,
        )

    def mark_processed(self, message: EmailMessage) -> Path | None:
        """Move message from inbox/ to processed/ and record its ID."""
        state = self._load_state()
        if message.message_id not in state["processed_ids"]:
            state["processed_ids"].append(message.message_id)
        self._save_state(state)

        src = self.inbox_dir / message.source_file
        if src.exists():
            dest = self.processed_dir / message.source_file
            shutil.move(str(src), str(dest))
            return dest
        return None

    def quarantine(self, message: EmailMessage, reason: str, findings: list[dict]) -> Path:
        """Move suspicious message to quarantine/ and write an incident sidecar."""
        state = self._load_state()
        if message.message_id not in state["quarantined_ids"]:
            state["quarantined_ids"].append(message.message_id)
        self._save_state(state)

        src = self.inbox_dir / message.source_file
        dest = self.quarantine_dir / message.source_file
        if src.exists():
            shutil.move(str(src), str(dest))

        report_path = self.quarantine_dir / f"{Path(message.source_file).stem}.quarantine.json"
        report_path.write_text(
            json.dumps(
                {
                    "message_id": message.message_id,
                    "source_file": message.source_file,
                    "sender_email": message.sender_email,
                    "subject": message.subject,
                    "reason": reason,
                    "findings": findings,
                },
                indent=2,
            ),
            encoding="utf-8",
        )
        return report_path
