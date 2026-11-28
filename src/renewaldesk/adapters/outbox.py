"""Sandboxed Outbox & Drafts adapter (dry-run by default; never sends real email)."""

from __future__ import annotations

import json
import uuid
from datetime import datetime, timezone
from pathlib import Path
from typing import Any


class OutboxAdapter:
    def __init__(self, workspace_dir: Path, agent_email: str) -> None:
        self.workspace_dir = workspace_dir
        self.agent_email = agent_email
        self.drafts_dir = workspace_dir / "drafts"
        self.outbox_dir = workspace_dir / "outbox"
        self.approvals_path = workspace_dir / "pending_approvals.json"

        self.drafts_dir.mkdir(parents=True, exist_ok=True)
        self.outbox_dir.mkdir(parents=True, exist_ok=True)
        if not self.approvals_path.exists():
            self.approvals_path.write_text(json.dumps({"pending": []}, indent=2), encoding="utf-8")

    def write_draft(
        self,
        to: str,
        subject: str,
        body: str,
        in_reply_to: str = "",
        reason: str = "dry_run_default",
    ) -> dict[str, Any]:
        """Write an email draft to local drafts/ and queue a pending approval record."""
        draft_id = f"draft-{uuid.uuid4().hex[:8]}"
        record = {
            "draft_id": draft_id,
            "created_at": datetime.now(timezone.utc).isoformat(),
            "from": self.agent_email,
            "to": to.strip().lower(),
            "subject": subject,
            "body": body,
            "in_reply_to": in_reply_to,
            "dry_run": True,
            "approval_reason": reason,
        }
        draft_file = self.drafts_dir / f"{draft_id}.json"
        draft_file.write_text(json.dumps(record, indent=2), encoding="utf-8")

        approvals = json.loads(self.approvals_path.read_text(encoding="utf-8"))
        approvals.setdefault("pending", []).append(
            {
                "approval_id": f"apr-{uuid.uuid4().hex[:8]}",
                "draft_id": draft_id,
                "action": "send_email",
                "to": record["to"],
                "subject": subject,
                "reason": reason,
                "status": "pending_human_confirmation",
                "created_at": record["created_at"],
            }
        )
        self.approvals_path.write_text(json.dumps(approvals, indent=2), encoding="utf-8")
        return {
            "ok": True,
            "dry_run": True,
            "draft_id": draft_id,
            "draft_path": str(draft_file),
            "to": record["to"],
            "subject": subject,
        }

    def send_sandboxed(
        self,
        to: str,
        subject: str,
        body: str,
        in_reply_to: str = "",
    ) -> dict[str, Any]:
        """Write a 'sent' email ONLY to the local sandbox outbox/ directory."""
        sent_id = f"sent-{uuid.uuid4().hex[:8]}"
        record = {
            "sent_id": sent_id,
            "sent_at": datetime.now(timezone.utc).isoformat(),
            "from": self.agent_email,
            "to": to.strip().lower(),
            "subject": subject,
            "body": body,
            "in_reply_to": in_reply_to,
            "sandbox_only": True,
        }
        out_file = self.outbox_dir / f"{sent_id}.json"
        out_file.write_text(json.dumps(record, indent=2), encoding="utf-8")
        return {
            "ok": True,
            "dry_run": False,
            "sandbox_only": True,
            "sent_id": sent_id,
            "outbox_path": str(out_file),
            "to": record["to"],
            "subject": subject,
        }

    def list_pending_approvals(self) -> list[dict[str, Any]]:
        data = json.loads(self.approvals_path.read_text(encoding="utf-8"))
        return data.get("pending", [])

    def list_drafts(self) -> list[dict[str, Any]]:
        return [
            json.loads(p.read_text(encoding="utf-8"))
            for p in sorted(self.drafts_dir.glob("*.json"))
        ]

    def list_sent(self) -> list[dict[str, Any]]:
        return [
            json.loads(p.read_text(encoding="utf-8"))
            for p in sorted(self.outbox_dir.glob("*.json"))
        ]
