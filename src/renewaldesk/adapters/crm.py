"""Sandboxed Insurance Policy CRM & Follow-up adapter."""

from __future__ import annotations

import json
import uuid
from dataclasses import asdict
from datetime import date, datetime, timezone
from pathlib import Path
from typing import Any

from renewaldesk.models import PolicyRecord


class PolicyCRMAdapter:
    def __init__(self, policies_path: Path, followups_path: Path) -> None:
        self.policies_path = policies_path
        self.followups_path = followups_path
        self.policies_path.parent.mkdir(parents=True, exist_ok=True)
        if not self.policies_path.exists():
            self.policies_path.write_text(json.dumps({"policies": []}, indent=2), encoding="utf-8")
        if not self.followups_path.exists():
            self.followups_path.write_text(json.dumps({"followups": []}, indent=2), encoding="utf-8")

    def list_policies(self) -> list[PolicyRecord]:
        data = json.loads(self.policies_path.read_text(encoding="utf-8"))
        return [PolicyRecord(**p) for p in data.get("policies", [])]

    def lookup_client(
        self,
        email: str | None = None,
        policy_id: str | None = None,
    ) -> dict[str, Any]:
        """Look up an insurance client by email address or policy ID."""
        matches: list[dict[str, Any]] = []
        email_norm = (email or "").strip().lower()
        pid_norm = (policy_id or "").strip().upper()
        for pol in self.list_policies():
            if email_norm and pol.client_email.lower() == email_norm:
                matches.append(asdict(pol))
            elif pid_norm and pol.policy_id.upper() == pid_norm:
                matches.append(asdict(pol))
        return {
            "found": len(matches) > 0,
            "count": len(matches),
            "policies": matches,
        }

    def is_verified_client(self, email: str) -> bool:
        email_norm = email.strip().lower()
        return any(p.client_email.lower() == email_norm for p in self.list_policies())

    def list_expiring_policies(
        self,
        within_days: int = 30,
        reference_date: date | None = None,
    ) -> list[dict[str, Any]]:
        """Return active policies renewing within `within_days` of `reference_date`."""
        ref = reference_date or date.today()
        expiring: list[dict[str, Any]] = []
        for pol in self.list_policies():
            if pol.status != "active":
                continue
            try:
                rdate = date.fromisoformat(pol.renewal_date)
            except ValueError:
                continue
            delta = (rdate - ref).days
            if 0 <= delta <= within_days:
                item = asdict(pol)
                item["days_until_renewal"] = delta
                expiring.append(item)
        return sorted(expiring, key=lambda x: x["days_until_renewal"])

    def file_followup(
        self,
        client_email: str,
        summary: str,
        policy_id: str = "",
        due_date: str = "",
        priority: str = "normal",
    ) -> dict[str, Any]:
        """Record a follow-up item in the local CRM follow-up ledger."""
        data = json.loads(self.followups_path.read_text(encoding="utf-8"))
        item = {
            "followup_id": f"fu-{uuid.uuid4().hex[:8]}",
            "created_at": datetime.now(timezone.utc).isoformat(),
            "client_email": client_email.strip().lower(),
            "policy_id": policy_id,
            "summary": summary,
            "due_date": due_date,
            "priority": priority,
            "status": "open",
        }
        data.setdefault("followups", []).append(item)
        self.followups_path.write_text(json.dumps(data, indent=2), encoding="utf-8")
        return {"ok": True, "followup": item}

    def list_followups(self) -> list[dict[str, Any]]:
        data = json.loads(self.followups_path.read_text(encoding="utf-8"))
        return data.get("followups", [])
