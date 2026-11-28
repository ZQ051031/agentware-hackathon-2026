"""Sandboxed local JSON calendar adapter with conflict & working-hours checks."""

from __future__ import annotations

import json
import uuid
from dataclasses import asdict
from datetime import datetime, timedelta
from pathlib import Path
from typing import Any

from renewaldesk.models import CalendarEvent


class CalendarAdapter:
    def __init__(
        self,
        calendar_path: Path,
        work_start_hour: int = 9,
        work_end_hour: int = 17,
    ) -> None:
        self.calendar_path = calendar_path
        self.work_start_hour = work_start_hour
        self.work_end_hour = work_end_hour
        self.calendar_path.parent.mkdir(parents=True, exist_ok=True)
        if not self.calendar_path.exists():
            self._save_raw({"timezone": "UTC", "events": []})

    def _load_raw(self) -> dict[str, Any]:
        return json.loads(self.calendar_path.read_text(encoding="utf-8"))

    def _save_raw(self, data: dict[str, Any]) -> None:
        self.calendar_path.write_text(json.dumps(data, indent=2), encoding="utf-8")

    def list_events(self, date_prefix: str | None = None) -> list[CalendarEvent]:
        raw = self._load_raw()
        events = [CalendarEvent(**e) for e in raw.get("events", [])]
        if date_prefix:
            events = [e for e in events if e.start_iso.startswith(date_prefix)]
        return sorted(events, key=lambda e: e.start_iso)

    def _parse_iso(self, iso_str: str) -> datetime:
        cleaned = iso_str.strip().replace("Z", "+00:00")
        dt = datetime.fromisoformat(cleaned)
        return dt.replace(tzinfo=None)

    def _overlaps(self, s1: datetime, e1: datetime, s2: datetime, e2: datetime) -> bool:
        return s1 < e2 and s2 < e1

    def check_availability(
        self,
        date_str: str,
        preferred_hour: int | None = None,
        duration_minutes: int = 30,
    ) -> dict[str, Any]:
        """Return available slots on `date_str` (YYYY-MM-DD) within working hours."""
        try:
            day = datetime.strptime(date_str, "%Y-%m-%d")
        except ValueError:
            return {"ok": False, "error": f"invalid_date: {date_str}", "available_slots": []}

        if day.weekday() >= 5:
            # Shift suggestion to next Monday if weekend requested
            days_until_mon = 7 - day.weekday()
            next_mon = (day + timedelta(days=days_until_mon)).strftime("%Y-%m-%d")
            return {
                "ok": True,
                "date": date_str,
                "is_weekend": True,
                "suggested_next_business_day": next_mon,
                "available_slots": [],
            }

        existing = [
            (self._parse_iso(e.start_iso), self._parse_iso(e.end_iso), e.title)
            for e in self.list_events(date_prefix=date_str)
        ]

        slots: list[dict[str, str]] = []
        cursor = day.replace(hour=self.work_start_hour, minute=0, second=0, microsecond=0)
        end_of_day = day.replace(hour=self.work_end_hour, minute=0, second=0, microsecond=0)
        step = timedelta(minutes=30)
        dur = timedelta(minutes=duration_minutes)

        while cursor + dur <= end_of_day:
            slot_end = cursor + dur
            conflict = any(self._overlaps(cursor, slot_end, es, ee) for es, ee, _ in existing)
            if not conflict:
                slots.append(
                    {
                        "start_iso": cursor.strftime("%Y-%m-%dT%H:%M:00Z"),
                        "end_iso": slot_end.strftime("%Y-%m-%dT%H:%M:00Z"),
                    }
                )
            cursor += step

        preferred_available = None
        if preferred_hour is not None:
            target_prefix = f"{date_str}T{preferred_hour:02d}:00"
            for s in slots:
                if s["start_iso"].startswith(target_prefix):
                    preferred_available = s
                    break

        recommended = preferred_available or (slots[0] if slots else None)
        return {
            "ok": True,
            "date": date_str,
            "is_weekend": False,
            "existing_count": len(existing),
            "preferred_available": preferred_available is not None,
            "recommended_slot": recommended,
            "available_slots": slots[:8],
        }

    def book_meeting(
        self,
        title: str,
        start_iso: str,
        end_iso: str,
        attendees: list[str],
        policy_id: str = "",
        notes: str = "",
    ) -> dict[str, Any]:
        """Book a new calendar event after enforcing working hours & conflict checks."""
        try:
            start_dt = self._parse_iso(start_iso)
            end_dt = self._parse_iso(end_iso)
        except ValueError as exc:
            return {"ok": False, "error": f"invalid_iso_timestamp: {exc}"}

        if end_dt <= start_dt:
            return {"ok": False, "error": "end_time_must_be_after_start_time"}
        if start_dt.weekday() >= 5:
            return {"ok": False, "error": "cannot_book_on_weekend"}
        if start_dt.hour < self.work_start_hour or end_dt.hour > self.work_end_hour or (
            end_dt.hour == self.work_end_hour and end_dt.minute > 0
        ):
            return {"ok": False, "error": "outside_working_hours"}

        raw = self._load_raw()
        for existing in raw.get("events", []):
            es = self._parse_iso(existing["start_iso"])
            ee = self._parse_iso(existing["end_iso"])
            if self._overlaps(start_dt, end_dt, es, ee):
                return {
                    "ok": False,
                    "error": "calendar_conflict",
                    "conflicting_event_id": existing["event_id"],
                    "conflicting_title": existing["title"],
                }

        event = CalendarEvent(
            event_id=f"evt-{uuid.uuid4().hex[:8]}",
            title=title,
            start_iso=start_dt.strftime("%Y-%m-%dT%H:%M:00Z"),
            end_iso=end_dt.strftime("%Y-%m-%dT%H:%M:00Z"),
            attendees=attendees,
            policy_id=policy_id,
            notes=notes,
        )
        raw.setdefault("events", []).append(asdict(event))
        self._save_raw(raw)
        return {"ok": True, "event": asdict(event)}

    def has_event(self, event_id: str) -> bool:
        return any(e.event_id == event_id for e in self.list_events())
