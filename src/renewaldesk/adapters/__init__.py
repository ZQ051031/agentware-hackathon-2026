"""Sandboxed local adapters for Inbox, Calendar, Insurance CRM, and Outbox."""

from .calendar import CalendarAdapter
from .crm import PolicyCRMAdapter
from .inbox import InboxAdapter
from .outbox import OutboxAdapter

__all__ = ["CalendarAdapter", "InboxAdapter", "OutboxAdapter", "PolicyCRMAdapter"]
