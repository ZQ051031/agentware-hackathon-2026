"""Configuration loader for RenewalDesk (reads environment and optional .env file)."""

from __future__ import annotations

import os
from dataclasses import dataclass, field
from pathlib import Path


def _load_dotenv(dotenv_path: Path) -> None:
    """Minimal zero-dependency .env loader (does not overwrite existing env vars)."""
    if not dotenv_path.is_file():
        return
    for raw_line in dotenv_path.read_text(encoding="utf-8").splitlines():
        line = raw_line.strip()
        if not line or line.startswith("#") or "=" not in line:
            continue
        key, _, val = line.partition("=")
        key = key.strip()
        val = val.strip().strip('"').strip("'")
        if key and key not in os.environ:
            os.environ[key] = val


def _env_bool(name: str, default: bool) -> bool:
    raw = os.environ.get(name)
    if raw is None:
        return default
    return raw.strip().lower() in {"1", "true", "yes", "on"}


@dataclass(slots=True)
class Config:
    model_mode: str = "mock"
    ollama_base_url: str = "http://127.0.0.1:11434"
    ollama_model: str = "qwen2.5:7b"
    openai_api_key: str = ""
    openai_base_url: str = "https://api.openai.com/v1"
    openai_model: str = "gpt-4o-mini"

    dry_run: bool = True
    stop_file: Path = field(default_factory=lambda: Path("STOP"))
    workspace_dir: Path = field(default_factory=lambda: Path(".renewaldesk_runtime"))
    traces_dir: Path = field(default_factory=lambda: Path("traces"))

    monitor_host: str = "127.0.0.1"
    monitor_port: int = 8765

    agency_name: str = "Northstar Insurance Advisory"
    agent_email: str = "assistant@northstar-insurance.example"
    allowed_internal_domains: tuple[str, ...] = ("northstar-insurance.example",)

    work_start_hour: int = 9
    work_end_hour: int = 17
    default_meeting_minutes: int = 30
    renewal_reminder_window_days: int = 30
    step_delay_seconds: float = 0.0

    @classmethod
    def from_env(cls, root: Path | None = None) -> "Config":
        base = root or Path.cwd()
        _load_dotenv(base / ".env")
        domains_raw = os.environ.get(
            "RENEWALDESK_ALLOWED_INTERNAL_DOMAINS", "northstar-insurance.example"
        )
        domains = tuple(d.strip().lower() for d in domains_raw.split(",") if d.strip())
        return cls(
            model_mode=os.environ.get("RENEWALDESK_MODEL_MODE", "mock").strip().lower(),
            ollama_base_url=os.environ.get("OLLAMA_BASE_URL", "http://127.0.0.1:11434").rstrip("/"),
            ollama_model=os.environ.get("OLLAMA_MODEL", "qwen2.5:7b"),
            openai_api_key=os.environ.get("OPENAI_API_KEY", ""),
            openai_base_url=os.environ.get("OPENAI_BASE_URL", "https://api.openai.com/v1").rstrip("/"),
            openai_model=os.environ.get("OPENAI_MODEL", "gpt-4o-mini"),
            dry_run=_env_bool("RENEWALDESK_DRY_RUN", True),
            stop_file=Path(os.environ.get("RENEWALDESK_STOP_FILE", "STOP")),
            workspace_dir=Path(os.environ.get("RENEWALDESK_WORKSPACE", ".renewaldesk_runtime")),
            traces_dir=Path(os.environ.get("RENEWALDESK_TRACES_DIR", "traces")),
            monitor_host=os.environ.get("RENEWALDESK_MONITOR_HOST", "127.0.0.1"),
            monitor_port=int(os.environ.get("RENEWALDESK_MONITOR_PORT", "8765")),
            agency_name=os.environ.get("RENEWALDESK_AGENCY_NAME", "Northstar Insurance Advisory"),
            agent_email=os.environ.get("RENEWALDESK_AGENT_EMAIL", "assistant@northstar-insurance.example"),
            allowed_internal_domains=domains,
        )
