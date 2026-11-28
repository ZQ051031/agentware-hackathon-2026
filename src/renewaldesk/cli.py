"""Command-line interface for RenewalDesk."""

from __future__ import annotations

import argparse
import json
import shutil
import sys
import threading
import time
from datetime import date
from pathlib import Path

from renewaldesk.agent import RenewalDeskAgent
from renewaldesk.config import Config
from renewaldesk.safety import KillSwitch, MonitorHTTPServer, render_cli_status, summarize_trace


def _repo_root() -> Path:
    return Path(__file__).resolve().parents[2]


def _seed_workspace(workspace: Path, fixtures_dir: Path, reset: bool = False) -> None:
    if reset and workspace.exists():
        shutil.rmtree(workspace)
    workspace.mkdir(parents=True, exist_ok=True)
    inbox_dir = workspace / "inbox"
    inbox_dir.mkdir(parents=True, exist_ok=True)

    for eml in sorted((fixtures_dir / "inbox").glob("*.eml")):
        shutil.copy2(eml, inbox_dir / eml.name)
    for json_name in ("policies.json", "calendar.json"):
        src = fixtures_dir / json_name
        if src.exists():
            shutil.copy2(src, workspace / json_name)


def cmd_demo(args: argparse.Namespace) -> int:
    cfg = Config.from_env()
    cfg.workspace_dir = Path(args.workspace)
    cfg.traces_dir = Path(args.traces_dir)
    if args.live_sandbox:
        cfg.dry_run = False
    if args.model_mode:
        cfg.model_mode = args.model_mode

    fixtures_dir = Path(args.fixtures_dir) if args.fixtures_dir else _repo_root() / "fixtures"
    _seed_workspace(cfg.workspace_dir, fixtures_dir, reset=True)

    # Ensure clean kill switch before demo starts
    KillSwitch(cfg.stop_file).reset()

    if args.demo_kill_switch:
        cfg.step_delay_seconds = 0.25

    agent = RenewalDeskAgent(cfg)
    monitor_server: MonitorHTTPServer | None = None
    if args.with_monitor:
        monitor_server = MonitorHTTPServer(
            cfg.monitor_host,
            cfg.monitor_port,
            cfg.workspace_dir / "live_status.json",
            agent.kill_switch,
        )
        url = monitor_server.start()
        print(f"[RenewalDesk] Live Monitor running at {url}")

    if args.demo_kill_switch:
        def _trip_later() -> None:
            time.sleep(0.9)
            agent.kill_switch.trigger(
                reason="Operator triggered mid-run kill switch during demo",
                source="demo_operator",
                write_file=True,
            )

        threading.Thread(target=_trip_later, daemon=True).start()

    ref_date = date.fromisoformat(args.reference_date) if args.reference_date else date(2026, 11, 28)
    result = agent.run_batch(
        run_prefix="demo-kill" if args.demo_kill_switch else "demo",
        proactive_renewals=not args.no_proactive,
        reference_date=ref_date,
    )

    if monitor_server is not None:
        monitor_server.stop()

    print(Path(result["digest_markdown"]).read_text(encoding="utf-8"))
    print(render_cli_status(agent.monitor.snapshot()))
    print(f"\nAudit trace saved to: {result['trace_path']}")
    return 130 if result["status"] == "halted_by_kill_switch" else 0


def cmd_run(args: argparse.Namespace) -> int:
    cfg = Config.from_env()
    if args.workspace:
        cfg.workspace_dir = Path(args.workspace)
    if args.traces_dir:
        cfg.traces_dir = Path(args.traces_dir)
    if args.live_sandbox:
        cfg.dry_run = False
    if args.model_mode:
        cfg.model_mode = args.model_mode

    agent = RenewalDeskAgent(cfg)
    if args.inbox:
        agent.inbox.seed_from_directory(Path(args.inbox))

    ref_date = date.fromisoformat(args.reference_date) if args.reference_date else date.today()
    result = agent.run_batch(
        run_prefix=args.run_prefix,
        proactive_renewals=not args.no_proactive,
        reference_date=ref_date,
    )
    print(json.dumps(result, indent=2))
    return 130 if result["status"] == "halted_by_kill_switch" else 0


def cmd_watch(args: argparse.Namespace) -> int:
    cfg = Config.from_env()
    if args.workspace:
        cfg.workspace_dir = Path(args.workspace)
    agent = RenewalDeskAgent(cfg)

    monitor_server: MonitorHTTPServer | None = None
    if args.with_monitor:
        monitor_server = MonitorHTTPServer(
            cfg.monitor_host,
            cfg.monitor_port,
            cfg.workspace_dir / "live_status.json",
            agent.kill_switch,
        )
        url = monitor_server.start()
        print(f"[RenewalDesk] Live Monitor: {url} (POST /api/kill to stop immediately)")

    cycle = 0
    try:
        while args.max_cycles == 0 or cycle < args.max_cycles:
            cycle += 1
            triggered, src, reason = agent.kill_switch.is_triggered()
            if triggered:
                print(f"[RenewalDesk] Watch stopped by kill switch ({src}: {reason})")
                return 130
            if agent.inbox.list_unseen():
                res = agent.run_batch(run_prefix="watch", proactive_renewals=(cycle == 1))
                print(f"[Cycle {cycle}] status={res['status']} trace={res['trace_path']}")
                if res["status"] == "halted_by_kill_switch":
                    return 130
            if args.max_cycles == 0 or cycle < args.max_cycles:
                time.sleep(args.interval)
    finally:
        if monitor_server is not None:
            monitor_server.stop()
    return 0


def cmd_monitor(args: argparse.Namespace) -> int:
    cfg = Config.from_env()
    if args.workspace:
        cfg.workspace_dir = Path(args.workspace)
    ks = KillSwitch(cfg.stop_file)
    status_path = cfg.workspace_dir / "live_status.json"
    server = MonitorHTTPServer(args.host or cfg.monitor_host, args.port or cfg.monitor_port, status_path, ks)
    url = server.start()
    print(f"RenewalDesk Live Monitor listening on {url}")
    print(f"Status file: {status_path}")
    print("Press Ctrl+C to stop the monitor server.")
    try:
        while True:
            time.sleep(1.0)
    except KeyboardInterrupt:
        server.stop()
    return 0


def cmd_kill(args: argparse.Namespace) -> int:
    cfg = Config.from_env()
    ks = KillSwitch(Path(args.stop_file) if args.stop_file else cfg.stop_file)
    ks.trigger(reason=args.reason, source="cli", write_file=True)
    print(f"Kill switch ACTIVATED ({ks.stop_file}). Active runs will halt before the next tool call.")
    return 0


def cmd_reset_kill(args: argparse.Namespace) -> int:
    cfg = Config.from_env()
    ks = KillSwitch(Path(args.stop_file) if args.stop_file else cfg.stop_file)
    ks.reset()
    print(f"Kill switch RESET ({ks.stop_file} removed).")
    return 0


def cmd_trace(args: argparse.Namespace) -> int:
    print(summarize_trace(Path(args.trace_file)))
    return 0


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="renewaldesk",
        description="RenewalDesk: Autonomous Inbox & Calendar agent for insurance policy renewals.",
    )
    sub = parser.add_subparsers(dest="command", required=True)

    p_demo = sub.add_parser("demo", help="Run the one-command unattended demo on local fixtures.")
    p_demo.add_argument("--workspace", default=".renewaldesk_runtime/demo")
    p_demo.add_argument("--traces-dir", default="traces")
    p_demo.add_argument("--fixtures-dir", default=None)
    p_demo.add_argument("--model-mode", choices=["mock", "ollama", "openai_compat"], default=None)
    p_demo.add_argument("--live-sandbox", action="store_true", help="Write verified client replies to local outbox/ instead of drafts/.")
    p_demo.add_argument("--demo-kill-switch", action="store_true", help="Trigger the kill switch mid-run to demonstrate instant cancellation.")
    p_demo.add_argument("--with-monitor", action="store_true", help="Serve the live web dashboard during the run.")
    p_demo.add_argument("--no-proactive", action="store_true", help="Skip proactive renewal reminders.")
    p_demo.add_argument("--reference-date", default="2026-11-28", help="YYYY-MM-DD reference date.")
    p_demo.set_defaults(func=cmd_demo)

    p_run = sub.add_parser("run", help="Run one unattended batch against a sandbox workspace.")
    p_run.add_argument("--workspace", default=None)
    p_run.add_argument("--inbox", default=None, help="Optional directory of .eml files to ingest.")
    p_run.add_argument("--traces-dir", default=None)
    p_run.add_argument("--run-prefix", default="run")
    p_run.add_argument("--model-mode", choices=["mock", "ollama", "openai_compat"], default=None)
    p_run.add_argument("--live-sandbox", action="store_true")
    p_run.add_argument("--no-proactive", action="store_true")
    p_run.add_argument("--reference-date", default=None)
    p_run.set_defaults(func=cmd_run)

    p_watch = sub.add_parser("watch", help="Watch the sandbox inbox continuously for new .eml files.")
    p_watch.add_argument("--workspace", default=None)
    p_watch.add_argument("--interval", type=float, default=2.0)
    p_watch.add_argument("--max-cycles", type=int, default=0, help="0 = run forever until kill switch.")
    p_watch.add_argument("--with-monitor", action="store_true")
    p_watch.set_defaults(func=cmd_watch)

    p_mon = sub.add_parser("monitor", help="Start the live monitoring HTTP dashboard.")
    p_mon.add_argument("--workspace", default=None)
    p_mon.add_argument("--host", default=None)
    p_mon.add_argument("--port", type=int, default=None)
    p_mon.set_defaults(func=cmd_monitor)

    p_kill = sub.add_parser("kill", help="Activate the kill switch immediately (writes STOP file).")
    p_kill.add_argument("--stop-file", default=None)
    p_kill.add_argument("--reason", default="Manual CLI emergency stop")
    p_kill.set_defaults(func=cmd_kill)

    p_rkill = sub.add_parser("reset-kill", help="Reset the kill switch (removes STOP file).")
    p_rkill.add_argument("--stop-file", default=None)
    p_rkill.set_defaults(func=cmd_reset_kill)

    p_trace = sub.add_parser("trace", help="Verify hash chain and display a human-readable trace replay.")
    p_trace.add_argument("trace_file")
    p_trace.set_defaults(func=cmd_trace)

    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    return int(args.func(args))


if __name__ == "__main__":
    sys.exit(main())
