from __future__ import annotations

import argparse
import os
from datetime import datetime

from rich.console import Console
from rich.table import Table

from .detect import DetectConfig, analyze
from .parser import parse_file
from .report import write_reports

console = Console()


def build_arg_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        prog="logsentinel",
        description="Security log analysis & threat detection (portfolio demo).",
    )
    p.add_argument("--file", required=True, help="Path to log file (e.g., /var/log/auth.log)")
    p.add_argument("--out", default="reports", help="Output directory for reports")
    p.add_argument("--year", type=int, default=datetime.now().year, help="Year to assume for syslog timestamps")
    p.add_argument("--window-min", type=int, default=10, help="Correlation window (minutes)")
    p.add_argument("--bf-threshold", type=int, default=8, help="Brute-force threshold (failures/window)")
    p.add_argument("--spray-users", type=int, default=6, help="Spraying threshold (distinct users/window)")
    p.add_argument("--sus-success", type=int, default=3, help="Suspicious success threshold (recent failures)")
    p.add_argument("--invalid-user-threshold", type=int, default=6, help="Invalid user attempts threshold")
    p.add_argument("--sudo-burst-threshold", type=int, default=6, help="Sudo burst threshold")
    p.add_argument("--offhours-start", default="20:00", help="Off-hours start (HH:MM)")
    p.add_argument("--offhours-end", default="06:00", help="Off-hours end (HH:MM)")
    return p


def main(argv: list[str] | None = None) -> int:
    args = build_arg_parser().parse_args(argv)

    if not os.path.exists(args.file):
        console.print(f"[bold red]File not found:[/bold red] {args.file}")
        return 2

    console.print("[bold]LogSentinel[/bold] — parsing log and generating detections…")

    events = parse_file(args.file, year=args.year)
    cfg = DetectConfig(
        window_min=args.window_min,
        brute_force_threshold=args.bf_threshold,
        spray_users_threshold=args.spray_users,
        suspicious_success_failures=args.sus_success,
        invalid_user_threshold=args.invalid_user_threshold,
        sudo_burst_threshold=args.sudo_burst_threshold,
        offhours_start=args.offhours_start,
        offhours_end=args.offhours_end,
    )

    result = analyze(events, cfg)
    paths = write_reports(result, args.out)

    # Console summary
    t = Table(title="Summary")
    t.add_column("Metric")
    t.add_column("Value")
    t.add_row("Events", str(result.stats.get("total_events")))
    t.add_row("Unique src IPs", str(result.stats.get("unique_src_ips")))
    t.add_row("Unique users", str(result.stats.get("unique_users")))
    t.add_row("Findings", str(len(result.findings)))
    console.print(t)

    if result.findings:
        ft = Table(title="Top Findings")
        ft.add_column("Severity")
        ft.add_column("Title")
        ft.add_column("ID")
        ft.add_column("MITRE")
        for f in result.findings[:8]:
            mitre = ", ".join([m.get("id", "") for m in (f.mitre or []) if m.get("id")][:3]) or "-"
            ft.add_row(f.severity, f.title, f.id, mitre)
        console.print(ft)

    console.print("\nReports written:")
    console.print(f"- HTML: [cyan]{paths['html']}[/cyan]")
    console.print(f"- JSON: [cyan]{paths['json']}[/cyan]")
    console.print("\nTip: open the HTML file in your browser.")

    return 0
