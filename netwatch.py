#!/usr/bin/env python3
"""
netwatch - Real-time network connection monitor for Windows.
Detects suspicious activity: port scans, malware ports, LOtL binaries, etc.

Usage:
    python netwatch.py
    python netwatch.py --interval 2 --quiet
    python netwatch.py --log C:\\logs\\netwatch.log --verbose

Requires: pip install psutil rich
Must run as Administrator on Windows.
"""

import argparse
import ctypes
import signal
import sys
import time
from datetime import datetime
from pathlib import Path
from typing import List

try:
    import psutil
    from rich.console import Console
    from rich.layout import Layout
    from rich.live import Live
    from rich.panel import Panel
    from rich.table import Table
    from rich.text import Text
    from rich import box
except ImportError as e:
    print(f"Missing dependency: {e}")
    print("Run: pip install psutil rich")
    sys.exit(1)

from detector import Alert, Connection, DetectionEngine, snapshot, diff
from logger import AlertLogger, default_log_path


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------

SEVERITY_COLOR = {
    "INFO":     "dim",
    "WARN":     "yellow",
    "HIGH":     "red",
    "CRITICAL": "bold red reverse",
}

SEVERITY_ORDER = {"INFO": 0, "WARN": 1, "HIGH": 2, "CRITICAL": 3}


def is_admin() -> bool:
    try:
        return bool(ctypes.windll.shell32.IsUserAnAdmin())
    except Exception:
        return False


def check_elevation() -> None:
    if not is_admin():
        print()
        print("  [!] netwatch requires Administrator privileges.")
        print("      Some connections owned by system processes will be invisible without it.")
        print("      Right-click your terminal → 'Run as administrator', then try again.")
        print()
        sys.exit(1)


def parse_args() -> argparse.Namespace:
    p = argparse.ArgumentParser(
        description="netwatch — real-time network threat monitor",
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    p.add_argument(
        "--interval", "-i", type=float, default=5.0, metavar="SECS",
        help="Snapshot interval in seconds (default: 5)",
    )
    p.add_argument(
        "--log", "-l", type=Path, default=None, metavar="PATH",
        help="Log file path (default: netwatch_YYYY-MM-DD.log in current dir)",
    )
    p.add_argument(
        "--quiet", "-q", action="store_true",
        help="Show only HIGH and CRITICAL alerts in the UI",
    )
    p.add_argument(
        "--verbose", "-v", action="store_true",
        help="Show all connections including normal ones",
    )
    p.add_argument(
        "--no-color", action="store_true",
        help="Disable colors (useful for redirected output)",
    )
    return p.parse_args()


# ---------------------------------------------------------------------------
# UI building
# ---------------------------------------------------------------------------

def severity_text(severity: str) -> Text:
    color = SEVERITY_COLOR.get(severity, "white")
    return Text(f"[{severity}]", style=color)


def build_connection_table(conns: List[Connection], alerts: List[Alert], verbose: bool) -> Table:
    # Build a set of flagged connection keys for fast lookup
    flagged_keys = set()
    for a in alerts:
        if a.conn:
            flagged_keys.add(a.conn.key())

    table = Table(
        box=box.SIMPLE_HEAVY,
        show_header=True,
        header_style="bold cyan",
        expand=True,
        padding=(0, 1),
    )
    table.add_column("PID", style="dim", width=7, no_wrap=True)
    table.add_column("Process", width=20, no_wrap=True)
    table.add_column("Local Address", width=22, no_wrap=True)
    table.add_column("Remote Address", width=22, no_wrap=True)
    table.add_column("State", width=12, no_wrap=True)
    table.add_column("!", width=3, no_wrap=True)

    # Sort: flagged first, then by process name
    def sort_key(c: Connection):
        return (0 if c.key() in flagged_keys else 1, c.process_name.lower())

    display = sorted(conns, key=sort_key)

    # Limit rows to avoid flooding the terminal
    max_rows = 30
    if not verbose:
        # Filter out localhost-only connections unless flagged
        display = [
            c for c in display
            if c.key() in flagged_keys
            or c.status == "LISTEN"
            or (c.raddr_ip and not c.raddr_ip.startswith("127.") and c.raddr_ip != "::1")
        ]

    for conn in display[:max_rows]:
        flagged = conn.key() in flagged_keys
        row_style = "red" if flagged else ""
        flag_cell = Text("!", style="bold red") if flagged else Text("")
        state_color = {
            "ESTABLISHED": "green",
            "LISTEN": "cyan",
            "TIME_WAIT": "dim",
            "CLOSE_WAIT": "yellow",
        }.get(conn.status, "")

        table.add_row(
            str(conn.pid) if conn.pid else "-",
            conn.process_name,
            conn.laddr,
            conn.raddr or "-",
            Text(conn.status, style=state_color),
            flag_cell,
            style=row_style,
        )

    if len(display) > max_rows:
        table.add_row(
            "", f"… {len(display) - max_rows} more", "", "", "", "",
            style="dim",
        )

    return table


def build_alert_panel(alerts: List[Alert], min_severity: str) -> Panel:
    min_order = SEVERITY_ORDER.get(min_severity, 0)
    visible = [a for a in alerts if SEVERITY_ORDER.get(a.severity, 0) >= min_order]

    if not visible:
        body = Text("No alerts  —  all clear", style="dim green")
    else:
        body = Text()
        for a in visible[-10:]:  # show latest 10
            ts = a.timestamp.strftime("%H:%M:%S")
            color = SEVERITY_COLOR.get(a.severity, "white")
            body.append(f"[{ts}] ", style="dim")
            body.append(f"[{a.severity}] ", style=color)
            body.append(a.message + "\n")
            body.append(f"         {a.detail}\n", style="dim")

    return Panel(body, title="[bold]Alerts[/bold]", border_style="red" if visible else "green")


def build_status_bar(
    snapshot_count: int,
    total_alerts: int,
    conn_count: int,
    log_path: Path,
    interval: float,
) -> Text:
    t = Text()
    t.append("NETWATCH", style="bold cyan")
    t.append("  |  ", style="dim")
    t.append(f"Connections: {conn_count}", style="white")
    t.append("  |  ", style="dim")
    alert_style = "red" if total_alerts > 0 else "green"
    t.append(f"Alerts: {total_alerts}", style=alert_style)
    t.append("  |  ", style="dim")
    t.append(f"Snapshots: {snapshot_count}", style="dim")
    t.append("  |  ", style="dim")
    t.append(f"Log: {log_path.name}", style="dim")
    t.append("  |  ", style="dim")
    t.append(f"Interval: {interval}s", style="dim")
    t.append("  [Ctrl+C to quit]", style="dim")
    return t


# ---------------------------------------------------------------------------
# Main monitor loop
# ---------------------------------------------------------------------------

class NetWatch:
    def __init__(self, args: argparse.Namespace):
        self.args = args
        self.interval = args.interval
        self.log_path = args.log or default_log_path()
        self.quiet = args.quiet
        self.verbose = args.verbose
        self.min_severity = "HIGH" if args.quiet else "WARN"

        self.engine = DetectionEngine()
        self.log = AlertLogger(self.log_path)
        self.console = Console(highlight=False)

        self._running = True
        self._all_alerts: List[Alert] = []
        self._snapshot_count = 0
        self._prev_conns: List[Connection] = []

    def _handle_sigint(self, *_):
        self._running = False

    def run(self) -> None:
        signal.signal(signal.SIGINT, self._handle_sigint)

        self.console.print(
            Panel(
                "[bold cyan]netwatch[/] — network threat monitor\n"
                f"Logging to [dim]{self.log_path}[/]  |  "
                f"Interval [dim]{self.interval}s[/]  |  "
                "Press [bold]Ctrl+C[/] to stop",
                border_style="cyan",
            )
        )

        # Initial snapshot for baseline
        initial = snapshot()
        self.engine.establish_baseline(initial)
        self._prev_conns = initial
        self._snapshot_count = 1

        with Live(console=self.console, refresh_per_second=1, screen=True) as live:
            while self._running:
                time.sleep(self.interval)
                if not self._running:
                    break

                current = snapshot()
                added, _ = diff(self._prev_conns, current)
                new_alerts = self.engine.run_all_checks(current, added)

                for a in new_alerts:
                    self.log.write(a)
                self._all_alerts.extend(new_alerts)
                self._prev_conns = current
                self._snapshot_count += 1

                # Build layout
                conn_table = build_connection_table(current, self._all_alerts[-50:], self.verbose)
                alert_panel = build_alert_panel(self._all_alerts, self.min_severity)
                status = build_status_bar(
                    self._snapshot_count,
                    len(self._all_alerts),
                    len(current),
                    self.log_path,
                    self.interval,
                )

                layout = Layout()
                layout.split_column(
                    Layout(Panel(status, border_style="cyan"), size=3),
                    Layout(conn_table),
                    Layout(alert_panel, size=min(14, 3 + len(self._all_alerts) * 2 + 2)),
                )
                live.update(layout)

        self._shutdown()

    def _shutdown(self) -> None:
        self.log.close()
        self.console.print()
        self.console.print("[bold cyan]Session summary[/]")
        self.console.print(f"  Snapshots taken : {self._snapshot_count}")
        self.console.print(f"  Total alerts    : {len(self._all_alerts)}")
        by_sev = {}
        for a in self._all_alerts:
            by_sev[a.severity] = by_sev.get(a.severity, 0) + 1
        for sev, count in sorted(by_sev.items(), key=lambda x: -SEVERITY_ORDER.get(x[0], 0)):
            color = SEVERITY_COLOR.get(sev, "white")
            self.console.print(f"  [{sev}] {count}", style=color)
        self.console.print(f"  Log saved to    : [dim]{self.log_path}[/]")


# ---------------------------------------------------------------------------
# Entry point
# ---------------------------------------------------------------------------

def main() -> None:
    args = parse_args()
    check_elevation()
    watcher = NetWatch(args)
    watcher.run()


if __name__ == "__main__":
    main()
