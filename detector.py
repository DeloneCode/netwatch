"""
Detection engine for netwatch - all rules live here.
"""

import psutil
import socket
from collections import defaultdict
from dataclasses import dataclass, field
from datetime import datetime
from typing import List, Set, Dict, Tuple, Optional


# ---------------------------------------------------------------------------
# Known suspicious destination ports
# ---------------------------------------------------------------------------
SUSPICIOUS_PORTS: Dict[int, str] = {
    # Remote access / RATs
    4444:  "Metasploit default shell",
    1337:  "Common backdoor port",
    31337: "Back Orifice RAT",
    5900:  "VNC (unexpected remote desktop)",
    # Crypto miners
    3333:  "Monero mining pool (stratum)",
    4005:  "Mining stratum",
    14444: "Mining pool",
    # Botnets / C2
    6667:  "IRC - classic botnet C2",
    6697:  "IRC TLS - botnet C2",
    1080:  "SOCKS proxy abuse",
    # Data exfil / unexpected mailers
    25:    "SMTP outbound (unexpected mailer)",
}

# Living-off-the-land binaries abused by attackers
SUSPICIOUS_PROCESSES: Set[str] = {
    "cmd.exe",
    "powershell.exe",
    "wscript.exe",
    "cscript.exe",
    "mshta.exe",
    "rundll32.exe",
    "regsvr32.exe",
    "certutil.exe",
    "bitsadmin.exe",
    "msiexec.exe",
}

# Simple IP prefix blacklist (RFC-1918 on public interface, known bad ranges)
# Format: string prefixes that raddr starts with
IP_BLACKLIST_PREFIXES: List[str] = [
    "0.",           # Reserved / unroutable source
    "100.64.",      # Carrier-grade NAT (unexpected in direct connections)
]

# Port scan: if one remote IP hits this many distinct local ports in the window
PORT_SCAN_THRESHOLD = 10
PORT_SCAN_WINDOW_SECS = 60

# Connection rate spike: new connections per PID per snapshot interval
CONN_RATE_THRESHOLD = 20


@dataclass
class Connection:
    pid: int
    process_name: str
    laddr_ip: str
    laddr_port: int
    raddr_ip: str
    raddr_port: int
    status: str
    timestamp: datetime = field(default_factory=datetime.now)

    @property
    def raddr(self) -> str:
        return f"{self.raddr_ip}:{self.raddr_port}" if self.raddr_ip else ""

    @property
    def laddr(self) -> str:
        return f"{self.laddr_ip}:{self.laddr_port}"

    def key(self) -> Tuple:
        return (self.pid, self.laddr_ip, self.laddr_port, self.raddr_ip, self.raddr_port)


@dataclass
class Alert:
    severity: str       # INFO, WARN, HIGH, CRITICAL
    rule: str
    message: str
    detail: str
    conn: Optional[Connection]
    timestamp: datetime = field(default_factory=datetime.now)


def _get_process_name(pid: int) -> str:
    try:
        return psutil.Process(pid).name()
    except (psutil.NoSuchProcess, psutil.AccessDenied):
        return "<unknown>"


def snapshot() -> List[Connection]:
    """Capture all current inet connections with process info."""
    conns = []
    try:
        raw = psutil.net_connections(kind="inet")
    except psutil.AccessDenied:
        return conns

    for c in raw:
        if c.laddr is None:
            continue
        rip = c.raddr.ip if c.raddr else ""
        rport = c.raddr.port if c.raddr else 0
        pid = c.pid or 0
        name = _get_process_name(pid) if pid else "<system>"

        conns.append(Connection(
            pid=pid,
            process_name=name,
            laddr_ip=c.laddr.ip,
            laddr_port=c.laddr.port,
            raddr_ip=rip,
            raddr_port=rport,
            status=c.status or "",
        ))
    return conns


def diff(old: List[Connection], new: List[Connection]) -> Tuple[List[Connection], List[Connection]]:
    """Return (new_connections, closed_connections) between two snapshots."""
    old_keys = {c.key() for c in old}
    new_keys = {c.key() for c in new}
    added = [c for c in new if c.key() not in old_keys]
    removed = [c for c in old if c.key() not in new_keys]
    return added, removed


class DetectionEngine:
    def __init__(self):
        # Baseline: ports in LISTEN state at startup
        self._baseline_listeners: Set[int] = set()
        # Sliding window for port scan detection: {remote_ip: [(timestamp, local_port), ...]}
        self._scan_window: Dict[str, List[Tuple[datetime, int]]] = defaultdict(list)
        self._baseline_set = False
        # Skip rate-spike checks on the first diff (baseline snapshot looks like a burst)
        self._warmed_up = False

    def establish_baseline(self, conns: List[Connection]) -> None:
        self._baseline_listeners = {
            c.laddr_port for c in conns if c.status == "LISTEN"
        }
        self._baseline_set = True

    # ------------------------------------------------------------------
    # Rule 1: Known suspicious destination port
    # ------------------------------------------------------------------
    def check_suspicious_port(self, conn: Connection) -> Optional[Alert]:
        if conn.raddr_port in SUSPICIOUS_PORTS and conn.raddr_ip:
            label = SUSPICIOUS_PORTS[conn.raddr_port]
            return Alert(
                severity="HIGH",
                rule="suspicious_port",
                message=f"{conn.process_name} (PID {conn.pid}) → port {conn.raddr_port}",
                detail=label,
                conn=conn,
            )
        return None

    # ------------------------------------------------------------------
    # Rule 2: Inbound port scan detection
    # ------------------------------------------------------------------
    def check_port_scan(self, conns: List[Connection]) -> List[Alert]:
        alerts = []
        now = datetime.now()
        cutoff_secs = PORT_SCAN_WINDOW_SECS

        # Only look at ESTABLISHED + SYN_RECV inbound connections from external IPs
        inbound = [
            c for c in conns
            if c.raddr_ip
            and c.status in ("ESTABLISHED", "SYN_RECV", "SYN_SENT")
            and not c.raddr_ip.startswith("127.")
            and c.raddr_ip != "::1"
            and not c.raddr_ip.startswith("169.254.")  # link-local
        ]

        for conn in inbound:
            src = conn.raddr_ip
            self._scan_window[src].append((now, conn.laddr_port))

        # Purge entries outside the window and check threshold
        reported: Set[str] = set()
        for src, entries in list(self._scan_window.items()):
            fresh = [(t, p) for t, p in entries
                     if (now - t).total_seconds() <= cutoff_secs]
            self._scan_window[src] = fresh
            unique_ports = {p for _, p in fresh}
            if len(unique_ports) >= PORT_SCAN_THRESHOLD and src not in reported:
                reported.add(src)
                alerts.append(Alert(
                    severity="CRITICAL",
                    rule="port_scan",
                    message=f"Port scan from {src}",
                    detail=f"{len(unique_ports)} distinct ports probed in {cutoff_secs}s",
                    conn=None,
                ))
        return alerts

    # ------------------------------------------------------------------
    # Rule 3: Connection rate spike per process
    # ------------------------------------------------------------------
    def check_connection_rate(self, added: List[Connection]) -> List[Alert]:
        if not self._warmed_up:
            return []
        alerts = []
        by_pid: Dict[int, List[Connection]] = defaultdict(list)
        for c in added:
            by_pid[c.pid].append(c)
        for pid, conns in by_pid.items():
            if len(conns) >= CONN_RATE_THRESHOLD:
                name = conns[0].process_name
                alerts.append(Alert(
                    severity="HIGH",
                    rule="connection_rate_spike",
                    message=f"{name} (PID {pid}) opened {len(conns)} new connections in one interval",
                    detail="Possible worm, DDoS participation, or aggressive scanner",
                    conn=conns[0],
                ))
        return alerts

    # ------------------------------------------------------------------
    # Rule 4: New listening port appeared since baseline
    # ------------------------------------------------------------------
    def check_new_listeners(self, conns: List[Connection]) -> List[Alert]:
        if not self._baseline_set:
            return []
        alerts = []
        current_listeners = {c.laddr_port: c for c in conns if c.status == "LISTEN"}
        for port, conn in current_listeners.items():
            if port not in self._baseline_listeners:
                alerts.append(Alert(
                    severity="HIGH",
                    rule="new_listener",
                    message=f"New listener: port {port} opened by {conn.process_name} (PID {conn.pid})",
                    detail="Port was not listening at startup — possible backdoor or rogue server",
                    conn=conn,
                ))
                # Add to baseline so we don't re-alert on every snapshot
                self._baseline_listeners.add(port)
        return alerts

    # ------------------------------------------------------------------
    # Rule 5: Living-off-the-land binary making network connection
    # ------------------------------------------------------------------
    def check_lol_binaries(self, added: List[Connection]) -> List[Alert]:
        alerts = []
        seen_pids: Set[int] = set()
        for conn in added:
            if conn.process_name.lower() in SUSPICIOUS_PROCESSES and conn.raddr_ip:
                if conn.pid not in seen_pids:
                    seen_pids.add(conn.pid)
                    alerts.append(Alert(
                        severity="HIGH",
                        rule="lol_binary",
                        message=f"{conn.process_name} (PID {conn.pid}) made a network connection",
                        detail=f"→ {conn.raddr} — LOtL binary; commonly abused by attackers",
                        conn=conn,
                    ))
        return alerts

    # ------------------------------------------------------------------
    # Rule 6: Blacklisted IP prefix
    # ------------------------------------------------------------------
    def check_ip_blacklist(self, added: List[Connection]) -> List[Alert]:
        alerts = []
        for conn in added:
            if not conn.raddr_ip:
                continue
            for prefix in IP_BLACKLIST_PREFIXES:
                if conn.raddr_ip.startswith(prefix):
                    alerts.append(Alert(
                        severity="WARN",
                        rule="ip_blacklist",
                        message=f"{conn.process_name} → blacklisted IP range {conn.raddr_ip}",
                        detail=f"Prefix {prefix!r} is on the watchlist",
                        conn=conn,
                    ))
                    break
        return alerts

    # ------------------------------------------------------------------
    # Run all checks and return combined alert list
    # ------------------------------------------------------------------
    def run_all_checks(self, conns: List[Connection], added: List[Connection]) -> List[Alert]:
        self._warmed_up = True  # subsequent calls are real diffs
        alerts: List[Alert] = []

        for conn in added:
            a = self.check_suspicious_port(conn)
            if a:
                alerts.append(a)

        alerts += self.check_port_scan(conns)
        alerts += self.check_connection_rate(added)
        alerts += self.check_new_listeners(conns)
        alerts += self.check_lol_binaries(added)
        alerts += self.check_ip_blacklist(added)

        return alerts
