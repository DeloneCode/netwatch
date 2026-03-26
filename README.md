# netwatch

Real-time network connection monitor for Windows. Detects suspicious activity — port scans, malware ports, living-off-the-land binaries, unexpected listeners, and connection rate spikes — and logs all alerts to a JSONL file.

## Requirements

- Windows (Run as Administrator)
- Python 3.8+
- Two dependencies:

```
pip install psutil rich
```

## Usage

```
python netwatch.py
```

### Options

| Flag | Default | Description |
|---|---|---|
| `--interval N` | `5` | Snapshot interval in seconds |
| `--log PATH` | `netwatch_YYYY-MM-DD.log` | Log file path |
| `--quiet` | off | Show only HIGH and CRITICAL alerts |
| `--verbose` | off | Show all connections including localhost |
| `--no-color` | off | Disable colors |

```
# Fast refresh, quiet mode
python netwatch.py --interval 2 --quiet

# Custom log path
python netwatch.py --log C:\logs\netwatch.log
```

> **Note:** Must be run from an elevated terminal (Run as Administrator). The tool will print a clear message and exit if it detects insufficient privileges.

## Detection Rules

| Rule | Severity | What it catches |
|---|---|---|
| Suspicious port | HIGH | Outbound connections to known malware ports (Metasploit 4444, Back Orifice 31337, IRC botnets 6667, miners 3333, etc.) |
| Port scan | CRITICAL | Single remote IP probing 10+ distinct local ports within 60 seconds |
| Connection rate spike | HIGH | Any process opening 20+ new connections in one interval (worms, DDoS participation) |
| New listener | HIGH | Any port entering LISTEN state after startup — possible backdoor or rogue server |
| LOtL binaries | HIGH | `cmd.exe`, `powershell.exe`, `certutil.exe`, `mshta.exe` and other living-off-the-land binaries making outbound connections |
| IP blacklist | WARN | Connections to reserved or suspicious IP ranges |

## Log Format

Alerts are written to a JSONL file (one JSON object per line). Example:

```json
{"timestamp": "2026-03-25T14:32:01.123456", "severity": "HIGH", "rule": "suspicious_port", "message": "cmd.exe (PID 4567) → port 4444", "detail": "Metasploit default shell", "conn": {"pid": 4567, "process": "cmd.exe", "laddr": "0.0.0.0:49200", "raddr": "185.x.x.x:4444", "status": "ESTABLISHED"}}
```

Filter by severity:

```
grep CRITICAL netwatch_2026-03-25.log
grep HIGH netwatch_2026-03-25.log
```

## Terminal UI

```
┌─────────────────────────────────────────────────────────────────┐
│ NETWATCH  |  Connections: 47  |  Alerts: 2  |  Interval: 5s     │
├────────┬──────────────┬──────────────────┬──────────────────┬───┤
│ PID    │ Process      │ Local            │ Remote           │ ! │
├────────┼──────────────┼──────────────────┼──────────────────┼───┤
│ 4567   │ cmd.exe      │ 0.0.0.0:49200    │ 185.x.x.x:4444   │ ! │
│ 1234   │ chrome.exe   │ 0.0.0.0:52301    │ 142.250.x.x:443  │   │
├─────────────────────────────────────────────────────────────────┤
│ Alerts                                                          │
│ [14:32:01] [HIGH] cmd.exe (PID 4567) → port 4444               │
│            Metasploit default shell                             │
└─────────────────────────────────────────────────────────────────┘
```

Flagged connections are highlighted in red. Normal traffic is dimmed to reduce noise.

## File Structure

```
netwatch/
├── netwatch.py   — UI, main loop, CLI argument parsing
├── detector.py   — All detection rules and the detection engine
├── logger.py     — JSONL alert log writer with auto-rotation (10 MB)
└── README.md
```

## False Positive Notes

- **LOtL binary alerts** will fire for normal developer use of `powershell.exe`. Use `--quiet` to suppress WARN-level noise.
- **Port scan detection** ignores loopback (`127.0.0.1`) and link-local addresses to avoid false positives from local inter-process communication.
- **Connection rate spike** skips the first snapshot interval to avoid flagging pre-existing connections as a burst.

## License

MIT
