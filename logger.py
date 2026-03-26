"""
Alert logging for netwatch — writes JSONL, one alert per line.
"""

import json
import os
from datetime import datetime
from pathlib import Path
from typing import TYPE_CHECKING

if TYPE_CHECKING:
    from detector import Alert

MAX_LOG_BYTES = 10 * 1024 * 1024  # 10 MB


def default_log_path() -> Path:
    date_str = datetime.now().strftime("%Y-%m-%d")
    return Path(f"netwatch_{date_str}.log")


class AlertLogger:
    def __init__(self, log_path: Path):
        self.log_path = log_path
        self._file = open(log_path, "a", encoding="utf-8")

    def write(self, alert: "Alert") -> None:
        conn_data = None
        if alert.conn:
            c = alert.conn
            conn_data = {
                "pid": c.pid,
                "process": c.process_name,
                "laddr": c.laddr,
                "raddr": c.raddr,
                "status": c.status,
            }

        record = {
            "timestamp": alert.timestamp.isoformat(),
            "severity": alert.severity,
            "rule": alert.rule,
            "message": alert.message,
            "detail": alert.detail,
            "conn": conn_data,
        }
        self._file.write(json.dumps(record) + "\n")
        self._file.flush()
        self._rotate_check()

    def _rotate_check(self) -> None:
        try:
            if os.path.getsize(self.log_path) > MAX_LOG_BYTES:
                self._file.close()
                stamp = datetime.now().strftime("%H%M%S")
                rotated = self.log_path.with_suffix(f".{stamp}.log")
                self.log_path.rename(rotated)
                self._file = open(self.log_path, "a", encoding="utf-8")
        except OSError:
            pass

    def close(self) -> None:
        self._file.close()
