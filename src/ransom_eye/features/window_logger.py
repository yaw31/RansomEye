"""Persist prototype windows without assigning ML labels or threat states."""

import csv
from datetime import datetime, timezone
from pathlib import Path
import threading
import uuid

from ransom_eye.features.window_builder import WindowFeatures
from ransom_eye.dataset.run_manifest import RUN_COLUMNS


class WindowLogger:
    def __init__(self, log_directory, session_id, run_metadata=None, *, prefix="windows"):
        self.session_id = session_id
        self.run_metadata = {name: (run_metadata or {}).get(name, "") for name in RUN_COLUMNS}
        self.log_file = Path(log_directory) / f"{prefix}_{session_id}.csv"
        self.log_file.parent.mkdir(parents=True, exist_ok=True)
        self._lock = threading.Lock()
        self.headers = ["window_id", "session_id", "timestamp", *RUN_COLUMNS,
                        *WindowFeatures.__dataclass_fields__]
        with self.log_file.open("x", newline="", encoding="utf-8") as file:
            csv.DictWriter(file, fieldnames=self.headers).writeheader()

    def log_window(self, features, *, window_id=None, timestamp=None):
        """window_id and timestamp are given only for a second view of the same window (D-023)."""
        record = {
            "window_id": window_id or str(uuid.uuid4()),
            "session_id": self.session_id,
            "timestamp": timestamp or datetime.now(timezone.utc).isoformat(timespec="milliseconds"),
            **self.run_metadata,
            **features.as_record(),
        }
        with self._lock:
            with self.log_file.open("a", newline="", encoding="utf-8") as file:
                csv.DictWriter(file, fieldnames=self.headers).writerow(record)
        return record
