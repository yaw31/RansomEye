"""Raw process polls and availability records linked to the event session."""

import csv
from dataclasses import asdict
from datetime import datetime, timezone
from pathlib import Path
import uuid

from ransom_eye.monitoring.process_monitor import ProcessMeasurement


class ProcessLogger:
    def __init__(self, log_directory, session_id):
        self.session_id = session_id
        self.log_file = Path(log_directory) / f"process_io_{session_id}.csv"
        self.log_file.parent.mkdir(parents=True, exist_ok=True)
        self.headers = [
            "record_type", "poll_id", "session_id", "timestamp", "poll_started_at",
            "poll_completed_at", "poll_status", "excluded_count",
            *ProcessMeasurement.__dataclass_fields__,
        ]
        with self.log_file.open("x", newline="", encoding="utf-8") as file:
            csv.DictWriter(file, fieldnames=self.headers).writeheader()

    def log_poll(self, poll):
        shared = {
            "poll_id": str(uuid.uuid4()), "session_id": self.session_id,
            "timestamp": datetime.now(timezone.utc).isoformat(timespec="milliseconds"),
            "poll_started_at": poll.started_at, "poll_completed_at": poll.completed_at,
            "poll_status": poll.status, "excluded_count": poll.excluded_count,
        }
        with self.log_file.open("a", newline="", encoding="utf-8") as file:
            writer = csv.DictWriter(file, fieldnames=self.headers)
            # Even failed or empty enumerations leave a poll summary.
            writer.writerow({**shared, "record_type": "POLL"})
            writer.writerows({**shared, "record_type": "PROCESS", **asdict(m)}
                             for m in poll.measurements)
        return dict(shared)
