import csv
import threading
from datetime import datetime
from pathlib import Path
import uuid


class EventLogger:
    def __init__(self, log_directory: Path):
        self.log_directory = Path(log_directory)
        self.log_directory.mkdir(parents=True, exist_ok=True)

        session_time = datetime.now().strftime("%Y%m%d_%H%M%S")
        session_token = f"{session_time}_{uuid.uuid4().hex}"

        self.session_id = f"session_{session_token}"

        self.log_file = (
            self.log_directory
            / f"filesystem_events_{session_token}.csv"
        )

        self.lock = threading.Lock()
        self._stream = None
        self._writer = None

        self.headers = [
            "event_id",
            "session_id",
            "timestamp",
            "event_type",
            "src_path",
            "dest_path",
            "extension_before",
            "extension_after",
            "extension_changed",
            "sampled_entropy",
            "entropy_sample_count",
            "entropy_status",
            "entropy_initial_status",
            "entropy_attempt_count",
            "entropy_retry_count",
            "entropy_elapsed_ms",
            "entropy_attempts_json",
        ]

        self._create_file()

    def _create_file(self):
        with open(
            self.log_file,
            "x",
            newline="",
            encoding="utf-8"
        ) as file:

            writer = csv.DictWriter(
                file,
                fieldnames=self.headers
            )

            writer.writeheader()
    def log_event(
        self,
        event_type,
        src_path,
        dest_path="",
        extension_before="",
        extension_after="",
        extension_changed=False,
        sampled_entropy="",
        entropy_sample_count="",
        entropy_status="NOT_REQUESTED",
        entropy_initial_status="",
        entropy_attempt_count="",
        entropy_retry_count="",
        entropy_elapsed_ms="",
        entropy_attempts_json="",
    ):

        record = {
            "event_id": str(uuid.uuid4()),
            "session_id": self.session_id,
            "timestamp": datetime.now().isoformat(
                timespec="milliseconds"
            ),
            "event_type": event_type,
            "src_path": str(src_path),
            "dest_path": str(dest_path),
            "extension_before": extension_before,
            "extension_after": extension_after,
            "extension_changed": extension_changed,
            "sampled_entropy": sampled_entropy,
            "entropy_sample_count": entropy_sample_count,
            "entropy_status": entropy_status,
            "entropy_initial_status": entropy_initial_status,
            "entropy_attempt_count": entropy_attempt_count,
            "entropy_retry_count": entropy_retry_count,
            "entropy_elapsed_ms": entropy_elapsed_ms,
            "entropy_attempts_json": entropy_attempts_json,
        }

        with self.lock:
            # D-091: the log stays open and each row is flushed, so readers still see every event at once.
            # Opening and closing it for every event was the busiest step at 400 files a second.
            if self._stream is None:
                self._stream = open(self.log_file, "a", newline="", encoding="utf-8")
                self._writer = csv.DictWriter(self._stream, fieldnames=self.headers)
            self._writer.writerow(record)
            self._stream.flush()

        return record

    def close(self):
        """Close the log; a later event opens it again."""
        with self.lock:
            if self._stream is not None:
                self._stream.close()
                self._stream = None
