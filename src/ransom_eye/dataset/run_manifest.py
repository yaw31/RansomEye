"""Portable per-run metadata and log integrity records."""

from datetime import datetime, timezone
import hashlib
from importlib.metadata import version
import json
import os
from pathlib import Path
import platform
import uuid

from ransom_eye.features import protocol
from ransom_eye.features.window_builder import FEATURE_NAMES
from ransom_eye.monitoring.entropy import ENTROPY_MAX_RETRIES, ENTROPY_RETRY_DELAY_SECONDS

RUN_COLUMNS = ("run_id", "run_kind", "label", "group_id", "application", "workflow")


def administrator_context():
    if os.name != "nt":
        return None
    try:
        import ctypes
        return bool(ctypes.windll.shell32.IsUserAnAdmin())
    except (AttributeError, OSError):
        return None


def utc_now():
    return datetime.now(timezone.utc).isoformat(timespec="milliseconds")


def file_sha256(path):
    digest = hashlib.sha256()
    with Path(path).open("rb") as stream:
        for chunk in iter(lambda: stream.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


class RunManifest:
    def __init__(self, data_root, *, session_id, artifacts, monitored_folder,
                 run_kind="exploratory", application="", workflow="", notes="",
                 history_seconds=5.0, collection_protocol=protocol.LEGACY, legacy_view=False):
        if collection_protocol not in protocol.MONITOR_PROTOCOLS:
            raise ValueError(f"New runs are collected with {' or '.join(protocol.MONITOR_PROTOCOLS)}")
        if run_kind not in {"exploratory", "benign", "emulator"}:
            raise ValueError("This collector supports exploratory, benign and emulator runs")
        if run_kind in {"benign", "emulator"} and (not application.strip() or not workflow.strip()):
            raise ValueError(f"{run_kind} collection requires an application and workflow")
        self.data_root = Path(data_root).resolve()
        run_id = str(uuid.uuid4())
        self.path = self.data_root / "runs" / f"run_{run_id}.json"
        label = {"benign": 0, "emulator": 1}.get(run_kind)
        self.columns = dict(zip(RUN_COLUMNS, (
            run_id, run_kind, label,
            f"{run_kind}:{run_id}",
            application.strip(), workflow.strip(),
        )))
        self.record = {
            "schema_version": 1, "collector_version": collection_protocol,
            **self.columns, "session_id": session_id, "notes": notes,
            "status": "RUNNING", "started_at": utc_now(), "ended_at": None,
            # A path, or for the whole computer its description (D-030).
            "monitored_folder": (monitored_folder if isinstance(monitored_folder, str)
                                 else str(Path(monitored_folder).resolve())),
            "artifacts": {name: str(Path(path).resolve().relative_to(self.data_root))
                          for name, path in artifacts.items()},
            "artifact_sha256": {},
            "configuration": {
                "collection_protocol": collection_protocol,
                "event_schema_version": 2,
                "feature_names": list(FEATURE_NAMES), "history_seconds": history_seconds,
                "evaluation_interval_seconds": 1.0, "block_size": 4096, "max_samples": 5,
                "entropy_file_access": "read_write_delete_sharing_on_windows",
                "entropy_retry": {"max_retries": ENTROPY_MAX_RETRIES,
                                  "delay_seconds": ENTROPY_RETRY_DELAY_SECONDS,
                                  "trigger": "NO_SAMPLES", "handle_policy": "same_open_handle"},
                "process_scope": "current_user_excluding_collector_idle_system",
                "process_max_gap_seconds": 2.5, "process_stale_seconds": 2.5,
                "window_membership": "monotonic_ingestion_endpoints",
            },
            "environment": {
                "collector_is_administrator": administrator_context(),
                "python": platform.python_version(), "platform": platform.platform(),
                "packages": {name: version(name) for name in ("psutil", "watchdog", "numpy", "scipy")},
            },
        }
        if collection_protocol == protocol.SETTLED:
            # 0.8.0 configurations stay exactly as before, so older runs still prepare together.
            # Schema 3: the event log also holds entropy-only SAMPLED events (D-023).
            self.record["configuration"].update(event_schema_version=3, entropy_rename_rule=protocol.SETTLED_RULE,
                                                settle_seconds=protocol.SETTLE_SECONDS,
                                                legacy_view=bool(legacy_view))
        self.path.parent.mkdir(parents=True, exist_ok=True)
        with self.path.open("x", encoding="utf-8") as file:
            json.dump(self.record, file, indent=2)

    def finish(self, status, extra=None):
        """extra: run diagnostics recorded at the end, such as the settled-sampling counts."""
        if status not in {"COMPLETED", "STOPPED", "FAILED"}:
            raise ValueError("Invalid run completion status")
        self.record.update(status=status, ended_at=utc_now(), **(extra or {}))
        self.record["artifact_sha256"] = {
            name: file_sha256(self.data_root / path)
            for name, path in self.record["artifacts"].items()
        }
        temporary = self.path.with_suffix(".tmp")
        with temporary.open("x", encoding="utf-8") as file:
            json.dump(self.record, file, indent=2)
        temporary.replace(self.path)
