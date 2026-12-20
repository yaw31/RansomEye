"""Summarize observed availability without changing dataset acceptance rules."""

from collections import Counter
import csv
import json
from pathlib import Path

from ransom_eye.dataset.run_manifest import file_sha256


def read_rows(path):
    with Path(path).open(newline="", encoding="utf-8") as stream:
        return list(csv.DictReader(stream))


def summarize_run(manifest_path, worker_identity=None):
    manifest_path = Path(manifest_path).resolve()
    manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
    data_root = manifest_path.parent.parent
    paths = {}
    for name in ("events", "process_io", "windows"):
        path = (data_root / manifest["artifacts"][name]).resolve()
        if not path.is_relative_to(data_root):
            raise ValueError("Artifact path escapes the run's data root")
        if file_sha256(path) != manifest["artifact_sha256"][name]:
            raise ValueError(f"Artifact hash mismatch: {name}")
        paths[name] = path
    windows = read_rows(paths["windows"])
    process_rows = [r for r in read_rows(paths["process_io"]) if r["record_type"] == "PROCESS"]
    events = read_rows(paths["events"])
    worker_rows = []
    if worker_identity:
        worker_rows = [r for r in process_rows if r["pid"] == str(worker_identity["pid"])
                       and r["create_time"] and float(r["create_time"]) == worker_identity["create_time"]]
    entropy = [float(r["mean_sampled_entropy"]) for r in windows if r["mean_sampled_entropy"]]
    worker_deltas = [int(r["write_bytes_delta"]) for r in worker_rows
                     if r["status"] == "SUCCESS" and r["write_bytes_delta"] != ""]
    return {
        "run_id": manifest["run_id"], "group_id": manifest["group_id"],
        "manifest": str(manifest_path), "run_status": manifest["status"],
        "application": manifest["application"], "workflow": manifest["workflow"],
        "window_count": len(windows), "event_count": len(events),
        "event_types": dict(Counter(r["event_type"] for r in events)),
        "process_io_statuses": dict(Counter(r["process_io_status"] for r in windows)),
        "entropy_statuses": dict(Counter(r["entropy_status"] for r in windows)),
        "raw_process_statuses": dict(Counter(r["status"] for r in process_rows)),
        "max_observed_window_entropy": max(entropy) if entropy else None,
        "worker_identity": worker_identity,
        "worker_read_statuses": dict(Counter(r["status"] for r in worker_rows)),
        "worker_valid_delta_count": len(worker_deltas),
        "worker_observed_write_bytes": sum(worker_deltas) if worker_deltas else None,
        "interpretation": "Observed samples only; missing processes/intervals are not zero and I/O is not file attribution.",
    }
