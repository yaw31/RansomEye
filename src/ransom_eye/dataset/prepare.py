"""Validate completed benign and emulator runs; keep every exclusion with a reason.

Emulator windows are kept only when the activity record shows a file
encryption inside the window, away from its edges (D-002); the rest are
excluded, never relabelled benign. Structurally absent entropy or I/O values
become NaN. Inputs stay unchanged; output directories are new.
"""

import argparse
import bisect
from collections import Counter
import csv
from datetime import datetime, timedelta
from decimal import Decimal, InvalidOperation
import json
import math
from pathlib import Path

from ransom_eye.dataset.run_manifest import RUN_COLUMNS, file_sha256
from ransom_eye.features import protocol
from ransom_eye.features.window_builder import FEATURE_NAMES, WindowFeatures

# D-023: a 0.9.x run can also hold 0.8.0 windows computed from the same events.
VIEWS = {"current": "windows", "legacy": "windows_legacy"}

DATASET_COLUMNS = ("window_id", "session_id", "timestamp", *RUN_COLUMNS,
                   *FEATURE_NAMES, "history_seconds", "source_manifest")
REQUIRED_COLUMNS = {"window_id", "session_id", "timestamp", *RUN_COLUMNS,
                    *WindowFeatures.__dataclass_fields__}
# Window timestamps are logged just after the snapshot and file events are
# observed shortly after the write, so encryptions this close to a window
# edge may fall on either side of it.
def _activity_margin(history_seconds):
    return timedelta(seconds=min(0.5, history_seconds / 4))


def _load_activity(runs_dir, manifest):
    path = runs_dir.parent / "activity" / f"activity_{manifest['run_id']}.json"
    if not path.is_file():
        raise ValueError("NO_ACTIVITY_RECORD")
    record = json.loads(path.read_text(encoding="utf-8"))
    if (record.get("schema") != "ransomeye-activity/1" or record.get("run_id") != manifest["run_id"]
            or record.get("run_kind") != "emulator" or record.get("workflow") != manifest["workflow"]):
        raise ValueError("ACTIVITY_RECORD_MISMATCH")
    times = sorted(_timestamp(value) for value in record.get("transform_times_utc", []))
    if not times:
        raise ValueError("NO_EMULATOR_ACTIVITY")
    return times, {"path": str(path), "sha256": file_sha256(path)}


def _activity_reason(times, timestamp, history_seconds):
    """None when an encryption lies safely inside (timestamp - history, timestamp]."""
    start = timestamp - timedelta(seconds=history_seconds)
    margin = _activity_margin(history_seconds)
    inner = bisect.bisect_left(times, start + margin)
    if inner < len(times) and times[inner] <= timestamp - margin:
        return None
    outer = bisect.bisect_right(times, start - margin)
    if outer < len(times) and times[outer] <= timestamp + margin:
        return "AMBIGUOUS_ACTIVITY_BOUNDARY"
    return "NO_EMULATOR_ACTIVITY_IN_WINDOW"


def _number(value, *, integer=False):
    if integer:
        try:
            parsed = Decimal(value)
            if not parsed.is_finite() or parsed < 0 or parsed != parsed.to_integral_value():
                raise ValueError("Invalid nonnegative integer")
            return int(parsed)
        except InvalidOperation as error:
            raise ValueError("Invalid integer") from error
    parsed = float(value)
    if not math.isfinite(parsed) or parsed < 0 or (integer and not parsed.is_integer()):
        raise ValueError("Invalid nonnegative number")
    return int(parsed) if integer else parsed


def _timestamp(value):
    parsed = datetime.fromisoformat(value)
    if parsed.tzinfo is None:
        raise ValueError("Timestamp must include timezone")
    return parsed


def _validate_manifest(manifest):
    if not isinstance(manifest, dict):
        raise ValueError("INVALID_MANIFEST_OBJECT")
    if manifest.get("schema_version") != 1:
        raise ValueError("UNSUPPORTED_MANIFEST_SCHEMA")
    if manifest.get("status") not in {"COMPLETED", "STOPPED"}:
        raise ValueError("RUN_NOT_COMPLETED")
    for name in ("run_id", "session_id", "run_kind", "group_id", "application", "workflow"):
        if not isinstance(manifest.get(name), str):
            raise ValueError(f"INVALID_METADATA_{name}")
    if not manifest.get("run_id") or not manifest.get("session_id"):
        raise ValueError("MISSING_RUN_IDENTITY")
    kind = manifest.get("run_kind")
    label = manifest.get("label")
    if kind == "benign" and (type(label) is not int or label != 0):
        raise ValueError("UNLABELLED_OR_UNSUPPORTED_RUN")
    if kind == "emulator" and (type(label) is not int or label != 1):
        raise ValueError("UNLABELLED_OR_UNSUPPORTED_RUN")
    if kind not in ("benign", "emulator"):
        raise ValueError("UNLABELLED_OR_UNSUPPORTED_RUN")
    if manifest.get("group_id") != f"{kind}:{manifest['run_id']}":
        raise ValueError("INVALID_GROUP_ID")
    if not manifest.get("application", "").strip() or not manifest.get("workflow", "").strip():
        raise ValueError("MISSING_WORKFLOW_METADATA")
    if manifest["configuration"]["feature_names"] != list(FEATURE_NAMES):
        raise ValueError("FEATURE_SCHEMA_MISMATCH")
    if _timestamp(manifest["ended_at"]) < _timestamp(manifest["started_at"]):
        raise ValueError("INVALID_RUN_TIMES")


def _validate_row(row, manifest, duplicates, activity=None):
    reasons = []
    if None in row or any(value is None for value in row.values()):
        reasons.append("MALFORMED_CSV_ROW")
    if not row.get("window_id"):
        reasons.append("MISSING_WINDOW_ID")
    elif duplicates[row["window_id"]] > 1:
        reasons.append("DUPLICATE_WINDOW_ID")
    for key in ("session_id", *RUN_COLUMNS):
        if row.get(key) != str(manifest[key]):
            reasons.append(f"METADATA_MISMATCH_{key}")
    try:
        timestamp = _timestamp(row["timestamp"])
        if not (_timestamp(manifest["started_at"]) <= timestamp <= _timestamp(manifest["ended_at"])):
            reasons.append("TIMESTAMP_OUTSIDE_RUN")
        if manifest["run_kind"] == "emulator":
            reason = _activity_reason(activity, timestamp, manifest["configuration"]["history_seconds"])
            if reason:
                reasons.append(reason)
    except (ValueError, TypeError):
        reasons.append("INVALID_TIMESTAMP")
    if row.get("window_ready") != "True":
        reasons.append("INCOMPLETE_HISTORY")
    entropy_ok = {"SUCCESS", "PARTIAL", "NO_SAMPLES"}
    if row.get("entropy_status") not in entropy_ok:
        reasons.append(f"ENTROPY_STATUS_{row.get('entropy_status') or 'MISSING'}")
    if row.get("process_io_status") != "SUCCESS":
        reasons.append(f"PROCESS_IO_STATUS_{row.get('process_io_status') or 'MISSING'}")
    nan_allowed = {"mean_sampled_entropy", "max_process_write_io_increase"}
    numeric = {}
    for name in FEATURE_NAMES:
        raw = row.get(name, "")
        if name in nan_allowed and raw in ("", "None", None):
            numeric[name] = float("nan")
            continue
        try:
            numeric[name] = _number(raw, integer=name in {
                "unique_files_affected", "max_process_write_io_increase",
            })
            if name == "mean_sampled_entropy" and numeric[name] > 8:
                raise ValueError()
        except (ValueError, TypeError, OverflowError):
            reasons.append(f"INVALID_OR_MISSING_FEATURE_{name}")
    try:
        history = _number(row["history_seconds"])
        if history <= 0 or history != manifest["configuration"]["history_seconds"]:
            reasons.append("HISTORY_MISMATCH")
        if _number(row["observed_seconds"]) != history:
            reasons.append("INCOMPLETE_HISTORY")
        for name in ("process_io_poll_count", "process_io_valid_deltas"):
            if _number(row[name], integer=True) == 0:
                reasons.append(f"NO_{name.upper()}")
        if row.get("entropy_status") == "SUCCESS" and _number(row.get("entropy_sample_count", "0"), integer=True) == 0:
            reasons.append("NO_ENTROPY_SAMPLE_COUNT")
        if _number(row.get("process_io_unavailable_measurements", "0"), integer=True) != 0:
            reasons.append("NONZERO_PROCESS_IO_UNAVAILABLE_MEASUREMENTS")
        _number(row["event_count"], integer=True)
    except (ValueError, TypeError, OverflowError):
        reasons.append("INVALID_AVAILABILITY_METADATA")
    return list(dict.fromkeys(reasons)), numeric


def _view_configuration(configuration, view):
    """The legacy view is measured as 0.8.0, from a 0.9.x monitor's events (D-023)."""
    if view == "current":
        return configuration
    return {**configuration, "collection_protocol": protocol.LEGACY,
            "view": f"legacy windows from a {protocol.of_configuration(configuration)} run"}


def prepare_dataset(runs_dir, output_dir, *, view="current"):
    if view not in VIEWS:
        raise ValueError(f"Unknown view: {view}")
    windows = VIEWS[view]
    runs_dir, output_dir = Path(runs_dir).resolve(), Path(output_dir).resolve()
    if not runs_dir.is_dir():
        raise ValueError("Runs directory does not exist")
    if output_dir.exists():
        raise FileExistsError("Choose a new output directory; datasets are never overwritten")
    candidates, exclusions, manifests = [], [], []
    for manifest_path in sorted(runs_dir.glob("run_*.json")):
        try:
            manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
            _validate_manifest(manifest)
            if windows not in manifest["artifacts"]:
                raise ValueError("NO_LEGACY_VIEW")
            for name in ("events", "process_io", windows):
                artifact_path = (runs_dir.parent / manifest["artifacts"][name]).resolve()
                if not artifact_path.is_relative_to(runs_dir.parent):
                    raise ValueError("ARTIFACT_OUTSIDE_DATA_ROOT")
                if file_sha256(artifact_path) != manifest["artifact_sha256"][name]:
                    raise ValueError(f"{name.upper()}_LOG_HASH_MISMATCH")
            # Relative artifact paths are portable but cannot escape this data root.
            window_path = (runs_dir.parent / manifest["artifacts"][windows]).resolve()
            if not window_path.is_relative_to(runs_dir.parent):
                raise ValueError("ARTIFACT_OUTSIDE_DATA_ROOT")
            if file_sha256(window_path) != manifest["artifact_sha256"][windows]:
                raise ValueError("WINDOW_LOG_HASH_MISMATCH")
            with window_path.open(newline="", encoding="utf-8") as file:
                reader = csv.DictReader(file)
                headers = reader.fieldnames or []
                if len(headers) != len(set(headers)) or not REQUIRED_COLUMNS <= set(headers):
                    raise ValueError("WINDOW_SCHEMA_MISMATCH")
                loaded_rows = list(reader)
            if not loaded_rows:
                raise ValueError("NO_WINDOWS")
            activity, activity_source = None, None
            if manifest["run_kind"] == "emulator":
                activity, activity_source = _load_activity(runs_dir, manifest)
            manifests.append({"path": str(manifest_path), "sha256": file_sha256(manifest_path),
                              "activity": activity_source})
            for index, row in enumerate(loaded_rows, start=2):
                candidates.append((manifest_path, manifest, index, row, activity))
        except (ValueError, KeyError, TypeError, OSError) as error:
            exclusions.append({"source_manifest": str(manifest_path), "csv_line": "",
                               "window_id": "", "reasons": f"MANIFEST_REJECTED:{error}", "raw_row": ""})

    duplicates = Counter(row.get("window_id", "") for _, _, _, row, _ in candidates)
    accepted = []
    configurations = set()
    for path, manifest, index, row, activity in candidates:
        reasons, numeric = _validate_row(row, manifest, duplicates, activity)
        if reasons:
            exclusions.append({"source_manifest": str(path), "csv_line": index,
                               "window_id": row.get("window_id", ""), "reasons": ";".join(reasons),
                               "raw_row": json.dumps(row, sort_keys=True) if None not in row else json.dumps(row)})
        else:
            configurations.add(json.dumps(_view_configuration(manifest["configuration"], view), sort_keys=True))
            record = {key: row[key] for key in DATASET_COLUMNS if key not in {"source_manifest"}}
            accepted.append({**record, **numeric, "source_manifest": str(path)})
    # Different window settings are separate experiments, not one training table.
    histories = {row["history_seconds"] for row in accepted}
    if len(histories) > 1 or len(configurations) > 1:
        raise ValueError("Mixed collector configurations: prepare runs with one frozen setting at a time")
    output_dir.mkdir(parents=True, exist_ok=False)
    with (output_dir / "accepted.csv").open("x", newline="", encoding="utf-8") as file:
        writer = csv.DictWriter(file, fieldnames=DATASET_COLUMNS)
        writer.writeheader()
        writer.writerows(accepted)
    with (output_dir / "exclusions.csv").open("x", newline="", encoding="utf-8") as file:
        writer = csv.DictWriter(file, fieldnames=("source_manifest", "csv_line", "window_id", "reasons", "raw_row"))
        writer.writeheader()
        writer.writerows(exclusions)
    summary = {
        "schema_version": 1, "feature_names": list(FEATURE_NAMES), "view": view,
        "quality_policy": "complete_io_nan_for_structural_absence_emulator_activity_labels",
        "configuration": json.loads(next(iter(configurations))) if configurations else None,
        "accepted_windows": len(accepted), "exclusion_records": len(exclusions),
        "accepted_runs": len({r["run_id"] for r in accepted}),
        "label_counts": dict(Counter(str(r["label"]) for r in accepted)),
        "exclusion_reason_counts": dict(Counter(
            reason for e in exclusions for reason in e["reasons"].split(";"))),
        "ready_for_binary_model_training": len(set(str(r["label"]) for r in accepted)) >= 2,
        "note": "Emulator windows need recorded encryption inside the window; group-aware splitting required.",
        "source_manifests": manifests,
        "accepted_sha256": file_sha256(output_dir / "accepted.csv"),
    }
    with (output_dir / "summary.json").open("x", encoding="utf-8") as file:
        json.dump(summary, file, indent=2)
    return summary


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--runs-dir", required=True, type=Path)
    parser.add_argument("--output-dir", required=True, type=Path)
    parser.add_argument("--view", choices=tuple(VIEWS), default="current",
                        help="legacy: the 0.8.0 windows a 0.9.x run also logged (D-023)")
    args = parser.parse_args(argv)
    try:
        summary = prepare_dataset(args.runs_dir, args.output_dir, view=args.view)
    except (ValueError, OSError) as error:
        parser.exit(2, f"Dataset preparation failed: {error}\n")
    print(json.dumps(summary, indent=2))


if __name__ == "__main__":
    main()
