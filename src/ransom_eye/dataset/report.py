"""Phase 2 dataset report: counts, per-group statistics, label checks, hash.

Reads a prepared dataset (accepted.csv, exclusions.csv, summary.json) and,
optionally, the collection summaries, and prints a JSON report. The prepared
folder is never modified.

Usage: python -m ransom_eye.dataset.report <prepared_dir>
           [--collection-summary FILE ...] [--output report.json]
"""
import argparse
from collections import Counter, defaultdict
import csv
import json
import math
from pathlib import Path
import statistics

from ransom_eye.dataset.run_manifest import file_sha256
from ransom_eye.features.window_builder import FEATURE_NAMES

MIN_WINDOWS = 10_000


def _value(text):
    try:
        value = float(text)
    except (TypeError, ValueError):
        return None
    return value if math.isfinite(value) else None


def _spread(values):
    return {"min": min(values), "median": statistics.median(values), "max": max(values)} if values else None


def build_report(prepared_dir, collection_summaries=()):
    prepared = Path(prepared_dir)
    summary = json.loads((prepared / "summary.json").read_text(encoding="utf-8"))
    accepted_path = prepared / "accepted.csv"
    with accepted_path.open(newline="", encoding="utf-8") as f:
        rows = list(csv.DictReader(f))
    with (prepared / "exclusions.csv").open(newline="", encoding="utf-8") as f:
        exclusions = list(csv.DictReader(f))

    labels = Counter(r["label"] for r in rows)
    run_labels, group_labels = defaultdict(set), defaultdict(set)
    per_run = Counter()
    workflow_runs, workflow_label = defaultdict(set), defaultdict(set)
    for r in rows:
        run_labels[r["run_id"]].add(r["label"])
        group_labels[r["group_id"]].add(r["label"])
        per_run[r["run_id"]] += 1
        workflow_runs[r["workflow"]].add(r["run_id"])
        workflow_label[r["workflow"]].add(r["label"])

    workflows = {}
    for name in sorted(workflow_runs):
        counts = [per_run[run] for run in workflow_runs[name]]
        workflows[name] = {"label": sorted(workflow_label[name]), "runs": len(counts),
                           "windows": sum(counts), "windows_per_run": _spread(counts)}

    features = {}
    for label in sorted(labels):
        subset = [r for r in rows if r["label"] == label]
        features[label] = {}
        for name in FEATURE_NAMES:
            values = [v for v in (_value(r[name]) for r in subset) if v is not None]
            features[label][name] = {
                "nan_fraction": round(1 - len(values) / len(subset), 4),
                "median": statistics.median(values) if values else None,
            }

    excluded_by_workflow = defaultdict(Counter)
    for e in exclusions:
        workflow = json.loads(e["raw_row"]).get("workflow", "?") if e["raw_row"] else "RUN_LEVEL"
        for reason in e["reasons"].split(";"):
            excluded_by_workflow[workflow][reason] += 1

    failed_runs = []
    for path in collection_summaries:
        collected = json.loads(Path(path).read_text(encoding="utf-8"))
        failed_runs += [r for r in collected.get("benign_runs", []) + collected.get("emulator_runs", [])
                        if "error" in r]

    checks = {
        "accepted_sha256_matches": file_sha256(accepted_path) == summary["accepted_sha256"],
        "at_least_10000_windows": len(rows) >= MIN_WINDOWS,
        "both_labels_present": set(labels) == {"0", "1"},
        "no_run_with_mixed_labels": all(len(v) == 1 for v in run_labels.values()),
        "no_group_with_mixed_labels": all(len(v) == 1 for v in group_labels.values()),
        "no_workflow_with_mixed_labels": all(len(v) == 1 for v in workflow_label.values()),
        "no_failed_collection_runs": not failed_runs,
    }
    return {
        "schema": "ransomeye-dataset-report/1",
        "prepared_dir": str(prepared.resolve()),
        "accepted_sha256": summary["accepted_sha256"],
        "history_seconds": summary["configuration"]["history_seconds"] if summary.get("configuration") else None,
        "accepted_windows": len(rows),
        "label_counts": dict(sorted(labels.items())),
        "runs": len(per_run), "groups": len(group_labels),
        "groups_per_label": dict(Counter(next(iter(v)) for v in group_labels.values())),
        "windows_per_run": _spread(list(per_run.values())),
        "workflows": workflows,
        "features_by_label": features,
        "exclusions_by_workflow": {k: dict(v) for k, v in sorted(excluded_by_workflow.items())},
        "failed_collection_runs": failed_runs,
        "checks": checks,
        "all_checks_pass": all(checks.values()),
    }


def main(argv=None):
    parser = argparse.ArgumentParser(prog="python -m ransom_eye.dataset.report", description=__doc__)
    parser.add_argument("prepared_dir", type=Path)
    parser.add_argument("--collection-summary", type=Path, action="append", default=[])
    parser.add_argument("--output", type=Path, default=None)
    args = parser.parse_args(argv)
    report = build_report(args.prepared_dir, args.collection_summary)
    text = json.dumps(report, indent=2)
    if args.output:
        with args.output.open("x", encoding="utf-8") as f:
            f.write(text)
    print(text)
    return report


if __name__ == "__main__":
    main()
