"""Seeded group-aware allocation; requires independently collected binary data."""

import argparse
from collections import defaultdict
import csv
import json
from pathlib import Path
import random
import re

from ransom_eye.dataset.run_manifest import file_sha256
from ransom_eye.features.window_builder import FEATURE_NAMES


def split_groups(records, seed=42):
    """Approximately 60/20/20 by groups within each class, never by windows.

    Benign workflow runs are indivisible. All runs of a ransomware executable
    hash are held together, a stricter boundary than hash + execution run.
    Both classes require at least three independent groups.
    """
    groups = defaultdict(list)
    labels = {}
    window_ids = set()
    histories = set()
    for record in records:
        if str(record.get("label")) not in {"0", "1"}:
            raise ValueError("Binary labels 0 and 1 are required")
        label = int(record["label"])
        group = record.get("group_id", "")
        if label == 0:
            if (record.get("run_kind") != "benign" or not record.get("run_id")
                    or group != f"benign:{record['run_id']}"):
                raise ValueError("Invalid benign workflow-run group")
        elif record.get("run_kind") != "ransomware" or not re.fullmatch(r"ransomware:[0-9a-f]{64}", group):
            raise ValueError("Positive groups must identify a ransomware executable SHA-256")
        if group in labels and labels[group] != label:
            raise ValueError("Conflicting group labels")
        if not record.get("window_id") or record["window_id"] in window_ids:
            raise ValueError("Missing or duplicate window ID")
        window_ids.add(record["window_id"])
        histories.add(record.get("history_seconds"))
        labels[group] = label
        groups[group].append(record)
    if len(histories) > 1:
        raise ValueError("Do not mix observation-window configurations")
    allocation = {}
    rng = random.Random(seed)
    for label in (0, 1):
        class_groups = sorted(group for group in groups if labels[group] == label)
        if len(class_groups) < 3:
            raise ValueError(f"Label {label} needs at least 3 independent groups for train/validation/sealed test")
        rng.shuffle(class_groups)
        validation_count = max(1, int(len(class_groups) * 0.2))
        test_count = max(1, int(len(class_groups) * 0.2))
        train_count = len(class_groups) - validation_count - test_count
        for index, group in enumerate(class_groups):
            allocation[group] = ("train" if index < train_count else
                                 "validation" if index < train_count + validation_count else "sealed_test")
    partitions = {name: [] for name in ("train", "validation", "sealed_test")}
    for group in sorted(groups):
        partitions[allocation[group]].extend(sorted(groups[group], key=lambda record: record["window_id"]))
    return partitions, allocation


def split_dataset(dataset_dir, output_dir, seed=42):
    dataset_dir, output_dir = Path(dataset_dir), Path(output_dir)
    if output_dir.exists():
        raise FileExistsError("Choose a new split directory; existing partitions are never overwritten")
    summary = json.loads((dataset_dir / "summary.json").read_text(encoding="utf-8"))
    accepted_path = dataset_dir / "accepted.csv"
    if summary["feature_names"] != list(FEATURE_NAMES) or summary["accepted_sha256"] != file_sha256(accepted_path):
        raise ValueError("Accepted dataset schema or integrity check failed")
    with accepted_path.open(newline="", encoding="utf-8") as file:
        reader = csv.DictReader(file)
        columns = reader.fieldnames
        records = list(reader)
    partitions, allocation = split_groups(records, seed)
    output_dir.mkdir(parents=True, exist_ok=False)
    for name, rows in partitions.items():
        with (output_dir / f"{name}.csv").open("x", newline="", encoding="utf-8") as file:
            writer = csv.DictWriter(file, fieldnames=columns)
            writer.writeheader()
            writer.writerows(rows)
    result = {
        "schema_version": 1, "seed": seed, "feature_names": list(FEATURE_NAMES),
        "source_dataset_sha256": summary["accepted_sha256"],
        "group_policy": "benign_workflow_run_and_ransomware_executable_hash",
        "allocation": allocation,
        "window_counts": {name: len(rows) for name, rows in partitions.items()},
        "partition_sha256": {name: file_sha256(output_dir / f"{name}.csv") for name in partitions},
        "sealed_test_policy": "Do not use for tuning, thresholds, feature selection, weights or window settings.",
    }
    with (output_dir / "split_manifest.json").open("x", encoding="utf-8") as file:
        json.dump(result, file, indent=2)
    return result


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--dataset-dir", required=True, type=Path)
    parser.add_argument("--output-dir", required=True, type=Path)
    parser.add_argument("--seed", type=int, default=42)
    args = parser.parse_args(argv)
    try:
        result = split_dataset(args.dataset_dir, args.output_dir, args.seed)
    except (ValueError, KeyError, OSError) as error:
        parser.exit(2, f"Dataset split refused: {error}\n")
    print(json.dumps(result, indent=2))


if __name__ == "__main__":
    main()
