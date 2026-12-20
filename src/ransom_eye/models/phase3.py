"""Phase 3: split, train and evaluate RF, XGBoost and the ensemble (D-006).

    python -m ransom_eye.models.phase3 split    --dataset <prepared> --output <split>
    python -m ransom_eye.models.phase3 train    --split <split> --output <models>
    python -m ransom_eye.models.phase3 evaluate --split <split> --models <models> --output <eval>

`split` holds out whole workflows for the sealed test and whole runs for
validation. `train` never reads the sealed partition; it records its hash.
`evaluate` refuses changed models or data and can run only once per split:
it creates a use marker in the split folder (and the model folder) before
computing any test prediction, so no later model set can be scored on the
same sealed test.
Results describe emulated ransomware behaviour, not live ransomware (D-001).
"""
import argparse
from collections import Counter, defaultdict
import csv
import hashlib
import json
import math
from pathlib import Path
import random
import statistics
import time

from ransom_eye.dataset.run_manifest import file_sha256, utc_now
from ransom_eye.features import protocol
from ransom_eye.features.window_builder import FEATURE_NAMES
from ransom_eye.models.experiment import balance_selection

HOLDOUT_PROFILES = ("no_extension_change", "write_new_then_delete")
HOLDOUT_WORKLOADS = ("document_autosave", "encrypted_vault", "sqlite_updates")
VALIDATION_FRACTION = 0.2
THRESHOLD = 0.5
SPLITS = ("train", "validation", "sealed_test")
RF_SETTINGS = {"n_estimators": 300, "min_samples_leaf": 2}
XGB_SETTINGS = {"n_estimators": 300, "max_depth": 4, "learning_rate": 0.1}
NO_ENTROPY = tuple(name for name in FEATURE_NAMES if name != "mean_sampled_entropy")
VARIANTS = {
    "main": {"features": FEATURE_NAMES, "balance": "benign_downsample"},
    "class_weight": {"features": FEATURE_NAMES, "balance": "class_weight"},
    "no_entropy": {"features": NO_ENTROPY, "balance": "benign_downsample"},
}
BOOTSTRAP_RESAMPLES = 1000


def _read_csv(path):
    with Path(path).open(newline="", encoding="utf-8") as f:
        reader = csv.DictReader(f)
        return reader.fieldnames, list(reader)


def _write_csv(path, columns, rows):
    with Path(path).open("x", newline="", encoding="utf-8") as f:
        writer = csv.DictWriter(f, fieldnames=columns)
        writer.writeheader()
        writer.writerows(rows)


def _write_json(path, value):
    with Path(path).open("x", encoding="utf-8") as f:
        json.dump(value, f, indent=2, sort_keys=True, allow_nan=False)


def _value(text):
    value = float(text)
    if math.isinf(value) or (not math.isnan(value) and value < 0):
        raise ValueError(f"Invalid feature value: {text}")
    return value


def _records(rows):
    """CSV rows -> records with int labels and float features (NaN kept)."""
    return [{**row, "label": int(row["label"]),
             "features": {name: _value(row[name]) for name in FEATURE_NAMES}} for row in rows]


def split(dataset_dir, output_dir, *, seed=42, holdout_profiles=HOLDOUT_PROFILES,
          holdout_workloads=HOLDOUT_WORKLOADS):
    dataset_dir, output_dir = Path(dataset_dir), Path(output_dir)
    if output_dir.exists():
        raise FileExistsError("Choose a new split directory")
    summary = json.loads((dataset_dir / "summary.json").read_text(encoding="utf-8"))
    accepted = dataset_dir / "accepted.csv"
    if summary["feature_names"] != list(FEATURE_NAMES) or file_sha256(accepted) != summary["accepted_sha256"]:
        raise ValueError("Prepared dataset schema or hash check failed")
    columns, rows = _read_csv(accepted)
    workflow_label = defaultdict(set)
    for row in rows:
        workflow_label[row["workflow"]].add(row["label"])
    holdouts = {**{p: "1" for p in holdout_profiles}, **{w: "0" for w in holdout_workloads}}
    for name, label in holdouts.items():
        if workflow_label.get(name) != {label}:
            raise ValueError(f"Held-out workflow {name} missing or not label {label}")

    runs = defaultdict(set)
    for row in rows:
        if row["workflow"] not in holdouts:
            runs[row["workflow"]].add(row["run_id"])
    validation_runs = set()
    for workflow in sorted(runs):
        ordered = sorted(runs[workflow])
        random.Random(f"{seed}:{workflow}").shuffle(ordered)
        validation_runs.update(ordered[:max(1, round(len(ordered) * VALIDATION_FRACTION))])

    partitions = {name: [] for name in SPLITS}
    for row in rows:
        name = ("sealed_test" if row["workflow"] in holdouts else
                "validation" if row["run_id"] in validation_runs else "train")
        partitions[name].append(row)
    output_dir.mkdir(parents=True)
    counts = {}
    for name, part in partitions.items():
        if {r["label"] for r in part} != {"0", "1"}:
            raise ValueError(f"{name} needs both labels")
        part.sort(key=lambda r: (r["run_id"], r["timestamp"]))
        _write_csv(output_dir / f"{name}.csv", columns, part)
        counts[name] = {"windows": len(part), "runs": len({r["run_id"] for r in part}),
                        "labels": dict(Counter(r["label"] for r in part)),
                        "workflows": dict(sorted(Counter(r["workflow"] for r in part).items()))}
    manifest = {
        "schema": "ransomeye-phase3-split/1", "decision": "D-006", "seed": seed,
        "created_at": utc_now(), "source_dataset_sha256": summary["accepted_sha256"],
        "collection_protocol": protocol.of_configuration(summary.get("configuration")),
        "holdout_profiles": list(holdout_profiles), "holdout_workloads": list(holdout_workloads),
        "validation_policy": f"{VALIDATION_FRACTION:.0%} of runs (min 1) per remaining workflow",
        "counts": counts,
        "partition_sha256": {name: file_sha256(output_dir / f"{name}.csv") for name in SPLITS},
        "sealed_test_policy": "Evaluate once after all models are frozen; never tune on it.",
    }
    _write_json(output_dir / "split_manifest.json", manifest)
    return manifest


def _load_partition(split_dir, name, manifest):
    path = Path(split_dir) / f"{name}.csv"
    if file_sha256(path) != manifest["partition_sha256"][name]:
        raise ValueError(f"{name} partition changed since the split")
    return _records(_read_csv(path)[1])


def _matrix(records, features):
    import numpy as np
    return np.asarray([[r["features"][n] for n in features] for r in records], dtype=np.float64)


def _labels(records):
    import numpy as np
    return np.asarray([r["label"] for r in records], dtype=np.int64)


def _baseline_predict(records, thresholds):
    entropy, rate = thresholds["mean_sampled_entropy"], thresholds["modification_rate"]
    return [int(not math.isnan(r["features"]["mean_sampled_entropy"])
                and r["features"]["mean_sampled_entropy"] >= entropy
                and r["features"]["modification_rate"] >= rate) for r in records]


def _fit_baseline(records):
    """Grid-search both thresholds on training data for balanced accuracy."""
    import numpy as np
    y = _labels(records).astype(bool)
    entropy = _matrix(records, ("mean_sampled_entropy",))[:, 0]
    rate = _matrix(records, ("modification_rate",))[:, 0]
    measured = ~np.isnan(entropy)
    best = None
    for t_e in [step / 4 for step in range(33)]:
        entropy_ok = measured & (np.nan_to_num(entropy, nan=-1.0) >= t_e)
        for t_r in np.unique(rate):
            predicted = entropy_ok & (rate >= t_r)
            score = ((predicted & y).sum() / y.sum() + (~predicted & ~y).sum() / (~y).sum()) / 2
            if best is None or score > best[0]:
                best = (float(score), {"mean_sampled_entropy": t_e, "modification_rate": float(t_r)})
    return {**best[1], "train_balanced_accuracy": best[0],
            "rule": "positive iff entropy is measured, entropy >= t_e and modification_rate >= t_r"}


def _metrics(records, scores, threshold=THRESHOLD):
    from sklearn.metrics import (average_precision_score, balanced_accuracy_score, brier_score_loss,
                                 confusion_matrix, f1_score, precision_score, recall_score, roc_auc_score)
    y = [r["label"] for r in records]
    predicted = [int(s >= threshold) for s in scores]
    tn, fp, fn, tp = (int(v) for v in confusion_matrix(y, predicted, labels=[0, 1]).ravel())
    probabilistic = any(0 < s < 1 for s in scores)
    return {
        "windows": len(records), "confusion": {"tn": tn, "fp": fp, "fn": fn, "tp": tp},
        "precision": float(precision_score(y, predicted, zero_division=0)),
        "recall": float(recall_score(y, predicted, zero_division=0)),
        "f1": float(f1_score(y, predicted, zero_division=0)),
        "false_positive_rate": fp / (fp + tn) if fp + tn else None,
        "balanced_accuracy": float(balanced_accuracy_score(y, predicted)),
        "pr_auc": float(average_precision_score(y, scores)),
        "roc_auc": float(roc_auc_score(y, scores)),
        "brier": float(brier_score_loss(y, scores)) if probabilistic else None,
    }


def _ensemble(weights, rf_scores, xgb_scores):
    return [weights["rf"] * a + weights["xgboost"] * b for a, b in zip(rf_scores, xgb_scores)]


def train(split_dir, output_dir, *, seed=42):
    import joblib
    import numpy as np
    import sklearn
    import xgboost
    from sklearn.ensemble import RandomForestClassifier
    from xgboost import XGBClassifier

    split_dir, output_dir = Path(split_dir), Path(output_dir)
    if output_dir.exists():
        raise FileExistsError("Choose a new model directory")
    split_manifest = json.loads((split_dir / "split_manifest.json").read_text(encoding="utf-8"))
    train_rows = _load_partition(split_dir, "train", split_manifest)
    validation = _load_partition(split_dir, "validation", split_manifest)
    output_dir.mkdir(parents=True)

    # The balancing rule hashes rows, so give it identities only (no NaN features).
    identities = [{"window_id": r["window_id"], "label": r["label"], "group_id": r["group_id"]}
                  for r in train_rows]
    by_id = {r["window_id"]: r for r in train_rows}
    variants, files = {}, {}
    for name, spec in VARIANTS.items():
        selected, weights, balance = balance_selection(identities, spec["balance"], seed)
        chosen = [by_id[r["window_id"]] for r in selected]
        x, y = _matrix(chosen, spec["features"]), _labels(chosen)
        fit = {"sample_weight": np.asarray(weights)} if spec["balance"] == "class_weight" else {}
        rf = RandomForestClassifier(**RF_SETTINGS, random_state=seed, n_jobs=-1).fit(x, y, **fit)
        xgb = XGBClassifier(**XGB_SETTINGS, random_state=seed, n_jobs=1, objective="binary:logistic",
                            eval_metric="logloss", tree_method="hist", device="cpu").fit(x, y, **fit)
        xv = _matrix(validation, spec["features"])
        scores = {"rf": rf.predict_proba(xv)[:, 1].tolist(), "xgboost": xgb.predict_proba(xv)[:, 1].tolist()}
        metrics = {model: _metrics(validation, s) for model, s in scores.items()}
        total = sum(m["balanced_accuracy"] for m in metrics.values())
        ensemble_weights = {model: m["balanced_accuracy"] / total for model, m in metrics.items()}
        metrics["ensemble"] = _metrics(validation, _ensemble(ensemble_weights, scores["rf"], scores["xgboost"]))
        for model, estimator in (("rf", rf), ("xgboost", xgb)):
            path = output_dir / f"{name}_{model}.joblib"
            joblib.dump(estimator, path)
            files[path.name] = file_sha256(path)
        variants[name] = {"features": list(spec["features"]), "balance": {
            k: v for k, v in balance.items() if k not in ("selected_window_ids",)},
            "ensemble_weights": ensemble_weights, "validation_metrics": metrics}

    baseline = _fit_baseline(train_rows)
    baseline["validation_metrics"] = _metrics(validation, _baseline_predict(validation, baseline))
    manifest = {
        "schema": "ransomeye-phase3-models/1", "decision": "D-006", "created_at": utc_now(),
        "seed": seed, "threshold": THRESHOLD, "feature_order": list(FEATURE_NAMES),
        "collection_protocol": protocol.of_configuration(split_manifest),
        "rf_settings": RF_SETTINGS, "xgboost_settings": XGB_SETTINGS,
        "missing_values": "NaN passed natively to RF and XGBoost (D-002)",
        "weight_rule": "normalized_validation_balanced_accuracy",
        "split_manifest_sha256": file_sha256(split_dir / "split_manifest.json"),
        "source_dataset_sha256": split_manifest["source_dataset_sha256"],
        "train_sha256": split_manifest["partition_sha256"]["train"],
        "validation_sha256": split_manifest["partition_sha256"]["validation"],
        "sealed_test_sha256": split_manifest["partition_sha256"]["sealed_test"],
        "variants": variants, "baseline": baseline, "model_files_sha256": files,
        "versions": {"numpy": np.__version__, "sklearn": sklearn.__version__,
                     "xgboost": xgboost.__version__, "joblib": joblib.__version__},
        "implementation_sha256": hashlib.sha256(Path(__file__).read_bytes()).hexdigest(),
    }
    _write_json(output_dir / "model_manifest.json", manifest)
    return manifest


def _by_run(records):
    runs = defaultdict(list)
    for index, record in enumerate(records):
        runs[record["run_id"]].append(index)
    return runs


def _run_level(records, predicted):
    detected, first_alert, false_alarm_runs = 0, [], 0
    runs = _by_run(records)
    positives = [run for run, idx in runs.items() if records[idx[0]]["label"] == 1]
    for run in positives:
        ordered = sorted(runs[run], key=lambda i: records[i]["timestamp"])
        hits = [n for n, i in enumerate(ordered) if predicted[i]]
        if hits:
            detected += 1
            first_alert.append(hits[0] + 1)
    benign = [run for run in runs if run not in positives]
    false_alarm_runs = sum(any(predicted[i] for i in runs[run]) for run in benign)
    benign_windows = sum(len(runs[run]) for run in benign)
    false_windows = sum(predicted[i] for run in benign for i in runs[run])
    return {"emulator_runs": len(positives), "emulator_runs_detected": detected,
            "first_alert_window_median": statistics.median(first_alert) if first_alert else None,
            "first_alert_window_max": max(first_alert) if first_alert else None,
            "benign_runs": len(benign), "benign_runs_with_false_alarm": false_alarm_runs,
            "false_alarm_windows_per_benign_hour": false_windows / (benign_windows / 3600) if benign_windows else None,
            "note": "Windows are emitted every second; first_alert_window counts accepted windows from run start."}


def _per_workflow(records, predicted):
    result = {}
    for workflow in sorted({r["workflow"] for r in records}):
        idx = [i for i, r in enumerate(records) if r["workflow"] == workflow]
        label = records[idx[0]]["label"]
        hits = sum(predicted[i] for i in idx)
        result[workflow] = {"label": label, "windows": len(idx),
                            ("recall" if label else "false_positive_rate"): hits / len(idx)}
    return result


def _bootstrap(records, predicted, seed):
    """Percentile intervals from resampling whole runs within each class."""
    runs = _by_run(records)
    by_class = {label: [run for run, idx in runs.items() if records[idx[0]]["label"] == label]
                for label in (0, 1)}
    stats = {"recall": [], "false_positive_rate": [], "balanced_accuracy": []}
    rng = random.Random(seed)
    for _ in range(BOOTSTRAP_RESAMPLES):
        tp = pos = fp = neg = 0
        for label, pool in by_class.items():
            for run in rng.choices(pool, k=len(pool)):
                hits = sum(predicted[i] for i in runs[run])
                if label:
                    tp, pos = tp + hits, pos + len(runs[run])
                else:
                    fp, neg = fp + hits, neg + len(runs[run])
        recall, fpr = tp / pos, fp / neg
        stats["recall"].append(recall)
        stats["false_positive_rate"].append(fpr)
        stats["balanced_accuracy"].append((recall + 1 - fpr) / 2)
    interval = lambda v: [sorted(v)[int(0.025 * len(v))], sorted(v)[int(0.975 * len(v)) - 1]]
    return {name: interval(values) for name, values in stats.items()} | {
        "resamples": BOOTSTRAP_RESAMPLES, "unit": "run", "level": 0.95}


def measure_efficiency(rf, xgb, weights, rows, *, repeats=500, warm_up=50, sizes=None):
    """Single-window prediction time for each model and the ensemble, measured the way the monitor runs them.

    The Random Forest runs on one thread, as live inference does (its thread pool costs more than it saves on one
    row). `warm_up` calls come first so one-time library set-up is not timed, and each timed call gets a different
    row. `sizes` adds each model file's size in bytes. Times depend on the machine and on what else it is doing.
    """
    import numpy as np
    matrix = np.asarray(rows, dtype=np.float64)
    if matrix.ndim != 2 or not len(matrix):
        raise ValueError("Efficiency needs at least one feature row")
    threads, rf.n_jobs = rf.n_jobs, 1
    calls = {"rf": lambda v: rf.predict_proba(v)[0, 1],
             "xgboost": lambda v: xgb.predict_proba(v)[0, 1],
             "ensemble": lambda v: (weights["rf"] * rf.predict_proba(v)[0, 1]
                                    + weights["xgboost"] * xgb.predict_proba(v)[0, 1])}
    result = {}
    try:
        for name, call in calls.items():
            for index in range(warm_up):
                call(matrix[index % len(matrix)][None, :])
            timings = []
            for index in range(repeats):
                vector = matrix[index % len(matrix)][None, :]
                start = time.perf_counter()
                call(vector)
                timings.append((time.perf_counter() - start) * 1000)
            timings.sort()
            result[name] = {"single_window_ms_median": statistics.median(timings),
                            "single_window_ms_p95": timings[max(0, math.ceil(0.95 * len(timings)) - 1)],
                            "single_window_ms_max": timings[-1]}
    finally:
        rf.n_jobs = threads
    if sizes:
        result["rf"]["file_bytes"], result["xgboost"]["file_bytes"] = sizes["rf"], sizes["xgboost"]
        result["ensemble"]["file_bytes"] = sizes["rf"] + sizes["xgboost"]
    return {"schema": "ransomeye-model-efficiency/1", "per_model": result, "repeats": repeats, "warm_up": warm_up,
            "rows": len(matrix), "rf_threads": 1,
            # The ensemble's figures stay at the top level, where earlier reports had them.
            "single_window_ms_median": result["ensemble"]["single_window_ms_median"],
            "single_window_ms_p95": result["ensemble"]["single_window_ms_p95"],
            "machine": "the computer that ran this measurement; live per-window time is in the system evaluation"}


def consume_sealed_test(split_dir, model_dir, manifest_path, sealed_sha256):
    """Record the one permitted use of a sealed test, or refuse if it was used before.

    The marker in the split folder is what makes the test single-use: a second model set trained on the same split
    cannot be evaluated on it. The marker in the model folder says which models used it.
    """
    used = Path(split_dir) / "sealed_test_use.json"
    marker = Path(model_dir) / "sealed_test_use.json"
    for path in (used, marker):
        if path.exists():
            raise FileExistsError(f"The sealed test was already used: {path}")
    record = {"status": "CONSUMED", "at": utc_now(), "model_manifest_sha256": file_sha256(manifest_path),
              "sealed_test_sha256": sealed_sha256}
    for path in (used, marker):
        with path.open("x", encoding="utf-8") as f:
            json.dump(record, f, indent=2)


def evaluate(split_dir, model_dir, output_dir, *, seed=42):
    import joblib

    split_dir, model_dir, output_dir = Path(split_dir), Path(model_dir), Path(output_dir)
    manifest_path = model_dir / "model_manifest.json"
    manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
    split_manifest = json.loads((split_dir / "split_manifest.json").read_text(encoding="utf-8"))
    if file_sha256(split_dir / "split_manifest.json") != manifest["split_manifest_sha256"]:
        raise ValueError("Split manifest differs from the one the models were trained on")
    for name, digest in manifest["model_files_sha256"].items():
        if file_sha256(model_dir / name) != digest:
            raise ValueError(f"Model file changed after freezing: {name}")
    if output_dir.exists():
        raise FileExistsError("Choose a new evaluation directory")

    # Consume the single sealed-test use before reading any test record.
    consume_sealed_test(split_dir, model_dir, manifest_path, manifest["sealed_test_sha256"])
    sealed = _load_partition(split_dir, "sealed_test", split_manifest)

    results = {}
    for name, spec in manifest["variants"].items():
        rf = joblib.load(model_dir / f"{name}_rf.joblib")
        xgb = joblib.load(model_dir / f"{name}_xgboost.joblib")
        x = _matrix(sealed, spec["features"])
        scores = {"rf": rf.predict_proba(x)[:, 1].tolist(), "xgboost": xgb.predict_proba(x)[:, 1].tolist()}
        scores["ensemble"] = _ensemble(spec["ensemble_weights"], scores["rf"], scores["xgboost"])
        results[name] = {}
        for model, values in scores.items():
            predicted = [int(s >= manifest["threshold"]) for s in values]
            results[name][model] = {"metrics": _metrics(sealed, values, manifest["threshold"]),
                                    "per_workflow": _per_workflow(sealed, predicted),
                                    "run_level": _run_level(sealed, predicted)}
        main_ensemble = results[name]["ensemble"]
        predicted = [int(s >= manifest["threshold"]) for s in scores["ensemble"]]
        main_ensemble["bootstrap"] = _bootstrap(sealed, predicted, seed)
        if name == "main":
            latency = measure_efficiency(rf, xgb, spec["ensemble_weights"], x, sizes={
                model: (model_dir / f"{name}_{model}.joblib").stat().st_size for model in ("rf", "xgboost")})
    baseline_predicted = _baseline_predict(sealed, manifest["baseline"])
    results["baseline"] = {"threshold_rule": {
        "metrics": _metrics(sealed, baseline_predicted),
        "per_workflow": _per_workflow(sealed, baseline_predicted),
        "run_level": _run_level(sealed, baseline_predicted)}}

    report = {
        "schema": "ransomeye-phase3-sealed-evaluation/1", "decision": "D-006", "evaluated_at": utc_now(),
        "model_manifest_sha256": file_sha256(manifest_path),
        "sealed_test_sha256": manifest["sealed_test_sha256"],
        "sealed_test": split_manifest["counts"]["sealed_test"],
        "held_out": {"profiles": split_manifest["holdout_profiles"],
                     "workloads": split_manifest["holdout_workloads"]},
        "results": results, "latency": latency,
        "scope": "Emulated ransomware behaviour (safe emulator, D-001) against scripted benign workloads "
                 "in one Windows 11 VM; not live ransomware.",
    }
    output_dir.mkdir(parents=True)
    _write_json(output_dir / "sealed_evaluation.json", report)
    return report


def main(argv=None):
    parser = argparse.ArgumentParser(prog="python -m ransom_eye.models.phase3", description=__doc__,
                                     formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = parser.add_subparsers(dest="command", required=True)
    s = sub.add_parser("split")
    s.add_argument("--dataset", type=Path, required=True)
    s.add_argument("--output", type=Path, required=True)
    # A later dataset fixes its own hold-outs before training (D-038); defaults are D-006's.
    s.add_argument("--holdout-profile", action="append", default=None)
    s.add_argument("--holdout-workload", action="append", default=None)
    t = sub.add_parser("train")
    t.add_argument("--split", type=Path, required=True)
    t.add_argument("--output", type=Path, required=True)
    e = sub.add_parser("evaluate")
    e.add_argument("--split", type=Path, required=True)
    e.add_argument("--models", type=Path, required=True)
    e.add_argument("--output", type=Path, required=True)
    for p in (s, t, e):
        p.add_argument("--seed", type=int, default=42)
    args = parser.parse_args(argv)
    if args.command == "split":
        result = split(args.dataset, args.output, seed=args.seed,
                       holdout_profiles=tuple(args.holdout_profile or HOLDOUT_PROFILES),
                       holdout_workloads=tuple(args.holdout_workload or HOLDOUT_WORKLOADS))
    elif args.command == "train":
        result = train(args.split, args.output, seed=args.seed)
    else:
        result = evaluate(args.split, args.models, args.output, seed=args.seed)
    print(json.dumps(result, indent=2, sort_keys=True))
    return result


if __name__ == "__main__":
    main()
