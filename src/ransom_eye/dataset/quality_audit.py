"""Audit raw availability and latency without changing acceptance or labels."""

import argparse
from collections import Counter
import json
import math
from pathlib import Path
import statistics

from ransom_eye.dataset.coverage import read_rows, summarize_run
from ransom_eye.dataset.run_manifest import file_sha256


def latency_summary(values):
    """Linear-interpolated p95; no latency estimate when evidence is absent."""
    values = sorted(values)
    if not values:
        return None
    position = (len(values) - 1) * 0.95
    lower = int(position)
    upper = min(lower + 1, len(values) - 1)
    return {"count": len(values), "min_ms": values[0], "median_ms": statistics.median(values),
            "p95_ms": values[lower] + (values[upper] - values[lower]) * (position - lower),
            "max_ms": values[-1]}


def audit_run(manifest_path):
    manifest_path = Path(manifest_path).resolve()
    # Verify the existing raw artifact hashes and path boundaries first.
    coverage = summarize_run(manifest_path)
    manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
    root = manifest_path.parent.parent
    events = read_rows(root / manifest["artifacts"]["events"])
    process_rows = read_rows(root / manifest["artifacts"]["process_io"])
    modifications = [r for r in events if r["event_type"] == "MODIFIED"]
    # D-023: 0.9.1 logs settled reads of rename destinations as SAMPLED events; the 0.9.0
    # pilot runs sampled them on the RENAMED row. Their attempts are audited too.
    rename_samples = [r for r in events if r["event_type"] == "RENAMED"
                      and r.get("entropy_status", "NOT_REQUESTED") not in ("", "NOT_REQUESTED")]
    settled_samples = [r for r in events if r["event_type"] == "SAMPLED"]
    measurements = [r for r in process_rows if r["record_type"] == "PROCESS"]
    polls = [r for r in process_rows if r["record_type"] == "POLL"]
    first_poll_id = polls[0]["poll_id"] if polls else None
    later = [r for r in measurements if r["poll_id"] != first_poll_id]
    elapsed = []
    attempt_audits = recovered = retried = 0
    audit_errors = []
    for index, row in enumerate(modifications + rename_samples + settled_samples):
        if not row.get("entropy_attempts_json"):
            continue  # Older schemas have no retry audit; do not invent it.
        try:
            attempts = json.loads(row["entropy_attempts_json"])
            if not isinstance(attempts, list) or not attempts:
                raise ValueError("Empty or invalid attempts")
            count = int(row["entropy_attempt_count"])
            retry_count = int(row["entropy_retry_count"])
            if len(attempts) != count or retry_count != count - 1 or retry_count < 0:
                raise ValueError("Attempt counts disagree")
            policy = manifest["configuration"].get("entropy_retry")
            if policy and (retry_count > policy["max_retries"] or
                           (retry_count and attempts[0]["status"] != policy["trigger"])):
                raise ValueError("Attempts violate the recorded retry policy")
            if attempts[0]["status"] != row["entropy_initial_status"] or attempts[-1]["status"] != row["entropy_status"]:
                raise ValueError("Attempt statuses disagree")
            duration = float(row["entropy_elapsed_ms"])
            if not math.isfinite(duration) or duration < 0:
                raise ValueError("Invalid sampling elapsed time")
            if row["entropy_status"] == "SUCCESS":
                measured = float(row["sampled_entropy"])
                if (not math.isfinite(measured) or not 0 <= measured <= 8
                        or measured != attempts[-1]["mean_entropy"]
                        or int(row["entropy_sample_count"]) != attempts[-1]["sample_count"]
                        or int(row["entropy_sample_count"]) <= 0):
                    raise ValueError("Final sample disagrees with event")
            elif row["sampled_entropy"] != "" or attempts[-1]["mean_entropy"] is not None:
                raise ValueError("Unavailable sample has a numeric entropy")
            elapsed.append(duration)
            attempt_audits += 1
            retried += retry_count > 0
            recovered += retry_count > 0 and row["entropy_status"] == "SUCCESS"
        except (ValueError, KeyError, TypeError, OverflowError) as error:
            audit_errors.append({"event_id": row.get("event_id", ""),
                                 "modification_index": index, "reason": str(error)})
    available = sum(r["entropy_status"] == "SUCCESS" for r in modifications)
    return {
        **coverage, "collection_protocol": manifest["configuration"].get("collection_protocol"),
        "collector_is_administrator": manifest.get("environment", {}).get("collector_is_administrator"),
        "manifest_sha256": file_sha256(manifest_path),
        "modified_events": len(modifications), "usable_entropy_events": available,
        "entropy_event_coverage": available / len(modifications) if modifications else None,
        "event_entropy_statuses": dict(Counter(r["entropy_status"] for r in modifications)),
        "rename_destination_samples": len(rename_samples),
        "rename_destination_statuses": dict(Counter(r["entropy_status"] for r in rename_samples)),
        "settled_samples": len(settled_samples),
        "settled_sample_statuses": dict(Counter(r["entropy_status"] for r in settled_samples)),
        "deferred_sampling": manifest.get("deferred_sampling"),
        "events_with_valid_attempt_audit": attempt_audits,
        "events_without_attempt_metadata": sum(not r.get("entropy_attempts_json") for r in modifications),
        "retried_events": retried, "recovered_events": recovered,
        "sampling_elapsed": latency_summary(elapsed), "attempt_audit_errors": audit_errors,
        "first_poll_id": first_poll_id,
        "process_statuses_after_first_poll": dict(Counter(r["status"] for r in later)),
        "initial_baseline_measurements": sum(r["poll_id"] == first_poll_id and r["status"] == "BASELINE" for r in measurements),
        "missingness_note": "First-observation baselines and exits have no complete delta. Processes entirely between polls are not measurable from these logs.",
        "interpretation": "Coverage concerns observed notifications and process readings, not all kernel events or all write activity. No acceptance decision or label is changed.",
    }


def audit_runs(runs_dir, output):
    runs_dir, output = Path(runs_dir), Path(output)
    if not runs_dir.is_dir():
        raise ValueError("Runs directory does not exist")
    if output.exists():
        raise FileExistsError("Choose a new audit output; existing evidence is not overwritten")
    manifests = sorted(runs_dir.glob("run_*.json"))
    if not manifests:
        raise ValueError("No run manifests found")
    result = {"audit_schema": 1, "runs": [], "errors": [],
              "acceptance_policy_changed": False, "training_readiness_assessed": False}
    for manifest in manifests:
        try:
            result["runs"].append(audit_run(manifest))
        except (OSError, ValueError, KeyError, TypeError) as error:
            result["errors"].append({"manifest": str(manifest), "reason": str(error)})
    output.parent.mkdir(parents=True, exist_ok=True)
    with output.open("x", encoding="utf-8") as stream:
        json.dump(result, stream, indent=2)
    return result


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--runs-dir", type=Path, required=True)
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args(argv)
    try:
        result = audit_runs(args.runs_dir, args.output)
    except (ValueError, OSError) as error:
        parser.exit(2, f"Audit refused: {error}\n")
    print(json.dumps({"audited_runs": len(result["runs"]), "errors": result["errors"], "output": str(args.output)}))
    if result["errors"] or any(r["attempt_audit_errors"] for r in result["runs"]):
        parser.exit(2, "Audit found invalid evidence; see output.\n")


if __name__ == "__main__":
    main()
