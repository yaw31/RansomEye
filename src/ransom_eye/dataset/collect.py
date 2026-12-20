"""Phase 2 collection orchestrator.

Runs benign workloads and emulator profiles through the existing six-feature
collector. Each run is a separate collector process with its own run manifest,
group ID and label, plus an activity record (data/activity/) saying exactly
when the workload or emulator was active. Dataset preparation uses the
emulator's per-file encryption times to keep only windows that contain
encryption (D-002).

Usage:
    python -m ransom_eye.dataset.collect --sandbox D:/sandbox/lab --data-dir D:/data \\
        [--repeats 1] [--benign-duration 30] [--emulator-budget 40] \\
        [--profiles in_place_fast,...] [--workloads text_edits,...] \\
        [--seed 42] [--corpus-count 600] [--history-seconds 5]

Each repeat regenerates the corpus with seed + repeat and runs every workload
and every profile once. The collector runs in a separate process so the
emulator's and workloads' write I/O are attributed to another PID.
"""
import argparse
import csv
import json
import os
import subprocess
import sys
import time
import uuid
from datetime import datetime, timezone
from pathlib import Path

from ransom_eye.dataset.run_manifest import file_sha256, utc_now
from ransom_eye.features import protocol

# Collections measure with protocol 0.8.0, as the deployed model does (D-024). 0.9.1 stays
# available for experiments and then also logs the 0.8.0 view (D-023, stopped).
COLLECTION_PROTOCOL = protocol.LEGACY

ACTIVITY_SCHEMA = "ransomeye-activity/1"


def _project_root():
    return Path(__file__).resolve().parents[3]


def _now_us():
    return datetime.now(timezone.utc).isoformat(timespec="microseconds")


def _start_collector(watched, data_dir, *, run_kind, application, workflow,
                     history_seconds, max_duration, notes, collection_protocol=COLLECTION_PROTOCOL):
    project = _project_root()
    data_dir = Path(data_dir)
    control = data_dir / "control" / uuid.uuid4().hex
    logs = data_dir / "collector_logs"
    logs.mkdir(parents=True, exist_ok=True)
    log_file = logs / f"{run_kind}_{workflow}_{control.name[:8]}.log"
    env = os.environ.copy()
    env["PYTHONPATH"] = str(project / "src")
    args = [
        sys.executable, "-B", "-u",
        str(project / "src" / "ransom_eye" / "monitoring" / "file_monitor.py"),
        "--watch", str(watched), "--data-dir", str(data_dir),
        "--run-kind", run_kind, "--application", application, "--workflow", workflow,
        "--duration", str(max_duration), "--history-seconds", str(history_seconds),
        "--notes", notes, "--control-dir", str(control),
        "--collection-protocol", protocol.require(collection_protocol),
    ]
    if collection_protocol == protocol.SETTLED:
        args.append("--legacy-view")
    log = log_file.open("w", encoding="utf-8")
    proc = subprocess.Popen(args, cwd=project, env=env, stdout=log, stderr=subprocess.STDOUT,
                            creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0))
    return {"proc": proc, "control": control, "log": log, "log_file": log_file}


def _wait_ready(collector, timeout=60):
    ready = collector["control"] / "ready.json"
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        if ready.is_file():
            try:
                return json.loads(ready.read_text(encoding="utf-8"))
            except (PermissionError, json.JSONDecodeError):
                pass  # Just created; a scanner may briefly hold it. Retry.
        if collector["proc"].poll() is not None:
            break
        time.sleep(0.1)
    _stop_collector(collector, timeout=30, check=False)
    raise RuntimeError(f"Collector did not become ready. See {collector['log_file']}")


def _stop_collector(collector, *, timeout=60, check=True):
    collector["control"].mkdir(parents=True, exist_ok=True)
    (collector["control"] / "stop").touch()
    try:
        collector["proc"].wait(timeout=timeout)
    except subprocess.TimeoutExpired:
        collector["proc"].kill()
        collector["proc"].wait()
    finally:
        collector["log"].close()
    if check and collector["proc"].returncode != 0:
        raise RuntimeError(f"Collector exited {collector['proc'].returncode}. See {collector['log_file']}")


def _count_windows(manifest_path):
    manifest = json.loads(Path(manifest_path).read_text(encoding="utf-8"))
    csv_path = Path(manifest_path).parents[1] / manifest["artifacts"]["windows"]
    if not csv_path.is_file():
        return 0
    with csv_path.open(newline="", encoding="utf-8") as f:
        return sum(1 for _ in csv.DictReader(f))


def write_activity(data_dir, record):
    """Write one immutable activity record next to the run manifests."""
    folder = Path(data_dir) / "activity"
    folder.mkdir(parents=True, exist_ok=True)
    path = folder / f"activity_{record['run_id']}.json"
    with path.open("x", encoding="utf-8") as f:
        json.dump({"schema": ACTIVITY_SCHEMA, **record}, f, indent=2, sort_keys=True)
    return path


def _finish_run(ready, data_dir, activity, history_seconds):
    manifest_path = Path(ready["manifest"])
    manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
    if manifest["run_id"] != ready["run_id"] or manifest["status"] != "COMPLETED":
        raise RuntimeError(f"Run {ready['run_id']} did not complete: {manifest.get('status')}")
    activity = {"run_id": ready["run_id"], "run_kind": manifest["run_kind"],
                "workflow": manifest["workflow"], "history_seconds": history_seconds, **activity}
    activity_path = write_activity(data_dir, activity)
    return {"run_id": ready["run_id"], "manifest": str(manifest_path),
            "activity": str(activity_path), "windows": _count_windows(manifest_path),
            "label": manifest["label"]}


def collect_benign(workload_name, target_dir, data_dir, *, duration=30,
                   history_seconds=5, seed=42, repeat=0, collection_protocol=COLLECTION_PROTOCOL):
    """Run one benign workload under its own collector process (label 0)."""
    from ransom_eye.dataset.workloads.driver import run_workload

    watched = Path(target_dir) / f"{workload_name}_r{repeat}_s{seed}_{uuid.uuid4().hex[:6]}"
    watched.mkdir(parents=True)
    collector = _start_collector(
        watched, data_dir, run_kind="benign", application="ransomeye_workload_driver",
        workflow=workload_name, history_seconds=history_seconds,
        max_duration=duration + history_seconds + 120,
        notes=f"Phase 2 benign collection; seed={seed}; repeat={repeat}",
        collection_protocol=collection_protocol)
    try:
        ready = _wait_ready(collector)
        print(f"  benign/{workload_name} seed={seed}: running {duration}s")
        started = _now_us()
        run_workload(workload_name, watched, seed=seed, duration=duration)
        ended = _now_us()
        time.sleep(history_seconds + 1)
    except BaseException:
        _stop_collector(collector, check=False)
        raise
    _stop_collector(collector)
    result = _finish_run(ready, data_dir, {
        "seed": seed, "repeat": repeat, "workload": workload_name,
        "activity_started_at_utc": started, "activity_ended_at_utc": ended,
    }, history_seconds)
    print(f"    -> {result['windows']} windows, run={result['run_id']}")
    return {"workload": workload_name, "seed": seed, "repeat": repeat, **result}


def restore_sandbox(sandbox_root, run_ids=None):
    """Restore emulator runs; raise if any file cannot be restored (D-003)."""
    from ransom_eye.dataset.emulator.decrypt import restore_run
    from ransom_eye.dataset.emulator.manifest import list_emulator_runs

    totals = {"restored": 0, "skipped": 0}
    for rid in run_ids if run_ids is not None else list_emulator_runs(sandbox_root):
        restored, skipped, errors = restore_run(sandbox_root, rid)
        if errors:
            raise RuntimeError(f"Restore failed for emulator run {rid}: {errors[:3]}")
        totals["restored"] += restored
        totals["skipped"] += skipped
    return totals


def collect_emulator(sandbox_root, profile_name, data_dir, *, time_budget=40,
                     history_seconds=5, seed=42, repeat=0, collection_protocol=COLLECTION_PROTOCOL):
    """Run one emulator profile under its own collector process (label 1)."""
    from ransom_eye.dataset.emulator.emulator import run as emulator_run
    from ransom_eye.dataset.emulator.sandbox import find_run_file, load_sandbox

    root, _ = load_sandbox(sandbox_root)
    collector = _start_collector(
        root, data_dir, run_kind="emulator", application="ransomeye_emulator",
        workflow=profile_name, history_seconds=history_seconds,
        max_duration=time_budget + history_seconds + 180,
        notes=f"Phase 2 emulator collection; profile={profile_name}; seed={seed}; repeat={repeat}",
        collection_protocol=collection_protocol)
    try:
        ready = _wait_ready(collector)
        print(f"  emulator/{profile_name} seed={seed}: budget {time_budget}s")
        started = _now_us()
        emulated = emulator_run(sandbox_root, profile_name, seed=seed, time_budget=time_budget)
        ended = _now_us()
        time.sleep(history_seconds + 1)
    except BaseException:
        _stop_collector(collector, check=False)
        restore_sandbox(sandbox_root)
        raise
    # Restore only after the collector stops, so restoration is never recorded.
    try:
        _stop_collector(collector)
    finally:
        restored = restore_sandbox(sandbox_root, [emulated["run_id"]])
    emulator_manifest = find_run_file(root, f"{emulated['run_id']}.json")
    result = _finish_run(ready, data_dir, {
        "seed": seed, "repeat": repeat, "profile": profile_name,
        "activity_started_at_utc": started, "activity_ended_at_utc": ended,
        "emulator_run_id": emulated["run_id"],
        "emulator_manifest_sha256": file_sha256(emulator_manifest),
        "files_transformed": emulated["files_transformed"],
        "transform_times_utc": sorted(f["transformed_at_utc"] for f in emulated["files"]),
        "restore": restored,
    }, history_seconds)
    print(f"    -> {result['windows']} windows, {emulated['files_transformed']} files, "
          f"run={result['run_id']}")
    return {"profile": profile_name, "seed": seed, "repeat": repeat, **result}


def _write_summary(path, summary):
    benign = sum(r.get("windows", 0) for r in summary["benign_runs"])
    emulator = sum(r.get("windows", 0) for r in summary["emulator_runs"])
    summary.update(total_benign_windows=benign, total_emulator_windows=emulator,
                   total_windows=benign + emulator)
    tmp = path.with_suffix(".tmp")
    tmp.write_text(json.dumps(summary, indent=2, sort_keys=True), encoding="utf-8")
    tmp.replace(path)


def collect_all(sandbox_root, data_dir, *, profiles=None, workloads=None,
                benign_duration=30, emulator_budget=40, history_seconds=5,
                seed=42, corpus_count=600, repeats=1, collection_protocol=COLLECTION_PROTOCOL):
    """Run every workload and profile `repeats` times, varying the seed."""
    from ransom_eye.dataset.emulator.corpus import generate_corpus
    from ransom_eye.dataset.emulator.profiles import list_profiles
    from ransom_eye.dataset.emulator.recovery import backup_originals
    from ransom_eye.dataset.emulator.sandbox import init_sandbox, load_sandbox
    from ransom_eye.dataset.workloads.driver import list_workloads

    profiles = list_profiles() if profiles is None else profiles  # [] runs benign workloads only
    workloads = list_workloads() if workloads is None else workloads  # [] runs the emulator only
    sandbox = Path(sandbox_root).resolve()
    data = Path(data_dir).resolve()
    data.mkdir(parents=True, exist_ok=True)
    try:
        load_sandbox(sandbox)
    except Exception:
        print(f"Creating sandbox: {sandbox}")
        init_sandbox(sandbox)
    restore_sandbox(sandbox)

    summary_path = data / f"collection_summary_{datetime.now(timezone.utc):%Y%m%dT%H%M%SZ}.json"
    summary = {"schema": "ransomeye-collection/2", "started_at_utc": utc_now(),
               "seed": seed, "repeats": repeats, "history_seconds": history_seconds,
               "benign_duration": benign_duration, "emulator_budget": emulator_budget,
               "corpus_count": corpus_count, "collection_protocol": collection_protocol,
               "benign_runs": [], "emulator_runs": []}
    benign_target = data / "benign_workloads"

    for repeat in range(repeats):
        run_seed = seed + repeat
        print(f"\n=== Repeat {repeat + 1}/{repeats} (seed {run_seed}) ===")
        generate_corpus(sandbox, seed=run_seed, count=corpus_count)
        # Recovery copies before any collector runs, outside the watched sandbox (D-038).
        backup_originals(sandbox, prune=True)
        for wl in workloads:
            try:
                summary["benign_runs"].append(collect_benign(
                    wl, benign_target, data, duration=benign_duration,
                    history_seconds=history_seconds, seed=run_seed, repeat=repeat,
                    collection_protocol=collection_protocol))
            except Exception as e:
                print(f"  FAILED benign/{wl}: {e}")
                summary["benign_runs"].append({"workload": wl, "seed": run_seed, "error": str(e)})
            _write_summary(summary_path, summary)
        for profile in profiles:
            try:
                summary["emulator_runs"].append(collect_emulator(
                    sandbox, profile, data, time_budget=emulator_budget,
                    history_seconds=history_seconds, seed=run_seed, repeat=repeat,
                    collection_protocol=collection_protocol))
            except Exception as e:
                print(f"  FAILED emulator/{profile}: {e}")
                summary["emulator_runs"].append({"profile": profile, "seed": run_seed, "error": str(e)})
                if str(e).startswith("Restore failed"):
                    raise
            _write_summary(summary_path, summary)

    summary["finished_at_utc"] = utc_now()
    _write_summary(summary_path, summary)
    print("\n=== Collection complete ===")
    print(f"  Benign windows:   {summary['total_benign_windows']}")
    print(f"  Emulator windows: {summary['total_emulator_windows']} (before activity filtering)")
    print(f"  Summary: {summary_path}")
    return summary


def main(argv=None):
    parser = argparse.ArgumentParser(
        prog="python -m ransom_eye.dataset.collect",
        description="Phase 2 collection: benign workloads + emulator through the collector",
    )
    parser.add_argument("--sandbox", type=Path, required=True, help="Emulator sandbox root")
    parser.add_argument("--data-dir", type=Path, required=True, help="Data output directory")
    parser.add_argument("--profiles", default=None, help="Comma-separated profiles (default: all)")
    parser.add_argument("--workloads", default=None, help="Comma-separated workloads (default: all)")
    parser.add_argument("--emulator-only", action="store_true", help="Run no benign workloads")
    parser.add_argument("--benign-only", action="store_true", help="Run no emulator profiles")
    parser.add_argument("--repeats", type=int, default=1, help="Passes over all workloads and profiles")
    parser.add_argument("--benign-duration", type=float, default=30,
                        help="Seconds of activity per benign workload run")
    parser.add_argument("--emulator-budget", type=float, default=40,
                        help="Maximum seconds of encryption per emulator run")
    parser.add_argument("--history-seconds", type=int, default=5, choices=(1, 3, 5))
    parser.add_argument("--seed", type=int, default=42)
    parser.add_argument("--corpus-count", type=int, default=600)
    parser.add_argument("--collection-protocol", choices=protocol.MONITOR_PROTOCOLS, default=COLLECTION_PROTOCOL,
                        help="0.8.0 (default); 0.9.1 also samples settled rename destinations and logs the "
                             "0.8.0 view (D-023, stopped: it broke atomic saves)")
    args = parser.parse_args(argv)
    if args.repeats < 1 or args.benign_duration <= 0 or args.emulator_budget <= 0:
        parser.error("--repeats, --benign-duration and --emulator-budget must be positive")
    if args.emulator_only and args.workloads:
        parser.error("--emulator-only and --workloads cannot be combined")
    if args.benign_only and (args.profiles or args.emulator_only):
        parser.error("--benign-only cannot be combined with --profiles or --emulator-only")
    if not args.benign_only:
        # D-003: emulator runs change files, so they happen only in a virtual machine.
        from ransom_eye.test_emulator import core
        try:
            core.require_vm()
        except core.Refused as exc:
            parser.error(f"{exc} Use --benign-only for benign workloads on this computer.")
    collect_all(
        args.sandbox, args.data_dir,
        profiles=[] if args.benign_only else args.profiles.split(",") if args.profiles else None,
        workloads=[] if args.emulator_only else args.workloads.split(",") if args.workloads else None,
        benign_duration=args.benign_duration, emulator_budget=args.emulator_budget,
        history_seconds=args.history_seconds, seed=args.seed,
        corpus_count=args.corpus_count, repeats=args.repeats,
        collection_protocol=args.collection_protocol,
    )


if __name__ == "__main__":
    main()
