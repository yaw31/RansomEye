from datetime import datetime
import argparse
import json
import math
import ntpath
from pathlib import Path
import sys
import threading
import time

from watchdog.events import FileSystemEventHandler

# Preserve direct-script launching as well as package/module imports.
if __package__ in (None, ""):
    sys.path.insert(0, str(Path(__file__).resolve().parents[2]))

from ransom_eye.monitoring import scope as watch_scope
from ransom_eye.monitoring.event_logger import EventLogger

Observer = watch_scope.observer  # D-030; tests replace it with a fake
from ransom_eye.monitoring.entropy import sample_file_entropy
from ransom_eye.monitoring.intake import OrderedIntake
from ransom_eye.monitoring.settled import DeferredSampler
from ransom_eye.features import protocol
from ransom_eye.features.window_builder import RollingWindowBuilder
from ransom_eye.features.window_logger import WindowLogger
from ransom_eye.monitoring.process_monitor import ProcessIOMonitor
from ransom_eye.monitoring.process_logger import ProcessLogger
from ransom_eye.dataset.run_manifest import RunManifest


class RansomEyeEventHandler(FileSystemEventHandler):

    def __init__(self, event_logger, window_builder=None, event_sink=None, print_events=True,
                 *, settled_sampling=False, recent_seconds=5.0, settle_seconds=protocol.SETTLE_SECONDS,
                 capacity=5000, clock=time.monotonic, sampling_workers=1):
        super().__init__()
        self.logger = event_logger
        self.window_builder = window_builder
        self.event_sink = event_sink
        # One console line per file event is slow under bursts (D-011): the
        # application turns it off so event intake does not fall behind.
        self.print_events = print_events
        # D-023 (protocol 0.9.1): path -> (time of its latest write, whether any of
        # its writes since creation was sampled), oldest first, kept for one
        # history length. A sample stays counted, so the duplicate notifications
        # Windows sends for one write never cause a second sample. Qualifying
        # rename destinations are read later by the DeferredSampler.
        self.recent_seconds = recent_seconds
        self._clock = clock
        self._writes = {}
        self._state = threading.Lock()   # write state, shared with the sampler's thread
        self._logging = threading.Lock()  # sinks see one event at a time from either thread
        self.deferred = (DeferredSampler(sample_file_entropy, self._deliver_sample, delay=settle_seconds,
                                         lateness=recent_seconds, capacity=capacity, clock=clock)
                         if settled_sampling else None)
        # D-091: with more than one worker, each changed file is read on a pool of threads while the events are
        # still handed on in the order they arrived. One worker keeps the original inline behaviour (the
        # dataset collector uses it).
        self.intake = OrderedIntake(sampling_workers, clock=clock) if sampling_workers > 1 else None
        # The observer stamps each event with when it was read from Windows (scope.READ_CLOCK), so intake can count
        # the wait before an event reaches it; a handler on another clock (tests) measures from submission.
        self._stamped = clock is watch_scope.READ_CLOCK

    @staticmethod
    def _key(path):
        return ntpath.normcase(ntpath.normpath(str(path)))

    def start(self):
        if self.intake is not None:
            self.intake.start()
        if self.deferred is not None:
            self.deferred.start()

    def stop(self):
        """Hand on queued events, then stop the settled sampler; returns its counts (None under 0.8.0)."""
        if self.intake is not None:
            dropped = self.intake.stop()
            if dropped:
                print(f"Intake stopped with {dropped} file events not yet handed on", flush=True)
        return self.deferred.stop() if self.deferred is not None else None

    def intake_status(self):
        """How far behind event intake is (D-091); None when events are handled inline."""
        return self.intake.status() if self.intake is not None else None

    def _dispatch(self, event, work, emit):
        if self.intake is None:
            emit(work() if work is not None else None)
        else:
            arrived = getattr(event, 'read_at', None) if self._stamped else None
            self.intake.submit(work, emit, arrived=arrived)

    def _prune_writes(self, now):
        while self._writes:
            key, (written, _) = next(iter(self._writes.items()))
            if now - written <= self.recent_seconds:
                break
            del self._writes[key]

    def _remember_write(self, path, sampled, *, created=False):
        if self.deferred is None:
            return
        key = self._key(path)
        self.deferred.touch(key)
        with self._state:
            now = self._clock()
            previous = self._writes.pop(key, None)
            if previous is not None and not created and now - previous[0] <= self.recent_seconds:
                sampled = sampled or previous[1]
            self._writes[key] = (now, sampled)
            self._prune_writes(now)

    def _forget(self, path):
        if self.deferred is not None:
            self.deferred.touch(self._key(path))
            with self._state:
                self._writes.pop(self._key(path), None)

    def _rename(self, old_path, new_path):
        """Queue the destination when the source was written recently and none of those writes was sampled."""
        if self.deferred is None:
            return
        old, new = self._key(old_path), self._key(new_path)
        self.deferred.touch(old)
        self.deferred.touch(new)
        with self._state:
            now = self._clock()
            write = self._writes.pop(old, None)
            self._writes.pop(new, None)  # the destination now holds the source's content
            if write is not None and now - write[0] <= self.recent_seconds:
                self._writes[new] = write
                if not write[1]:
                    self.deferred.schedule(new, new_path)
            self._prune_writes(now)

    def _deliver_sample(self, path, sampling):
        """Called on the sampler's thread: log the read as an entropy-only SAMPLED event."""
        if sampling.status == "SUCCESS":
            with self._state:
                write = self._writes.get(self._key(path))
                if write is not None:
                    self._writes[self._key(path)] = (write[0], True)
        self._log_event(event_type="SAMPLED", src_path=Path(path), **sampling.as_event_fields())
        self._say(
            f"[{self._timestamp()}] "
            f"SAMPLED  : {path} | Entropy: "
            + (f"{sampling.mean_entropy:.4f}" if sampling.status == "SUCCESS" else f"unavailable ({sampling.status})")
        )

    def _say(self, line):
        if self.print_events:
            print(line)

    def _log_event(self, **fields):
        with self._logging:
            record = self.logger.log_event(**fields)
            if self.window_builder is not None:
                self.window_builder.add_event(record)
            if self.event_sink is not None:
                self.event_sink(record)
            return record

    def _timestamp(self):
        return datetime.now().strftime("%Y-%m-%d %H:%M:%S")

    def on_created(self, event):
        if event.is_directory:
            return
        path = Path(event.src_path)
        self._dispatch(event, None, lambda _: self._created(path))

    def _created(self, path):
        self._remember_write(path, False, created=True)

        self._log_event(
            event_type="CREATED",
            src_path=path,
            extension_after=path.suffix.lower()
        )

        self._say(
            f"[{self._timestamp()}] "
            f"CREATED  : {path}"
        )

    def on_modified(self, event):
        if event.is_directory:
            return
        path = Path(event.src_path)
        self._dispatch(event, lambda: sample_file_entropy(path), lambda sampling: self._modified(path, sampling))

    def _modified(self, path, sampling):
        entropy_status = sampling.status
        self._remember_write(path, entropy_status == "SUCCESS")

        self._log_event(
            event_type="MODIFIED",
            src_path=path,
            extension_after=path.suffix.lower(),
            **sampling.as_event_fields(),
        )

        if entropy_status == "SUCCESS":

            self._say(
                f"[{self._timestamp()}] "
                f"MODIFIED : {path} "
                f"| Entropy: {sampling.mean_entropy:.4f}"
            )

        else:

            self._say(
                f"[{self._timestamp()}] "
                f"MODIFIED : {path} "
                f"| Entropy: unavailable "
                f"({entropy_status})"
            )

    def on_deleted(self, event):
        if event.is_directory:
            return
        path = Path(event.src_path)
        self._dispatch(event, None, lambda _: self._deleted(path))

    def _deleted(self, path):
        self._forget(path)

        self._log_event(
            event_type="DELETED",
            src_path=path,
            extension_before=path.suffix.lower()
        )

        self._say(
            f"[{self._timestamp()}] "
            f"DELETED  : {path}"
        )

    def on_moved(self, event):
        if event.is_directory:
            return
        old_path, new_path = Path(event.src_path), Path(event.dest_path)
        self._dispatch(event, None, lambda _: self._moved(old_path, new_path))

    def _moved(self, old_path, new_path):
        old_extension = old_path.suffix.lower()
        new_extension = new_path.suffix.lower()

        extension_changed = (
            old_extension != new_extension
        )
        self._rename(old_path, new_path)

        self._log_event(
            event_type="RENAMED",
            src_path=old_path,
            dest_path=new_path,
            extension_before=old_extension,
            extension_after=new_extension,
            extension_changed=extension_changed
        )

        self._say(
            f"[{self._timestamp()}] "
            f"RENAMED  : {old_path} -> {new_path}"
        )

        if extension_changed:

            self._say(
                f"[{self._timestamp()}] "
                f"EXTENSION CHANGE: "
                f"{old_extension} -> {new_extension}"
            )


def main(argv=(), *, window_sink=None, event_sink=None, process_sink=None, stop_event=None,
         observed_window_sink=None, scope=None):
    """`scope` (a WatchScope) replaces --watch and --whole-computer; the application passes its own."""

    project_root = Path(__file__).resolve().parents[3]
    parser = argparse.ArgumentParser(description="RansomEye six-feature collector")
    parser.add_argument("--run-kind", choices=("exploratory", "benign", "emulator"), default="exploratory")
    parser.add_argument("--application", default="")
    parser.add_argument("--workflow", default="")
    parser.add_argument("--notes", default="")
    parser.add_argument("--duration", type=float, help="Stop after this many seconds")
    parser.add_argument("--history-seconds", type=int, choices=(1, 3, 5), default=5)
    parser.add_argument("--watch", type=Path, default=project_root / "test_environment" / "victim_files")
    parser.add_argument("--whole-computer", action="store_true",
                        help="Watch every fixed drive with system folders and --data-dir excluded (D-030) instead of --watch")
    parser.add_argument("--data-dir", type=Path, default=project_root / "data")
    parser.add_argument("--observed-process-sidecar", action="store_true",
                        help="Opt-in 0.9 experimental diagnostics; strict 0.8.0 output stays active")
    parser.add_argument("--quiet-events", action="store_true",
                        help="Do not print a console line per file event (window lines still print)")
    parser.add_argument("--control-dir", type=Path, default=None,
                        help="Write ready.json once watching; stop (COMPLETED) when a 'stop' file appears")
    parser.add_argument("--collection-protocol", choices=protocol.MONITOR_PROTOCOLS, default=protocol.LEGACY,
                        help="0.9.1 also samples settled rename destinations (D-023)")
    parser.add_argument("--legacy-view", action="store_true",
                        help="With 0.9.1, also log 0.8.0 windows from the same events (windows_legacy)")
    parser.add_argument("--sampling-workers", type=int, default=1,
                        help="Threads that read changed files; events keep their order (D-091). 1 reads inline")
    args = parser.parse_args(argv)
    if not 1 <= args.sampling_workers <= 32:
        parser.error("--sampling-workers must be between 1 and 32")
    if args.legacy_view and args.collection_protocol != protocol.SETTLED:
        parser.error("--legacy-view needs --collection-protocol 0.9.1")
    if args.observed_process_sidecar and args.duration is None:
        parser.error("--observed-process-sidecar requires a bounded --duration")
    if observed_window_sink is not None and (not args.observed_process_sidecar or args.history_seconds != 5):
        parser.error("observed_window_sink requires --observed-process-sidecar and five-second history")
    if args.duration is not None and (not math.isfinite(args.duration) or args.duration <= 0):
        parser.error("--duration must be finite and positive")
    if args.run_kind in ("benign", "emulator") and (not args.application.strip() or not args.workflow.strip()):
        parser.error(f"--run-kind {args.run_kind} requires --application and --workflow")
    data_root = args.data_dir.resolve()
    if scope is None:
        scope = (watch_scope.WatchScope.computer(extra=[data_root]) if args.whole_computer
                 else watch_scope.WatchScope.folder(args.watch))
    whole_computer = scope.kind == watch_scope.COMPUTER
    if scope.contains(data_root):
        parser.error("--data-dir must be outside the watched folder to avoid recording collector logs")
    control_dir = args.control_dir.resolve() if args.control_dir is not None else None
    if control_dir is not None:
        if scope.contains(control_dir):
            parser.error("--control-dir must be outside the watched folder")
        if (control_dir / "stop").exists() or (control_dir / "ready.json").exists():
            parser.error("--control-dir already holds a stop or ready file")

    log_directory = data_root / "raw" / "events"

    # D-030: the whole computer is described, one folder is its path (created if missing).
    monitored_folder = scope.describe() if whole_computer else scope.roots[0]
    if not whole_computer:
        monitored_folder.mkdir(
            parents=True,
            exist_ok=True
        )

    event_logger = EventLogger(
        log_directory
    )
    window_builder = RollingWindowBuilder(history_seconds=args.history_seconds)
    sidecar = None
    if args.observed_process_sidecar:
        from ransom_eye.monitoring.observed_process import DiagnosticProcessMonitor, ObservedSidecar
        process_monitor = DiagnosticProcessMonitor()
    else:
        process_monitor = ProcessIOMonitor()
    process_logger = ProcessLogger(
        data_root / "raw" / "process_io", event_logger.session_id,
    )
    window_directory = data_root / "processed" / "windows"
    artifacts = {"events": event_logger.log_file, "process_io": process_logger.log_file,
                 "windows": window_directory / f"windows_{event_logger.session_id}.csv"}
    if args.legacy_view:
        artifacts["windows_legacy"] = window_directory / f"windows_legacy_{event_logger.session_id}.csv"
    manifest = RunManifest(
        data_root, session_id=event_logger.session_id, artifacts=artifacts,
        monitored_folder=monitored_folder, run_kind=args.run_kind,
        application=args.application, workflow=args.workflow, notes=args.notes,
        history_seconds=args.history_seconds, collection_protocol=args.collection_protocol,
        legacy_view=args.legacy_view,
    )
    window_logger = WindowLogger(window_directory, event_logger.session_id, manifest.columns)
    legacy_logger = (WindowLogger(window_directory, event_logger.session_id, manifest.columns,
                                  prefix="windows_legacy") if args.legacy_view else None)

    print("=" * 60)
    print(f"RansomEye Behaviour Collector v{args.collection_protocol}")
    print("=" * 60)
    print(f"Monitoring : {monitored_folder}")
    print(f"Event log  : {event_logger.log_file}")
    print(f"Window log : {window_logger.log_file}")
    print(f"Process log: {process_logger.log_file}")
    print("Features   : 6 (filesystem + current-user process write-I/O)")
    print(f"Session ID : {event_logger.session_id}")
    print(f"Run record : {manifest.path}")
    print(f"Run kind   : {args.run_kind} (label={manifest.columns['label']})")
    print("Press Ctrl+C to stop.")
    print("=" * 60)

    if args.observed_process_sidecar:
        try:
            sidecar_type, sidecar_options = ObservedSidecar, {}
            if observed_window_sink is not None:
                from ransom_eye.models.observed_input import ObservedInputSidecar
                sidecar_type = ObservedInputSidecar
                sidecar_options['diagnostic_sink'] = observed_window_sink
            sidecar = sidecar_type(
                data_root / "research" / f"observed_process_{event_logger.session_id}.jsonl",
                session_id=event_logger.session_id, run_id=manifest.columns["run_id"],
                history_seconds=window_builder.history_seconds,
                max_gap_seconds=process_monitor.max_gap_seconds,
                stale_seconds=window_builder.process_stale_seconds,
                account=process_monitor.username, excluded_pids=process_monitor.excluded_pids,
                **sidecar_options,
            )
        except Exception:
            manifest.finish("FAILED")
            raise
        print(f"Research log: {sidecar.path} (experimental; no training release)")

    event_handler = RansomEyeEventHandler(
        event_logger, window_builder, event_sink, print_events=not args.quiet_events,
        settled_sampling=args.collection_protocol == protocol.SETTLED,
        recent_seconds=window_builder.history_seconds, sampling_workers=args.sampling_workers,
    )

    observer = Observer()

    if whole_computer:
        follower = watch_scope.Follower(scope, event_handler, observer)
        recursive, shallow = follower.start()
        print(f"Watches    : {len(recursive)} folders with their subfolders, {len(shallow)} for their own entries only"
              + (f"; {len(follower.unreadable)} could not be listed" if follower.unreadable else ""))
    else:
        # One folder is watched exactly as before D-030 (dataset collection uses this path).
        observer.schedule(
            event_handler,
            str(monitored_folder),
            recursive=True
        )

    started = time.monotonic()
    deadline = started + args.duration if args.duration is not None else None
    next_evaluation = started + window_builder.history_seconds
    evaluation_interval = 1.0
    next_poll = started + evaluation_interval

    def poll_processes():
        poll = process_monitor.poll()
        if sidecar is None:
            window_builder.add_process_poll(poll)
        else:
            ingested_at = window_builder.add_process_poll(poll, return_ingestion_time=True)
        reference = process_logger.log_poll(poll)
        if sidecar is not None:
            sidecar.add_poll(poll, reference, ingested_at, process_monitor.last_diagnostics)
        if process_sink is not None:
            process_sink(poll, reference)

    outcome = "FAILED"
    observer_started = False
    try:
        observer.start()
        observer_started = True
        failures = getattr(observer, "failures", [])
        if failures:
            if not whole_computer:  # one folder that cannot be watched fails the start, as before
                raise RuntimeError(f"Could not watch {monitored_folder}: {failures[0][1]}")
            print(f"Not watched: {len(failures)} folders that could not be opened, such as {failures[0][0]}")
        event_handler.start()
        poll_processes()  # Baselines only: lifetime counters are not deltas.
        if control_dir is not None:
            control_dir.mkdir(parents=True, exist_ok=True)
            ready = {"run_id": manifest.columns["run_id"], "session_id": event_logger.session_id,
                     "manifest": str(manifest.path)}
            pending = control_dir / "ready.tmp"
            pending.write_text(json.dumps(ready), encoding="utf-8")
            pending.replace(control_dir / "ready.json")
        while True:
            target = min(next_poll, deadline) if deadline is not None else next_poll
            time.sleep(max(0.0, target - time.monotonic()))
            if stop_event is not None and stop_event.is_set():
                outcome = "STOPPED"
                break
            if control_dir is not None and (control_dir / "stop").exists():
                outcome = "COMPLETED"
                break
            if not observer.is_alive():
                raise RuntimeError("Filesystem observer stopped unexpectedly")
            if deadline is not None and time.monotonic() >= deadline and time.monotonic() < next_poll:
                outcome = "COMPLETED"
                break
            poll_processes()
            if time.monotonic() >= next_evaluation:
                legacy = None
                if legacy_logger is None:
                    features, snapshot_at = window_builder.snapshot(return_snapshot_time=True)
                else:
                    features, legacy, snapshot_at = window_builder.snapshot_views()
                record = window_logger.log_window(features)
                if legacy is not None:
                    legacy_logger.log_window(legacy, window_id=record["window_id"], timestamp=record["timestamp"])
                if sidecar is not None:
                    sidecar.add_window(record, snapshot_at)
                if window_sink is not None:
                    intake = event_handler.intake_status()
                    # D-091: how far behind intake is travels with the window, for the gate; it is not logged.
                    window_sink(record if intake is None else dict(record, intake=intake))
                print(
                    f"WINDOW: modifications/s={record['modification_rate']:.2f} "
                    f"renames/s={record['rename_rate']:.2f} "
                    f"unique_files={record['unique_files_affected']} "
                    f"entropy={record['entropy_status']} "
                    f"max_write_bytes={record['max_process_write_io_increase']} "
                    f"process_io={record['process_io_status']}"
                )
                next_evaluation += evaluation_interval
            # A delayed evaluation produces one current window, not invented
            # historical windows or a burst of duplicate catch-up records.
            now = time.monotonic()
            if next_evaluation <= now:
                skipped = int((now - next_evaluation) // evaluation_interval) + 1
                next_evaluation += skipped * evaluation_interval
            next_poll += evaluation_interval
            if next_poll <= now:
                skipped = int((now - next_poll) // evaluation_interval) + 1
                next_poll += skipped * evaluation_interval
            if deadline is not None and now >= deadline:
                outcome = "COMPLETED"
                break

    except KeyboardInterrupt:
        outcome = "STOPPED"
        print("\nStopping RansomEye monitor...")

    finally:
        if observer_started:
            observer.stop()
            observer.join()
        deferred = event_handler.stop()  # queued settled reads are dropped and counted
        try:
            if sidecar is not None:
                sidecar.finish(outcome)
        except Exception:
            outcome = "FAILED"
            raise
        finally:
            event_logger.close()
            manifest.finish(outcome, extra=None if deferred is None else {"deferred_sampling": deferred})

    print("Monitor stopped.")
    return outcome


if __name__ == "__main__":
    main(sys.argv[1:])
