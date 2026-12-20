"""Run the existing collector with local evidence storage and a snapshot view."""
import argparse
import math
from pathlib import Path
import uuid

from ransom_eye.monitoring.file_monitor import main as collect
from ransom_eye.monitoring.scope import WatchScope
from ransom_eye.detection.destruction import DestructionTracker
from ransom_eye.detection.engine import DetectionEngine
from ransom_eye.detection.fusion import SENSITIVITIES
from ransom_eye.response.attribution import CandidateTracker
from ransom_eye.response.desktop_process import FILE_NAME as DESKTOP_FILE, DesktopProcesses
from ransom_eye.response.policy import assess
from ransom_eye.response.trust import TrustList
from ransom_eye.notify.dispatcher import Notifier
import time
from .dashboard import write_dashboard
from .evidence import describe_window
from .storage import IncidentStore


def main(argv=None, *, lifecycle=None, computer_scope=None):
    """`computer_scope(data_dir)` builds the whole-computer scope; tests pass one over temporary folders."""
    parser = argparse.ArgumentParser(description='RansomEye local evidence prototype (provisional independent detection)')
    parser.add_argument('--detection-config', type=Path, help='Versioned local indicator JSON; see docs/detection_evidence_review.md')
    protected = parser.add_mutually_exclusive_group(required=True)
    protected.add_argument('--watch', type=Path, help='Protect one folder and its subfolders')
    protected.add_argument('--whole-computer', action='store_true',
                           help='Protect every fixed drive; system folders and --data-dir are excluded (D-030)')
    parser.add_argument('--data-dir', type=Path, required=True)
    parser.add_argument('--duration', type=float, help='Bounded collection in seconds; omit to stop with Ctrl+C')
    parser.add_argument('--history-seconds', type=int, choices=(1, 3, 5), default=5)
    parser.add_argument('--no-dashboard', action='store_true', help='Disable HTML exports for desktop launches')
    parser.add_argument('--observed-input-diagnostics', action='store_true',
                        help='Bounded five-second observed-scope diagnostics; does not enable ML or change fusion')
    parser.add_argument('--stop-file', type=Path, help='Graceful service stop signal inside data/application')
    parser.add_argument('--models', type=Path, help='Frozen Phase 3 model directory; enables live ML inference (D-007)')
    parser.add_argument('--automatic-response', action='store_true',
                        help='Allow gated automatic suspension (requires --models and --response-enabled-by)')
    parser.add_argument('--response-enabled-by', help='Administrator who enabled automatic response')
    parser.add_argument('--sensitivity', choices=SENSITIVITIES, default='standard',
                        help='Suspicious threshold with --models (D-027); Malicious and the response gate never change')
    parser.add_argument('--notifications', type=Path,
                        help='Notification settings inside data/application; credentials in notifications.env beside it (D-020)')
    parser.add_argument('--trust-list', type=Path,
                        help='Trusted-application file inside data/application, reloaded when it changes (D-017)')
    parser.add_argument('--show-events', action='store_true',
                        help='Print a console line per file event (off by default: slow under bursts, D-011)')
    parser.add_argument('--sampling-workers', type=int, default=8,
                        help='Threads that read changed files, events kept in order (D-091); 1 reads inline')
    args = parser.parse_args(argv)
    if args.automatic_response and (args.models is None or not (args.response_enabled_by or '').strip()):
        parser.error('--automatic-response requires --models and --response-enabled-by')
    data = args.data_dir.resolve()
    if args.whole_computer:
        watch = (computer_scope or (lambda folder: WatchScope.computer(extra=[folder])))(data)
    else:
        watch = WatchScope.folder(args.watch)
    if args.stop_file and not args.stop_file.resolve().is_relative_to(data/'application'):
        parser.error('--stop-file must be inside data/application')
    if args.trust_list and not args.trust_list.resolve().is_relative_to(data/'application'):
        parser.error('--trust-list must be inside data/application')
    if args.notifications and not args.notifications.resolve().is_relative_to(data/'application'):
        parser.error('--notifications must be inside data/application')
    if watch.contains(data):
        parser.error('--data-dir must be outside the watched directory')
    if args.duration is not None and (not math.isfinite(args.duration) or args.duration <= 0):
        parser.error('--duration must be finite and positive')
    if args.observed_input_diagnostics and (args.duration is None or args.history_seconds != 5):
        parser.error('--observed-input-diagnostics requires --duration and five-second history')
    engine = DetectionEngine(watch, args.detection_config, args.history_seconds)
    destruction = DestructionTracker(args.history_seconds)  # D-045: existing files destroyed, for the gate
    desktops = DesktopProcesses(data/'application'/DESKTOP_FILE)  # D-034: never rank or pause the desktop
    tracker = CandidateTracker(args.history_seconds, skipped=desktops.keys)
    trust = TrustList(args.trust_list and args.trust_list.resolve())
    notifier = None
    if args.notifications is not None:
        settings = args.notifications.resolve()
        notifier = Notifier(settings, settings.with_name('notifications.env'),
                            data/'application'/'notifications.sqlite3', data_dir=data,  # D-028: summaries
                            recipients_path=settings.with_name('alert_recipients.json'))  # D-033: each user's own
    predictor = responder = None
    if args.models is not None:
        if args.history_seconds != 5:
            parser.error('--models requires the five-second history the models were trained on')
        from ransom_eye.models.inference import ModelBundle
        from ransom_eye.response.journal import ResponseJournal
        from ransom_eye.response.live import LiveResponder
        predictor = ModelBundle.load(args.models)
        predictor.warm_up()  # D-061: the libraries' one-time file reads happen before the watcher starts
        responder = LiveResponder(ResponseJournal(data/'application'/'live_response.sqlite3'),
                                  enabled=args.automatic_response, enabled_by=args.response_enabled_by,
                                  desktops=desktops.keys)
    # A separate artifact directory for each launch preserves earlier snapshots.
    display = data/'application'/('view_'+uuid.uuid4().hex)/'dashboard.html'
    def refresh(store, run):
        if not args.no_dashboard:
            write_dashboard(display, store.view(run))
    with IncidentStore(data/'application'/'incidents.sqlite3') as store:
        app_run = store.start_run(watch.describe())
        status = 'FAILED'
        try:
            if lifecycle is not None:lifecycle.started(app_run)
            refresh(store, app_run)
            print(f'Application database: {store.path}', flush=True)
            if not args.no_dashboard:print(f'Dashboard: {display}', flush=True)
            def receive(record, observed_diagnostic=None):
                started = time.perf_counter()
                # D-091: how far behind event intake is; kept beside the window, not inside it.
                intake = record.get('intake')
                if intake is not None:
                    record = {key: value for key, value in record.items() if key != 'intake'}
                # D-016: rank writers first so their executables join the hash check.
                # D-017: trusted writers are marked here and skipped only by the response gate.
                attribution = trust.annotate(tracker.evaluate(record['window_id']), engine.executables)
                attributed = time.perf_counter()
                sources = engine.evaluate(attribution)
                detected = time.perf_counter()
                evidence = describe_window(record, sources, predictor, args.sensitivity)
                evidence['schema_version'] = 3
                described = time.perf_counter()
                evidence['attribution'] = attribution
                evidence['destruction'] = destruction.snapshot()
                if intake is not None:
                    evidence['intake'] = intake
                evidence['response'] = (responder.consider(evidence) if responder is not None
                                        else assess(evidence, evidence['attribution'], now=time.monotonic()))
                decided = time.perf_counter()
                # D-012: per-window processing time, from receiving the window to its
                # response decision (saving and the dashboard are not included).
                evidence['timing'] = {'version': 'window-timing/1',
                    'detectors_ms': round((detected - attributed) * 1000, 2),
                    'model_and_fusion_ms': round((described - detected) * 1000, 2),
                    'attribution_and_response_ms': round((attributed - started + decided - described) * 1000, 2),
                    'total_ms': round((decided - started) * 1000, 2)}
                # For the alert (UR5); recorded after the decision, which it does not inform.
                evidence['affected_files'] = engine.affected_files()
                evidence['unreadable_files'] = engine.unreadable_files()  # D-057: which entropy reads failed, for the reader
                if observed_diagnostic is not None:
                    # Attached only after detection/fusion/response assessment.
                    # This field has no authority over any of those decisions.
                    evidence['observed_input_diagnostic'] = observed_diagnostic
                store.save(app_run, evidence)
                if notifier is not None:
                    try:
                        notifier.offer(evidence)  # Queues only; never waits for a send (D-020).
                    except Exception as exc:  # A notification fault must not stop detection.
                        print(f'Notification error: {type(exc).__name__}', flush=True)
                if lifecycle is not None:lifecycle.window(record['window_id'])
                refresh(store, app_run)
            notes = ('Application evidence prototype v0.3; independent evidence and read-only candidate ranking enabled; exploratory run. '
                     + 'Configuration: ' + str(engine.provenance))
            if predictor is not None:
                notes += f' Live inference {predictor.version}; sensitivity {args.sensitivity}; automatic response ' + (
                    f'enabled by {args.response_enabled_by}.' if args.automatic_response else 'disabled (decisions recorded only).')
            arguments = ['--data-dir', str(data), '--history-seconds', str(args.history_seconds), '--notes', notes,
                         '--sampling-workers', str(args.sampling_workers)]
            if not args.whole_computer:
                arguments = ['--watch', str(watch.roots[0])] + arguments
            # D-023: measure the way the active model was trained; Phase 3 and no model use 0.8.0.
            if predictor is not None:
                arguments += ['--collection-protocol', predictor.collection_protocol]
            if args.duration is not None:
                arguments += ['--duration', str(args.duration)]
            if not args.show_events:
                arguments += ['--quiet-events']
            def process_received(poll, reference):
                tracker.receive(poll, reference)
                if lifecycle is not None:lifecycle.poll()
            def event_received(record):
                engine.receive(record)
                destruction.receive(record)
            hooks = dict(window_sink=receive, event_sink=event_received, process_sink=process_received)
            if args.whole_computer:
                hooks['scope'] = watch  # built once here, with the data folder excluded (D-030)
            if args.observed_input_diagnostics:
                arguments += ['--observed-process-sidecar']
                arguments[arguments.index('--notes') + 1] += ' Observed input diagnostics enabled; diagnostic-only.'
                hooks['window_sink'] = None
                hooks['observed_window_sink'] = receive
            if args.stop_file:
                class StopFile:
                    def is_set(self):return args.stop_file.exists()
                hooks['stop_event'] = StopFile()
            status = collect(arguments, **hooks)
        finally:
            store.finish_run(app_run, status)
            refresh(store, app_run)
            if responder is not None:
                responder.journal.close()
            if notifier is not None:
                notifier.close()
    return {'status': status, 'dashboard': None if args.no_dashboard else str(display), 'app_run_id': app_run}


if __name__ == '__main__':
    main()
