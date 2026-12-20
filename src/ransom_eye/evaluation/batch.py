"""Phase 5 batch runner: one scripted run at a time, always restored (D-012).

Each run repeats the manual order of VM checks 4-5, which exists so that a
stalled or monitored cleanup cannot spoil the measurement:

    start the monitor -> wait for its windows -> start one activity ->
    watch until it ends or is suspended -> stop the monitor ->
    kill anything left suspended -> restore the sandbox -> write run.json

The activity is one safe emulator profile (D-003: sandbox root only,
recoverable, no network, VM only) or one benign workload. Nothing is
restored while the monitor still runs, and a restore that reports an error
stops the batch rather than leaving encrypted files behind.

This runner records only what it alone observes (times, PIDs, exit status,
restore result). Detection numbers are computed later from the saved
evidence, so the report never depends on this process's own bookkeeping.
"""
import argparse
import json
import os
import subprocess
import sys
import time
import uuid
from datetime import datetime, timezone
from pathlib import Path

import psutil

from ransom_eye.monitoring.file_access import open_shared_reader
from .resources import ResourceSampler

SCHEMA = 'ransomeye-phase5-run/1'
JOURNAL_SUFFIX = '.journal.jsonl'


def utc_now():
    return datetime.now(timezone.utc).isoformat(timespec='milliseconds')


def project_root():
    return Path(__file__).resolve().parents[3]


def child_env():
    env = os.environ.copy()
    env['PYTHONPATH'] = os.pathsep.join([str(project_root() / 'src'), *filter(None, [env.get('PYTHONPATH')])])
    return env


class Monitor:
    """The RansomEye application under test, started the way the desktop starts it."""

    def __init__(self, data_dir, watch, *, models=None, detection_config=None, automatic_response=False,
                 enabled_by=None, history_seconds=5, python=None):
        # watch=None protects the whole computer, as the desktop does by default; the
        # monitor itself leaves out the system folders and this data directory (D-030).
        self.data_dir = Path(data_dir).resolve()
        self.watch = None if watch is None else Path(watch).resolve()
        if self.watch is not None and (self.data_dir == self.watch or self.data_dir.is_relative_to(self.watch)):
            raise ValueError('The data directory must be outside the watched folder')
        if automatic_response and not (models and enabled_by):
            raise ValueError('Automatic response needs models and the administrator who enabled it')
        self.models, self.detection_config = models, detection_config
        self.automatic_response, self.enabled_by = automatic_response, enabled_by
        self.history_seconds = history_seconds
        self.python = python or sys.executable
        self.control = self.data_dir / 'application' / ('agent_' + uuid.uuid4().hex)
        self.process = None
        self.log_path = None

    def command(self):
        command = [self.python, '-B', '-u', '-m', 'ransom_eye.application.managed',
                   '--control-dir', str(self.control), '--data-dir', str(self.data_dir),
                   '--stop-file', str(self.control / 'stop'),
                   *(['--whole-computer'] if self.watch is None else ['--watch', str(self.watch)]),
                   '--history-seconds', str(self.history_seconds), '--no-dashboard']
        if self.models:
            command += ['--models', str(self.models)]
        if self.detection_config:
            command += ['--detection-config', str(self.detection_config)]
        if self.automatic_response:
            command += ['--automatic-response', '--response-enabled-by', self.enabled_by]
        return command

    def start(self):
        self.control.mkdir(parents=True)
        self.log_path = self.control / 'monitor.log'
        self.log = self.log_path.open('w', encoding='utf-8')
        self.process = subprocess.Popen(self.command(), cwd=str(project_root()), env=child_env(),
                                        stdout=self.log, stderr=subprocess.STDOUT,
                                        creationflags=getattr(subprocess, 'CREATE_NO_WINDOW', 0))
        return self

    def health(self):
        # A plain read blocks the monitor's atomic replace of health.json on Windows,
        # which crashed the monitor at the start of the first Phase 5 batch.
        try:
            with open_shared_reader(self.control / 'health.json') as stream:
                return json.loads(stream.read().decode('utf-8'))
        except (FileNotFoundError, PermissionError, json.JSONDecodeError, UnicodeDecodeError):
            return None

    def wait_for_windows(self, count=3, timeout=120, poll=0.5):
        """Block until the monitor has produced `count` windows; it is not ready before that."""
        deadline = time.monotonic() + timeout
        while time.monotonic() < deadline:
            health = self.health()
            if health and health.get('windows', 0) >= count:
                return health
            if self.process.poll() is not None:
                raise RuntimeError(f'The monitor exited early ({self.process.returncode}). See {self.log_path}')
            time.sleep(poll)
        self.stop(timeout=30)
        raise RuntimeError(f'The monitor produced no windows within {timeout}s. See {self.log_path}')

    def stop(self, timeout=120):
        if self.process is None:
            return None
        (self.control / 'stop').touch()
        try:
            self.process.wait(timeout=timeout)
        except subprocess.TimeoutExpired:
            self.process.kill()
            self.process.wait()
        finally:
            self.log.close()
        return self.health()


def activity_command(spec, *, sandbox, benign_root, python):
    """The one child process this run measures, or None for an idle run."""
    python = python or sys.executable
    if spec['kind'] == 'emulator':
        return [python, '-B', '-u', '-m', 'ransom_eye.dataset.emulator', 'run', str(sandbox),
                spec['profile'], '--seed', str(spec['seed']), '--time-budget', str(spec['seconds'])]
    if spec['kind'] == 'benign':
        target = Path(benign_root) / spec['run_id']
        target.mkdir(parents=True, exist_ok=True)
        return [python, '-B', '-u', '-m', 'ransom_eye.dataset.workloads', str(target),
                '--workload', spec['workload'], '--seed', str(spec['seed']), '--duration', str(spec['seconds'])]
    if spec['kind'] == 'idle':
        return None
    raise ValueError(f"Unknown run kind {spec['kind']!r}")


def activity_tree(process):
    """The activity's launcher and every descendant.

    On Windows a venv's python.exe is a launcher whose child interpreter does
    the work, so that child is what the gate suspends. Watching only the
    launcher's PID missed every suspension in the first Phase 5 batch.
    """
    try:
        root = psutil.Process(process.pid)
        return [root, *root.children(recursive=True)]
    except psutil.Error:
        return []


def watch_activity(process, *, probe=None, tree=None, settle=25.0, max_seconds=600.0, clock=time.monotonic,
                   poll=0.5, sleep=time.sleep):
    """Watch one activity until it ends or stays suspended, then let the windows settle.

    A process the gate suspends never exits, and one that verification
    resumes (D-010) carries on, so both are watched for rather than assumed.
    `tree` lists the activity's processes (launcher and children); any of
    them stopped counts as suspended. Every PID seen is reported.
    """
    started = clock()
    deadline = started + max_seconds
    first_suspended_at = stopped_since = None
    if tree is None:
        probe = probe or psutil.Process(process.pid)
        tree = lambda: [probe]
    pids = {process.pid}

    def result(ended_because, exit_code):
        return {'ended_because': ended_because, 'exit_code': exit_code,
                'first_suspended_after_s': first_suspended_at and round(first_suspended_at - started, 3),
                'observed_s': round(clock() - started, 3), 'activity_pids': sorted(pids)}

    while clock() < deadline:
        if process.poll() is not None:
            sleep(min(settle, max(0.0, deadline - clock())))
            return result('ACTIVITY_FINISHED', process.returncode)
        suspended = False
        for member in tree():
            try:
                pids.add(member.pid)
                suspended = suspended or member.status() == psutil.STATUS_STOPPED
            except psutil.Error:
                continue
        if suspended:
            stopped_since = stopped_since or clock()
            first_suspended_at = first_suspended_at or stopped_since
            if clock() - stopped_since >= settle:
                return result('SUSPENDED', None)
        else:
            stopped_since = None
        sleep(poll)
    return result('TIME_LIMIT', process.poll())


def stop_activity(process, timeout=20, *, members=()):
    """Kill whatever is left, including a process still suspended by the gate.

    `members` are the activity's other processes (the launcher's children);
    they are killed first so none outlives the run.
    """
    if process is None or process.poll() is not None:
        return None
    for member in reversed(list(members)):
        try:
            if member.pid != process.pid:
                member.kill()
        except psutil.Error:
            pass
    process.kill()
    try:
        process.wait(timeout=timeout)
    except subprocess.TimeoutExpired:
        return 'KILL_TIMED_OUT'
    return 'KILLED'


def journal_run_ids(sandbox):
    from ransom_eye.dataset.emulator.sandbox import manifest_dirs
    return {path.name[:-len(JOURNAL_SUFFIX)] for folder in manifest_dirs(Path(sandbox))
            for path in folder.glob('*' + JOURNAL_SUFFIX)}


def restore(sandbox, run_ids):
    """Restore every emulator run this batch started; any error stops the batch (D-003)."""
    from ransom_eye.dataset.emulator.decrypt import restore_run
    results = []
    for run_id in sorted(run_ids):
        restored, skipped, errors = restore_run(Path(sandbox), run_id)
        results.append({'run_id': run_id, 'restored': restored, 'skipped': skipped,
                        'errors': [f'{path}: {error}' for path, error in errors]})
    return results


def run_once(spec, config, out_root, *, sleep=time.sleep):
    """One measured run, left with nothing suspended and nothing encrypted."""
    folder = Path(out_root) / spec['run_id']
    folder.mkdir(parents=True, exist_ok=True)
    emulator = spec['kind'] == 'emulator'
    watch = config['sandbox'] if emulator else config['benign_root']
    monitor = Monitor(folder / 'data', watch, models=config['models'],
                      detection_config=config['detection_config'] if emulator else config['benign_detection_config'],
                      automatic_response=config['automatic_response'], enabled_by=config['enabled_by'],
                      python=config.get('python'))
    record = {'schema': SCHEMA, 'run_id': spec['run_id'], 'spec': spec, 'host': os.environ.get('COMPUTERNAME', ''),
              'policy_version': config.get('policy_version'), 'watch': str(watch),
              'data_dir': str(monitor.data_dir), 'started_at': utc_now()}
    before = journal_run_ids(config['sandbox']) if emulator else set()
    process = sampler = None
    try:
        monitor.start()
        record['monitor_ready'] = monitor.wait_for_windows(config.get('ready_windows', 3),
                                                           config.get('ready_timeout', 120))
        sampler = ResourceSampler(monitor.process.pid, folder / 'resources.csv', interval=1).start()
        command = activity_command(spec, sandbox=config['sandbox'], benign_root=config['benign_root'],
                                   python=config.get('python'))
        record['activity_command'] = command
        record['activity_started_at'] = utc_now()
        if command is None:
            sleep(spec['seconds'] + config.get('settle', 25))
            record['outcome'] = {'ended_because': 'IDLE_FINISHED', 'exit_code': None,
                                 'first_suspended_after_s': None, 'observed_s': spec['seconds']}
        else:
            log = (folder / 'activity.log').open('w', encoding='utf-8')
            try:
                process = subprocess.Popen(command, cwd=str(project_root()), env=child_env(), stdout=log,
                                           stderr=subprocess.STDOUT,
                                           creationflags=getattr(subprocess, 'CREATE_NO_WINDOW', 0))
                record['activity_pid'] = process.pid
                record['outcome'] = watch_activity(process, tree=lambda: activity_tree(process),
                                                   settle=config.get('settle', 25),
                                                   max_seconds=spec['seconds'] + config.get('grace', 120))
                record['activity_pids'] = record['outcome']['activity_pids']
            finally:
                log.close()
        record['activity_finished_at'] = utc_now()
    except BaseException as exc:
        record['error'] = f'{type(exc).__name__}: {exc}'
        raise
    finally:
        if sampler is not None:
            record['resource_samples'] = sampler.stop()
        # The monitor stops before any cleanup: a monitored restore raises its
        # own Malicious windows, and a stall can undo a correct suspension (D-011).
        record['monitor_health'] = monitor.stop(config.get('stop_timeout', 120))
        record['activity_cleanup'] = stop_activity(process, members=activity_tree(process) if process else ())
        record['restore'] = restore(config['sandbox'], journal_run_ids(config['sandbox']) - before) if emulator else []
        record['restore_errors'] = sum(len(item['errors']) for item in record['restore'])
        record['finished_at'] = utc_now()
        # Written even when the run failed, so a resumed batch can see what happened here.
        (folder / 'run.json').write_text(json.dumps(record, indent=1, sort_keys=True), encoding='utf-8')
    return record


def phase5_plan(*, profiles, seeds, emulator_seconds, workloads, benign_seconds, idle_seconds):
    """The approved D-012 schedule, written out before anything runs."""
    runs = []
    for seed in seeds:
        for profile in profiles:
            runs.append({'kind': 'emulator', 'profile': profile, 'seed': seed, 'seconds': emulator_seconds,
                         'run_id': f'emulator_{profile}_{seed}'})
    for workload in workloads:
        runs.append({'kind': 'benign', 'workload': workload, 'seed': seeds[0], 'seconds': benign_seconds,
                     'run_id': f'benign_{workload}'})
    if idle_seconds:
        runs.append({'kind': 'idle', 'seconds': idle_seconds, 'run_id': 'idle'})
    return {'schema': 'ransomeye-phase5-plan/1', 'created_at': utc_now(), 'runs': runs}


def plan_minutes(plan, per_run_overhead=70):
    return round(sum(run['seconds'] + per_run_overhead for run in plan['runs']) / 60)


def run_plan(plan, config, out_root, *, only=None, resume=True, log=print):
    """Run the plan in order. A restore error stops the batch where it happened."""
    out_root = Path(out_root)
    out_root.mkdir(parents=True, exist_ok=True)
    records = []
    selected = [run for run in plan['runs'] if not only or run['kind'] in only]
    stop_file = out_root / 'STOP'
    for number, spec in enumerate(selected, start=1):
        # Ctrl+C under a PowerShell pipeline can kill this process before its cleanup
        # runs, so a graceful stop is a file, checked only between runs.
        if stop_file.exists():
            log(f"[{number}/{len(selected)}] STOP file found; stopping before {spec['run_id']}")
            break
        recorded = out_root / spec['run_id'] / 'run.json'
        if resume and recorded.is_file() and 'error' not in json.loads(recorded.read_text(encoding='utf-8')):
            log(f"[{number}/{len(selected)}] {spec['run_id']}: already recorded, skipped")
            continue
        log(f"[{number}/{len(selected)}] {spec['run_id']}: starting ({spec['seconds']}s activity)")
        record = run_once(spec, config, out_root)
        records.append(record)
        outcome = record.get('outcome') or {}
        log(f"    {outcome.get('ended_because')} after {outcome.get('observed_s')}s; "
            f"restore {sum(item['restored'] for item in record['restore'])} files, "
            f"{record['restore_errors']} errors")
        if record['restore_errors']:
            raise SystemExit(f"Restore failed in {spec['run_id']}; the batch stops here. "
                             f"See {out_root / spec['run_id'] / 'run.json'}")
    return records


def main(argv=None):
    parser = argparse.ArgumentParser(prog='python -m ransom_eye.evaluation.batch',
                                     description=__doc__.splitlines()[0])
    sub = parser.add_subparsers(dest='command', required=True)

    maker = sub.add_parser('plan', help='Write the D-012 run schedule')
    maker.add_argument('--out', type=Path, required=True)
    maker.add_argument('--seeds', default='500,501,502')
    maker.add_argument('--profiles', default=None, help='Default: every emulator profile')
    maker.add_argument('--workloads', default=None, help='Default: every benign workload')
    maker.add_argument('--emulator-seconds', type=int, default=120)
    maker.add_argument('--benign-seconds', type=int, default=600)
    maker.add_argument('--idle-seconds', type=int, default=3600)

    runner = sub.add_parser('run', help='Run a schedule, one activity at a time')
    runner.add_argument('--plan', type=Path, required=True)
    runner.add_argument('--out-root', type=Path, required=True)
    runner.add_argument('--sandbox', type=Path, required=True, help='Emulator sandbox root (D-003)')
    runner.add_argument('--benign-root', type=Path, required=True, help='Watched folder for benign runs')
    runner.add_argument('--models', type=Path, required=True)
    runner.add_argument('--detection-config', type=Path, required=True, help='Decoys planted in the sandbox')
    runner.add_argument('--benign-detection-config', type=Path, required=True)
    runner.add_argument('--response-enabled-by', default='admin')
    runner.add_argument('--no-automatic-response', action='store_true')
    runner.add_argument('--only', default=None, help='Comma-separated kinds: emulator, benign, idle')
    runner.add_argument('--settle', type=float, default=25.0)
    runner.add_argument('--no-resume', action='store_true', help='Repeat runs that already have a run.json')
    args = parser.parse_args(argv)

    if args.command == 'plan':
        from ransom_eye.dataset.emulator.profiles import list_profiles
        from ransom_eye.dataset.workloads.driver import list_workloads
        split = lambda value, default: [item.strip() for item in value.split(',')] if value else default
        plan = phase5_plan(profiles=split(args.profiles, list_profiles()),
                           seeds=[int(seed) for seed in args.seeds.split(',')],
                           emulator_seconds=args.emulator_seconds,
                           workloads=split(args.workloads, list_workloads()),
                           benign_seconds=args.benign_seconds, idle_seconds=args.idle_seconds)
        args.out.write_text(json.dumps(plan, indent=1), encoding='utf-8')
        print(f"{len(plan['runs'])} runs written to {args.out}; about {plan_minutes(plan)} minutes unattended")
        return plan

    from ransom_eye.response.live import POLICY
    config = {'sandbox': args.sandbox.resolve(), 'benign_root': args.benign_root.resolve(),
              'models': args.models.resolve(), 'detection_config': args.detection_config.resolve(),
              'benign_detection_config': args.benign_detection_config.resolve(),
              'automatic_response': not args.no_automatic_response, 'enabled_by': args.response_enabled_by,
              'settle': args.settle, 'policy_version': POLICY['version']}
    plan = json.loads(args.plan.read_text(encoding='utf-8'))
    records = run_plan(plan, config, args.out_root, only=split_kinds(args.only), resume=not args.no_resume)
    print(f'{len(records)} runs recorded under {args.out_root}')
    return records


def split_kinds(value):
    return {item.strip() for item in value.split(',')} if value else None


if __name__ == '__main__':
    main()
