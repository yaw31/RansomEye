r"""Stress Levels 1-4 (Chapter 5, Table 5.11): the monitor under rising background file load, one attack per level.

Each level is one run, in the VM only (the emulator follows D-003):

    start the monitor (whole computer, automatic pausing on) -> wait for its windows ->
    start the load writer: new small text files outside the sandbox, at a fixed rate, for `seconds` ->
    after `attack_after` s start one emulator attack in the sandbox -> watch it until it ends or is paused ->
    wait for the load to end -> wait until the monitor has received every load file, or `recovery_max` s ->
    stop the monitor -> kill anything left -> restore the sandbox -> delete the load files -> write run.json

The load writer records when it created each file (load.csv). The monitor's own event log records when it
received each event. Their difference, per file, is how far behind the monitor was; a file it never received is a
missed event. The side files live in the run's data folder, which the monitor leaves out, so recording the test adds
no file events of its own. Every reported number is recomputed later from the run folders alone (`report`).

    python -m ransom_eye.evaluation.stress plan --out plan.json
    python -m ransom_eye.evaluation.stress run --plan plan.json --out-root RUNS --sandbox SANDBOX --load-root LOAD
        --models MODELS --detection-config detection.json --response-enabled-by admin
    python -m ransom_eye.evaluation.stress report RUNS [--format markdown] [--out FILE]

Emulator results, not live-ransomware results (D-001).
"""
import argparse
import csv
from datetime import datetime
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import time

from ransom_eye.monitoring.file_access import open_shared_reader
from .batch import (Monitor, activity_command, activity_tree, child_env, journal_run_ids, project_root, restore,
                    stop_activity, utc_now, watch_activity)
from .metrics import read_responses, read_windows, seconds, summarise
from .resources import ResourceSampler

SCHEMA = 'ransomeye-stress-run/1'
REPORT_SCHEMA = 'ransomeye-stress-report/1'
LEVELS = ((1, 50), (2, 100), (3, 200), (4, 400))  # target file writes per second
TEXT = 'RansomEye stress test: ordinary text written by the background load, file {0:06d}.\n' * 12  # about 1 KB
RECEIVED = ('CREATED', 'MODIFIED')
GAP_S = 2.0  # windows are due every second; a longer interval is a gap


def side_folder(folder):
    """Where a level's own records go: inside the run's data folder, which the monitor does not watch."""
    return Path(folder) / 'data' / 'stress'


def key(path):
    return os.path.normcase(os.path.normpath(str(path)))


# ---------------------------------------------------------------- the load writer

def write_load(root, rate, seconds_, out, *, clock=time.time, sleep=time.sleep, per_folder=1000):
    """Create `rate` new small text files per second for `seconds_`, recording each creation time.

    Each line of `out` is written as soon as its file exists, so a writer that is paused and later killed still
    leaves the record of everything it wrote. A late write is made at once and never skipped.
    """
    if rate <= 0 or seconds_ <= 0:
        raise ValueError('rate and seconds must be positive')
    root = Path(root)
    root.mkdir(parents=True, exist_ok=True)
    if any(root.iterdir()):
        raise ValueError(f'The load folder must be empty: {root}')
    total = int(round(rate * seconds_))
    Path(out).parent.mkdir(parents=True, exist_ok=True)
    late = 0.0
    with open(out, 'w', newline='', encoding='utf-8', buffering=1) as stream:
        stream.write('path,created\n')
        started = clock()
        for number in range(total):
            due = started + number / rate
            now = clock()
            if due > now:
                sleep(due - now)
            else:
                late = max(late, now - due)
            folder = root / f'{number // per_folder:04d}'
            if number % per_folder == 0:
                folder.mkdir(exist_ok=True)
            path = folder / f'load_{number:06d}.txt'
            created = clock()
            path.write_text(TEXT.format(number), encoding='ascii')
            stream.write(f'{path},{created!r}\n')
        ended = clock()
    summary = {'rate': rate, 'seconds': seconds_, 'planned': total, 'written': total, 'started': started,
               'ended': ended, 'achieved_rate': round((total - 1) / (ended - started), 1) if total > 1 else None,
               'max_late_s': round(late, 3)}
    Path(out).with_name('load_summary.json').write_text(json.dumps(summary, indent=1), encoding='utf-8')
    return summary


def read_load(path):
    """(path key, creation time) for every file the writer recorded."""
    path = Path(path)
    if not path.is_file():
        return []
    with path.open(newline='', encoding='utf-8') as stream:
        return [(key(row['path']), float(row['created'])) for row in csv.DictReader(stream)
                if row.get('path') and row.get('created')]


# ---------------------------------------------------------------- the monitor's event log

def event_logs(data_dir):
    return sorted((Path(data_dir) / 'raw' / 'events').glob('filesystem_events_*.csv'))


def event_time(text):
    """The event log's local timestamp as seconds since 1970, comparable with the writer's time.time()."""
    return datetime.fromisoformat(text).timestamp()


class EventTail:
    """Reads the monitor's event log as it grows, without holding it open between reads."""

    def __init__(self, path):
        self.path, self.offset, self.header = Path(path), 0, None

    def rows(self):
        try:
            with open_shared_reader(self.path) as stream:
                stream.seek(self.offset)
                data = stream.read()
        except FileNotFoundError:
            return []
        end = data.rfind(b'\n')
        if end < 0:
            return []
        self.offset += end + 1
        lines = data[:end + 1].decode('utf-8', errors='replace').splitlines()
        if self.header is None and lines:
            self.header = next(csv.reader([lines.pop(0)]))
        return [dict(zip(self.header, values)) for values in csv.reader(lines)]


def received_times(data_dir, wanted):
    """The first time the monitor received each wanted path (CREATED or MODIFIED), and every event time."""
    first, every = {}, []
    for log in event_logs(data_dir):
        tail = EventTail(log)
        for row in tail.rows():
            try:
                at = event_time(row['timestamp'])
            except (KeyError, ValueError):
                continue
            every.append(at)
            path = key(row.get('src_path', ''))
            if row.get('event_type') in RECEIVED and path in wanted and path not in first:
                first[path] = at
    return first, every


def wait_for_catch_up(data_dir, load_csv, *, limit, quiet=20.0, poll=2.0, clock=time.monotonic, sleep=time.sleep):
    """After the load ends, wait until the monitor has received every load file.

    Ends when every file was received, when nothing new arrived for `quiet` seconds, or after `limit` seconds.
    The figures in the report come from the logs, not from this wait; it only keeps the monitor running long enough.
    """
    wanted = {path for path, _ in read_load(load_csv)}
    seen, tails, started = set(), {}, clock()
    last_new = started
    while True:
        for log in event_logs(data_dir):
            tail = tails.setdefault(log, EventTail(log))
            for row in tail.rows():
                path = key(row.get('src_path', ''))
                if row.get('event_type') in RECEIVED and path in wanted and path not in seen:
                    seen.add(path)
                    last_new = clock()
        now = clock()
        if len(seen) >= len(wanted):
            ended = 'ALL_RECEIVED'
        elif now - last_new >= quiet:
            ended = 'NOTHING_NEW'
        elif now - started >= limit:
            ended = 'TIME_LIMIT'
        else:
            sleep(poll)
            continue
        return {'ended_because': ended, 'waited_s': round(now - started, 1), 'received': len(seen),
                'written': len(wanted)}


# ---------------------------------------------------------------- one level

def stress_plan(*, levels=LEVELS, seconds_=120, attack_after=30, profile='in_place_fast', first_seed=1500,
                attack_seconds=120, recovery_max=300):
    runs = [{'kind': 'stress', 'level': level, 'rate': rate, 'seconds': seconds_, 'attack_after': attack_after,
             'profile': profile, 'seed': first_seed + index, 'attack_seconds': attack_seconds,
             'recovery_max': recovery_max, 'run_id': f'level{level}_{rate}'}
            for index, (level, rate) in enumerate(levels)]
    return {'schema': 'ransomeye-stress-plan/1', 'created_at': utc_now(), 'runs': runs}


def start(command, log_path):
    log = open(log_path, 'w', encoding='utf-8')
    try:
        process = subprocess.Popen(command, cwd=str(project_root()), env=child_env(), stdout=log,
                                   stderr=subprocess.STDOUT, creationflags=getattr(subprocess, 'CREATE_NO_WINDOW', 0))
    except BaseException:
        log.close()
        raise
    return process, log


def run_level(spec, config, out_root, *, sleep=time.sleep):
    """One level, left with nothing paused, nothing encrypted and no load files."""
    folder = Path(out_root) / spec['run_id']
    folder.mkdir(parents=True, exist_ok=True)
    side = side_folder(folder)
    load_dir = Path(config['load_root']) / spec['run_id']
    if load_dir.exists():
        shutil.rmtree(load_dir)
    python = config.get('python') or sys.executable
    monitor = Monitor(folder / 'data', None, models=config['models'], detection_config=config['detection_config'],
                      automatic_response=config['automatic_response'], enabled_by=config['enabled_by'],
                      python=config.get('python'))
    record = {'schema': SCHEMA, 'run_id': spec['run_id'], 'spec': spec, 'host': os.environ.get('COMPUTERNAME', ''),
              'policy_version': config.get('policy_version'), 'watch': 'WHOLE_COMPUTER',
              'sandbox': str(config['sandbox']), 'load_dir': str(load_dir), 'data_dir': str(monitor.data_dir),
              'started_at': utc_now()}
    before = journal_run_ids(config['sandbox'])
    load = attack = sampler = None
    logs = []
    try:
        monitor.start()
        record['monitor_ready'] = monitor.wait_for_windows(config.get('ready_windows', 3),
                                                           config.get('ready_timeout', 300))
        side.mkdir(parents=True, exist_ok=True)
        sampler = ResourceSampler(monitor.process.pid, side / 'resources.csv', interval=1).start()
        load_command = [python, '-B', '-u', '-m', 'ransom_eye.evaluation.stress', 'load', str(load_dir),
                        '--rate', str(spec['rate']), '--seconds', str(spec['seconds']), '--out', str(side / 'load.csv')]
        record['load_command'] = load_command
        record['load_started_at'] = utc_now()
        load, log = start(load_command, side / 'load.log')
        logs.append(log)
        record['load_pid'] = load.pid
        sleep(spec['attack_after'])
        attack_command = activity_command({'kind': 'emulator', 'profile': spec['profile'], 'seed': spec['seed'],
                                           'seconds': spec['attack_seconds']},
                                          sandbox=config['sandbox'], benign_root=None, python=config.get('python'))
        record['attack_command'] = attack_command
        record['attack_started_at'] = utc_now()
        attack, log = start(attack_command, side / 'attack.log')
        logs.append(log)
        record['attack_pid'] = attack.pid
        record['attack_outcome'] = watch_activity(attack, tree=lambda: activity_tree(attack),
                                                  settle=config.get('settle', 25),
                                                  max_seconds=spec['attack_seconds'] + config.get('grace', 120))
        record['attack_pids'] = record['attack_outcome']['activity_pids']
        remaining = max(0.0, spec['seconds'] - spec['attack_after'] - record['attack_outcome']['observed_s'])
        record['load_outcome'] = watch_activity(load, tree=lambda: activity_tree(load), settle=5,
                                                max_seconds=remaining + 60)
        record['load_pids'] = record['load_outcome']['activity_pids']
        record['load_finished_at'] = utc_now()
        record['catch_up'] = wait_for_catch_up(folder / 'data', side / 'load.csv', limit=spec['recovery_max'])
        record['monitor_running_at_end'] = monitor.process.poll() is None
    except BaseException as exc:
        record['error'] = f'{type(exc).__name__}: {exc}'
        raise
    finally:
        if sampler is not None:
            record['resource_samples'] = sampler.stop()
        # The monitor stops before any cleanup: a monitored restore raises its own windows (D-011).
        record['monitor_health'] = monitor.stop(config.get('stop_timeout', 120))
        record['attack_cleanup'] = stop_activity(attack, members=activity_tree(attack) if attack else ())
        record['load_cleanup'] = stop_activity(load, members=activity_tree(load) if load else ())
        for log in logs:
            log.close()
        record['restore'] = restore(config['sandbox'], journal_run_ids(config['sandbox']) - before)
        record['restore_errors'] = sum(len(item['errors']) for item in record['restore'])
        shutil.rmtree(load_dir, ignore_errors=True)
        record['load_files_left'] = load_dir.exists()
        record['finished_at'] = utc_now()
        (folder / 'run.json').write_text(json.dumps(record, indent=1, sort_keys=True), encoding='utf-8')
    return record


def run_plan(plan, config, out_root, *, resume=True, log=print):
    out_root = Path(out_root)
    out_root.mkdir(parents=True, exist_ok=True)
    records = []
    for number, spec in enumerate(plan['runs'], start=1):
        if (out_root / 'STOP').exists():
            log(f"[{number}/{len(plan['runs'])}] STOP file found; stopping before {spec['run_id']}")
            break
        recorded = out_root / spec['run_id'] / 'run.json'
        if resume and recorded.is_file() and 'error' not in json.loads(recorded.read_text(encoding='utf-8')):
            log(f"[{number}/{len(plan['runs'])}] {spec['run_id']}: already recorded, skipped")
            continue
        log(f"[{number}/{len(plan['runs'])}] {spec['run_id']}: {spec['rate']} writes/s for {spec['seconds']} s, "
            f"{spec['profile']} after {spec['attack_after']} s")
        record = run_level(spec, config, out_root)
        records.append(record)
        log(f"    attack {(record.get('attack_outcome') or {}).get('ended_because')}, load "
            f"{(record.get('load_outcome') or {}).get('ended_because')}, catch-up "
            f"{(record.get('catch_up') or {}).get('ended_because')}; restore "
            f"{sum(item['restored'] for item in record['restore'])} files, {record['restore_errors']} errors")
        if record['restore_errors']:
            raise SystemExit(f"Restore failed in {spec['run_id']}; the stress test stops here.")
    return records


# ---------------------------------------------------------------- the report

def candidate_pid(window):
    """The program a window names as the main writer (the top-ranked candidate), if any."""
    return ((window['evidence'].get('attribution') or {}).get('candidate') or {}).get('identity', {}).get('pid')


def level_facts(folder):
    """Everything reported about one level, from its own folder.

    The attack counts as detected at the first Malicious window that names one of its processes as the main writer.
    The load writer is a benign program: a Malicious window naming it is a false alert, and pausing it a false pause.
    A load file the monitor had not received when it was stopped is counted as not received, not as lost: the
    monitor may still have had it queued.
    """
    folder = Path(folder)
    record = json.loads((folder / 'run.json').read_text(encoding='utf-8'))
    spec, side = record['spec'], side_folder(folder)
    writes = read_load(side / 'load.csv')
    wanted = {path for path, _ in writes}
    first, every = received_times(folder / 'data', wanted)
    lags = [first[path] - created for path, created in writes if path in first]
    load_start = writes[0][1] if writes else None
    load_end = writes[-1][1] if writes else None
    during = [at for at in every if load_start is not None and load_start <= at <= load_end]
    duration = (load_end - load_start) if writes and load_end > load_start else None
    caught_up = max(first.values()) if first else None
    windows = read_windows(folder / 'data')
    intervals = [seconds(later['at'], earlier['at']) for earlier, later in zip(windows, windows[1:])]
    intervals = [value for value in intervals if value is not None]
    actions = read_responses(folder / 'data')
    attack_pids = set(record.get('attack_pids') or ([record['attack_pid']] if record.get('attack_pid') else []))
    load_pids = set(record.get('load_pids') or ([record['load_pid']] if record.get('load_pid') else []))
    attack_started, load_started = record.get('attack_started_at'), record.get('load_started_at')
    malicious = [window for window in windows if window['state'] == 'Malicious']
    named_attack = [window for window in malicious if candidate_pid(window) in attack_pids]
    named_load = [window for window in malicious if candidate_pid(window) in load_pids]
    before_attack = [window for window in windows if attack_started and (seconds(window['at'], attack_started) or 0) < 0]
    pauses = [action for action in actions if action['action'] == 'suspend' and action['status'] == 'SUSPENDED']
    attack_pauses = [action for action in pauses if action['pid'] in attack_pids]
    kept = [action for action in attack_pauses if not action['undone']]
    health = record.get('monitor_health') or {}
    saved, produced = len(windows), health.get('windows')
    samples = []
    if (side / 'resources.csv').is_file():
        with (side / 'resources.csv').open(newline='', encoding='utf-8') as stream:
            samples = list(csv.DictReader(stream))
    cpu = [float(row['cpu_percent_of_machine']) for row in samples if row.get('cpu_percent_of_machine')]
    rss = [int(row['rss_bytes']) / 1048576 for row in samples if row.get('rss_bytes')]
    machine = [float(row['machine_cpu_percent']) for row in samples if row.get('machine_cpu_percent')]
    not_received = len(writes) - len(lags)
    facts = {
        'run_id': record['run_id'], 'level': spec['level'], 'target_rate': spec['rate'], 'seconds': spec['seconds'],
        'error': record.get('error'),
        'load': {'written': len(writes), 'planned': int(round(spec['rate'] * spec['seconds'])),
                 'achieved_rate': round((len(writes) - 1) / duration, 1) if duration else None,
                 'flagged_malicious_after_s': seconds(named_load[0]['at'], load_started) if named_load else None,
                 'malicious_windows_naming_it': len(named_load),
                 'paused_after_s': next((seconds(action['at'], load_started) for action in pauses
                                         if action['pid'] in load_pids), None)},
        'states_before_attack': {state: sum(window['state'] == state for window in before_attack)
                                 for state in ('Benign', 'Suspicious', 'Malicious', 'Unknown')},
        'events_per_s': round(len(during) / duration, 1) if duration else None,
        'lag_s': summarise(lags, 1),
        'not_received': not_received,
        'catch_up_after_load_s': (round(max(0.0, caught_up - load_end), 1)
                                  if caught_up and load_end and not not_received else None),
        'behind_when_stopped': not_received,
        'catch_up_wait': record.get('catch_up'),
        'windows': {'saved': saved, 'produced': produced,
                    'lost': (produced - saved) if isinstance(produced, int) else None,
                    'gaps': sum(value > GAP_S for value in intervals),
                    'interval_s': summarise(intervals, 2)},
        'monitor_outcome': health.get('outcome'), 'monitor_error': health.get('error'),
        'cpu_percent_of_machine': summarise(cpu, 2), 'rss_mib': summarise(rss, 0),
        'machine_cpu_percent': summarise(machine, 1),
        'attack': {'profile': spec['profile'], 'seed': spec['seed'],
                   'detected_after_s': seconds(named_attack[0]['at'], attack_started) if named_attack else None,
                   'paused_after_s': seconds(attack_pauses[0]['at'], attack_started) if attack_pauses else None,
                   'pause_undone': bool(attack_pauses) and not kept,
                   'ended_because': (record.get('attack_outcome') or {}).get('ended_because'),
                   'files_changed': sum(item['restored'] for item in record.get('restore', []))},
        'wrong_pauses': [{'pid': action['pid'], 'program': action['program'], 'load': action['pid'] in load_pids,
                          'after_attack_start_s': seconds(action['at'], attack_started)}
                         for action in pauses if action['pid'] not in attack_pids],
        'restore_errors': record.get('restore_errors', 0), 'load_files_left': record.get('load_files_left'),
    }
    facts['passed'] = passed(facts)
    return facts


def passed(facts):
    """The pass rule of Section 5.2.3, fixed before the run: no crash, no lost record, the attack still detected,
    no wrong program paused, and recovery after the load ends (every load file received)."""
    return bool(not facts['error'] and facts['monitor_outcome'] in ('STOPPED', 'COMPLETED')
                and facts['windows']['lost'] == 0 and facts['not_received'] == 0
                and facts['attack']['detected_after_s'] is not None
                and facts['catch_up_after_load_s'] is not None and not facts['wrong_pauses']
                and not facts['restore_errors'])


def report(root):
    folders = sorted(path.parent for path in Path(root).glob('*/run.json'))
    if not folders:
        raise SystemExit(f'No run.json found under {root}')
    levels = sorted((level_facts(folder) for folder in folders), key=lambda item: item['level'])
    return {'schema': REPORT_SCHEMA, 'root': str(root), 'levels': levels,
            'note': 'Emulator results in a virtual machine, not live-ransomware results (D-001).'}


def markdown(data):
    def number(value, unit=''):
        return '—' if value is None else f'{value}{unit}'
    lines = ['| Level | Background load | CPU / memory | How far behind | Attack detected and paused | '
             'Errors or lost records | Recovery after the load | Status |', '| --- ' * 8 + '|']
    for item in data['levels']:
        lag, cpu, rss, attack, load = (item['lag_s'] or {}, item['cpu_percent_of_machine'] or {},
                                       item['rss_mib'] or {}, item['attack'], item['load'])
        paused = ('not paused' if attack['paused_after_s'] is None else
                  f"paused {attack['paused_after_s']} s" + (', then resumed' if attack['pause_undone'] else ''))
        records = (f"{item['windows']['lost']} windows lost, {item['windows']['gaps']} gaps over {GAP_S:g} s"
                   + (f"; monitor {item['monitor_outcome']}" if item['monitor_outcome'] not in ('STOPPED', 'COMPLETED')
                      else ''))
        wrong = '; '.join(f"{'load writer' if pause['load'] else pause['program']} paused "
                          f"{pause['after_attack_start_s']} s after the attack started" for pause in item['wrong_pauses'])
        recovery = (f"all received {item['catch_up_after_load_s']} s after the load ended"
                    if item['catch_up_after_load_s'] is not None else
                    f"{item['not_received']} of {load['written']} files not yet received when stopped")
        lines.append(' | '.join([
            '', str(item['level']),
            f"{item['target_rate']} files/s target, {number(load['achieved_rate'])} achieved; "
            f"{number(item['events_per_s'])} events/s received; load alone Malicious after "
            f"{number(load['flagged_malicious_after_s'], ' s')}",
            f"CPU median {number(cpu.get('median'), ' %')}, max {number(cpu.get('max'), ' %')}; "
            f"memory max {number(rss.get('max'), ' MiB')}"
            + (f"; whole VM CPU median {item['machine_cpu_percent']['median']} %"
               if item.get('machine_cpu_percent') else ''),
            f"median {number(lag.get('median'), ' s')}, p95 {number(lag.get('p95'), ' s')}, "
            f"max {number(lag.get('max'), ' s')}",
            f"named in a Malicious window {number(attack['detected_after_s'], ' s')}; {paused}; "
            f"{attack['files_changed']} files changed",
            records + (f'; {wrong}' if wrong else ''), recovery,
            'Pass' if item['passed'] else 'Fail', '']).strip())
    lines.append('')
    lines.append(data['note'])
    return '\n'.join(lines) + '\n'


# ---------------------------------------------------------------- command line

def main(argv=None):
    parser = argparse.ArgumentParser(prog='python -m ransom_eye.evaluation.stress', description=__doc__.split('\n')[0])
    commands = parser.add_subparsers(dest='command', required=True)
    loader = commands.add_parser('load', help='The background writer one level starts')
    loader.add_argument('root', type=Path)
    loader.add_argument('--rate', type=float, required=True)
    loader.add_argument('--seconds', type=float, required=True)
    loader.add_argument('--out', type=Path, required=True)
    planner = commands.add_parser('plan')
    planner.add_argument('--out', type=Path, required=True)
    planner.add_argument('--rates', default=','.join(str(rate) for _, rate in LEVELS))
    planner.add_argument('--seconds', type=int, default=120)
    planner.add_argument('--profile', default='in_place_fast')
    planner.add_argument('--first-seed', type=int, default=1500)
    runner = commands.add_parser('run')
    runner.add_argument('--plan', type=Path, required=True)
    runner.add_argument('--out-root', type=Path, required=True)
    runner.add_argument('--sandbox', type=Path, required=True, help='Emulator sandbox root (D-003)')
    runner.add_argument('--load-root', type=Path, required=True, help='Where the background load writes; outside the sandbox')
    runner.add_argument('--models', type=Path, required=True)
    runner.add_argument('--detection-config', type=Path, required=True)
    runner.add_argument('--response-enabled-by', default='admin')
    runner.add_argument('--no-resume', action='store_true')
    reporter = commands.add_parser('report')
    reporter.add_argument('root', type=Path)
    reporter.add_argument('--format', choices=('json', 'markdown'), default='json')
    reporter.add_argument('--out', type=Path)
    args = parser.parse_args(argv)
    if args.command == 'load':
        print(json.dumps(write_load(args.root, args.rate, args.seconds, args.out)), flush=True)
        return 0
    if args.command == 'plan':
        rates = [float(value) if '.' in value else int(value) for value in args.rates.split(',')]
        plan = stress_plan(levels=tuple(enumerate(rates, start=1)), seconds_=args.seconds, profile=args.profile,
                           first_seed=args.first_seed)
        args.out.parent.mkdir(parents=True, exist_ok=True)
        args.out.write_text(json.dumps(plan, indent=1), encoding='utf-8')
        print(f"{len(plan['runs'])} levels written to {args.out}")
        return 0
    if args.command == 'run':
        sandbox, load_root = args.sandbox.resolve(), args.load_root.resolve()
        if load_root == sandbox or load_root.is_relative_to(sandbox) or sandbox.is_relative_to(load_root):
            parser.error('--load-root must be outside the sandbox, or the emulator would treat load files as its own')
        from ransom_eye.response.live import POLICY
        config = {'sandbox': sandbox, 'load_root': load_root, 'models': args.models.resolve(),
                  'detection_config': args.detection_config.resolve(), 'automatic_response': True,
                  'enabled_by': args.response_enabled_by, 'policy_version': POLICY['version']}
        plan = json.loads(args.plan.read_text(encoding='utf-8'))
        run_plan(plan, config, args.out_root, resume=not args.no_resume, log=lambda line: print(line, flush=True))
        return 0
    data = report(args.root)
    text = markdown(data) if args.format == 'markdown' else json.dumps(data, indent=1)
    if args.out:
        args.out.write_text(text, encoding='utf-8')
    else:
        print(text)
    return 0


if __name__ == '__main__':
    raise SystemExit(main())
