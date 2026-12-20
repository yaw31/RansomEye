"""Recompute every reported Phase 5 number from the saved run folders (D-012).

Reads only what each run left behind: `run.json` from the batch runner, that
run's own incident and live-response databases, and its resource samples.
Nothing is read from a live process, so the report can be rebuilt at any
time and must match.

Usage: python -m ransom_eye.evaluation.metrics <runs root> [--format markdown] [--out FILE]

Per-window processing time comes from each window's `timing` record
(`window-timing/1`: receiving the window to its response decision; saving
is not included). Runs recorded before that field existed report it as
null. The interval between consecutive windows is reported too: it shows
whether the monitor kept up.
"""
import argparse
import csv
from datetime import datetime
import json
from pathlib import Path
import sqlite3
import statistics

SCHEMA = 'ransomeye-phase5-metrics/1'


def seconds(later, earlier):
    if not later or not earlier:
        return None
    return round((datetime.fromisoformat(later) - datetime.fromisoformat(earlier)).total_seconds(), 1)


def summarise(values, digits=1):
    if not values:
        return None
    ordered = sorted(values)
    return {'count': len(ordered), 'median': round(statistics.median(ordered), digits),
            'p95': round(ordered[min(len(ordered) - 1, int(0.95 * len(ordered)))], digits),
            'max': round(ordered[-1], digits)}


def read_windows(data_dir):
    """Every window this run recorded, oldest first."""
    path = Path(data_dir) / 'application' / 'incidents.sqlite3'
    if not path.is_file():
        return []
    db = sqlite3.connect(f'file:{path}?mode=ro', uri=True)
    try:
        rows = db.execute('SELECT observed_at, operational_state, evidence_json FROM incidents '
                          'ORDER BY observed_at').fetchall()
    finally:
        db.close()
    return [{'at': at, 'state': state, 'evidence': json.loads(evidence)} for at, state, evidence in rows]


def read_responses(data_dir):
    """Suspensions and resumes, with the resumes matched to what they undid."""
    path = Path(data_dir) / 'application' / 'live_response.sqlite3'
    if not path.is_file():
        return []
    db = sqlite3.connect(f'file:{path}?mode=ro', uri=True)
    try:
        rows = db.execute("SELECT request_id, recorded_at, payload FROM response_audit "
                          "WHERE phase='RESULT' ORDER BY sequence").fetchall()
    finally:
        db.close()
    actions = []
    for request_id, at, payload in rows:
        payload = json.loads(payload)
        identity = payload.get('identity') or {}
        actions.append({'request_id': request_id, 'at': at, 'action': payload.get('action'),
                        'status': payload.get('status'), 'pid': identity.get('pid'),
                        'program': Path(identity.get('executable_path') or '').name,
                        'actor': payload.get('actor'), 'trigger': payload.get('trigger'),
                        'suspension_id': payload.get('suspension_id')})
    undone = {action['suspension_id'] for action in actions
              if action['action'] == 'resume' and action['status'] == 'RESUMED'}
    for action in actions:
        if action['action'] == 'suspend':
            action['undone'] = action['request_id'] in undone
    return actions


def read_resources(folder):
    path = Path(folder) / 'resources.csv'
    if not path.is_file():
        return {'cpu_percent_of_machine': None, 'rss_mib': None}
    with path.open(newline='', encoding='utf-8') as stream:
        rows = list(csv.DictReader(stream))
    return {'cpu_percent_of_machine': summarise([float(row['cpu_percent_of_machine']) for row in rows], 2),
            'rss_mib': summarise([int(row['rss_bytes']) / 1048576 for row in rows])}


def alert_episodes(windows):
    """Consecutive Malicious windows count once (D-012)."""
    episodes, inside = 0, False
    for window in windows:
        malicious = window['state'] == 'Malicious'
        episodes += malicious and not inside
        inside = malicious
    return episodes


def timings(windows, field):
    """One stage of per-window processing time, in milliseconds, where it was recorded."""
    values = [(window['evidence'].get('timing') or {}).get(field) for window in windows]
    return [value for value in values if isinstance(value, (int, float))]


def run_facts(folder):
    """Everything reported about one run, derived from its own folder."""
    folder = Path(folder)
    record = json.loads((folder / 'run.json').read_text(encoding='utf-8'))
    spec = record['spec']
    windows = read_windows(folder / 'data')
    actions = read_responses(folder / 'data')
    started = record.get('activity_started_at')
    malicious = [window for window in windows if window['state'] == 'Malicious']
    suspends = [action for action in actions if action['action'] == 'suspend' and action['status'] == 'SUSPENDED']
    intervals = [seconds(later['at'], earlier['at']) for earlier, later in zip(windows, windows[1:])]
    verification = [record_ for window in windows
                    for record_ in (window['evidence'].get('response', {}).get('verification') or [])
                    if record_['status'] != 'PENDING']
    # The activity is a process tree (on Windows a venv launcher and its interpreter
    # child); suspending any member is the right process. Older records name only the launcher.
    activity = set(record.get('activity_pids') or
                   ([record['activity_pid']] if record.get('activity_pid') is not None else []))
    return {
        'run_id': record['run_id'], 'kind': spec['kind'],
        'activity': spec.get('profile') or spec.get('workload') or 'idle', 'seed': spec.get('seed'),
        'error': record.get('error'),
        'windows': len(windows),
        'monitored_s': seconds(windows[-1]['at'], windows[0]['at']) if len(windows) > 1 else 0.0,
        'malicious_windows': len(malicious),
        'alert_episodes': alert_episodes(windows),
        'first_malicious_after_s': seconds(malicious[0]['at'], started) if malicious else None,
        'suspensions': [{'after_s': seconds(action['at'], started), 'pid': action['pid'],
                         'program': action['program'], 'undone': action['undone'],
                         'wrong_process': bool(activity) and action['pid'] not in activity}
                        for action in suspends],
        'resumes': [{'after_s': seconds(action['at'], started), 'pid': action['pid'], 'actor': action['actor'],
                     'trigger': action['trigger']} for action in actions if action['action'] == 'resume'],
        'verification': [item['status'] for item in verification],
        'ended_because': (record.get('outcome') or {}).get('ended_because'),
        'files_lost': sum(item['restored'] for item in record.get('restore', [])),
        'files_in_flight': sum(item['skipped'] for item in record.get('restore', [])),
        'restore_errors': record.get('restore_errors', 0),
        'window_interval_s': summarise([value for value in intervals if value is not None], 2),
        'per_window_processing_ms': summarise(timings(windows, 'total_ms')),
        'model_and_fusion_ms': summarise(timings(windows, 'model_and_fusion_ms')),
        'resources': read_resources(folder),
    }


def read_runs(root):
    folders = sorted(path.parent for path in Path(root).glob('*/run.json'))
    if not folders:
        raise SystemExit(f'No run.json found under {root}')
    return [run_facts(folder) for folder in folders]


def kept_suspension(run):
    """The suspension that stopped the activity: the right process, not undone."""
    return next((item for item in run['suspensions'] if not item['wrong_process'] and not item['undone']), None)


def detection_report(runs):
    """Emulator runs, grouped by profile. Emulator results, never live-ransomware results."""
    rows = []
    for profile in sorted({run['activity'] for run in runs}):
        group = [run for run in runs if run['activity'] == profile]
        kept = [kept_suspension(run) for run in group]
        rows.append({
            'profile': profile, 'runs': len(group),
            'detected': sum(run['first_malicious_after_s'] is not None for run in group),
            'time_to_detect_s': summarise([run['first_malicious_after_s'] for run in group
                                           if run['first_malicious_after_s'] is not None]),
            'suspended': sum(item is not None for item in kept),
            'time_to_suspend_s': summarise([item['after_s'] for item in kept if item]),
            'files_lost': summarise([run['files_lost'] for run in group]),
            'wrong_process_suspensions': sum(item['wrong_process'] for run in group for item in run['suspensions']),
            'suspensions_undone': sum(item['undone'] for run in group for item in run['suspensions']),
            'restore_errors': sum(run['restore_errors'] for run in group)})
    return {'runs': len(runs), 'profiles': rows,
            'detected': sum(row['detected'] for row in rows),
            'suspended': sum(row['suspended'] for row in rows),
            'wrong_process_suspensions': sum(row['wrong_process_suspensions'] for row in rows),
            'restore_errors': sum(row['restore_errors'] for row in rows)}


def benign_report(runs):
    """False alarms per hour over benign and idle time (D-012)."""
    rows = []
    for run in sorted(runs, key=lambda item: item['activity']):
        hours = run['monitored_s'] / 3600 or None
        rows.append({'activity': run['activity'], 'monitored_s': run['monitored_s'],
                     'malicious_windows': run['malicious_windows'], 'alert_episodes': run['alert_episodes'],
                     'episodes_per_hour': round(run['alert_episodes'] / hours, 2) if hours else None,
                     'suspensions': len(run['suspensions']),
                     'suspensions_undone': sum(item['undone'] for item in run['suspensions']),
                     'windows': run['windows']})
    monitored = sum(run['monitored_s'] for run in runs)
    hours = monitored / 3600 or None
    totals = {'monitored_hours': round(monitored / 3600, 2), 'windows': sum(run['windows'] for run in runs),
              'malicious_windows': sum(run['malicious_windows'] for run in runs),
              'alert_episodes': sum(run['alert_episodes'] for run in runs),
              'suspensions': sum(len(run['suspensions']) for run in runs),
              'suspensions_undone': sum(item['undone'] for run in runs for item in run['suspensions'])}
    totals.update({f'{name}_per_hour': round(totals[name] / hours, 2) if hours else None
                   for name in ('malicious_windows', 'alert_episodes', 'suspensions')})
    return {'workloads': rows, 'totals': totals}


def overhead_report(runs):
    rows = {}
    for kind in sorted({run['kind'] for run in runs}):
        group = [run for run in runs if run['kind'] == kind]
        rows[kind] = {
            'runs': len(group),
            'cpu_percent_of_machine_median': summarise(
                [run['resources']['cpu_percent_of_machine']['median'] for run in group
                 if run['resources']['cpu_percent_of_machine']], 2),
            'rss_mib_max': summarise([run['resources']['rss_mib']['max'] for run in group
                                      if run['resources']['rss_mib']]),
            'window_interval_s_p95': summarise([run['window_interval_s']['p95'] for run in group
                                                if run['window_interval_s']], 2),
            'processing_ms_median': summarise([run['per_window_processing_ms']['median'] for run in group
                                               if run['per_window_processing_ms']]),
            'processing_ms_p95': summarise([run['per_window_processing_ms']['p95'] for run in group
                                            if run['per_window_processing_ms']])}
    return rows


def report(root):
    runs = read_runs(root)
    emulator = [run for run in runs if run['kind'] == 'emulator']
    benign = [run for run in runs if run['kind'] in ('benign', 'idle')]
    return {'schema': SCHEMA, 'source': str(Path(root).resolve()), 'generated_at': datetime.now().astimezone().isoformat(timespec='seconds'),
            'runs': len(runs), 'failed_runs': [run['run_id'] for run in runs if run['error']],
            'detection': detection_report(emulator) if emulator else None,
            'benign': benign_report(benign) if benign else None,
            'overhead': overhead_report(runs),
            'notes': ['Emulator results, not live-ransomware results (D-001).',
                      'Window processing time runs from receiving a window to its response decision '
                      '(detectors, model and fusion, attribution and response; saving excluded). Across runs '
                      'the table gives the median of per-run medians and the largest per-run p95. Window '
                      'intervals show whether the monitor kept up.'],
            'per_run': runs}


def cell(value, field='median'):
    if value is None:
        return '—'
    return str(value[field]) if isinstance(value, dict) else str(value)


def table(header, rows):
    lines = ['| ' + ' | '.join(header) + ' |', '| ' + ' | '.join('---' for _ in header) + ' |']
    lines += ['| ' + ' | '.join(rows_) + ' |' for rows_ in rows]
    return lines


def markdown(data):
    lines = [f"# Phase 5 results ({data['runs']} runs)", '',
             f"Recomputed from `{data['source']}` on {data['generated_at'][:16]}."]
    if data['failed_runs']:
        lines.append(f"**Failed runs: {', '.join(data['failed_runs'])}.**")
    detection = data['detection']
    if detection:
        lines += ['', '## Detection (emulator profiles)', '',
                  f"{detection['detected']} of {detection['runs']} runs detected, "
                  f"{detection['suspended']} suspended, "
                  f"{detection['wrong_process_suspensions']} wrong-process suspensions, "
                  f"{detection['restore_errors']} restore errors.", '']
        lines += table(['Profile', 'Runs', 'Detected', 'Detect s', 'Suspended', 'Suspend s', 'Files lost',
                        'Wrong process', 'Undone'],
                       [[row['profile'], str(row['runs']), str(row['detected']), cell(row['time_to_detect_s']),
                         str(row['suspended']), cell(row['time_to_suspend_s']), cell(row['files_lost']),
                         str(row['wrong_process_suspensions']), str(row['suspensions_undone'])]
                        for row in detection['profiles']])
    benign = data['benign']
    if benign:
        totals = benign['totals']
        lines += ['', '## False alarms (benign and idle)', '',
                  f"{totals['monitored_hours']} monitored hours: "
                  f"{totals['alert_episodes']} alert episodes ({totals['alert_episodes_per_hour']}/h), "
                  f"{totals['malicious_windows']} Malicious windows ({totals['malicious_windows_per_hour']}/h), "
                  f"{totals['suspensions']} suspensions ({totals['suspensions_per_hour']}/h), "
                  f"{totals['suspensions_undone']} undone by verification.", '']
        lines += table(['Workload', 'Monitored s', 'Windows', 'Malicious', 'Episodes', 'Episodes/h',
                        'Suspensions', 'Undone'],
                       [[row['activity'], str(row['monitored_s']), str(row['windows']),
                         str(row['malicious_windows']), str(row['alert_episodes']), cell(row['episodes_per_hour']),
                         str(row['suspensions']), str(row['suspensions_undone'])]
                        for row in benign['workloads']])
    lines += ['', '## Monitor overhead', '']
    lines += table(['Run kind', 'Runs', 'CPU % of machine', 'RSS MiB (max)', 'Window processing ms (median)',
                    'Window processing ms (p95)', 'Window interval s (p95)'],
                   [[kind, str(row['runs']), cell(row['cpu_percent_of_machine_median']),
                     cell(row['rss_mib_max'], 'max'), cell(row['processing_ms_median']),
                     cell(row['processing_ms_p95'], 'max'), cell(row['window_interval_s_p95'], 'max')]
                    for kind, row in data['overhead'].items()])
    return '\n'.join(lines + ['', '## Notes', ''] + [f'- {note}' for note in data['notes']] + [''])


def main(argv=None):
    parser = argparse.ArgumentParser(prog='python -m ransom_eye.evaluation.metrics',
                                     description=__doc__.splitlines()[0])
    parser.add_argument('root', type=Path, help='Folder holding the per-run folders')
    parser.add_argument('--format', choices=('json', 'markdown'), default='json')
    parser.add_argument('--out', type=Path)
    args = parser.parse_args(argv)
    data = report(args.root)
    text = markdown(data) if args.format == 'markdown' else json.dumps(data, indent=1, sort_keys=True)
    if args.out:
        args.out.write_text(text, encoding='utf-8')
        print(f'{args.out} written from {data["runs"]} runs')
    else:
        print(text)
    return data


if __name__ == '__main__':
    main()
