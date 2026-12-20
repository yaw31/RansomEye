"""Replay recorded windows through the current live gate, offline (no OS changes).

Each recorded window's evidence is fed, in order, to a fresh LiveResponder per
application run. Processes are stand-ins whose identities come from the
recorded candidates, and the clock is the window timestamp. Windows after a
replayed decision are still the recorded ones, so later effects of a
different decision (for example a resumed process writing again) are not
simulated. Usage: python -m ransom_eye.response.replay <data-dir> [...]
"""
from datetime import datetime
import json
import ntpath
from pathlib import Path
import sqlite3
import sys
import tempfile

import psutil

from .journal import ResponseJournal
from .live import LiveResponder

ACCOUNT = 'replay\\user'
OWN_PID = 1


class StandIn:
    def __init__(self, pid, create_time, exe):
        self.pid, self._create_time, self._exe = pid, create_time, exe
        self.state = psutil.STATUS_RUNNING

    def create_time(self): return self._create_time
    def exe(self): return self._exe
    def name(self): return ntpath.basename(self._exe)
    def username(self): return ACCOUNT
    def status(self): return self.state
    def parent(self): return None
    def suspend(self): self.state = psutil.STATUS_STOPPED
    def resume(self): self.state = psutil.STATUS_RUNNING


def _windows(data_dir):
    db = sqlite3.connect(Path(data_dir) / 'application' / 'incidents.sqlite3')
    runs = {}
    for run, observed, evidence in db.execute(
            'SELECT app_run_id, observed_at, evidence_json FROM incidents ORDER BY observed_at'):
        runs.setdefault(run, []).append((datetime.fromisoformat(observed).timestamp(), observed, json.loads(evidence)))
    db.close()
    return runs


def recorded_actions(data_dir):
    path = Path(data_dir) / 'application' / 'live_response.sqlite3'
    if not path.exists():
        return []
    db = sqlite3.connect(path)
    rows = [(t, json.loads(p)) for t, p in db.execute(
        "SELECT recorded_at, payload FROM response_audit WHERE phase='RESULT' ORDER BY sequence")]
    db.close()
    return [{'at': t, 'action': p.get('action'), 'status': p.get('status'),
             'pid': (p.get('identity') or {}).get('pid'), 'path': p.get('path'), 'actor': p.get('actor')}
            for t, p in rows]


def first_divergence(recorded, replayed):
    """First process action the replay takes differently from the recorded run, or None.

    From that point on the recorded windows no longer show what the replayed
    decision would have caused, so later replayed decisions are not evidence.
    Administrator resumes are not gate decisions and are left out.
    """
    actual = [(a['action'], a['pid'], a['at']) for a in recorded
              if a['status'] in ('SUSPENDED', 'RESUMED') and a.get('actor') != 'admin']
    replay_effects = sorted(
        [(a['at'], 'suspend' if a['action'] == 'suspend' else 'resume', a['pid']) for a in replayed
         if a['action'] == 'suspend' or a.get('resumed') == 'RESUMED'])
    ours = [(action, pid, at) for at, action, pid in replay_effects]
    for k in range(max(len(actual), len(ours))):
        mine, theirs = (ours[k] if k < len(ours) else None), (actual[k] if k < len(actual) else None)
        if mine is None or theirs is None or mine[:2] != theirs[:2]:
            return {'recorded': theirs and list(theirs), 'replayed': mine and list(mine)}
    return None


def replay_run(windows):
    processes = {OWN_PID: StandIn(OWN_PID, 1.0, r'C:\RansomEye\python.exe')}
    for _, _, evidence in windows:
        for c in (evidence.get('attribution') or {}).get('candidates') or []:
            i = c['identity']
            processes.setdefault(i['pid'], StandIn(i['pid'], i['create_time'], i['executable_path']))

    def factory(pid):
        if pid not in processes:
            raise psutil.NoSuchProcess(pid)
        return processes[pid]

    now = [0.0]
    actions = []
    with tempfile.TemporaryDirectory() as folder, ResponseJournal(Path(folder) / 'replay.sqlite3') as journal:
        live = LiveResponder(journal, enabled=True, enabled_by='replay', clock=lambda: now[0],
                             process_factory=factory, own_pid=OWN_PID)
        for stamp, observed, evidence in windows:
            now[0] = stamp
            decision = live.consider(evidence)
            if decision['status'] == 'SUSPENDED':
                actions.append({'at': observed, 'action': 'suspend', 'pid': decision['identity']['pid'],
                                'path': decision['path']})
            for record in decision['verification']:
                if record['status'] != 'PENDING':
                    actions.append({'at': observed, 'action': 'verify', 'pid': record['identity']['pid'],
                                    'outcome': record['status'],
                                    'resumed': (record.get('resume') or {}).get('status')})
    return actions


def replay(data_dir):
    recorded = recorded_actions(data_dir)
    replayed = {run: replay_run(windows) for run, windows in _windows(data_dir).items()}
    # A verification only reflects reality if the recorded run suspended the same process.
    suspended = {a['pid'] for a in recorded if a['status'] == 'SUSPENDED'}
    for actions in replayed.values():
        for action in actions:
            if action['action'] == 'verify':
                action['matches_recorded_suspension'] = action['pid'] in suspended
    divergence = first_divergence(recorded, [a for actions in replayed.values() for a in actions])
    return {'data_dir': str(data_dir), 'recorded': recorded, 'replayed': replayed,
            'first_divergence': divergence}


def main(argv=None):
    results = [replay(path) for path in (sys.argv[1:] if argv is None else argv)]
    print(json.dumps(results, indent=1))
    return results


if __name__ == '__main__':
    main()
