"""Offline check for a proposed pause rule: Suspicious + clue (D-051 proposal, 4 November 2026).

The live gate (response/live.py, D-008/D-009) pauses when, in one window,
  ML >= the Malicious threshold (0.8)  AND  a corroborating clue (decoy, ransom note or recovery tampering)
  AND the same dominant writer in the last 2 windows (relaxed 32 KiB floor, 2x the next writer).
The proposal lowers only the ML part to the Suspicious threshold (0.5); every other condition stays.

This replays recorded live windows; nothing is changed or paused. It reuses the gate's own checks
(_ml, _corroborated, _dominant, _key and the protected names) on full evidence records, and an
approximation (writer name, reasons or sources) on summary-only records. Protection is judged by name and
Windows folder only; trust lists, exclusions and verification are not replayed.

    python tools/evaluation_extra/clue_pause_replay.py [--out FILE]
"""
import argparse
from collections import deque
from datetime import datetime
import json
import math
import ntpath
from pathlib import Path
import sqlite3
import statistics
import sys
from types import SimpleNamespace

ROOT = Path(__file__).resolve().parents[2] if len(Path(__file__).resolve().parents) > 2 else None  # None: a guest copy
if ROOT:
    sys.path.insert(0, str(ROOT / 'src'))
from ransom_eye.response.live import CORROBORATING, LIVE_PROTECTED_NAMES, POLICY, LiveResponder  # noqa: E402

DATA = ROOT / 'data' if ROOT else None
GATE = SimpleNamespace(policy=POLICY)
NEEDED = POLICY['corroboration_windows']
STALL = POLICY['stall_reset_seconds']


def when(text):
    return datetime.fromisoformat(text.replace('Z', '+00:00'))


def protected(name, path):
    return (name or '').lower() in LIVE_PROTECTED_NAMES or (path or '').lower().startswith('c:\\windows\\')


def from_evidence(raw):
    e = json.loads(raw)
    model, fusion = e.get('model') or {}, e.get('fusion') or {}
    p = model.get('ensemble_probability')
    scored = (model.get('status') == 'AVAILABLE' and fusion.get('provisional') is False
              and type(p) in (int, float) and math.isfinite(p))
    top = LiveResponder._dominant(GATE, e.get('attribution') or {}, POLICY['corroborated_min_candidate_bytes'])
    identity = (top or {}).get('identity') or {}
    detectors = e.get('detectors') or {}
    return {'t': when(e['timestamp']), 'state': e.get('operational_state'),
            'p': p if scored else None,
            'high': LiveResponder._ml(e),
            'low': scored and p >= fusion.get('low_threshold', math.inf),
            'clue': LiveResponder._corroborated(e),
            'clues': sorted(n for n in CORROBORATING if any(f.get('fixture') is False
                            for f in (detectors.get(n) or {}).get('findings', []))),
            'key': LiveResponder._key(top),
            'writer': ntpath.basename((top or {}).get('process_name') or identity.get('executable_path') or '') or None,
            'protected': bool(top) and protected(top.get('process_name'), identity.get('executable_path')),
            'paused': (e.get('response') or {}).get('status') == 'SUSPENDED'}


def from_summary(w):
    """Summary-only windows (d044/d045/d050 JSON): writer name as the key, clue from reasons or sources."""
    p = w.get('p')
    if 'sources' in w:
        clues = sorted(set(w['sources']) & set(CORROBORATING))
    else:
        reasons = w.get('reasons') or []
        clues = [] if ('NO_CORROBORATION' in reasons or 'PERSISTENT_ML_WITHOUT_CORROBORATION' in reasons
                       or w.get('path') == 'persistence') else ['unknown']
    status = w.get('response') or w.get('status')
    return {'t': when(w['observed_at']), 'state': w.get('state'), 'p': p,
            'high': p is not None and p >= 0.8, 'low': p is not None and p >= 0.5,
            'clue': bool(clues), 'clues': clues, 'key': w.get('writer'), 'writer': w.get('writer'),
            'protected': protected(w.get('writer'), None), 'paused': status == 'SUSPENDED'}


def replay(windows):
    """First window where each rule would pause, with the gate's 2-window writer stability and stall reset."""
    history, last, first = deque(maxlen=NEEDED), None, {}
    detected = next((w['t'] for w in windows if w['state'] in ('Suspicious', 'Malicious')), None)
    for w in windows:
        if last is not None and (w['t'] - last).total_seconds() > STALL:
            history.clear()
        last = w['t']
        history.append(w['key'])
        stable = w['key'] is not None and len(history) == NEEDED and all(k == w['key'] for k in history)
        for rule, ml in (('current', w['high']), ('proposed', w['low'])):
            if rule not in first and ml and w['clue'] and stable and not w['protected']:
                first[rule] = w
        if 'actual' not in first and w['paused']:
            first['actual'] = w
    clue_windows = [w for w in windows if w['clue']]
    return {'windows': len(windows), 'detected_at': detected,
            'suspicious_or_more': sum(w['state'] in ('Suspicious', 'Malicious') for w in windows),
            'clue_windows': len(clue_windows),
            'clue_writers': sorted({w['writer'] or '?' for w in clue_windows}),
            'clue_kinds': sorted({k for w in clue_windows for k in w['clues']}),
            **{rule: ({'after_detection_s': round((w['t'] - detected).total_seconds(), 1) if detected else None,
                       'p': round(w['p'], 3) if w['p'] is not None else None, 'writer': w['writer'],
                       'clues': w['clues']} if (w := first.get(rule)) else None)
               for rule in ('current', 'proposed', 'actual')}}


def database_runs(folder):
    """Phase 5 style folders: runs/<benign_|emulator_|idle>*/data/application/incidents.sqlite3."""
    for db in sorted((DATA / folder / 'runs').glob('*/data/application/incidents.sqlite3')):
        name = db.parents[2].name
        label = 'attack' if name.startswith('emulator_') else 'benign'
        con = sqlite3.connect(f'file:{db}?mode=ro', uri=True)
        rows = [from_evidence(raw) for (raw,) in con.execute('SELECT evidence_json FROM incidents ORDER BY observed_at')]
        con.close()
        yield name, label, rows


def summary_runs(pattern, label):
    for path in sorted(DATA.glob(pattern)):
        value = json.loads(path.read_text(encoding='utf-8'))
        if isinstance(value, dict) and isinstance(value.get('windows'), list) and value['windows']:
            yield path.stem, label, [from_summary(w) for w in value['windows']]


SOURCES = [
    ('phase5c (D-038 model, live VM)', lambda: database_runs('phase5c_20261031')),
    ('phase5b (Phase 3 model, live VM)', lambda: database_runs('phase5b_20261020')),
    ('phase5 (Phase 3 model, live VM)', lambda: database_runs('phase5_20261019')),
    ('d044 hard negatives (D-038)', lambda: summary_runs('d044_hardneg_20261030/*.json', 'benign')),
    ('d045 hard negatives (D-038)', lambda: summary_runs('d045_vm_20261030/hardneg2/*.json', 'benign')),
    ('d045 v2 attacks (D-038)', lambda: summary_runs('d045_vm_20261030/v2rec/*.json', 'attack')),
    ('d050 v3 rehearsals (D-038)', lambda: summary_runs('d050_rehearse_20261104/*-inspired.json', 'attack')),
]


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument('--out', type=Path)
    args = parser.parse_args(argv)
    report = {'rule': 'proposed = current with ML >= 0.5 instead of >= 0.8', 'policy_version': POLICY['version'],
              'datasets': {}}
    for title, runs in SOURCES:
        rows = []
        for name, label, windows in runs():
            if 'summary' == name or not windows:
                continue
            rows.append({'run': name, 'label': label, **replay(windows)})
        report['datasets'][title] = rows
        benign = [r for r in rows if r['label'] == 'benign']
        attack = [r for r in rows if r['label'] == 'attack']
        print(f'\n== {title}: {len(benign)} benign, {len(attack)} attack runs')
        if benign:
            with_clue = [r for r in benign if r['clue_windows']]
            print(f"   benign: {len(with_clue)} with any clue window; would pause: current "
                  f"{sum(r['current'] is not None for r in benign)}, proposed {sum(r['proposed'] is not None for r in benign)}")
            for r in with_clue:
                print(f"     clue in {r['run']}: {r['clue_windows']} windows {r['clue_kinds']} writers {r['clue_writers']}"
                      f" | current {r['current']} | proposed {r['proposed']}")
        if attack:
            cur = [r for r in attack if r['current']]
            pro = [r for r in attack if r['proposed']]
            print(f"   attack: would pause current {len(cur)}, proposed {len(pro)}, actually paused "
                  f"{sum(r['actual'] is not None for r in attack)}")
            gained = [r for r in attack if r['proposed'] and not r['current']]
            earlier = [r['current']['after_detection_s'] - r['proposed']['after_detection_s'] for r in attack
                       if r['current'] and r['proposed'] and r['current']['after_detection_s'] is not None]
            if earlier:
                print(f"   proposed pauses earlier by median {statistics.median(earlier):.1f} s (max {max(earlier):.1f} s)")
            for r in gained:
                print(f"     newly paused: {r['run']} at {r['proposed']['after_detection_s']} s after detection, "
                      f"p {r['proposed']['p']}, {r['proposed']['clues']}")
            for r in attack:
                if not r['proposed']:
                    print(f"     not paused by either: {r['run']} (clue windows {r['clue_windows']})")
    if args.out:
        args.out.write_text(json.dumps(report, indent=1, default=str), encoding='utf-8')
        print(f'\nwritten {args.out}')


if __name__ == '__main__':
    main()
