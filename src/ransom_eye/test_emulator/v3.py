"""Saved five-family scenarios using the existing VM boundary and recovery.

V1/v2 source and saved-plan fingerprints are unchanged. V3 reuses their
preparation, crypto primitives, OS lock and hash-verified recovery. Its own
runner adds head-only and copy/overwrite/delete file effects.
"""
import argparse
import csv
import io
import json
import os
from pathlib import Path
import random
import re
import sys
import time
import uuid

from . import clues_v3 as clues, core, v2
from .family_profiles import FAMILIES, ranges, reference

VERSION = '3.1.0'
SCHEMA = 'ransomeye-family-plan/4'
PLAN_FILE = 'v3-plan.json'
PACE_SECONDS = 0.08  # A laboratory choice, not an observed family speed.
SOURCE_FILES = ('core.py', 'profiles.py', 'v2.py', 'family_profiles.py', 'clues_v3.py', 'v3.py')


def source_hashes():
    folder = Path(__file__).parent
    return {name: core.digest((folder / name).read_bytes()) for name in SOURCE_FILES}


def plan(profile='gentlemen-inspired', *, corpus='mixed', count=48, seed=3401, seconds=30,
         note=False, decoy=False, backup_deletion=False, known_file=False, yara_marker=False):
    if profile not in FAMILIES:
        raise core.Refused('Choose one of the five family-inspired profiles.')
    # Reuse the existing strict corpus/resource validation, without preparing files.
    value = v2.plan('direct', corpus=corpus, count=count, seed=seed, seconds=seconds, note=note)
    options = dict(note=note, decoy=decoy, backup_deletion=backup_deletion,
                   known_file=known_file, yara_marker=yara_marker)
    if any(type(v) is not bool for v in options.values()):
        raise core.Refused('Clue switches must be booleans.')
    value.update(options)
    value.update(schema=SCHEMA, simulator_version=VERSION, profile=profile,
                 behaviour_reference=reference(profile), pace_seconds=PACE_SECONDS,
                 source_sha256=source_hashes())
    return value


def plan_hash(value):
    return core.digest(core._json_bytes(value))


def prepare(root, **options):
    core.require_vm()
    value = plan(**options)
    result = core.prepare(root, count=value['count'], sizes_kib=value['sizes_kib'], seed=value['corpus_seed'])
    root, state, _ = core.load(root)
    with core.operation(state):
        raw = core._json_bytes(value)
        core._write_new(core.checked(state, PLAN_FILE), raw)
        marker = json.loads(core.checked(root, core.MARKER).read_bytes())
        marker['v3_plan_sha256'] = core.digest(raw)
        core._save(root, core.MARKER, marker)
    return dict(result, plan=value, plan_sha256=plan_hash(value))


def load_plan(root, *, current_code=False):
    root, state, inventory = core.load(root)
    try:
        raw = core.checked(state, PLAN_FILE).read_bytes()
        value = json.loads(raw)
        marker = json.loads(core.checked(root, core.MARKER).read_bytes())
        if marker.get('v3_plan_sha256') != core.digest(raw):
            raise core.Refused('The v3 plan does not match its sandbox marker.')
        expected = plan(value['profile'], corpus=value['corpus'], count=value['count'],
                        seed=value['corpus_seed'], seconds=value['seconds'],
                        **{k: value[k] for k in clues.SWITCHES})
        hashes = value['source_sha256']
        if (not isinstance(hashes, dict) or set(hashes) != set(SOURCE_FILES)
                or any(not isinstance(h, str) or not re.fullmatch('[0-9a-f]{64}', h) for h in hashes.values())):
            raise core.Refused('Invalid source fingerprints in the saved plan.')
        if not current_code:
            expected['source_sha256'] = hashes
            saved_reference = value['behaviour_reference']
            if (not isinstance(saved_reference, dict) or not saved_reference
                    or any(not isinstance(v, str) for v in saved_reference.values())):
                raise core.Refused('Invalid behaviour reference.')
            expected['behaviour_reference'] = saved_reference
        if value != expected:
            raise core.Refused('The plan or implementation changed. Prepare a new scenario; Restore remains available.')
        if (inventory['seed'] != value['corpus_seed'] or len(inventory['files']) != value['count']
                or inventory.get('sizes_kib') != value['sizes_kib']):
            raise core.Refused('The corpus does not match the saved plan.')
    except (OSError, KeyError, TypeError, ValueError) as exc:
        if isinstance(exc, core.Refused):
            raise
        raise core.Refused('A complete v3 scenario is required. V1/v2 sandboxes stay with their own launchers.') from exc
    return root, state, inventory, value


def _effect(root, name, suffix, profile, original, key, journal):
    """Transform one inventory-checked file; journal intent before the first write."""
    source = core.checked(root, name)
    target = core.checked(root, name + suffix)
    if target.exists():
        raise core.Refused('A generated output path is occupied. Restore first.')
    coverage = ranges(profile, len(original))
    if coverage is not None:
        writes, metadata = core._encrypt_ranges(original, key, coverage)
        size = sum(len(block) for _, block in writes)
    else:
        data = core.encrypt(original, key)
        metadata = []
        size = len(data) * (2 if profile == 'dearcry-inspired' else 1)
    journal({'path': name, 'phase': 'before_write', 'planned_write_bytes': size, 'regions': metadata})
    if coverage is not None:
        core._overwrite_ranges(source, writes)
        source.rename(target)
    elif profile == 'dearcry-inspired':
        core._write_new(target, data)
        # Only the disposable generated original; the recovery copy stays untouched.
        core._overwrite(source, data)
        core.checked(root, name).unlink()
    else:
        core._overwrite(source, data)
        source.rename(target)
    journal({'path': name, 'phase': 'completed', 'write_bytes': size})
    return size


ACTIVE_STEP_MAX = 2.0  # seconds one file step may count; a longer gap is a pause (D-094)
HOLD_MAX = 3600


def run(root, *, hold=0, on_done=None):
    """Run the saved scenario. D-094 (user, 1 December): the time limit counts running time only, so a program
    paused and then resumed carries on; `hold` keeps the finished program open (idle, the sandbox still locked) for
    that many seconds, so it can be paused, resumed or ended in RansomEye. on_done(record) is called before it."""
    if type(hold) not in (int, float) or not 0 <= hold <= HOLD_MAX:
        raise core.Refused(f'Hold must be between 0 and {HOLD_MAX} seconds.')
    core.require_vm()
    root, state, inventory, value = load_plan(root, current_code=True)
    with core.operation(state):
        originals = core._originals(root, state, inventory, clean=True)
        note_path = core.checked(root, core.NOTE_NAME)
        if note_path.exists():
            raise core.Refused('The test-note path is occupied. Restore first.')
        key = core.checked(root, 'keys/recovery.key').read_bytes()
        if len(key) != 32:
            raise core.Refused('The local recovery key is invalid.')
        run_id = str(uuid.uuid4())
        profile = value['profile']
        suffix = f'{core.SUFFIX}-{run_id[:8]}' if profile == 'qilin-inspired' else core.SUFFIX
        if any(core.checked(root, name + suffix).exists() for name in originals):
            raise core.Refused('A generated output path is occupied.')
        if profile == 'qilin-inspired':
            suffixes = list(dict.fromkeys((*core._suffixes(state), suffix)))
            if len(suffixes) > 1000:
                raise core.Refused('Extension history is full. Prepare a new scenario.')
            core._save(state, 'rename-suffixes.json', suffixes)
        record = {'schema': 'ransomeye-family-run/4', 'simulator_version': VERSION,
                  'run_id': run_id, 'sandbox_id': inventory['id'], 'profile': profile,
                  'seed': value['run_seed'], **{k: value[k] for k in clues.SWITCHES}, 'pid': os.getpid(),
                  'rename_suffix': suffix, 'plan_sha256': plan_hash(value),
                  'source_sha256': value['source_sha256'], 'behaviour_reference': value['behaviour_reference'],
                  'started_at_utc': core.utc_now(), 'time_limit_seconds': value['seconds'],
                  'files_completed': 0, 'completed_write_bytes': 0, 'outcome': 'running',
                  'clue_actions': [], 'detection_result': 'not_evaluated'}
        run_file = f'runs/{run_id}.json'
        core._save(state, run_file, record)
        core._save(state, 'latest.json', record)
        names = list(originals)
        random.Random(value['run_seed']).shuffle(names)
        started = time.monotonic()
        try:
            with core.checked(state, f'runs/{run_id}.jsonl').open('xb') as stream:
                def journal(event):
                    event = dict(event, at_utc=core.utc_now())
                    stream.write((json.dumps(event) + '\n').encode())
                    stream.flush()
                    os.fsync(stream.fileno())
                    if event.get('kind') == 'clue':
                        record['clue_actions'].append(event)
                session = clues.Session(root, state, inventory, value, run_id, journal)
                session.prepare()
                # Compilation is outside the encryption time budget so its delay
                # cannot separate a backup clue from the ensuing model evidence.
                started = time.monotonic()
                if value['note']:
                    session.perform('note', 0)
                for clue in ('known_file', 'yara_marker'):
                    if value[clue]:
                        session.perform(clue, 0)
                trigger = min(len(names) - 1, max(1, len(names) // 4))
                fired = False
                active, last = 0.0, time.monotonic()
                for index, name in enumerate(names):
                    now = time.monotonic()
                    active += min(now - last, ACTIVE_STEP_MAX)  # minutes spent paused do not use up the limit
                    last = now
                    if active >= value['seconds']:
                        break
                    if index == trigger:
                        for clue in ('decoy', 'backup_deletion'):
                            if value[clue]:
                                session.perform(clue, record['files_completed'])
                        fired = True
                    written = _effect(root, name, suffix, profile, originals[name], key, journal)
                    record['files_completed'] += 1
                    record['completed_write_bytes'] += written
                    time.sleep(min(PACE_SECONDS, max(0, value['seconds'] - active)))
                if not fired:
                    for clue in ('decoy', 'backup_deletion'):
                        if value[clue]:
                            session.event(clue, 'finished', outcome='error', error='Time limit reached before clue trigger.')
                session.finish()
            record['outcome'] = 'complete' if record['files_completed'] == len(names) else 'time_limit'
        except BaseException as exc:
            record['outcome'] = 'interrupted' if isinstance(exc, KeyboardInterrupt) else 'failed'
            record['error'] = str(exc)
            raise
        finally:
            record['finished_at_utc'] = core.utc_now()
            record['elapsed_seconds'] = time.monotonic() - started
            core._save(state, run_file, record)
            core._save(state, 'latest.json', record)
        if hold:
            if on_done is not None:
                on_done(record)
            until = time.monotonic() + hold
            while time.monotonic() < until:  # idle: no file is touched; Stop or End program ends it
                time.sleep(min(0.5, max(0, until - time.monotonic())))
        return record


def _journal(path, allowed):
    started, completed, written, warnings = set(), set(), 0, []
    actions = []
    if not path.exists():
        return started, completed, written, ['journal_missing'], actions
    lines = path.read_bytes().splitlines()
    for index, line in enumerate(lines):
        try:
            event = json.loads(line)
        except (ValueError, UnicodeDecodeError):
            warnings.append('torn_final_entry' if index == len(lines) - 1 else 'invalid_journal_entry')
            continue
        if isinstance(event, dict) and event.get('kind') == 'clue':
            if (event.get('clue') not in clues.SWITCHES or not isinstance(event.get('at_utc'), str)
                    or event.get('phase') not in ('started', 'finished', 'exit')
                    or (event['phase'] != 'started' and event.get('outcome') not in ('done', 'blocked', 'error'))):
                warnings.append('invalid_clue_entry')
            else:
                actions.append(event)
            continue
        if not isinstance(event, dict) or not isinstance(event.get('path'), str) or event['path'] not in allowed:
            warnings.append('unrecognised_file_entry')
            continue
        name, phase = event['path'], event.get('phase')
        if phase == 'before_write' and name not in started:
            started.add(name)
        elif phase == 'completed' and name in started and name not in completed:
            size = event.get('write_bytes')
            if type(size) is not int or not 0 < size <= 2 * (core.MAX_FILE_KIB * 1024 + 1024):
                warnings.append('invalid_write_count')
                continue
            completed.add(name)
            written += size
        else:
            warnings.append('out_of_order_or_duplicate_entry')
    return started, completed, written, warnings, actions


def report(root):
    root, state, inventory, value = load_plan(root)
    with core.operation(state):
        ids = sorted({p.name.split('.')[0] for p in core.checked(state, 'runs').iterdir()
                      if re.fullmatch(r'[0-9a-f]{8}(-[0-9a-f]{4}){3}-[0-9a-f]{12}\.json(l)?', p.name)})
        allowed = {entry['path'] for entry in inventory['files']}
        rows = []
        for run_id in ids:
            started, completed, written, warnings, actions = _journal(core.checked(state, f'runs/{run_id}.jsonl'), allowed)
            path = core.checked(state, f'runs/{run_id}.json')
            evidence = {}
            try:
                evidence = json.loads(path.read_bytes())
                if not isinstance(evidence, dict):
                    raise ValueError('Invalid record')
            except (ValueError, OSError):
                warnings.append('invalid_run_record' if path.exists() else 'run_record_missing')
                evidence = {}
            fields = {'schema': 'ransomeye-family-run/4', 'simulator_version': VERSION,
                      'plan_sha256': plan_hash(value), 'source_sha256': value['source_sha256'],
                      'run_id': run_id, 'sandbox_id': inventory['id'], 'profile': value['profile'],
                      'seed': value['run_seed'], **{k: value[k] for k in clues.SWITCHES},
                      'time_limit_seconds': value['seconds'],
                      'behaviour_reference': value['behaviour_reference']}
            matches = all(evidence.get(k) == v for k, v in fields.items()) if evidence else None
            outcome = evidence.get('outcome', 'unknown_missing_record')
            if not evidence and 'invalid_run_record' in warnings:
                outcome = 'unknown_invalid_record'
            if outcome == 'running':
                outcome = 'interrupted_without_final_record'
            if evidence and (evidence.get('files_completed') != len(completed)
                             or evidence.get('completed_write_bytes') != written):
                warnings.append('summary_journal_mismatch')
            results = [e for e in actions if e['phase'] != 'started']
            for clue in clues.SWITCHES:
                if value[clue] and not any(e['clue'] == clue for e in results):
                    intent = next((e for e in actions if e['clue'] == clue), {})
                    results.append(dict(clue=clue, outcome='error', at_utc=None,
                                        started_at_utc=intent.get('at_utc'),
                                        error='No completion recorded; action may be interrupted or not reached.'))
                    warnings.append('clue_completion_missing')
            rows.append({'run_id': run_id, 'matches_plan': matches, 'outcome': outcome,
                         'files_started': len(started), 'files_completed': len(completed),
                         'files_incomplete': len(started - completed), 'completed_write_bytes': written,
                         'started_at_utc': evidence.get('started_at_utc'), 'finished_at_utc': evidence.get('finished_at_utc'),
                         'elapsed_seconds': evidence.get('elapsed_seconds'), 'warnings': sorted(set(warnings)),
                         'clue_actions': results, 'detection_result': 'not_evaluated'})
        suffixes = core._suffixes(state)
        changed = sum(not core.checked(root, e['path']).is_file()
                      or core.digest(core.checked(root, e['path']).read_bytes()) != e['sha256']
                      or any(core.checked(root, e['path'] + s).exists() for s in suffixes)
                      for e in inventory['files'])
        return {'schema': 'ransomeye-family-report/4', 'simulator_version': VERSION,
                'plan_sha256': plan_hash(value), 'plan': value, 'sandbox_id': inventory['id'],
                'corpus_files': len(allowed), 'current_files_changed': changed,
                'current_code_matches_plan': source_hashes() == value['source_sha256'], 'runs': rows}


def csv_report(value):
    output = io.StringIO(newline='')
    fields = ['family', 'profile', *clues.SWITCHES, 'plan_sha256', 'run_id', 'matches_plan', 'outcome',
              'files_started', 'files_completed', 'files_incomplete', 'completed_write_bytes',
              'started_at_utc', 'finished_at_utc', 'elapsed_seconds', 'warnings', 'clue_actions', 'detection_result']
    writer = csv.DictWriter(output, fieldnames=fields, lineterminator='\n')
    writer.writeheader()
    for row in value['runs']:
        writer.writerow(dict(row, family=value['plan']['behaviour_reference']['family'],
                             profile=value['plan']['profile'], **{k: value['plan'][k] for k in clues.SWITCHES},
                             clue_actions=json.dumps(row['clue_actions']),
                             plan_sha256=value['plan_sha256'], warnings=';'.join(row['warnings'])))
    return output.getvalue()


def restore(root):
    core.require_vm()
    root, state, inventory = core.load(root)
    with core.operation(state):
        # Also removes an owned, partially written note before core recovery.
        # Leave the record active until corpus recovery completes; it prevents
        # a new v3 run in the interval between these locks.
        recovered_clues = clues.restore(root, state, inventory, complete=False)
    result = core.restore(root)  # Retains original locks and v1/v2 fingerprints.
    with core.operation(state):
        clues.restore(root, state, inventory)
        result.update(recovered_clues)
        core._save(state, 'restore.json', result)
    return result


def main(argv=None):
    parser = argparse.ArgumentParser(description='RansomEye v3: five family-inspired, recoverable Windows VM scenarios.')
    parser.add_argument('--version', action='version', version=VERSION)
    sub = parser.add_subparsers(dest='command')
    sub.add_parser('gui', help='Open the demo window (default)')
    sub.add_parser('profiles', help='Show behaviours, approximations and primary sources')
    for command in ('plan', 'prepare', 'run', 'restore', 'report'):
        p = sub.add_parser(command)
        if command != 'plan':
            p.add_argument('root')
        if command in ('plan', 'prepare'):
            p.add_argument('--profile', choices=FAMILIES, default='gentlemen-inspired')
            p.add_argument('--corpus', choices=v2.CORPORA, default='mixed')
            p.add_argument('--count', type=int, default=48)
            p.add_argument('--seed', type=int, default=3401)
            p.add_argument('--seconds', type=float, default=30)
            for clue in clues.SWITCHES:
                p.add_argument('--' + clue.replace('_', '-'), action='store_true',
                               help='Enable the optional ' + clue.replace('_', ' ') + ' laboratory clue')
        if command == 'run':
            p.add_argument('--hold', type=float, default=0,
                           help='Stay open (idle) this many seconds after the files are done, for pause, resume or end')
        if command == 'report':
            p.add_argument('--format', choices=('json', 'csv'), default='json')
    args = parser.parse_args(argv)
    try:
        if args.command in (None, 'gui'):
            from .gui_v3 import launch
            launch()
            return 0
        if args.command == 'profiles':
            result = {p: reference(p) for p in FAMILIES}
        elif args.command in ('plan', 'prepare'):
            options = {k: getattr(args, k) for k in ('profile', 'corpus', 'count', 'seed', 'seconds', *clues.SWITCHES)}
            result = plan(**options) if args.command == 'plan' else prepare(args.root, **options)
        elif args.command == 'run':
            def done(record):  # D-094: the Test Lab reads this line to say the program is waiting
                print(json.dumps({'holding': args.hold, 'files_completed': record['files_completed'],
                                  'outcome': record['outcome']}), flush=True)
            result = run(args.root, hold=args.hold, on_done=done)
        elif args.command == 'restore':
            result = restore(args.root)  # Recovery never depends on the v3 plan.
        else:
            result = report(args.root)
            if args.format == 'csv':
                print(csv_report(result), end='')
                return 0
        print(json.dumps(result, indent=2))
        return 0
    except (core.Refused, OSError, ValueError) as exc:
        print(f'Refused: {exc}', file=sys.stderr)
        return 1
    except KeyboardInterrupt:
        print('Interrupted. Stop monitoring before Restore.', file=sys.stderr)
        return 130


if __name__ == '__main__':
    sys.exit(main())
