"""Versioned reproducible system-test scenarios; bounded engine/recovery shared with v1.

The saved plan is fixed before monitoring. Reports describe emulator evidence,
never infer detection or suspension from a worker's disappearance.
"""
import argparse
import csv
import io
import json
import math
from pathlib import Path
import re
import sys

from . import core

VERSION = '2.0.0'
SCHEMA = 'ransomeye-system-test-plan/2'
PLAN_FILE = 'v2-plan.json'
CORPORA = {'small': (16, 64), 'mixed': (16, 64, 256, 2048), 'large': (2048, 4096)}


def source_hashes():
    folder = Path(__file__).parent
    return {name: core.digest((folder / name).read_bytes()) for name in ('core.py', 'profiles.py', 'v2.py')}


def plan(profile='direct', *, corpus='mixed', count=48, seed=2901, seconds=30, note=False):
    """Pure preview: no VM access, creation or execution."""
    if profile not in core.PROFILES or corpus not in CORPORA:
        raise core.Refused('Choose a listed profile and corpus preset.')
    if type(count) is not int or not 1 <= count <= 1000:
        raise core.Refused('Count must be between 1 and 1000.')
    if type(seed) is not int or not 0 <= seed < 2**32 or type(note) is not bool:
        raise core.Refused('Seed must be an unsigned 32-bit integer; note must be boolean.')
    if type(seconds) not in (int, float) or not math.isfinite(seconds) or not 1 <= seconds <= 300:
        raise core.Refused('Time limit must be between 1 and 300 seconds.')
    sizes = list(CORPORA[corpus])
    total = sum(sizes[index % len(sizes)] * 1024 for index in range(count))
    if total > core.MAX_CORPUS_BYTES:
        raise core.Refused('The corpus exceeds 256 MiB. Reduce count or choose smaller files.')
    return {'schema': SCHEMA, 'simulator_version': VERSION, 'profile': profile,
            'corpus': corpus, 'count': count, 'sizes_kib': sizes, 'total_bytes': total,
            'corpus_seed': seed, 'run_seed': seed, 'seconds': float(seconds), 'note': note,
            'source_sha256': source_hashes()}


def plan_hash(value):
    return core.digest(core._json_bytes(value))


def prepare(root, **options):
    core.require_vm()
    value = plan(**options)  # validate before creating directories
    result = core.prepare(root, count=value['count'], sizes_kib=value['sizes_kib'], seed=value['corpus_seed'])
    root, state, _ = core.load(root)
    raw = core._json_bytes(value)
    core._write_new(core.checked(state, PLAN_FILE), raw)
    marker = json.loads(core.checked(root, core.MARKER).read_bytes())
    marker['v2_plan_sha256'] = core.digest(raw)
    core._save(root, core.MARKER, marker)
    return dict(result, simulator_version=VERSION, plan_sha256=plan_hash(value), plan=value)


def load_plan(root, *, current_code=False):
    root, state, inventory = core.load(root)
    try:
        raw = core.checked(state, PLAN_FILE).read_bytes()
        value = json.loads(raw)
        marker = json.loads(core.checked(root, core.MARKER).read_bytes())
        if marker.get('v2_plan_sha256') != core.digest(raw):
            raise core.Refused('The v2 plan does not match its sandbox marker.')
        expected = plan(value['profile'], corpus=value['corpus'], count=value['count'],
                        seed=value['corpus_seed'], seconds=value['seconds'], note=value['note'])
        saved_hashes = value['source_sha256']
        if (not isinstance(saved_hashes, dict) or set(saved_hashes) != set(expected['source_sha256'])
                or any(not isinstance(v, str) or not re.fullmatch('[0-9a-f]{64}', v) for v in saved_hashes.values())):
            raise core.Refused('Invalid source fingerprints in the plan.')
        if not current_code:
            expected['source_sha256'] = saved_hashes
        if value != expected:
            raise core.Refused('The plan or implementation changed; prepare a fresh v2 sandbox. Restore remains available.')
        if (inventory['seed'] != value['corpus_seed'] or len(inventory['files']) != value['count']
                or inventory.get('sizes_kib') != value['sizes_kib']):
            raise core.Refused('The prepared corpus does not match the v2 plan.')
    except (OSError, KeyError, TypeError, json.JSONDecodeError) as exc:
        raise core.Refused('A complete v2 plan is required; v1 sandboxes remain usable through the v1 launcher.') from exc
    return root, state, inventory, value


def run(root):
    core.require_vm()
    root, state, inventory, value = load_plan(root, current_code=True)
    # Parameters come only from the checked saved plan. No model/threshold changes.
    result = core.run(root, value['profile'], seed=value['run_seed'], seconds=value['seconds'], note=value['note'])
    # The plan exists before the first write; a killed worker needs no final wrapper summary.
    return dict(result, simulator_version=VERSION, plan_sha256=plan_hash(value))


def _journal(path, allowed):
    started, completed, write_bytes, warnings = set(), set(), 0, []
    if not path.exists():
        return started, completed, write_bytes, ['journal_missing']
    lines = path.read_bytes().splitlines()
    for index, raw in enumerate(lines):
        try:
            event = json.loads(raw)
        except (ValueError, UnicodeDecodeError):
            warnings.append('torn_final_entry' if index == len(lines) - 1 else 'invalid_journal_entry')
            continue
        if (not isinstance(event, dict) or not isinstance(event.get('path'), str)
                or event['path'] not in allowed):
            warnings.append('unrecognised_file_entry')
            continue
        name, phase = event['path'], event.get('phase')
        if phase == 'before_write' and name not in started:
            started.add(name)
        elif phase == 'completed' and name in started and name not in completed:
            size = event.get('write_bytes')
            if type(size) is not int or not 0 <= size <= core.MAX_FILE_KIB * 1024 * 2:
                warnings.append('invalid_write_count')
                continue
            completed.add(name)
            write_bytes += size
        else:
            warnings.append('out_of_order_or_duplicate_entry')
    return started, completed, write_bytes, sorted(set(warnings))


def report(root):
    """Stable JSON/CSV source from saved records. Refuse an active/paused writer."""
    root, state, inventory, value = load_plan(root)
    with core.operation(state):
        folder = core.checked(state, 'runs')
        ids = sorted({p.name.split('.')[0] for p in folder.iterdir()
                      if re.fullmatch(r'[0-9a-f]{8}(-[0-9a-f]{4}){3}-[0-9a-f]{12}\.json(l)?', p.name)})
        allowed = {entry['path'] for entry in inventory['files']}
        rows = []
        for run_id in ids:
            manifest = core.checked(state, f'runs/{run_id}.json')
            started, completed, written, warnings = _journal(core.checked(state, f'runs/{run_id}.jsonl'), allowed)
            evidence = {}
            if manifest.exists():
                try:
                    evidence = json.loads(manifest.read_bytes())
                    if not isinstance(evidence, dict):
                        raise ValueError('Invalid run record')
                except (ValueError, UnicodeDecodeError):
                    evidence = {}
                    warnings.append('invalid_run_record')
            else:
                warnings.append('run_record_missing')
            fields = {'run_id': run_id, 'profile': value['profile'], 'seed': value['run_seed'], 'note': value['note'],
                      'time_limit_seconds': value['seconds'], 'sandbox_id': inventory['id'],
                      'implementation_sha256': value['source_sha256']['core.py']}
            if value['profile'] in core.REFERENCES:
                fields['profiles_sha256'] = value['source_sha256']['profiles.py']
            matches = all(evidence.get(key) == expected for key, expected in fields.items()) if evidence else None
            outcome = evidence.get('outcome', 'unknown_missing_record')
            if not evidence and 'invalid_run_record' in warnings:
                outcome = 'unknown_invalid_record'
            if outcome == 'running':
                outcome = 'interrupted_without_final_record'
            elif evidence and (evidence.get('files_completed') != len(completed)
                               or evidence.get('completed_write_bytes') != written):
                warnings.append('summary_journal_mismatch')
            rows.append({'run_id': run_id, 'matches_plan': matches, 'outcome': outcome,
                         'files_started': len(started), 'files_completed': len(completed),
                         'files_incomplete': len(started - completed), 'completed_write_bytes': written,
                         'started_at_utc': evidence.get('started_at_utc'),
                         'finished_at_utc': evidence.get('finished_at_utc'),
                         'elapsed_seconds': evidence.get('elapsed_seconds'), 'warnings': sorted(set(warnings)),
                         'detection_result': 'not_evaluated'})
        suffixes = core._suffixes(state)
        changed = 0
        for entry in inventory['files']:
            path = core.checked(root, entry['path'])
            aliases = [core.checked(root, entry['path'] + suffix) for suffix in suffixes]
            if (not path.is_file() or core.digest(path.read_bytes()) != entry['sha256']
                    or any(p.exists() for p in aliases)):
                changed += 1
        return {'schema': 'ransomeye-system-test-report/2', 'simulator_version': VERSION,
                'plan_sha256': plan_hash(value), 'plan': value, 'sandbox_id': inventory['id'],
                'corpus_files': len(allowed), 'current_files_changed': changed,
                'current_code_matches_plan': source_hashes() == value['source_sha256'], 'runs': rows}


def csv_report(value):
    output = io.StringIO(newline='')
    columns = ['plan_sha256', 'run_id', 'matches_plan', 'outcome', 'files_started', 'files_completed',
               'files_incomplete', 'completed_write_bytes', 'started_at_utc', 'finished_at_utc',
               'elapsed_seconds', 'warnings', 'detection_result']
    writer = csv.DictWriter(output, fieldnames=columns)
    writer.writeheader()
    for row in value['runs']:
        writer.writerow(dict(row, plan_sha256=value['plan_sha256'], warnings=';'.join(row['warnings'])))
    return output.getvalue()


def main(argv=None):
    parser = argparse.ArgumentParser(description='RansomEye simulator v2: reproducible VM-only test scenarios.')
    parser.add_argument('--version', action='version', version=VERSION)
    sub = parser.add_subparsers(dest='command')
    sub.add_parser('profiles')
    for command in ('plan', 'prepare', 'run', 'restore', 'report'):
        p = sub.add_parser(command)
        if command != 'plan':
            p.add_argument('root')
        if command in ('plan', 'prepare'):
            p.add_argument('--profile', choices=core.PROFILES, default='direct')
            p.add_argument('--corpus', choices=CORPORA, default='mixed')
            p.add_argument('--count', type=int, default=48)
            p.add_argument('--seed', type=int, default=2901)
            p.add_argument('--seconds', type=float, default=30)
            p.add_argument('--note', action='store_true')
        if command == 'report':
            p.add_argument('--format', choices=('json', 'csv'), default='json')
    args = parser.parse_args(argv)
    try:
        if args.command is None:
            parser.print_help()
            return 0
        if args.command == 'profiles':
            result = core.PROFILES
        elif args.command in ('plan', 'prepare'):
            options = {key: getattr(args, key) for key in ('profile', 'corpus', 'count', 'seed', 'seconds', 'note')}
            result = plan(**options) if args.command == 'plan' else prepare(args.root, **options)
            if args.command == 'plan':
                result = {'plan_sha256': plan_hash(result), 'plan': result}
        elif args.command == 'run':
            result = run(args.root)
        elif args.command == 'restore':
            # Recovery must not depend on unchanged source or an intact experiment plan.
            result = core.restore(args.root)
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
        print('Interrupted. Stop monitoring, then use Restore.', file=sys.stderr)
        return 130


if __name__ == '__main__':
    sys.exit(main())
