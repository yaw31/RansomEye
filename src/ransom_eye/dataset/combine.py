"""Combine collected runs of one kind from several data roots into a new root.

Used for the D-022 comparison set, whose emulator half was re-collected after
the D-003 amendment: the benign runs come from the first collection and the
emulator runs from the second. Each selected run manifest is copied with every
log it lists (events, process I/O, windows and any legacy windows) and its
activity record, keeping their
relative paths, so prepare checks every hash as usual. Sources are never
modified. combine_record.json lists every copied file with its SHA-256.

    python -m ransom_eye.dataset.combine --out <new root> --take benign=<root> --take emulator=<root>
"""
import argparse
from datetime import datetime, timezone
import json
from pathlib import Path
import shutil

from .run_manifest import file_sha256


SCHEMA = 'ransomeye-combined-runs/1'
KINDS = ('benign', 'emulator')


def _inside(root, relative):
    path = (root / relative).resolve()
    if not path.is_relative_to(root):
        raise ValueError(f'ARTIFACT_OUTSIDE_DATA_ROOT:{relative}')
    return path


def combine(out, takes):
    """Copy the runs of each (kind, root) in `takes` into the new data root `out`."""
    out = Path(out).resolve()
    if out.exists():
        raise FileExistsError('Choose a new output directory; combined roots are never overwritten')
    plan, run_ids = [], set()
    for kind, root in takes:
        if kind not in KINDS:
            raise ValueError(f'UNKNOWN_RUN_KIND:{kind}')
        root = Path(root).resolve()
        selected = 0
        for manifest_path in sorted((root / 'runs').glob('run_*.json')):
            manifest = json.loads(manifest_path.read_text(encoding='utf-8'))
            if manifest.get('run_kind') != kind:
                continue
            if manifest['run_id'] in run_ids:
                raise ValueError(f'DUPLICATE_RUN:{manifest["run_id"]}')
            run_ids.add(manifest['run_id'])
            files = [manifest_path.relative_to(root)]
            for name in manifest['artifacts']:  # includes windows_legacy for 0.9.0 runs (D-023)
                path = _inside(root, manifest['artifacts'][name])
                if file_sha256(path) != manifest['artifact_sha256'][name]:
                    raise ValueError(f'{name.upper()}_LOG_HASH_MISMATCH:{manifest["run_id"]}')
                files.append(path.relative_to(root))
            activity = root / 'activity' / f'activity_{manifest["run_id"]}.json'
            if activity.is_file():
                files.append(activity.relative_to(root))
            elif kind == 'emulator':
                raise ValueError(f'NO_ACTIVITY_RECORD:{manifest["run_id"]}')
            plan.append((kind, root, files))
            selected += 1
        if not selected:
            raise ValueError(f'NO_{kind.upper()}_RUNS:{root}')

    record = {'schema': SCHEMA, 'created_at_utc': datetime.now(timezone.utc).isoformat(timespec='seconds'),
              'sources': [{'kind': kind, 'root': str(Path(root).resolve())} for kind, root in takes],
              'runs': {kind: sum(1 for k, _, _ in plan if k == kind) for kind, _ in takes}, 'files': []}
    out.mkdir(parents=True)
    for kind, root, files in plan:
        for relative in files:
            target = out / relative
            if target.exists():
                raise ValueError(f'DUPLICATE_FILE:{relative}')
            target.parent.mkdir(parents=True, exist_ok=True)
            shutil.copy2(root / relative, target)
            record['files'].append({'kind': kind, 'source': str(root / relative),
                                    'path': str(relative), 'sha256': file_sha256(target)})
    (out / 'combine_record.json').write_text(json.dumps(record, indent=2, sort_keys=True), encoding='utf-8')
    return record


def _take(value):
    kind, sep, root = value.partition('=')
    if not sep or not root:
        raise argparse.ArgumentTypeError('expected KIND=ROOT')
    return kind, Path(root)


def main(argv=None):
    parser = argparse.ArgumentParser(prog='python -m ransom_eye.dataset.combine',
                                     description='Combine runs of one kind from several data roots')
    parser.add_argument('--out', type=Path, required=True, help='New data root')
    parser.add_argument('--take', type=_take, action='append', required=True,
                        help='KIND=ROOT, KIND being benign or emulator; repeatable')
    args = parser.parse_args(argv)
    record = combine(args.out, args.take)
    print(f"Combined {record['runs']} runs, {len(record['files'])} files into {args.out}")
    return record


if __name__ == '__main__':
    main()
