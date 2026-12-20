"""Plant decoy files across a watched folder and write a detection config.

Decoys are ordinary-looking files that no legitimate workflow should touch;
any change to one is a corroborating indicator for the response gate (D-008).
Planting never overwrites an existing file. First-run setup (D-026) plants
hidden decoys in the top level only and removes them again on rollback; when
the whole computer is protected, in the top level of each decoy folder (D-030).

Usage: python -m ransom_eye.detection.decoys --watch DIR --output config.json
           [--per-folder 4] [--exclude keys manifests] [--seed 7] [--base config.json]
"""
import argparse
import json
import os
from pathlib import Path
import random
import stat

from ransom_eye.monitoring.scope import as_scope
from .config import load_config

NAMES = ('Payroll_2026', 'Contracts_signed', 'Budget_final', 'Client_accounts', 'Tax_return',
         'Board_minutes', 'Invoices_Q3', 'Insurance_policy', 'Bank_statements', 'Project_plan')
EXTENSIONS = ('.docx', '.xlsx', '.pdf', '.txt')
WORDS = ('account', 'total', 'review', 'approved', 'quarter', 'client', 'balance', 'policy', 'draft', 'final')


def _folders(watch, exclude):
    folders = [watch] + sorted(p for p in watch.rglob('*') if p.is_dir()
                               and not any(part in exclude or part.startswith('.')
                                           for part in p.relative_to(watch).parts))
    return folders


def hide(path):
    """Set the Windows hidden attribute; a no-op elsewhere."""
    if os.name != 'nt':
        return
    import ctypes
    from ctypes import wintypes
    kernel32 = ctypes.WinDLL('kernel32', use_last_error=True)
    kernel32.GetFileAttributesW.restype = wintypes.DWORD
    attributes = kernel32.GetFileAttributesW(str(path))
    if attributes == 0xFFFFFFFF or not kernel32.SetFileAttributesW(str(path), attributes | 0x2):
        raise ctypes.WinError(ctypes.get_last_error())


def plant(watch, *, per_folder=4, exclude=(), seed=7, top_level_only=False, hidden=False):
    """Create decoys and return their paths relative to the watched folder.

    If planting fails part way, the decoys created so far are removed again.
    """
    watch = Path(watch).resolve()
    if not watch.is_dir() or not 1 <= per_folder <= 20:
        raise ValueError('An existing watched folder and 1-20 decoys per folder are required')
    rng = random.Random(seed)
    planted = []
    try:
        for folder in [watch] if top_level_only else _folders(watch, set(exclude)):
            names = rng.sample([n + e for n in NAMES for e in EXTENSIONS], per_folder)
            for name in names:
                path = folder / name
                if path.exists():
                    continue
                text = ' '.join(rng.choice(WORDS) for _ in range(rng.randint(1500, 9000)))
                with path.open('x', encoding='utf-8') as stream:
                    planted.append(path.relative_to(watch).as_posix())
                    stream.write(text)
                if hidden:
                    hide(path)
    except BaseException:
        remove(watch, planted)
        raise
    if not planted:
        raise ValueError('No decoys were planted')
    return planted


def rehide(watch, decoys):
    """Hide listed decoys that lost the attribute; return (hidden, failed) names.

    A restore after an attack recreates a changed decoy without it. Missing
    decoys and anything that is not a regular file inside the folder are left
    alone, and a failure on one decoy does not stop the others.
    """
    if os.name != 'nt':
        return [], []
    watch = Path(watch).resolve()
    hidden, failed = [], []
    for name in decoys:
        path = watch / name
        try:
            if (not path.is_file() or path.is_symlink() or not path.resolve().is_relative_to(watch)
                    or os.stat(path).st_file_attributes & stat.FILE_ATTRIBUTE_HIDDEN):
                continue
            hide(path)
            hidden.append(name)
        except OSError:
            failed.append(name)
    return hidden, failed


def remove(watch, decoys):
    """Delete decoys listed relative to the watched folder; return the ones removed.

    Only regular files inside the folder are deleted; anything else is left alone.
    """
    watch = Path(watch).resolve()
    removed = []
    for name in decoys:
        path = watch / name
        if path.is_file() and not path.is_symlink() and path.resolve().is_relative_to(watch):
            path.unlink()
            removed.append(name)
    return removed


# D-030: with the whole computer protected, decoys sit in several folders and
# are listed by absolute path. Each is handled in its own folder as above.
def plant_in(folders, *, seed=7):
    """Plant hidden top-level decoys in each folder; return their absolute paths.

    If planting fails part way, every decoy created so far is removed again.
    """
    planted = []
    try:
        for index, folder in enumerate(folders):
            folder = Path(folder).resolve()
            planted += [str(folder / name) for name in plant(folder, top_level_only=True, hidden=True, seed=seed + index)]
    except BaseException:
        remove_paths(planted)
        raise
    return planted


def rehide_paths(paths):
    """rehide() for absolute decoy paths; returns (hidden, failed) paths."""
    hidden, failed = [], []
    for path in map(Path, paths):
        done, bad = rehide(path.parent, [path.name])
        hidden += [str(path)] * len(done)
        failed += [str(path)] * len(bad)
    return hidden, failed


def remove_paths(paths):
    """remove() for absolute decoy paths; returns the paths removed."""
    return [str(path) for path in map(Path, paths) if remove(path.parent, [path.name])]


def write_config(watch, decoys, output, *, base=None, version='decoys-1'):
    config = {'schema': 1, 'version': version, 'fixture': False}
    if base is not None:
        config = dict(json.loads(Path(base).read_text(encoding='utf-8')), version=version)
    config['decoys'] = sorted(set(config.get('decoys', [])) | set(decoys))
    output = Path(output)
    with output.open('x', encoding='utf-8') as stream:
        json.dump(config, stream, indent=2)
    load_config(output, as_scope(watch))  # Same validation the application applies.
    return config


def main(argv=None):
    parser = argparse.ArgumentParser(prog='python -m ransom_eye.detection.decoys', description=__doc__,
                                     formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument('--watch', type=Path, required=True)
    parser.add_argument('--output', type=Path, required=True)
    parser.add_argument('--per-folder', type=int, default=4)
    parser.add_argument('--exclude', nargs='*', default=[])
    parser.add_argument('--seed', type=int, default=7)
    parser.add_argument('--base', type=Path, help='Existing config to extend (hashes, note names, YARA)')
    args = parser.parse_args(argv)
    if args.output.exists():
        parser.error('--output already exists; choose a new file')
    decoys = plant(args.watch, per_folder=args.per_folder, exclude=args.exclude, seed=args.seed)
    write_config(args.watch, decoys, args.output, base=args.base)
    print(f'Planted {len(decoys)} decoys; config written to {args.output}')
    return decoys


if __name__ == '__main__':
    main()
