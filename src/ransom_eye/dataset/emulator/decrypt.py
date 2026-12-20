"""Standalone decrypt (restore) tool for emulator-transformed files.

Reads the run manifest (from the state folder beside the sandbox, or from the
sandbox for older runs) and the key from the sandbox, then restores every
transformed file to its original path and verifies the SHA-256 hash.

Can also be used as a CLI: python -m ransom_eye.dataset.emulator.decrypt <sandbox>
"""
import hashlib
import json
import sys
from pathlib import Path

from cryptography.exceptions import InvalidTag

from .crypto import key_from_hex, restore_file, is_transformed, write_atomic, MAGIC
from .emulator import JOURNAL_SUFFIX
from .recovery import read_copy
from .sandbox import contained, find_run_file, load_sandbox, manifest_dirs


def manifest_from_journal(journal_path):
    """Rebuild a restore manifest from an emulator journal (tolerates a torn last line)."""
    files, notes = [], []
    for line in Path(journal_path).read_text(encoding='utf-8').splitlines():
        try:
            entry = json.loads(line)
        except json.JSONDecodeError:
            continue
        if 'original_path' in entry:
            files.append(entry)
        elif 'note' in entry:
            notes.append(entry['note'])
    return {'files': files, 'notes': notes, 'source': 'journal'}


def _sha256(path):
    return hashlib.sha256(path.read_bytes()).hexdigest() if path.is_file() else None


def _restore_entry(root, entry, transformed_path, original_path, key):
    """Restore one journalled file. True if it was restored, False if it was untouched.

    The key restores a complete transformed file. A write killed halfway
    (D-038 direct writes) is restored from the recovery copy instead.
    """
    expected = entry['original_sha256']
    leftover = transformed_path != original_path and transformed_path.is_file()
    original_marked = original_path.is_file() and is_transformed(original_path.read_bytes()[:len(MAGIC)])
    if not leftover and original_path.is_file() and not original_marked:
        # Untouched by this run: never replace what is there now (a newer corpus may be).
        return False
    source = transformed_path if leftover else original_path
    if source.is_file() and is_transformed(source.read_bytes()[:len(MAGIC)]):
        try:
            restore_file(source, original_path, key)
        except (ValueError, InvalidTag):
            pass  # torn or truncated: fall back below
        else:
            if leftover:
                transformed_path.unlink()
            return True
    if leftover and _sha256(transformed_path) == expected:
        transformed_path.replace(original_path)  # renamed, stopped before the write
        return True
    if _sha256(original_path) != expected:
        data = read_copy(root, expected)
        if data is None:
            raise FileNotFoundError(f'NO_RECOVERY_COPY:{expected[:12]}')
        write_atomic(original_path, data)
    if leftover:
        transformed_path.unlink()
    return True


def restore_run(sandbox_root, run_id=None):
    """Restore all files from one run (or the latest if run_id is None).

    Returns (restored_count, skipped_count, errors).
    """
    root, _ = load_sandbox(sandbox_root)

    # The state folder beside the sandbox, or the sandbox's own folder for older runs.
    folders = [folder for folder in manifest_dirs(root) if folder.is_dir()]
    if not folders:
        raise FileNotFoundError('NO_MANIFESTS_DIRECTORY')

    if run_id is None:
        # The latest run, including one stopped before its manifest (only its journal exists);
        # otherwise an older completed run would be chosen instead.
        run_files = sorted((path for folder in folders for path in (*folder.glob('*.json'),
                                                                   *folder.glob(f'*{JOURNAL_SUFFIX}'))),
                           key=lambda p: p.stat().st_mtime, reverse=True)
        if not run_files:
            raise FileNotFoundError('NO_MANIFEST_FILES')
        name = run_files[0].name
        run_id = name[:-len(JOURNAL_SUFFIX)] if name.endswith(JOURNAL_SUFFIX) else run_files[0].stem
    manifest_path = find_run_file(root, f'{run_id}.json')

    journal_path = find_run_file(root, f'{run_id}{JOURNAL_SUFFIX}')
    manifest = json.loads(manifest_path.read_text(encoding='utf-8')) if manifest_path is not None else None
    if journal_path is not None and (manifest is None or not manifest.get('completed')):
        # The run was stopped before its final manifest (e.g. suspended and
        # killed), or failed: every file was journalled before it was
        # transformed, including one the manifest leaves out (D-038).
        manifest = manifest_from_journal(journal_path)
    elif manifest is None:
        raise FileNotFoundError(f'MANIFEST_NOT_FOUND:{run_id}')

    key_path = root / 'keys' / f'{run_id}.key'
    if not key_path.is_file():
        raise FileNotFoundError(f'KEY_NOT_FOUND:{run_id}')
    key = key_from_hex(key_path.read_text(encoding='utf-8').strip())

    restored = 0
    skipped = 0
    errors = []

    for entry in manifest.get('files', []):
        transformed_path = root / entry['transformed_path']
        original_path = root / entry['original_path']
        try:
            contained(root, original_path)
            contained(root, transformed_path)
            outcome = _restore_entry(root, entry, transformed_path, original_path, key)
        except Exception as exc:
            errors.append((str(entry['transformed_path']), str(exc)))
            continue
        if outcome:
            restored += 1
        else:
            skipped += 1

    # Remove the run's own ransom notes, but only if they are unchanged.
    for note in manifest.get('notes', []):
        try:
            note_path = contained(root, root / note['path'])
            if note_path.is_file() and hashlib.sha256(note_path.read_bytes()).hexdigest() == note['sha256']:
                note_path.unlink()
        except Exception as exc:
            errors.append((str(note['path']), str(exc)))

    return restored, skipped, errors


def main(argv=None):
    args = argv if argv is not None else sys.argv[1:]
    if not args:
        print('Usage: python -m ransom_eye.dataset.emulator.decrypt <sandbox_root> [run_id]')
        sys.exit(1)
    sandbox_root = args[0]
    run_id = args[1] if len(args) > 1 else None
    restored, skipped, errors = restore_run(sandbox_root, run_id)
    print(f'Restored: {restored}, Skipped: {skipped}, Errors: {len(errors)}')
    for path, err in errors:
        print(f'  ERROR {path}: {err}')
    if errors:
        sys.exit(1)


if __name__ == '__main__':
    main()
