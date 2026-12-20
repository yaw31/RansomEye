"""Orchestrator for a single emulator run.

Drives one profile against the corpus inside a sandbox, recording a manifest
of every file touched so the decrypt tool can restore them all.

Safety: every path is checked with sandbox.contained() before any write.
The key is saved inside the sandbox so files are always recoverable.
"""
import json
import hashlib
import os
import random
import threading
import time
import uuid
from concurrent.futures import ThreadPoolExecutor, as_completed
from datetime import datetime, timezone
from pathlib import Path

from .crypto import (
    generate_key, key_to_hex, is_transformed, transform_bytes,
    write_atomic, write_in_place, write_new,
)
from .profiles import STRATEGIES, Profile, get_profile
from .recovery import backup_originals, has_copy
from .sandbox import contained, load_sandbox, iter_corpus_files, writable_manifest_dir, MARKER_NAME


TRANSFORMED_EXT = '.reye'
JOURNAL_SUFFIX = '.journal.jsonl'


def run(sandbox_root, profile_name, *, seed=None, time_budget=None):
    """Execute one emulator run. Returns the run manifest dict.

    time_budget (seconds) stops starting new files once exceeded; files
    already transformed stay recorded and restorable.
    """
    if time_budget is not None and not time_budget > 0:
        raise ValueError('time_budget must be positive')
    root, marker = load_sandbox(sandbox_root)
    profile = get_profile(profile_name) if isinstance(profile_name, str) else profile_name

    if seed is None:
        seed = random.randint(0, 2**31)
    rng = random.Random(seed)

    run_id = str(uuid.uuid4())
    key = generate_key()

    keys_dir = root / 'keys'
    keys_dir.mkdir(exist_ok=True)
    key_path = keys_dir / f'{run_id}.key'
    key_path.write_text(key_to_hex(key), encoding='utf-8')

    # Normally done before the run (collector, demo reset), so this writes nothing;
    # otherwise the copies are written here, before the first file changes.
    backup_originals(root)
    files = list(iter_corpus_files(root))
    rng.shuffle(files)

    manifest = {
        'schema': 'ransomeye-emulator-run/1',
        'run_id': run_id,
        'sandbox_id': marker['sandbox_id'],
        'profile': profile.name,
        'seed': seed,
        'started_at_utc': datetime.now(timezone.utc).isoformat(timespec='seconds'),
        'files_before': len(files),
        'time_budget_seconds': time_budget,
        'files': [],
        'completed': False,
    }

    lo, hi = profile.delay_range_seconds()
    started = time.monotonic()
    # Each file is journalled before it is transformed, so a run that is
    # suspended and killed (Phase 4 response) stays restorable (D-003).
    # Kept beside the sandbox, outside what a monitor watches (D-003, amended).
    journal_path = writable_manifest_dir(root) / f'{run_id}{JOURNAL_SUFFIX}'
    journal_lock = threading.Lock()

    def journal(entry):
        with journal_lock, journal_path.open('a', encoding='utf-8') as stream:
            stream.write(json.dumps(entry, sort_keys=True) + '\n')
            stream.flush()

    journal({'run_id': run_id, 'profile': profile.name, 'seed': seed,
             'started_at_utc': manifest['started_at_utc'], 'sandbox_id': marker['sandbox_id']})

    def process_one(src):
        if time_budget is not None and time.monotonic() - started >= time_budget:
            return None
        if is_transformed(src.read_bytes()[:16]):
            return None
        delay = rng.uniform(lo, hi) if hi > 0 else 0
        if delay > 0:
            time.sleep(delay)
        result = _transform_one(root, src, key, profile, before=journal)
        result['transformed_at_utc'] = datetime.now(timezone.utc).isoformat(timespec='microseconds')
        return result

    # The manifest is written even if the run fails, so every file that was
    # transformed stays restorable by the decrypt tool (D-003).
    errors = []
    try:
        if profile.workers > 1:
            with ThreadPoolExecutor(max_workers=profile.workers) as pool:
                futures = {pool.submit(process_one, f): f for f in files}
                for future in as_completed(futures):
                    try:
                        result = future.result()
                    except Exception as exc:
                        errors.append(f'{futures[future].name}: {exc}')
                        continue
                    if result:
                        manifest['files'].append(result)
        else:
            for f in files:
                result = process_one(f)
                if result:
                    manifest['files'].append(result)

        if profile.drop_note:
            _drop_notes(root, profile, manifest, journal)
        if errors:
            raise RuntimeError(f'EMULATOR_FILE_ERRORS:{len(errors)}: {errors[0]}')
        manifest['completed'] = True
    finally:
        manifest['finished_at_utc'] = datetime.now(timezone.utc).isoformat(timespec='seconds')
        manifest['files_transformed'] = len(manifest['files'])
        manifest['files_not_transformed'] = len(files) - len(manifest['files'])
        manifest['errors'] = errors
        _write_manifest(root, run_id, manifest)

    return manifest


def _write_manifest(root, run_id, manifest):
    manifest_path = writable_manifest_dir(root) / f'{run_id}.json'
    tmp = manifest_path.with_suffix('.tmp')
    with tmp.open('w', encoding='utf-8') as f:
        json.dump(manifest, f, indent=2, sort_keys=True)
    tmp.replace(manifest_path)


def _transform_one(root, src, key, profile, before=None):
    """Transform a single file according to the profile strategy.

    `before` receives the restore entry before any byte is written.
    """
    if profile.strategy not in STRATEGIES:
        raise ValueError(f'UNKNOWN_STRATEGY:{profile.strategy}')
    plaintext = src.read_bytes()
    original_hash = hashlib.sha256(plaintext).hexdigest()
    final_path = src.with_suffix(src.suffix + TRANSFORMED_EXT) if profile.change_extension else src
    contained(root, final_path)
    if final_path != src and final_path.exists():
        raise FileExistsError(f'TRANSFORMED_PATH_EXISTS:{final_path.name}')
    if profile.strategy == 'write_new_delete' and final_path == src:
        raise ValueError('WRITE_NEW_DELETE_NEEDS_A_NEW_NAME')
    # A direct write killed halfway leaves nothing to decrypt (D-038).
    if not has_copy(root, original_hash):
        raise RuntimeError(f'NO_RECOVERY_COPY:{src.name}')
    entry = {
        'original_path': str(src.relative_to(root)),
        'transformed_path': str(final_path.relative_to(root)),
        'original_sha256': original_hash,
        'original_size': len(plaintext),
        'strategy': profile.strategy,
        'partial_ratio': profile.partial_ratio,
    }
    if before is not None:
        before(entry)
    blob = transform_bytes(plaintext, key, partial_ratio=profile.partial_ratio)
    # Each strategy leaves its own file-system pattern (D-038). Only
    # atomic_replace writes a temporary file, as the emulator did before D-038.
    if profile.strategy == 'atomic_replace':
        write_atomic(final_path, blob)
        if final_path != src and src.exists():
            src.unlink()
    elif profile.strategy == 'in_place':
        write_in_place(src, blob)
        if final_path != src:
            src.rename(final_path)
    elif profile.strategy == 'rename':
        if final_path != src:
            src.rename(final_path)
        write_in_place(final_path, blob)
    else:
        write_new(final_path, blob)
        src.unlink()
    return dict(entry)


def _drop_notes(root, profile, manifest, journal=None):
    """Drop ransom-note files in each directory that had files transformed."""
    dirs_seen = set()
    for entry in manifest['files']:
        p = Path(entry['transformed_path'])
        parent = root / p.parent
        if parent in dirs_seen:
            continue
        dirs_seen.add(parent)
        note_path = parent / profile.note_filename
        if note_path.exists():
            continue
        try:
            contained(root, note_path)
        except ValueError:
            continue
        # Same bytes write_text produced in Phase 2 (platform newlines).
        content = profile.note_content.replace('\n', os.linesep).encode('utf-8')
        note = {'path': str(note_path.relative_to(root)), 'sha256': hashlib.sha256(content).hexdigest()}
        if journal is not None:
            journal({'note': note})
        note_path.write_bytes(content)
        manifest.setdefault('notes', []).append(note)
