"""Recovery copies of the sandbox's files, kept beside the sandbox (D-038).

Strategies that overwrite a file directly leave nothing to restore from if
the run is killed halfway through a write. Each original is therefore kept
in <sandbox>.state/originals/, named by its SHA-256, before the emulator
runs. The copies are written before the run (by the collector after it
generates a corpus, or by demo_vm.py reset), so they add no write I/O to
the emulator's own process and no event inside a watched sandbox.
"""
import hashlib
import re

from .crypto import MAGIC, is_transformed
from .sandbox import iter_corpus_files, load_sandbox, state_dir, writable_state_dir

ORIGINALS = 'originals'
_NAME = re.compile('[0-9a-f]{64}')


def copy_path(root, sha256):
    """Where the recovery copy of content `sha256` is kept."""
    if not _NAME.fullmatch(sha256):
        raise ValueError('INVALID_RECOVERY_HASH')
    return state_dir(root) / ORIGINALS / sha256


def has_copy(root, sha256):
    path = copy_path(root, sha256)
    return path.is_file() and not path.is_symlink()


def read_copy(root, sha256):
    """The verified recovery copy of `sha256`, or None."""
    if not has_copy(root, sha256):
        return None
    data = copy_path(root, sha256).read_bytes()
    return data if hashlib.sha256(data).hexdigest() == sha256 else None


def backup_originals(sandbox_root, *, prune=False):
    """Copy every untransformed sandbox file that has no copy yet.

    prune=True also removes copies of content no longer in the sandbox; it
    is refused while any file in the sandbox is still transformed.
    Returns (copied, already_kept, pruned).
    """
    root, _ = load_sandbox(sandbox_root)
    folder = writable_state_dir(root, ORIGINALS)
    current, copied, kept = set(), 0, 0
    for path in iter_corpus_files(root):
        data = path.read_bytes()
        if is_transformed(data[:len(MAGIC)]):
            if prune:
                raise RuntimeError(f'RESTORE_FIRST:{path.relative_to(root)}')
            continue
        digest = hashlib.sha256(data).hexdigest()
        current.add(digest)
        if read_copy(root, digest) is not None:
            kept += 1
            continue
        tmp = folder / f'{digest}.tmp'
        tmp.write_bytes(data)
        tmp.replace(folder / digest)
        copied += 1
    pruned = 0
    if prune:
        for path in folder.iterdir():
            if path.is_file() and path.name not in current:
                path.unlink()
                pruned += 1
    return copied, kept, pruned
