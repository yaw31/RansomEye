"""Sandbox boundary. Every file touch is checked against a marker-anchored root.

A sandbox is a plain directory containing MARKER_NAME. The emulator refuses to
act unless the resolved target is a regular file inside that same directory,
the marker is present, and the directory is not inside a system or user-home
denylist. There are no CLI overrides for these refusals.
"""
from datetime import datetime, timezone
import json
import os
from pathlib import Path
import uuid


MARKER_NAME = '.ransomeye-sandbox-marker.json'
MARKER_SCHEMA = 'ransomeye-emulator-sandbox/1'
# Minimum nesting below the drive root; '/sandbox' at the drive root is refused.
MIN_DEPTH = 2
# Containers we never allow a sandbox under (case-insensitive prefix match).
HOST_DENYLIST = (
    r'c:\windows', r'c:\program files', r'c:\program files (x86)',
    r'c:\programdata', r'c:\users\default', r'c:\users\public',
    r'c:\$recycle.bin', r'c:\system volume information',
)


class SandboxError(ValueError):
    """Raised when a sandbox check refuses an operation."""


def _normalized(path):
    path = Path(path)
    if not path.is_absolute():
        raise SandboxError('ABSOLUTE_PATH_REQUIRED')
    if '..' in path.parts:
        raise SandboxError('PARENT_TRAVERSAL_REFUSED')
    resolved = path.resolve(strict=False)
    key = os.path.normcase(str(resolved))
    if any(key.startswith(root) for root in HOST_DENYLIST):
        raise SandboxError(f'DENYLISTED_HOST_PATH:{resolved}')
    return resolved, key


def init_sandbox(root):
    """Create an empty sandbox with its marker. Refuses an existing non-sandbox dir."""
    resolved, _ = _normalized(root)
    if len(resolved.parts) < 1 + MIN_DEPTH:
        raise SandboxError('SANDBOX_TOO_SHALLOW')
    if resolved.exists():
        if not resolved.is_dir():
            raise SandboxError('EXISTS_BUT_NOT_DIRECTORY')
        children = [p for p in resolved.iterdir() if p.name != MARKER_NAME]
        if children:
            raise SandboxError('EXISTS_AND_NOT_EMPTY')
    state = resolved.with_name(resolved.name + STATE_SUFFIX)
    if state.exists() and (not state.is_dir() or any(state.iterdir())):
        raise SandboxError('STATE_FOLDER_EXISTS_AND_NOT_EMPTY')  # never mix in an older sandbox's runs
    resolved.mkdir(parents=True, exist_ok=True)
    marker = {
        'schema': MARKER_SCHEMA,
        'sandbox_id': str(uuid.uuid4()),
        'sandbox_root': str(resolved),
        'created_at_utc': datetime.now(timezone.utc).isoformat(timespec='seconds'),
        'warning': ('This directory is a RansomEye emulator sandbox. Everything '
                    'in it may be modified or deleted by the emulator. Never put '
                    'real data here. The decrypt tool restores files written by '
                    'the emulator; it has no authority outside this directory.'),
    }
    marker_path = resolved / MARKER_NAME
    tmp = marker_path.with_suffix('.tmp')
    with tmp.open('x', encoding='utf-8') as stream:
        json.dump(marker, stream, indent=2, sort_keys=True)
    tmp.replace(marker_path)
    return marker


def load_sandbox(root):
    """Open an existing sandbox. Reads and validates its marker."""
    resolved, _ = _normalized(root)
    if not resolved.is_dir():
        raise SandboxError('SANDBOX_NOT_FOUND')
    marker_path = resolved / MARKER_NAME
    if not marker_path.is_file():
        raise SandboxError('SANDBOX_MARKER_MISSING')
    try:
        marker = json.loads(marker_path.read_text(encoding='utf-8'))
    except (OSError, json.JSONDecodeError) as exc:
        raise SandboxError('SANDBOX_MARKER_UNREADABLE') from exc
    if marker.get('schema') != MARKER_SCHEMA:
        raise SandboxError('SANDBOX_MARKER_SCHEMA')
    # The marker records its own absolute path at creation. If it has been moved,
    # refuse rather than silently accept the new location.
    if os.path.normcase(marker.get('sandbox_root', '')) != os.path.normcase(str(resolved)):
        raise SandboxError('SANDBOX_RELOCATED')
    return resolved, marker


STATE_SUFFIX = '.state'


def state_dir(root):
    """The emulator's bookkeeping folder beside the sandbox (D-003, amended 20 October).

    Run journals and manifests live here, outside the sandbox, so a monitor
    watching the sandbox records only the emulator's file changes. Since
    Phase 4 the journal was appended inside the sandbox once per file, and
    those writes dominated the sampled-entropy feature.
    """
    resolved, _ = _normalized(root)
    return resolved.with_name(resolved.name + STATE_SUFFIX)


def manifest_dirs(root):
    """Where manifests and journals are looked up: the state folder first, then
    the sandbox's own manifests folder (sandboxes used before the amendment)."""
    resolved, _ = _normalized(root)
    return (state_dir(resolved) / 'manifests', resolved / 'manifests')


def writable_manifest_dir(root):
    """The state folder's manifests directory, created on first use; never a link."""
    return writable_state_dir(root, 'manifests')


def writable_state_dir(root, name):
    """A state-folder subdirectory, created on first use; never a link."""
    target = state_dir(root) / name
    for path in (target.parent, target):
        if not path.exists() and not path.is_symlink():
            continue
        attrs = getattr(path.lstat(), 'st_file_attributes', 0)
        if path.is_symlink() or attrs & 0x400 or not path.is_dir():  # 0x400: reparse point
            raise SandboxError(f'STATE_FOLDER_NOT_A_PLAIN_DIRECTORY:{path}')
    target.mkdir(parents=True, exist_ok=True)
    return target


def find_run_file(root, name):
    """The first manifests-folder file called `name`, or None."""
    for folder in manifest_dirs(root):
        if (folder / name).is_file():
            return folder / name
    return None


def contained(root, target):
    """Return the resolved target when it is a regular file inside the sandbox.

    Refuses symlinks and junctions, parent-escaping targets, and the marker file.
    Non-existent targets are allowed (an emulator may be about to create them)
    only when their parent is inside the sandbox.
    """
    resolved_root, _ = _normalized(root)
    target_path = Path(target)
    if not target_path.is_absolute():
        raise SandboxError('ABSOLUTE_TARGET_REQUIRED')
    if '..' in target_path.parts:
        raise SandboxError('PARENT_TRAVERSAL_REFUSED')
    for component in (target_path, *target_path.parents):
        if component.exists() and component.is_symlink():
            raise SandboxError(f'SYMLINK_REFUSED:{component}')
        attrs = getattr(component.lstat(), 'st_file_attributes', 0) if component.exists() else 0
        if attrs & 0x400:  # FILE_ATTRIBUTE_REPARSE_POINT
            raise SandboxError(f'REPARSE_POINT_REFUSED:{component}')
        if component == resolved_root:
            break
    resolved_target = target_path.resolve(strict=False)
    try:
        resolved_target.relative_to(resolved_root)
    except ValueError as exc:
        raise SandboxError('TARGET_OUTSIDE_SANDBOX') from exc
    if resolved_target == resolved_root / MARKER_NAME:
        raise SandboxError('MARKER_IS_PROTECTED')
    if resolved_target.exists() and not resolved_target.is_file():
        raise SandboxError('TARGET_NOT_REGULAR_FILE')
    return resolved_target


def iter_corpus_files(root):
    """Yield every regular file under the sandbox except the marker and manifests."""
    resolved_root, _ = load_sandbox(root)
    manifests = resolved_root / 'manifests'
    key_dir = resolved_root / 'keys'
    for path in sorted(resolved_root.rglob('*')):
        if path.is_symlink() or not path.is_file():
            continue
        if path == resolved_root / MARKER_NAME:
            continue
        if manifests in path.parents or path == manifests:
            continue
        if key_dir in path.parents or path == key_dir:
            continue
        yield path
