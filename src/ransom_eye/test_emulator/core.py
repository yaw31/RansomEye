"""Bounded system-test workloads against this tool's own generated files.

No training-emulator imports. Immutable originals make interrupted direct writes
recoverable; AES keys are local. All mutation entry points require a Windows VM.
"""
from contextlib import contextmanager
from datetime import datetime, timezone
import hashlib
import json
import math
import os
from pathlib import Path
import random
import re
import stat
import time
import uuid

from cryptography.hazmat.primitives.ciphers.aead import AESGCM

from .profiles import REFERENCES, REVIEW_DATE, TREND_PROFILES, write_ranges

SANDBOX_PARENT = Path(r'C:\RansomEyeSandbox')
DEFAULT_ROOT = SANDBOX_PARENT / 'system-test'
MARKER = '.ransomeye-system-test.json'
SCHEMA = 'ransomeye-system-test/1'
MAX_FILE_KIB = 4096
MAX_CORPUS_BYTES = 256 * 1024 * 1024
SUFFIX = '.reye-test'
NOTE_NAME = 'README_RESTORE.txt'
NOTE = (b'RansomEye SYSTEM TEST -- emulation only.\n'
        b'Only generated test files were encrypted. No payment is required.\n'
        b'Use this test emulator Restore command to recover/decrypt the test files.\n')
PROFILES = {
    'direct': 'Full encryption, direct overwrites, unchanged filenames',
    'rename-burst': 'Full encryption, rename, bursts of 12 files',
    'partial-slow': 'Encrypt alternating 4 KiB blocks, 0.6 seconds per file',
    **TREND_PROFILES,
}


class Refused(ValueError):
    """An environment, ownership or recovery check did not pass."""


def utc_now():
    return datetime.now(timezone.utc).isoformat(timespec='microseconds')


def digest(data):
    return hashlib.sha256(data).hexdigest()


def require_vm():
    """Fail closed on physical/unrecognised machines; no command-line bypass."""
    if os.name != 'nt':
        raise Refused('A Windows virtual machine is required.')
    import winreg
    try:
        with winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, r'HARDWARE\DESCRIPTION\System\BIOS') as key:
            vendor = str(winreg.QueryValueEx(key, 'SystemManufacturer')[0]).lower()
            model = str(winreg.QueryValueEx(key, 'SystemProductName')[0]).lower()
    except OSError as exc:
        raise Refused('Cannot verify Windows VM hardware.') from exc
    if not (('virtualbox' in model and any(v in vendor for v in ('innotek', 'oracle')))
            or ('vmware' in vendor and 'vmware' in model)
            or ('microsoft corporation' in vendor and model == 'virtual machine')
            or ('qemu' in vendor and any(v in model for v in ('standard pc', 'qemu')))):
        raise Refused('Run this tool inside the Windows VM; VM hardware was not recognised.')


def _plain(path):
    """Reject links, Windows junctions/reparse points and hard-linked files."""
    for part in (path, *path.parents):
        try:
            info = part.lstat()
        except FileNotFoundError:
            continue
        if stat.S_ISLNK(info.st_mode) or getattr(info, 'st_file_attributes', 0) & 0x400:
            raise Refused(f'Links and reparse points are refused: {part}')
        if stat.S_ISREG(info.st_mode) and info.st_nlink != 1:
            raise Refused(f'Hard-linked files are refused: {part}')
        if not (stat.S_ISDIR(info.st_mode) or stat.S_ISREG(info.st_mode)):
            raise Refused(f'Not a plain file or directory: {part}')


def paths(root):
    root = Path(root)
    if (not root.is_absolute() or root.parent != SANDBOX_PARENT
            or not re.fullmatch(r'[A-Za-z0-9][A-Za-z0-9_-]{0,47}', root.name)):
        raise Refused(f'Choose one new folder directly under {SANDBOX_PARENT}.')
    if os.name == 'nt':
        import ctypes
        if ctypes.windll.kernel32.GetDriveTypeW(root.anchor) != 3:
            raise Refused('The sandbox must be on a local fixed drive.')
    state = root.with_name(root.name + '.state')
    _plain(root)
    _plain(state)
    return root, state


def checked(base, relative):
    path = base / relative
    if not path.is_relative_to(base) or '..' in path.parts:
        raise Refused('Path escapes the test area.')
    _plain(path)
    return path


def _json_bytes(value):
    return (json.dumps(value, indent=2, sort_keys=True) + '\n').encode('utf-8')


def _write_new(path, data):
    _plain(path)
    with path.open('xb') as stream:
        stream.write(data)
        stream.flush()
        os.fsync(stream.fileno())


def _save(base, name, value):
    path, tmp = checked(base, name), checked(base, name + '.tmp')
    with tmp.open('wb') as stream:
        stream.write(_json_bytes(value))
        stream.flush()
        os.fsync(stream.fileno())
    tmp.replace(path)


def _name(index):
    return f'files/sample_{index:04d}.{("txt", "csv", "log")[index % 3]}'


def _content(seed, index, size):
    rng = random.Random(f'{seed}:{index}')
    lines = [f'RansomEye generated system-test data. Seed {seed}, sample {index}.\n']
    for row in range(80):
        lines.append(f'{row:04d},department_{rng.randrange(12)},invoice_{rng.randrange(100000)},'
                     f'{rng.randrange(10000)}.00,generated fixture only\n')
    block = ''.join(lines).encode('ascii')
    return (block * (size // len(block) + 1))[:size]


def prepare(root, *, count=240, size_kib=64, seed=1701, sizes_kib=None):
    require_vm()
    root, state = paths(root)
    if type(count) is not int or not 1 <= count <= 1000:
        raise Refused('File count must be between 1 and 1000.')
    if type(size_kib) is not int or not 16 <= size_kib <= MAX_FILE_KIB:
        raise Refused(f'File size must be between 16 and {MAX_FILE_KIB} KiB.')
    if sizes_kib is not None and (not isinstance(sizes_kib, (list, tuple)) or not 1 <= len(sizes_kib) <= 8
                                  or any(type(size) is not int or not 16 <= size <= MAX_FILE_KIB for size in sizes_kib)):
        raise Refused('Mixed sizes must contain 1–8 sizes between 16 and 4096 KiB.')
    pattern = list(sizes_kib) if sizes_kib is not None else [size_kib]
    total_bytes = sum(pattern[index % len(pattern)] * 1024 for index in range(count))
    if total_bytes > MAX_CORPUS_BYTES:
        raise Refused('Generated corpus must not exceed 256 MiB. Reduce the count or file size.')
    if type(seed) is not int or not 0 <= seed < 2**32:
        raise Refused('Seed must be an unsigned 32-bit integer.')
    # Never adopt an existing directory, including a training sandbox.
    if root.exists() or state.exists():
        raise Refused('Sandbox or recovery folder already exists. Use Restore or a new folder name.')
    root.parent.mkdir(parents=True, exist_ok=True)
    state.mkdir()
    root.mkdir()
    (root / 'files').mkdir()
    (root / 'keys').mkdir()
    (state / 'originals').mkdir()
    (state / 'originals' / 'files').mkdir()
    (state / 'runs').mkdir()
    _write_new(state / 'operation.lock', b'0')
    _write_new(root / 'keys' / 'recovery.key', AESGCM.generate_key(bit_length=256))
    entries = []
    for index in range(count):
        name = _name(index)
        data = _content(seed, index, pattern[index % len(pattern)] * 1024)
        _write_new(checked(state / 'originals', name), data)
        _write_new(checked(root, name), data)
        entries.append({'path': name, 'sha256': digest(data)})
        if sizes_kib is not None:
            entries[-1]['size_bytes'] = len(data)
    inventory = {'schema': SCHEMA, 'id': str(uuid.uuid4()), 'root': str(root),
                 'created_at_utc': utc_now(), 'seed': seed, 'size_kib': size_kib,
                 'files': entries}
    if sizes_kib is not None:
        inventory['sizes_kib'] = pattern
    raw = _json_bytes(inventory)
    _write_new(state / 'inventory.json', raw)
    # Marker is written last: a failed preparation cannot be used to run.
    _write_new(root / MARKER, _json_bytes({'schema': SCHEMA, 'root': str(root),
                                         'id': inventory['id'], 'inventory_sha256': digest(raw)}))
    return {'root': str(root), 'recovery_folder': str(state), 'files': count,
            'bytes': total_bytes}


def _entry_size(inventory, index):
    pattern = inventory.get('sizes_kib', [inventory['size_kib']])
    return pattern[index % len(pattern)] * 1024


def load(root):
    root, state = paths(root)
    try:
        marker = json.loads(checked(root, MARKER).read_bytes())
        raw = checked(state, 'inventory.json').read_bytes()
        inventory = json.loads(raw)
        valid = (marker['schema'] == inventory['schema'] == SCHEMA
                 and marker['root'] == inventory['root'] == str(root)
                 and marker['id'] == inventory['id']
                 and marker['inventory_sha256'] == digest(raw)
                 and type(inventory['size_kib']) is int and 16 <= inventory['size_kib'] <= MAX_FILE_KIB
                 and 1 <= len(inventory['files']) <= 1000)
        if not valid:
            raise Refused('Sandbox identity or inventory hash does not match.')
        pattern = inventory.get('sizes_kib', [inventory['size_kib']])
        if (not isinstance(pattern, list) or not 1 <= len(pattern) <= 8
                or any(type(size) is not int or not 16 <= size <= MAX_FILE_KIB for size in pattern)
                or sum(_entry_size(inventory, index) for index in range(len(inventory['files']))) > MAX_CORPUS_BYTES):
            raise Refused('Invalid corpus size pattern or total size.')
        for index, entry in enumerate(inventory['files']):
            if entry['path'] != _name(index) or not re.fullmatch('[0-9a-f]{64}', entry['sha256']):
                raise Refused('Invalid generated-file inventory.')
            if 'sizes_kib' in inventory and (type(entry.get('size_bytes')) is not int
                                            or entry['size_bytes'] != _entry_size(inventory, index)):
                raise Refused('Mixed-file size does not match the inventory pattern.')
    except (OSError, KeyError, TypeError, json.JSONDecodeError) as exc:
        raise Refused('A complete prepared sandbox and its original recovery folder are required.') from exc
    return root, state, inventory


@contextmanager
def operation(state):
    """An OS lock survives suspension and is released on process death."""
    with checked(state, 'operation.lock').open('r+b') as stream:
        try:
            if os.name == 'nt':
                import msvcrt
                msvcrt.locking(stream.fileno(), msvcrt.LK_NBLCK, 1)
            else:
                import fcntl
                fcntl.flock(stream.fileno(), fcntl.LOCK_EX | fcntl.LOCK_NB)
        except OSError as exc:
            raise Refused('Another operation is running or paused. Stop it before restoring.') from exc
        try:
            yield
        finally:
            stream.seek(0)
            if os.name == 'nt':
                msvcrt.locking(stream.fileno(), msvcrt.LK_UNLCK, 1)
            else:
                fcntl.flock(stream.fileno(), fcntl.LOCK_UN)


def _suffixes(state):
    """Only fixed/validated emulator suffixes can be recovered, never arbitrary paths."""
    registry = checked(state, 'rename-suffixes.json')
    saved = json.loads(registry.read_bytes()) if registry.exists() else []
    if not isinstance(saved, list) or len(saved) > 1000:
        raise Refused('Invalid test extension registry.')
    latest = checked(state, 'latest.json')
    if latest.exists():
        record = json.loads(latest.read_bytes())
        saved.append(record.get('rename_suffix', SUFFIX))
    for suffix in saved:
        if not isinstance(suffix, str) or (suffix != SUFFIX and not re.fullmatch(r'\.reye-test-[0-9a-f]{8}', suffix)):
            raise Refused('Invalid recorded test extension.')
    return tuple(dict.fromkeys((SUFFIX, *saved)))


def _originals(root, state, inventory, *, clean):
    """Preflight every file before the first destructive write."""
    originals = {}
    suffixes = _suffixes(state)
    for index, entry in enumerate(inventory['files']):
        name = entry['path']
        data = checked(state / 'originals', name).read_bytes()
        if len(data) != _entry_size(inventory, index) or digest(data) != entry['sha256']:
            raise Refused(f'Recovery copy failed its hash check: {name}')
        source = checked(root, name)
        outputs = [checked(root, name + suffix) for suffix in suffixes]
        if clean and (not source.is_file() or digest(source.read_bytes()) != entry['sha256']
                      or any(path.exists() for path in outputs)):
            raise Refused(f'Restore the previous run first; generated file changed: {name}')
        originals[name] = data
    return originals


def encrypt(data, key, *, partial=False):
    """Independent format, with authenticated full or alternating-block encryption."""
    aes = AESGCM(key)
    out = bytearray(b'REYE_SYSTEM_TEST\x00' + bytes([int(partial)]))
    step = 4096 if partial else len(data)
    for index, offset in enumerate(range(0, len(data), step)):
        block = data[offset:offset + step]
        if partial and index % 2:
            out.extend(b'P' + len(block).to_bytes(4, 'little') + block)
        else:
            nonce = os.urandom(12)
            encrypted = aes.encrypt(nonce, block, b'RansomEye system test')
            out.extend(b'E' + len(encrypted).to_bytes(4, 'little') + nonce + encrypted)
    return bytes(out)


def _overwrite(path, data):
    _plain(path)
    with path.open('r+b') as stream:
        stream.write(data)
        stream.truncate()
        stream.flush()
        os.fsync(stream.fileno())


def _encrypt_ranges(data, key, ranges):
    """Length-preserving ciphertext; authentication metadata stays in the local journal."""
    aes, writes, metadata = AESGCM(key), [], []
    previous_end = 0
    for offset, length in ranges:
        if offset < previous_end or length <= 0 or offset + length > len(data):
            raise Refused('Invalid sparse-write coverage.')
        nonce = os.urandom(12)
        sealed = aes.encrypt(nonce, data[offset:offset + length], b'RansomEye system test region')
        writes.append((offset, sealed[:-16]))
        metadata.append({'offset': offset, 'length': length, 'nonce': nonce.hex(), 'tag': sealed[-16:].hex()})
        previous_end = offset + length
    return writes, metadata


def _overwrite_ranges(path, writes):
    _plain(path)
    with path.open('r+b') as stream:
        for offset, data in writes:
            stream.seek(offset)
            stream.write(data)
        stream.flush()
        os.fsync(stream.fileno())


def run(root, profile='direct', *, seed=2701, seconds=30, note=False):
    require_vm()
    if profile not in PROFILES:
        raise Refused('Unknown test profile.')
    if not math.isfinite(seconds) or not 1 <= seconds <= 300:
        raise Refused('Time limit must be between 1 and 300 seconds.')
    if type(seed) is not int or not 0 <= seed < 2**32:
        raise Refused('Seed must be an unsigned 32-bit integer.')
    root, state, inventory = load(root)
    with operation(state):
        originals = _originals(root, state, inventory, clean=True)
        note_path = checked(root, NOTE_NAME)
        if note_path.exists():
            raise Refused('The test-note path is occupied. Restore the previous run first.')
        key = checked(root, 'keys/recovery.key').read_bytes()
        if len(key) != 32:
            raise Refused('The local recovery key is missing or invalid.')
        run_id = str(uuid.uuid4())
        suffix = f'{SUFFIX}-{run_id[:8]}' if profile == 'qilin-inspired' else SUFFIX
        rename = profile == 'rename-burst' or profile in TREND_PROFILES
        if rename and any(checked(root, name + suffix).exists() for name in originals):
            raise Refused('A generated rename destination is occupied.')
        if profile == 'qilin-inspired':
            suffixes = tuple(dict.fromkeys((*_suffixes(state), suffix)))
            if len(suffixes) > 1000:
                raise Refused('Extension history is full. Prepare a new sandbox.')
            # Separate recovery index survives loss of the latest-run summary.
            _save(state, 'rename-suffixes.json', suffixes)
        record = {'schema': SCHEMA, 'run_id': run_id, 'sandbox_id': inventory['id'],
                  'profile': profile, 'seed': seed, 'pid': os.getpid(), 'note': bool(note),
                  'rename_suffix': suffix, 'completed_write_bytes': 0,
                  'time_limit_seconds': seconds, 'started_at_utc': utc_now(),
                  'files_completed': 0, 'outcome': 'running',
                  'implementation_sha256': digest(Path(__file__).read_bytes())}
        if profile in REFERENCES:
            record['behaviour_reference'] = dict(REFERENCES[profile], reviewed=REVIEW_DATE)
            record['profiles_sha256'] = digest(Path(__file__).with_name('profiles.py').read_bytes())
        run_name = f'runs/{run_id}.json'
        _save(state, run_name, record)
        _save(state, 'latest.json', record)
        names = list(originals)
        random.Random(seed).shuffle(names)
        started = time.monotonic()
        try:
            with checked(state, f'runs/{run_id}.jsonl').open('xb') as journal:
                if note:
                    _write_new(note_path, NOTE)
                for index, name in enumerate(names):
                    elapsed = time.monotonic() - started
                    if elapsed >= seconds:
                        break
                    sparse = profile in ('akira-inspired', 'gentlemen-inspired')
                    if sparse:
                        writes, regions = _encrypt_ranges(originals[name], key,
                                                          write_ranges(profile, len(originals[name])))
                        write_bytes = sum(len(block) for _, block in writes)
                    else:
                        data = encrypt(originals[name], key, partial=profile == 'partial-slow')
                        regions = []
                        write_bytes = len(data)
                    source = checked(root, name)
                    # Before-write intent plus immutable originals survives a kill mid-write.
                    event = {'path': name, 'phase': 'before_write', 'at_utc': utc_now(),
                             'planned_write_bytes': write_bytes, 'regions': regions}
                    journal.write((json.dumps(event) + '\n').encode())
                    journal.flush()
                    os.fsync(journal.fileno())
                    if sparse:
                        _overwrite_ranges(source, writes)
                    else:
                        _overwrite(source, data)
                    if rename:
                        target = checked(root, name + suffix)
                        if target.exists():
                            raise Refused(f'Rename destination is occupied: {target.name}')
                        source.rename(target)
                    journal.write((json.dumps({'path': name, 'phase': 'completed', 'write_bytes': write_bytes,
                                               'at_utc': utc_now()}) + '\n').encode())
                    journal.flush()
                    os.fsync(journal.fileno())
                    record['files_completed'] += 1
                    record['completed_write_bytes'] += write_bytes
                    delay = (0.6 if profile == 'partial-slow' else
                             0.8 if profile == 'rename-burst' and (index + 1) % 12 == 0 else 0.08)
                    time.sleep(min(delay, max(0, seconds - (time.monotonic() - started))))
            record['outcome'] = ('complete' if record['files_completed'] == len(names) else 'time_limit')
        except BaseException as exc:
            record['outcome'] = 'interrupted' if isinstance(exc, KeyboardInterrupt) else 'failed'
            record['error'] = str(exc)
            raise
        finally:
            record['finished_at_utc'] = utc_now()
            record['elapsed_seconds'] = time.monotonic() - started
            _save(state, run_name, record)
            _save(state, 'latest.json', record)
        return record


def restore(root):
    require_vm()
    root, state, inventory = load(root)
    with operation(state):
        originals = _originals(root, state, inventory, clean=False)
        suffixes = _suffixes(state)
        # Validate all affected paths before changing any, including temp files.
        for name in originals:
            for suffix in ('', *suffixes, '.restore-tmp'):
                path = checked(root, name + suffix)
                if path.exists() and not path.is_file():
                    raise Refused(f'Restore path is occupied by a directory: {path}')
        note_path = checked(root, NOTE_NAME)
        if note_path.exists() and (not note_path.is_file() or note_path.read_bytes() != NOTE):
            raise Refused('The note was changed by another writer; it will not be removed.')
        restored = 0
        for name, data in originals.items():
            target = checked(root, name)
            if not target.is_file() or digest(target.read_bytes()) != digest(data):
                tmp = checked(root, name + '.restore-tmp')
                with tmp.open('wb') as stream:
                    stream.write(data)
                    stream.flush()
                    os.fsync(stream.fileno())
                tmp.replace(target)
                restored += 1
            for suffix in suffixes:
                renamed = checked(root, name + suffix)
                if renamed.exists():
                    renamed.unlink()
            tmp = checked(root, name + '.restore-tmp')
            if tmp.exists():
                tmp.unlink()
            if digest(target.read_bytes()) != digest(data):
                raise Refused(f'Restored hash mismatch: {name}')
        if note_path.exists():
            note_path.unlink()
        result = {'restored': restored, 'verified': len(originals), 'errors': 0, 'at_utc': utc_now()}
        _save(state, 'restore.json', result)
        return result


def status(root):
    root, state, inventory = load(root)
    changed = 0
    suffixes = _suffixes(state)
    for entry in inventory['files']:
        target = checked(root, entry['path'])
        outputs = [checked(root, entry['path'] + suffix) for suffix in suffixes]
        if not target.is_file() or digest(target.read_bytes()) != entry['sha256'] or any(p.exists() for p in outputs):
            changed += 1
    latest = checked(state, 'latest.json')
    record = json.loads(latest.read_bytes()) if latest.exists() else None
    try:
        with operation(state):
            busy = False
    except Refused:
        busy = True
    if record and record['outcome'] == 'running' and not busy:
        record['outcome'] = 'interrupted_without_final_record'
    return {'root': str(root), 'recovery_folder': str(state), 'files': len(inventory['files']),
            'changed_or_missing': changed, 'operation_running_or_paused': busy,
            'latest_run': record}
