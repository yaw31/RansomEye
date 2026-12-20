"""Bounded file scans and selected command indicators. No commands are run."""
import hashlib
import importlib
import os
from pathlib import Path
import re
import stat
import time

from .contracts import Evidence, Finding, Status
from ransom_eye.monitoring.file_access import open_shared_reader
from ransom_eye.monitoring.scope import as_scope

MAX_FILE_BYTES = 2 * 1024 * 1024


def read_snapshot(path, watch):
    """Refuse links/out-of-scope paths and changing/oversized regular files.

    `watch` is the protected folder or a WatchScope (D-030); links are refused
    up to the root that holds the path."""
    scope = as_scope(watch)
    path = Path(path)
    if not path.is_absolute() or not scope.contains(path.resolve()):
        raise ValueError('Scan target outside watched directory')
    root = scope.root_of(path)
    for component in (path, *path.parents):
        if component.is_symlink() or (hasattr(component, 'is_junction') and component.is_junction()):
            raise ValueError('Linked scan targets are unsupported')
        if component == root:
            break
    before = path.stat()
    if not stat.S_ISREG(before.st_mode) or before.st_size > MAX_FILE_BYTES:
        raise ValueError('Unsupported file type or file exceeds 2 MiB')
    with open_shared_reader(path) as stream:
        opened = os.fstat(stream.fileno())
        data = stream.read(MAX_FILE_BYTES + 1)
        closed = os.fstat(stream.fileno())
    after = path.stat()
    def identity(s):
        return (s.st_dev, s.st_ino, s.st_size, s.st_mtime_ns)
    # Windows path stat and handle fstat can expose different ctime semantics.
    # Compare ctime within each API, and identity/size/mtime across both APIs.
    if (len(data) > MAX_FILE_BYTES or len(data) != before.st_size or
            not identity(before) == identity(opened) == identity(closed) == identity(after) or
            before.st_ctime_ns != after.st_ctime_ns or opened.st_ctime_ns != closed.st_ctime_ns):
        raise ValueError('File changed during scan')
    return data, {'size': len(data), 'sha256': hashlib.sha256(data).hexdigest(),
                  'mtime_ns': before.st_mtime_ns, 'file_id': before.st_ino}


# Large Electron apps reach about 260 MiB; ransomware binaries are far smaller.
MAX_EXECUTABLE_BYTES = 512 * 1024 * 1024


def hash_executable(path, max_bytes=MAX_EXECUTABLE_BYTES):
    """Streamed SHA-256 of a candidate's executable (outside the watched folder, D-016)."""
    path = Path(path)
    if not path.is_absolute():
        raise ValueError('Executable path must be absolute')
    before = path.stat()
    if not stat.S_ISREG(before.st_mode) or before.st_size > max_bytes:
        raise ValueError(f'Unsupported file type or executable exceeds {max_bytes // 1048576} MiB')
    digest = hashlib.sha256(); size = 0
    with open_shared_reader(path) as stream:
        while chunk := stream.read(1024 * 1024):
            size += len(chunk)
            if size > max_bytes:
                raise ValueError('Executable changed during hashing')
            digest.update(chunk)
    after = path.stat()
    if size != before.st_size or (before.st_ino, before.st_mtime_ns) != (after.st_ino, after.st_mtime_ns):
        raise ValueError('Executable changed during hashing')
    return {'size': size, 'sha256': digest.hexdigest(), 'mtime_ns': before.st_mtime_ns, 'file_id': before.st_ino}


class ExecutableHashes:
    """Executable SHA-256 cached per file identity; shared by the hash rule (D-016) and trust (D-017)."""
    MAX_CACHE = 256

    def __init__(self):
        self.cache = {}  # (path key, size, mtime_ns, file ID) -> hash identity

    def identify(self, path, *, may_hash=True):
        if not isinstance(path, str) or not os.path.isabs(path):
            raise ValueError('No absolute executable path')
        current = os.stat(path)
        key = os.path.normcase(os.path.abspath(path))
        cached = self.cache.get((key, current.st_size, current.st_mtime_ns, current.st_ino))
        if cached is not None:
            return dict(cached, cached=True)
        if not may_hash:
            raise ValueError('Scan budget exhausted; hash deferred to a later window')
        started = time.perf_counter()
        identity = dict(hash_executable(path), hash_elapsed_ms=(time.perf_counter()-started)*1000)
        if len(self.cache) >= self.MAX_CACHE:
            self.cache.pop(next(iter(self.cache)))
        self.cache[(key, identity['size'], identity['mtime_ns'], identity['file_id'])] = identity
        return dict(identity, cached=False)


class YaraScanner:
    def __init__(self, config, fixture):
        self.rules = None
        self.fixture = fixture
        self.provenance = {}
        self.status = Status.UNCONFIGURED
        self.error = 'No YARA rules configured'
        if config is None:
            return
        self.provenance = {'version': config['version'], 'source_sha256': hashlib.sha256(config['source'].encode()).hexdigest()}
        try:
            yara = importlib.import_module('yara')
            self.provenance['engine_version'] = getattr(yara, '__version__', 'unknown')
            self.rules = yara.compile(source=config['source'], includes=False)
            self.status = Status.OK
            self.error = ''
        except (ImportError, OSError) as exc:
            self.status = Status.UNAVAILABLE
            self.error = f'{type(exc).__name__}: {exc}'
        except Exception as exc:
            self.status = Status.ERROR
            self.error = f'{type(exc).__name__}: {exc}'

    def scan(self, data, target):
        started = time.perf_counter()
        if self.rules is None:
            return Evidence(self.status, errors=(self.error,), provenance=self.provenance)
        try:
            matches = self.rules.match(data=data, timeout=1)
            findings = tuple(Finding('yara_match', target, 'HIGH', self.fixture,
                {'rule': m.rule, 'namespace': m.namespace, 'tags': list(m.tags), 'metadata': dict(m.meta)}) for m in matches)
            return Evidence(Status.OK, findings, provenance=self.provenance, elapsed_ms=(time.perf_counter()-started)*1000)
        except Exception as exc:
            return Evidence(Status.ERROR, errors=(f'{type(exc).__name__}: {exc}',),
                            provenance=self.provenance, elapsed_ms=(time.perf_counter()-started)*1000)


GENERAL_SHELLS = frozenset({'powershell.exe', 'pwsh.exe'})
RECOVERY_PROGRAMS = frozenset({'vssadmin.exe', 'wbadmin.exe', 'bcdedit.exe', 'wmic.exe'}) | GENERAL_SHELLS


def recovery_indicator(name, arguments):
    """Literal supported token patterns on a visible command line.

    Covered: vssadmin delete shadows / resize shadowstorage, wbadmin delete catalog / systemstatebackup / backup,
    bcdedit recoveryenabled no / bootstatuspolicy ignoreallfailures, wmic shadowcopy delete, and a PowerShell
    command line that names Win32_ShadowCopy with a delete. Encoded PowerShell (-EncodedCommand), script files
    and direct API or COM calls are not decoded and are missed."""
    if not isinstance(name, str) or not isinstance(arguments, list) or not all(isinstance(a, str) for a in arguments):
        return None
    name = name.casefold()
    tokens = [a.casefold() for a in arguments[1:]]
    if name == 'vssadmin.exe' and tokens[:2] == ['delete', 'shadows']:
        return 'vssadmin_delete_shadows'
    if name == 'vssadmin.exe' and tokens[:2] == ['resize', 'shadowstorage']:
        return 'vssadmin_resize_shadowstorage'  # shrinking the storage makes Windows drop the copies
    if name == 'wbadmin.exe' and tokens[:2] in (['delete', 'catalog'], ['delete', 'systemstatebackup'],
                                                ['delete', 'backup']):
        return 'wbadmin_delete_backup'
    if name == 'wmic.exe' and 'shadowcopy' in tokens and 'delete' in tokens[tokens.index('shadowcopy'):]:
        return 'wmic_shadowcopy_delete'
    if name in ('powershell.exe', 'pwsh.exe'):
        line = ' '.join(tokens)
        if 'win32_shadowcopy' in line and re.search(r'\.delete\(|remove-wmiobject|remove-ciminstance', line):
            return 'powershell_shadowcopy_delete'
    if name == 'bcdedit.exe' and len(tokens) >= 3 and tokens[0] == '/set':
        setting = tokens[2:] if tokens[1].startswith('{') else tokens[1:]
        if setting[:2] in (['recoveryenabled', 'no'], ['bootstatuspolicy', 'ignoreallfailures']):
            return 'bcdedit_disable_recovery'
    return None


def scan_recovery(fixture=False):
    import psutil
    started = time.perf_counter(); findings = []; errors = []; inspected = 0; unreadable_shells = 0
    names = RECOVERY_PROGRAMS
    try:
        for process in psutil.process_iter():
            if inspected >= 512:
                errors.append('Process enumeration limit (512) reached'); break
            inspected += 1
            name = None
            try:
                name = process.name()
                if name.casefold() not in names:
                    continue
                arguments = process.cmdline()
                if not arguments:
                    if name.casefold() in GENERAL_SHELLS:
                        unreadable_shells += 1
                    else:
                        errors.append(f'Command line unavailable for PID {process.pid}')
                    continue
                indicator = recovery_indicator(name, arguments)
                if indicator:
                    findings.append(Finding(indicator, f'pid:{process.pid}', 'INDICATOR', fixture,
                        {'pid': process.pid, 'creation_time': process.create_time(), 'process_name': name,
                         'scope': 'Observed command tokens only; execution success and file attribution unknown'}))
            except psutil.Error as exc:
                # A shell is often open, and an elevated one cannot be read from here. Before D-072 shells were
                # not looked at, so an unreadable one stays "not inspected" instead of making every window Unknown.
                if name is not None and name.casefold() in GENERAL_SHELLS:
                    unreadable_shells += 1
                else:
                    errors.append(f'{type(exc).__name__} for PID {process.pid}')
    except (psutil.Error, OSError) as exc:
        errors.append(f'{type(exc).__name__}: {exc}')
    return Evidence(Status.PARTIAL if errors else Status.OK, tuple(findings), tuple(errors),
                    {'version': 'recovery-0.2', 'inspected_processes': inspected, 'unreadable_shells': unreadable_shells,
                     'scope': 'Accessible active processes; short-lived processes, encoded or scripted commands and direct APIs may be missed'},
                    (time.perf_counter()-started)*1000)
