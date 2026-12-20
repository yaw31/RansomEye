"""Application-side evidence. Collector callbacks only enqueue event metadata."""
from collections import deque
import hashlib
import os
from pathlib import Path
import stat
import threading
import time

from ransom_eye.monitoring.scope import as_scope
from .config import load_config
from .contracts import Evidence, Finding, Status
from .scanners import ExecutableHashes, YaraScanner, read_snapshot, scan_recovery


def path_key(path):
    return os.path.normcase(os.path.abspath(path))


def note_text(data):
    """A note's text, lower-cased. Notepad's "Unicode" notes are UTF-16; read as UTF-8 they match nothing."""
    if data[:2] in (b'\xff\xfe', b'\xfe\xff'):
        encoding = 'utf-16'
    elif len(data) >= 8 and data[1:64:2].count(0) * 2 > len(data[1:64:2]):
        encoding = 'utf-16-le'  # no byte-order mark, but every other byte is zero
    elif len(data) >= 8 and data[0:64:2].count(0) * 2 > len(data[0:64:2]):
        encoding = 'utf-16-be'
    else:
        encoding = 'utf-8-sig'
    return data.decode(encoding, errors='replace').casefold()


# Used when a configuration does not list ransom-note names (or no configuration
# is given). Commonly reported note file names, plus the emulator's. A finding
# also needs the note's text markers, so a name alone never counts. Generic names
# such as readme.txt are left out: legitimate READMEs can mention encryption.
DEFAULT_RANSOM_NOTE_NAMES = (
    'README_RESTORE.txt',            # RansomEye emulator
    '@Please_Read_Me@.txt',          # WannaCry
    'RyukReadMe.txt', 'RyukReadMe.html',
    'Restore-My-Files.txt',          # LockBit 2.0
    'akira_readme.txt',
    '_readme.txt',                   # STOP/Djvu
    'HELP_DECRYPT.txt', 'HELP_DECRYPT.html',
    'HOW_TO_DECRYPT_FILES.txt', 'DECRYPT_INSTRUCTIONS.txt',
)

# D-025: under the default scan scope the hash and YARA detectors read only files
# that can carry their indicators (executables, libraries, scripts, extensionless
# files such as ELF binaries, and .conf). Reading documents, databases or vaults a
# moment after an atomic save made the writer's next replace fail (Phase 5), and
# no configured rule or hash can match them. Ransom-note names are always read.
INDICATOR_SUFFIXES = frozenset({
    '.exe', '.dll', '.sys', '.scr', '.com', '.cpl', '.ocx', '.msi',
    '.ps1', '.psm1', '.bat', '.cmd', '.vbs', '.vbe', '.js', '.jse', '.wsf', '.hta', '.py', '.sh',
    '.conf',
})


def lstat_identity(path):
    """(device, file ID, size, mtime) of a regular file, or None (missing, link or not a file)."""
    try:
        status = os.lstat(path)
    except OSError:
        return None
    if not stat.S_ISREG(status.st_mode):
        return None
    return status.st_dev, status.st_ino, status.st_size, status.st_mtime_ns


class DetectionEngine:
    MAX_EVENTS = 2048
    MAX_TARGETS = 16
    SCAN_BUDGET_SECONDS = 0.5  # Soft deadline; a current read/native scan may finish later.
    MAX_EXECUTABLES = 3        # D-016: executables of the top ranked writers are hashed.

    def __init__(self, watch, config_path=None, history_seconds=5, *, clock=time.monotonic):
        self.watch = as_scope(watch)  # the protected folder or the whole computer (D-030)
        self.history = history_seconds
        self.clock = clock
        self.lock = threading.Lock()
        self.events = deque()
        self.last_drop = None
        self.executables = ExecutableHashes()
        self.config = {}; self.provenance = {'version': None, 'fixture': False}; decoys = ()
        if config_path is not None:
            self.config, self.provenance, decoys = load_config(config_path, self.watch)
        self.decoys = {path_key(p) for p in decoys}
        # D-035: a MODIFIED event also arrives for a read (last access, attributes, security), so a
        # decoy counts as modified only when its content differs from the fingerprint taken here.
        self._fingerprints = {path_key(p): self._fingerprint(p) for p in decoys}
        self._verdicts = {}  # (event ID, decoy) -> content verdict, while the event is in the history
        self.hashes = {e['sha256']: e for e in self.config.get('hashes', [])}
        # Ransom-note and recovery-command rules are on unless a configuration
        # turns them off explicitly (an empty name list, recovery_commands false).
        self.note_names = {s.casefold() for s in self.config.get('ransom_note_names', DEFAULT_RANSOM_NOTE_NAMES)}
        self.recovery_commands = self.config.get('recovery_commands', True)
        self.scan_scope = self.config.get('scan_scope', 'indicator_types')
        self.provenance = dict(self.provenance,
                               ransom_note_names='configured' if 'ransom_note_names' in self.config else 'default',
                               recovery_commands='configured' if 'recovery_commands' in self.config else 'default')
        self.yara = YaraScanner(self.config.get('yara'), self.provenance['fixture'])
        # D-025: path -> (file identity, when read, outcome); unchanged content is not read again.
        self._snapshots = {}

    def _fingerprint(self, path):
        """SHA-256 of a decoy's whole content, or None if it cannot be read (D-035)."""
        try:
            data, _ = read_snapshot(path, self.watch)
        except (OSError, ValueError):
            return None
        return hashlib.sha256(data).hexdigest()

    def _decoy_content(self, event_id, target, reads):
        """UNCHANGED, CHANGED, UNVERIFIED or NO_FINGERPRINT for a MODIFIED decoy event, judged once (D-035).

        A changed decoy's new content becomes its fingerprint, so later reads of it do not count.
        `reads` holds this evaluation's fingerprints, so a decoy is read at most once per window.
        """
        key = (event_id, path_key(target))
        if key not in self._verdicts:
            if key[1] not in reads:
                reads[key[1]] = self._fingerprint(target)
            before, now = self._fingerprints.get(key[1]), reads[key[1]]
            self._verdicts[key] = ('UNVERIFIED' if now is None else 'NO_FINGERPRINT' if before is None
                                   else 'UNCHANGED' if now == before else 'CHANGED')
            if now is not None:
                self._fingerprints[key[1]] = now
        return self._verdicts[key]

    def in_scan_scope(self, target):
        if self.scan_scope == 'all':
            return True
        suffix = Path(target).suffix.casefold()
        return suffix == '' or suffix in INDICATOR_SUFFIXES

    def _cached_outcome(self, target, identity, now):
        entry = self._snapshots.get(path_key(target))
        if entry is not None and identity is not None and entry[0] == identity and now - entry[1] <= self.history:
            return entry[2]
        return None

    def _prune_snapshots(self, now):
        for key in [k for k, entry in self._snapshots.items() if now - entry[1] > self.history]:
            del self._snapshots[key]

    def receive(self, record):
        now = self.clock()
        with self.lock:
            self._expire(now)
            if len(self.events) >= self.MAX_EVENTS:
                self.events.popleft()
                self.last_drop = now
            self.events.append((now, dict(record)))

    def _expire(self, now):
        while self.events and self.events[0][0] < now - self.history:
            self.events.popleft()

    def affected_files(self, limit=10):
        """Files changed during the trailing interval, most recent first (event metadata only)."""
        with self.lock:
            self._expire(self.clock())
            events = [record for _, record in self.events]
        latest = {}
        for event in reversed(events):
            if event['event_type'] not in ('CREATED', 'MODIFIED', 'RENAMED', 'DELETED'):
                continue
            target = event.get('dest_path') if event['event_type'] == 'RENAMED' else event.get('src_path')
            if target:
                latest.setdefault(str(target), event['event_type'])
        return {'count': len(latest), 'files': [{'path': path, 'last_event': kind}
                                                for path, kind in list(latest.items())[:limit]],
                'scope': 'Files with events in the trailing interval; writer process unknown'}

    def unreadable_files(self, limit=10):
        """Files whose content could not be read for entropy in the trailing interval, most recent first (D-057).

        The window counts these reads as entropy_unavailable_events; this names the files and the read status."""
        with self.lock:
            self._expire(self.clock())
            events = [record for _, record in self.events]
        latest = {}
        for event in reversed(events):
            status = event.get('entropy_status')
            if event.get('event_type') not in ('MODIFIED', 'SAMPLED') or status in (None, '', 'SUCCESS'):
                continue
            if event.get('src_path'):
                latest.setdefault(str(event['src_path']), str(status))
        return {'count': len(latest), 'files': [{'path': path, 'status': status}
                                                for path, status in list(latest.items())[:limit]]}

    def _executable_hash(self, path, started):
        """Hash once per file identity; an uncached hash waits if the scan budget is spent."""
        return self.executables.identify(path, may_hash=self.clock() - started < self.SCAN_BUDGET_SECONDS)

    def evaluate(self, attribution=None):
        """Evidence for the trailing interval; `attribution` adds the ranked writers' executables to hashing."""
        started = self.clock()
        with self.lock:
            self._expire(started)
            events = [record for _, record in self.events]
            dropped = self.last_drop is not None and self.last_drop >= started - self.history
        provenance = dict(self.provenance, history_seconds=self.history,
                          scope='Events delivered during trailing application interval; not a filesystem inventory')
        fixture = self.provenance['fixture']
        overflow = ['Event buffer overflow; interval coverage incomplete'] if dropped else []
        decoy_findings = []; unchanged = 0; reads = {}; judged = set()
        for event in events:
            if event['event_type'] not in ('MODIFIED', 'RENAMED', 'DELETED', 'CREATED'):
                continue
            for field in ('src_path', 'dest_path'):
                target = event.get(field)
                if target and path_key(target) in self.decoys:
                    details = {'event_id': event['event_id'], 'event_type': event['event_type'],
                               'observed_at': event['timestamp'], 'src_path': event['src_path'],
                               'dest_path': event.get('dest_path', ''),
                               'scope': 'Filesystem mutation indicator; writer process unknown'}
                    if event['event_type'] == 'MODIFIED':
                        judged.add((event['event_id'], path_key(target)))
                        details['content'] = self._decoy_content(event['event_id'], target, reads)
                        if details['content'] == 'UNCHANGED':
                            unchanged += 1  # a read or an attribute change: not a mutation (D-035)
                            break
                    decoy_findings.append(Finding('decoy_' + event['event_type'].lower(), target, 'HIGH', fixture, details))
                    break
        self._verdicts = {key: verdict for key, verdict in self._verdicts.items() if key in judged}
        decoy = Evidence(Status.PARTIAL if dropped else Status.OK, tuple(decoy_findings), tuple(overflow),
                         dict(provenance, unchanged_events=unchanged))
        if not self.decoys:
            decoy = Evidence(Status.UNCONFIGURED, errors=('No decoys configured',), provenance=provenance)
        targets = {}
        for event in events:
            target = event.get('dest_path') if event['event_type'] == 'RENAMED' else event.get('src_path')
            if target and event['event_type'] in ('CREATED', 'MODIFIED', 'RENAMED', 'DELETED'):
                targets.setdefault(target, []).append(event['event_id'])
        errors = {'hash': list(overflow), 'ransom_note': list(overflow), 'yara': list(overflow)}
        findings = {key: [] for key in errors}
        scans = {key: [] for key in errors}
        enabled = {'hash': bool(self.hashes), 'ransom_note': bool(self.note_names), 'yara': self.yara.rules is not None}
        attempted = skipped_by_scope = reused = 0
        self._prune_snapshots(started)
        for target, event_ids in targets.items():
            in_scope = self.in_scan_scope(target)
            selected = [key for key, active in enabled.items() if active and
                        (Path(target).name.casefold() in self.note_names if key == 'ransom_note' else in_scope)]
            if not selected:
                skipped_by_scope += (enabled['hash'] or enabled['yara']) and not in_scope
                continue
            current = lstat_identity(target)
            outcome = self._cached_outcome(target, current, started)
            was_reused = outcome is not None
            if was_reused:
                reused += 1
            else:
                if attempted >= self.MAX_TARGETS or self.clock() - started >= self.SCAN_BUDGET_SECONDS:
                    for key in selected:
                        errors[key].append(f'Scan budget exhausted: {target}')
                    continue
                attempted += 1
                read_started = time.perf_counter()
                try:
                    data, identity = read_snapshot(target, self.watch)
                except (OSError, ValueError) as exc:
                    for key in selected:
                        errors[key].append(f'{target}: {type(exc).__name__}: {exc}')
                    continue
                outcome = {'identity': identity, 'read_hash_elapsed_ms': (time.perf_counter()-read_started)*1000}
                if 'ransom_note' in selected:
                    text = note_text(data[:65536])
                    # Filename AND content markers; filename alone is never a finding.
                    outcome['note_match'] = ('files' in text and 'encrypted' in text and
                                             ('decrypt' in text or 'bitcoin' in text))
                if 'yara' in selected:
                    outcome['yara'] = self.yara.scan(data, target)
                # Cache only a snapshot of the content the identity names (D-025).
                if current is not None and (current[1], current[2], current[3]) == (
                        identity['file_id'], identity['size'], identity['mtime_ns']):
                    self._snapshots[path_key(target)] = (current, started, outcome)
            identity = outcome['identity']
            scan = dict(identity, target=target, event_ids=event_ids,
                        read_hash_elapsed_ms=0.0 if was_reused else outcome['read_hash_elapsed_ms'],
                        status='NO_MATCH',
                        scope='Current stable file snapshot, not event-time bytes')
            if was_reused:
                scan['reused_snapshot'] = True  # same file ID, size and mtime as an earlier read (D-025)
            for key in selected:
                scans[key].append(dict(scan))
            if 'hash' in selected and identity['sha256'] in self.hashes:
                scans['hash'][-1]['status'] = 'MATCH'
                findings['hash'].append(Finding('sha256_match', target, 'HIGH', fixture,
                    dict(scan, entry=self.hashes[identity['sha256']])))
            if 'ransom_note' in selected and outcome.get('note_match'):
                scans['ransom_note'][-1]['status'] = 'MATCH'
                findings['ransom_note'].append(Finding('ransom_note_text', target, 'INDICATOR', fixture,
                    dict(scan, rule_version='note-0.1', scope='UTF-8 text prefix (64 KiB), exact configured basename and markers')))
            if 'yara' in selected:
                result = outcome['yara']
                findings['yara'].extend(Finding(f.kind, f.target, f.confidence, f.fixture,
                    dict(f.details, snapshot=scan)) for f in result.findings)
                errors['yara'].extend(f'{target}: {error}' for error in result.errors)
                scans['yara'][-1]['yara_elapsed_ms'] = result.elapsed_ms
                scans['yara'][-1]['status'] = ('ERROR' if result.errors else 'MATCH' if result.findings else 'NO_MATCH')
        # D-016: a ranked writer's executable on the hash list is hash evidence. The
        # ranking is account-scoped write volume, not proof the process changed a file.
        executables = []
        ranked = ((attribution or {}).get('candidates') or [])[:self.MAX_EXECUTABLES] if enabled['hash'] else []
        for candidate in ranked:
            identity = candidate.get('identity') or {}
            path = identity.get('executable_path')
            check = {'pid': identity.get('pid'), 'create_time': identity.get('create_time'),
                     'executable_path': path, 'status': 'ERROR'}
            executables.append(check)
            try:
                check.update(self._executable_hash(path, started))
            except (OSError, ValueError) as exc:
                errors['hash'].append(f'Executable {path}: {type(exc).__name__}: {exc}')
                continue
            entry = self.hashes.get(check['sha256'])
            check['status'] = 'MATCH' if entry else 'NO_MATCH'
            if entry:
                findings['hash'].append(Finding('candidate_executable_sha256_match', path, 'HIGH', fixture,
                    dict(check, process_name=candidate.get('process_name'), entry=entry,
                         scope='Current executable bytes of a ranked writer; ranking is not file-to-process causality')))
        results = {'decoy': decoy}
        for name in enabled:
            detail = dict(provenance, scans=scans[name], unique_event_targets=len(targets),
                          scan_scope=self.scan_scope, skipped_by_scope=skipped_by_scope, reused_snapshots=reused,
                          limits={'max_file_bytes': 2097152, 'max_targets': self.MAX_TARGETS,
                                  'soft_budget_seconds': self.SCAN_BUDGET_SECONDS})
            if name == 'yara':
                detail['rules'] = self.yara.provenance
            if name == 'hash':
                detail['executables'] = executables
            if enabled[name]:
                results[name] = Evidence(Status.PARTIAL if errors[name] else Status.OK,
                    tuple(findings[name]), tuple(errors[name]), detail, (self.clock()-started)*1000)
            else:
                results[name] = Evidence(self.yara.status if name == 'yara' else Status.UNCONFIGURED,
                    errors=(self.yara.error if name == 'yara' else 'No indicators configured',), provenance=detail)
        results['recovery'] = (scan_recovery(fixture) if self.recovery_commands else
            Evidence(Status.UNCONFIGURED, errors=('Recovery command polling not enabled',), provenance=provenance))
        if self.recovery_commands:
            recovery = results['recovery']
            results['recovery'] = Evidence(recovery.status, recovery.findings, recovery.errors,
                dict(provenance, **recovery.provenance), recovery.elapsed_ms)
        return results
