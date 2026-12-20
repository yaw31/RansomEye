"""Opt-in laboratory clues and durable recovery, used only by v3.

The only external file eligible for mutation is the explicitly named hidden
decoy below. The backup-command stand-in ignores arguments and only sleeps.
"""
import ctypes
import json
from pathlib import Path
import re
import subprocess

import psutil

from . import core

SWITCHES = ('note', 'decoy', 'backup_deletion', 'known_file', 'yara_marker')
LABELS = dict(note='Ransom note', decoy='Decoy changed (hidden d026 file)',
              backup_deletion='Backup deletion (sleep-only stand-in)', known_file='Known ransomware file (lab hash)',
              yara_marker='Ransomware pattern (lab YARA marker)')
DECOY_NAMES = ('Project_plan.docx', 'Payroll_2026.pdf', 'Invoices_Q3.txt', 'Insurance_policy.pdf')
DECOY_NAME = DECOY_NAMES[0]  # Explicit lookup includes hidden files; never glob the directory.
RECOVERY = 'v3-clue-recovery.json'
KNOWN_HASH = '47c6680ec5a0a5ab0b470472cb2d4d45738f144d808e17e0f249858362570ebd'
KNOWN_SOURCE = Path(__file__).resolve().parents[3] / 'config/lab_indicators/lab_known_file'
CSC = Path(r'C:\Windows\Microsoft.NET\Framework64\v4.0.30319\csc.exe')
STAND_IN_SOURCE = b'class LabWait { static void Main() { System.Threading.Thread.Sleep(6000); } }\n'
STAND_IN_ARGS = ('delete', 'shadows', '/all', '/quiet')
ARTIFACTS = {'note': core.NOTE_NAME, 'known_file': 'LAB_KNOWN_FILE', 'yara_marker': 'lab_marker.ps1'}


def marker_bytes():
    return ('# Harmless RansomEye laboratory marker; do not execute.\n# '
            + 'RANSOMEYE-LAB-' + 'YARA-MARKER-D053' + '\n').encode('ascii')


def _attributes(path):
    core._plain(path)
    result = ctypes.windll.kernel32.GetFileAttributesW(str(path))
    if result == -1:
        raise ctypes.WinError()
    return result


def _set_attributes(path, value):
    core._plain(path)
    if not ctypes.windll.kernel32.SetFileAttributesW(str(path), value):
        raise ctypes.WinError()


def _decoy_paths():
    base = core.checked(core.SANDBOX_PARENT, 'd026')
    return (core.checked(base, DECOY_NAME), core.checked(base, DECOY_NAME + core.SUFFIX))


def _blocked(exc):
    # Windows malware/PUA prevention codes; access denied can also be policy.
    return getattr(exc, 'winerror', None) in (5, 225, 226, 577, 1260)


def _recovery(state, sandbox_id):
    path = core.checked(state, RECOVERY)
    if not path.exists():
        return None
    try:
        value = json.loads(path.read_bytes())
        if (value['schema'] != 'ransomeye-clue-recovery/1' or value['sandbox_id'] != sandbox_id
                or type(value['active']) is not bool
                or not re.fullmatch(r'[0-9a-f]{8}(-[0-9a-f]{4}){3}-[0-9a-f]{12}', value['run_id'])
                or not isinstance(value['artifacts'], dict)
                or not set(value['artifacts']) <= set(ARTIFACTS)):
            raise ValueError('Invalid clue recovery record')
        return value
    except (KeyError, TypeError, ValueError) as exc:
        raise core.Refused('Clue recovery record is damaged; preserve the recovery folder.') from exc


class Session:
    def __init__(self, root, state, inventory, value, run_id, journal):
        self.root, self.state, self.value, self.journal = root, state, value, journal
        old = _recovery(state, inventory['id'])
        if old and old['active']:
            raise core.Refused('Clue recovery is pending. Use v3 Restore before another run.')
        self.recovery = dict(schema='ransomeye-clue-recovery/1', sandbox_id=inventory['id'],
                             run_id=run_id, active=True, artifacts={}, decoy=None, helper=None)
        self.folder = core.checked(state, 'clues/' + run_id)
        self.helper = None
        self.build_error = None

    def save(self):
        core._save(self.state, RECOVERY, self.recovery)

    def event(self, clue, phase, **details):
        self.journal(dict(kind='clue', clue=clue, phase=phase, **details))

    def prepare(self):
        """Check all selected paths before encryption; compile before timed writes."""
        for clue in SWITCHES:
            if not self.value[clue]:
                continue
            try:
                if clue == 'decoy':
                    source, target = _decoy_paths()
                    if not source.is_file() or target.exists():
                        raise core.Refused('The hidden Project_plan.docx decoy is missing or its rename path is occupied.')
                    if not _attributes(source) & 2:
                        raise core.Refused('The selected RansomEye decoy must be hidden.')
                elif clue in ARTIFACTS:
                    if core.checked(self.root, ARTIFACTS[clue]).exists():
                        raise core.Refused('A lab clue path is occupied. Restore first.')
                    if clue == 'known_file' and core.digest(KNOWN_SOURCE.read_bytes()) != KNOWN_HASH:
                        raise core.Refused('The laboratory known-file source hash is invalid.')
            except Exception as exc:
                self.event(clue, 'finished', outcome='error', error=str(exc))
                raise
        if any(self.value[k] for k in SWITCHES):
            self.folder.mkdir(parents=True, exist_ok=False)
            self.save()
        if self.value['backup_deletion']:
            try:
                self._build()
            except (OSError, core.Refused, subprocess.SubprocessError) as exc:
                self.build_error = exc
                # Persist a security block immediately, even if the writer is
                # interrupted before the quarter-corpus launch point.
                self.event('backup_deletion', 'finished', stage='compile', files_completed=0,
                           outcome='blocked' if _blocked(exc) else 'error', error=str(exc))

    def _build(self):
        core.require_vm()
        source = core.checked(self.folder, 'LabWait.cs')
        exe = core.checked(self.folder, 'vssadmin.exe')
        core._write_new(source, STAND_IN_SOURCE)
        # No shell, PATH search or fallback to a Windows recovery utility.
        result = subprocess.run([str(CSC), '/nologo', '/target:exe', '/out:' + str(exe), str(source)],
                                cwd=str(self.folder), capture_output=True, timeout=30,
                                creationflags=getattr(subprocess, 'CREATE_NO_WINDOW', 0))
        if result.returncode:
            message = (result.stdout + result.stderr).decode(errors='replace')[-2000:]
            if '800700e1' in message.lower() or '800700e2' in message.lower():
                error = OSError('Stand-in compilation blocked: ' + message)
                error.winerror = 225
                raise error
            raise core.Refused('Stand-in compilation failed: ' + message)
        if not exe.is_file():
            error = OSError('Stand-in disappeared after compilation; possible security-product quarantine.')
            error.winerror = 225
            raise error
        self.recovery['helper'] = dict(sha256=core.digest(exe.read_bytes()), pid=None, created=None)
        self.save()

    def perform(self, clue, files_completed):
        if clue == 'backup_deletion' and self.build_error is not None:
            return  # The build failure is already durable; there is no executable to launch.
        self.event(clue, 'started', files_completed=files_completed)
        try:
            details = getattr(self, '_' + clue)() or {}
        except BaseException as exc:
            outcome = 'blocked' if _blocked(exc) else 'error'
            self.event(clue, 'finished', outcome=outcome, error=str(exc) or type(exc).__name__,
                       files_completed=files_completed)
            # A blocked stand-in is an observable demo outcome, not a reason to
            # weaken Windows protection or lose the remaining encryption workload.
            if clue != 'backup_deletion' or not isinstance(exc, Exception):
                raise
        else:
            self.event(clue, 'finished', outcome='done', files_completed=files_completed, **details)

    def _note(self):
        return self._artifact('note', core.NOTE)

    def _decoy(self):
        source, target = _decoy_paths()
        if not source.is_file() or target.exists():
            raise core.Refused('The selected decoy changed since preflight.')
        attributes = _attributes(source)
        if not attributes & 2:
            raise core.Refused('The selected decoy is no longer hidden.')
        data = source.read_bytes()
        backup = core.checked(self.folder, 'decoy.bin')
        core._write_new(backup, data)
        if core.digest(backup.read_bytes()) != core.digest(data):
            raise core.Refused('Decoy recovery copy failed verification.')
        self.recovery['decoy'] = dict(sha256=core.digest(data), attributes=attributes)
        self.save()  # Durable intent precedes rename, including forced interruption.
        source.rename(target)
        return dict(path=str(source), renamed_to=str(target), sha256=core.digest(data))

    def _artifact(self, clue, data):
        target = core.checked(self.root, ARTIFACTS[clue])
        if target.exists():
            raise core.Refused('A lab clue destination became occupied.')
        core._write_new(core.checked(self.folder, clue + '.bin'), data)
        self.recovery['artifacts'][clue] = core.digest(data)
        self.save()  # Owns partial writes too, so a killed writer remains recoverable.
        core._write_new(target, data)
        if core.digest(target.read_bytes()) != core.digest(data):
            raise core.Refused('Lab clue write failed hash verification.')
        return dict(path=str(target), sha256=core.digest(data))

    def _known_file(self):
        data = KNOWN_SOURCE.read_bytes()
        if core.digest(data) != KNOWN_HASH:
            raise core.Refused('The laboratory known-file source hash is invalid.')
        return self._artifact('known_file', data)

    def _yara_marker(self):
        return self._artifact('yara_marker', marker_bytes())

    def _backup_deletion(self):
        core.require_vm()
        if self.build_error:
            raise self.build_error
        exe = core.checked(self.folder, 'vssadmin.exe')
        if (not exe.is_absolute() or not exe.is_relative_to(self.state)
                or core.digest(exe.read_bytes()) != self.recovery['helper']['sha256']):
            raise core.Refused('The owned stand-in failed path/hash verification.')
        self.helper = subprocess.Popen([str(exe), *STAND_IN_ARGS], cwd=str(self.folder),
                                       creationflags=getattr(subprocess, 'CREATE_NO_WINDOW', 0))
        helper = self.recovery['helper']
        helper.update(pid=self.helper.pid, created=psutil.Process(self.helper.pid).create_time())
        self.save()
        return dict(path=str(exe), arguments=list(STAND_IN_ARGS), pid=self.helper.pid,
                    scope='Harmless sleep-only stand-in launched; no backup operation performed.')

    def finish(self):
        if self.helper is not None:
            # Keep the stand-in observable for its full six seconds, even with a
            # tiny corpus. If suspended, let Stop/Restore handle the owned child.
            try:
                code = self.helper.wait(timeout=8)
                self.event('backup_deletion', 'exit', outcome='done' if code == 0 else 'error', returncode=code)
            except subprocess.TimeoutExpired:
                self.event('backup_deletion', 'exit', outcome='error', error='Stand-in still running or paused; Stop before Restore.')


def restore(root, state, inventory, *, complete=True):
    """Called with the core operation lock; intentionally independent of plans."""
    core.require_vm()
    value = _recovery(state, inventory['id'])
    if not value or not value['active']:
        return {'decoy_verified': False, 'artifacts_removed': 0}
    folder = core.checked(state, 'clues/' + value['run_id'])
    helper = value.get('helper')
    if helper and helper.get('pid') is not None:
        try:
            process = psutil.Process(helper['pid'])
            exe = core.checked(folder, 'vssadmin.exe')
            if process.create_time() == helper['created']:
                if Path(process.exe()) != exe:
                    raise core.Refused('Stand-in process identity changed; it will not be stopped.')
                process.terminate()
                process.wait(timeout=5)
        except psutil.NoSuchProcess:
            pass
        except psutil.Error as exc:
            raise core.Refused('Stop the owned stand-in before Restore: ' + str(exc)) from exc
    decoy = value.get('decoy')
    if decoy:
        source, target = _decoy_paths()
        data = core.checked(folder, 'decoy.bin').read_bytes()
        if (core.digest(data) != decoy['sha256'] or type(decoy['attributes']) is not int
                or not decoy['attributes'] & 2):
            raise core.Refused('The decoy recovery copy or attributes failed verification.')
        # A foreign replacement must never be overwritten/deleted by recovery.
        for path in (source, target):
            if path.exists() and (not path.is_file() or core.digest(path.read_bytes()) != decoy['sha256']):
                raise core.Refused('A decoy path was changed by another writer; preserve it for review.')
        if not source.exists():
            if target.exists():
                target.rename(source)
            else:
                core._write_new(source, data)
        _set_attributes(source, decoy['attributes'] | 2)
        if core.digest(source.read_bytes()) != decoy['sha256'] or not _attributes(source) & 2:
            raise core.Refused('Restored decoy failed hash/hidden verification.')
        if target.exists():
            target.unlink()
    removed = 0
    for clue, expected_hash in value['artifacts'].items():
        expected = core.checked(folder, clue + '.bin').read_bytes()
        if core.digest(expected) != expected_hash or (clue == 'known_file' and expected_hash != KNOWN_HASH):
            raise core.Refused('Invalid lab artifact recovery hash.')
        path = core.checked(root, ARTIFACTS[clue])
        if path.exists():
            # A killed small write may leave an empty file or a proper prefix.
            if not path.is_file() or not expected.startswith(path.read_bytes()):
                raise core.Refused('A lab artifact was changed by another writer; it will not be removed.')
            path.unlink()
            removed += 1
    if complete:
        value['active'] = False
        value['restored_at_utc'] = core.utc_now()
        core._save(state, RECOVERY, value)
    return {'decoy_verified': bool(decoy), 'artifacts_removed': removed}
