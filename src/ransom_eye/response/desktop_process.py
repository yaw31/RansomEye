"""RansomEye's own desktop is never ranked as a writer or paused (D-034).

The desktop records its process identity in the data folder when it starts
and removes it when it ends. In the D-033 VM check the desktop wrote more than
the encryptor it was reporting, so the encryptor never led the ranking, and
the desktop was only safe because it had started the monitor.

The monitor skips a recorded process only after checking it once: alive with
the recorded PID and start time, an interpreter from the monitor's own Python
folder, and started as `-m ransom_eye.desktop`. A missing or unreadable file
skips nobody.
"""
import json
import ntpath
import os
from pathlib import Path

import psutil

from ransom_eye.notify.config import write_json_atomic
from .attribution import path_key

SCHEMA = 'ransomeye-desktop-process/1'
FILE_NAME = 'desktop_processes.json'
MODULE = 'ransom_eye.desktop'
INTERPRETERS = frozenset({'python.exe', 'pythonw.exe'})
OPTIONS_WITH_VALUE = frozenset({'-W', '-X'})


def runs_desktop(cmdline):
    """Whether an interpreter's command line is interpreter options, then `-m ransom_eye.desktop`.

    A script name or `-c` ends the options, so `python evil.py -m ransom_eye.desktop` does not count.
    """
    args, i = list(cmdline[1:]), 0
    while i < len(args) and args[i] != '-m':
        if args[i] in OPTIONS_WITH_VALUE:
            i += 2
        elif args[i].startswith('-') and args[i] not in ('-', '-c'):
            i += 1
        else:
            return False
    return i + 1 < len(args) and args[i + 1] == MODULE


def _key(entry):
    pid, created = entry.get('pid'), entry.get('create_time')
    if type(pid) is not int or type(created) not in (int, float):
        return None
    return (pid, created)


def _read(path):
    try:
        data = json.loads(Path(path).read_text(encoding='utf-8'))
    except (OSError, ValueError):
        return []
    if not isinstance(data, dict) or data.get('schema') != SCHEMA or not isinstance(data.get('processes'), list):
        return []
    return [entry for entry in data['processes'] if isinstance(entry, dict) and _key(entry)]


def _alive(entry, process_factory):
    try:
        return process_factory(entry['pid']).create_time() == entry['create_time']
    except (psutil.Error, OSError):
        return False


def register(area, *, process=None, process_factory=psutil.Process):
    """Record this desktop beside the monitor's files; drops entries of desktops that have ended."""
    process = process or process_factory(os.getpid())
    me = {'pid': process.pid, 'create_time': process.create_time(), 'executable_path': process.exe()}
    path = Path(area) / FILE_NAME
    others = [entry for entry in _read(path) if _key(entry) != _key(me) and _alive(entry, process_factory)]
    write_json_atomic(path, {'schema': SCHEMA, 'processes': [*others, me]})
    return me


OPEN_REQUEST = 'desktop_open_request'


def running(area, *, process_factory=psutil.Process, me=None):
    """D-093: another recorded desktop that is still running on this data folder, or None.

    The desktop shortcut starts a second desktop when one already sits in the tray; that one is asked to open instead."""
    me = os.getpid() if me is None else me
    for entry in _read(Path(area) / FILE_NAME):
        if entry['pid'] != me and _alive(entry, process_factory):
            return entry
    return None


def request_open(area):
    """Ask the running desktop to come to the front (D-093); it checks for this file several times a second."""
    write_json_atomic(Path(area) / OPEN_REQUEST, {'requested_by': os.getpid()})


def take_open_request(area):
    """True once for each request_open(); the file is removed."""
    path = Path(area) / OPEN_REQUEST
    try:
        path.unlink()
        return True
    except FileNotFoundError:
        return False
    except OSError:
        return False


def unregister(area, identity):
    path = Path(area) / FILE_NAME
    if path.exists():
        write_json_atomic(path, {'schema': SCHEMA,
                                 'processes': [entry for entry in _read(path) if _key(entry) != _key(identity)]})


class DesktopProcesses:
    """The monitor's view of the running desktops, reloaded when the file changes."""

    def __init__(self, path=None, *, process_factory=psutil.Process, interpreter_folder=None):
        self.path = None if path is None else Path(path)
        self.process_factory = process_factory
        if interpreter_folder is None:
            interpreter_folder = ntpath.dirname(process_factory(os.getpid()).exe())
        self.folder = path_key(interpreter_folder)
        self.signature, self.verified, self.checked = None, frozenset(), {}

    def keys(self):
        """The (PID, start time) of each verified desktop."""
        if self.path is None:
            return self.verified
        try:
            stat = self.path.stat()
        except OSError:
            self.signature, self.verified = None, frozenset()
            return self.verified
        signature = (stat.st_size, stat.st_mtime_ns, stat.st_ino)
        if signature != self.signature:
            self.signature = signature
            verified = set()
            for entry in _read(self.path):
                key = _key(entry)
                if key not in self.checked:  # a start time makes the key unique, so one check is enough
                    self.checked[key] = self._genuine(entry)
                if self.checked[key]:
                    verified.add(key)
            self.verified = frozenset(verified)
        return self.verified

    def _genuine(self, entry):
        try:
            process = self.process_factory(entry['pid'])
            executable = process.exe()
            return (process.create_time() == entry['create_time']
                    and path_key(executable) == path_key(str(entry.get('executable_path')))
                    and path_key(ntpath.dirname(executable)) == self.folder
                    and ntpath.basename(executable).casefold() in INTERPRETERS
                    and runs_desktop(process.cmdline()))
        except (psutil.Error, OSError, ValueError):
            return False
