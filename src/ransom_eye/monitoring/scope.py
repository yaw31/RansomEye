"""What the monitor watches (D-030): one folder, or the whole computer.

The whole computer is every fixed drive with system folders left out:
Windows, the program folders, ProgramData, each profile's AppData, each
drive's recycle bin and system folders, and RansomEye's own data folder.
Windows reports changes per watched folder, so excluded folders are not
watched at all: the drive roots and every folder that holds an excluded one
are watched for their own entries only (containers), and every other folder
below them is watched with its subfolders. Follower adds a folder created or
moved in at a container level while the monitor runs.
"""
import ctypes
from ctypes import wintypes
import os
from pathlib import Path
import struct
import threading
import time

from watchdog.events import FileSystemEventHandler, generate_sub_created_events

FOLDER, COMPUTER = 'folder', 'computer'
KINDS = (FOLDER, COMPUTER)
DRIVE_FIXED = 3
# On every drive.
SYSTEM_FOLDERS = ('$Recycle.Bin', 'System Volume Information', 'Recovery', '$WinREAgent', '$SysReset',
                  '$Windows.~BT', '$Windows.~WS', '$GetCurrent', 'Windows.old', 'Config.Msi', 'PerfLogs')
# From the environment: Windows, the program folders and ProgramData.
ENVIRONMENT_FOLDERS = ('SystemRoot', 'ProgramFiles', 'ProgramFiles(x86)', 'ProgramW6432', 'ProgramData')
# Lower-case name prefixes of files Windows writes at a drive root and in a profile folder.
ROOT_FILES = ('pagefile.sys', 'swapfile.sys', 'hiberfil.sys', 'dumpstack.log')
PROFILE_FILES = ('ntuser.',)


def key(path):
    """Case-folded absolute path, for comparisons without touching the disk."""
    return os.path.normcase(os.path.abspath(str(path)))


def inside(child, parent):
    """Whether key `child` is key `parent` or below it."""
    return child == parent or child.startswith(parent.rstrip('\\/') + os.sep)


def fixed_drives():
    """Roots of the fixed drives, such as C:\\ and D:\\; none outside Windows."""
    if os.name != 'nt':
        return []
    import ctypes
    kernel32 = ctypes.WinDLL('kernel32')
    mask = kernel32.GetLogicalDrives()
    roots = [f'{chr(65 + bit)}:\\' for bit in range(26) if mask >> bit & 1]
    return [root for root in roots if kernel32.GetDriveTypeW(root) == DRIVE_FIXED]


def subfolders(folder):
    """Real subfolders, sorted. Links and junctions are left out: their targets are watched where they are."""
    found = []
    with os.scandir(folder) as entries:
        for entry in entries:
            try:
                if entry.is_dir(follow_symlinks=False) and not entry.is_junction():
                    found.append(Path(entry.path))
            except OSError:
                continue
    return sorted(found)


def is_link(path):
    try:
        path = Path(path)
        return path.is_symlink() or path.is_junction()
    except OSError:
        return True


class WatchScope:
    """Folders watched with their subfolders, minus excluded folders and files."""

    def __init__(self, roots, excluded=(), *, kind=FOLDER, excluded_files=None):
        if kind not in KINDS:
            raise ValueError(f'Scope must be {" or ".join(KINDS)}')
        self.kind = kind
        self.roots = tuple(Path(os.path.abspath(root)) for root in roots)
        self.excluded = tuple(Path(os.path.abspath(path)) for path in excluded)
        self._roots = [key(root) for root in self.roots]
        self._excluded = [key(path) for path in self.excluded]
        # Folder key -> lower-case name prefixes of excluded files directly in it.
        self._files = {key(folder): tuple(prefixes) for folder, prefixes in (excluded_files or {}).items()}

    @classmethod
    def folder(cls, path):
        return cls([Path(path).resolve()])

    @classmethod
    def computer(cls, extra=(), *, drives=None, environ=None):
        """Every fixed drive minus the system folders; `extra` adds folders such as the data folder."""
        environ = os.environ if environ is None else environ
        roots = [Path(root) for root in (fixed_drives() if drives is None else drives)]
        excluded = [root / name for root in roots for name in SYSTEM_FOLDERS]
        excluded += [Path(environ[name]) for name in ENVIRONMENT_FOLDERS if environ.get(name)]
        files = {root: ROOT_FILES for root in roots}
        homes = {Path(environ[name]).parent for name in ('USERPROFILE', 'PUBLIC') if environ.get(name)}
        for home in sorted(homes):
            try:
                profiles = subfolders(home)
            except OSError:
                continue
            for profile in profiles:
                if (profile / 'AppData').is_dir():
                    excluded.append(profile / 'AppData')
                files[profile] = PROFILE_FILES
        excluded += [Path(path).resolve() for path in extra]
        return cls(roots, excluded, kind=COMPUTER, excluded_files=files)

    def contains(self, path):
        """Whether changes to `path` are watched: inside a root, outside every exclusion."""
        target = key(path)
        if not any(inside(target, root) for root in self._roots):
            return False
        if any(inside(target, excluded) for excluded in self._excluded):
            return False
        parent, name = os.path.split(target)
        prefixes = self._files.get(parent)
        return not (prefixes and name.startswith(prefixes))

    def is_container(self, folder):
        """A folder that holds an excluded folder: watched for its own entries only."""
        folder = key(folder)
        return any(excluded != folder and inside(excluded, folder) for excluded in self._excluded)

    def root_of(self, path):
        """The root that holds `path`, or None."""
        target = key(path)
        return next((root for root, folder in zip(self.roots, self._roots) if inside(target, folder)), None)

    def expand(self, folder, recursive, shallow, unreadable):
        """Add `folder` to the plan: with its subfolders, or as a container and then its subfolders."""
        if not self.is_container(folder):
            recursive.append(Path(folder))
            return
        shallow.append(Path(folder))
        try:
            children = subfolders(folder)
        except OSError:
            unreadable.append(Path(folder))
            return
        for child in children:
            if self.contains(child):
                self.expand(child, recursive, shallow, unreadable)

    def plan(self):
        """(recursive, shallow, unreadable): folders to watch with their subfolders,
        containers watched for their own entries only, and containers that could not be listed."""
        recursive, shallow, unreadable = [], [], []
        for root in self.roots:
            if root.is_dir():
                self.expand(root, recursive, shallow, unreadable)
        return recursive, shallow, unreadable

    def describe(self):
        if self.kind == FOLDER:
            return str(self.roots[0])
        return 'The whole computer: ' + ', '.join(str(root) for root in self.roots) + ' (system folders excluded)'


def as_scope(value):
    """A WatchScope as is; a folder path as a one-folder scope."""
    return value if isinstance(value, WatchScope) else WatchScope.folder(value)


CHANGE_BUFFER_BYTES = 1 << 20  # D-091; watchdog 6.0.0 uses 64,000
CATCH_UP_LIMIT = 10_000  # D-091: entries delivered for one new folder; a just-created folder holds few
READ_CLOCK = time.monotonic  # D-091: the clock of each event's read_at stamp
ALREADY_WAITING_SECONDS = 0.002  # D-091: a read that returns sooner found its changes already waiting


def parse_changes(data, length):
    """(action, name) for each FILE_NOTIFY_INFORMATION record, read in one pass.

    watchdog 6.0.0 copies the rest of the buffer for every record, which grows with the square of the buffer.
    Each record is NextEntryOffset, Action and FileNameLength (three little-endian DWORDs), then the UTF-16 name.
    """
    results, offset = [], 0
    while 0 <= offset < length:
        following, action, size = struct.unpack_from('<III', data, offset)
        results.append((action, bytes(data[offset + 12:offset + 12 + size]).decode('utf-16')))
        if following <= 0:
            break
        offset += following
    return results


def observer():
    """A watchdog observer for many watches; `failures` lists (folder, error) of watches that could not start.

    Its Windows emitters differ from watchdog 6.0.0's in three ways. A folder that
    cannot be opened ends only its own watch, where watchdog would fail the whole
    start. The directory handle is closed only once: watchdog closes it when a
    watched folder is deleted and again when the watch is removed, and the second
    close could hit a handle Windows has since reused. The whole computer makes
    both cases common. D-091: changes are read into one reused 1 MiB buffer per
    watch and parsed in one pass. With watchdog's 64,000-byte buffer, changes that
    arrive faster than they are read overflow it and are lost without notice
    (2,246 of 4,000 files at 400 files/s in a host check); a larger buffer is only
    usable once the parse no longer copies it once per record.

    D-091 (stress v3): each event is stamped `read_at`, on READ_CLOCK, with the
    earliest time its change can have been waiting. A read that returns at once
    found changes that arrived after the previous read returned, so they are
    stamped with that time; a read that waited returns as its first change
    arrives. The response gate then counts the time changes wait to be read
    and queued, not only the time their files take to be sampled.
    """
    from watchdog.observers import Observer
    if os.name != 'nt':
        result = Observer()
        result.failures = []
        return result
    from watchdog.observers.api import BaseObserver
    from watchdog.observers.read_directory_changes import WindowsApiEmitter
    from watchdog.observers import winapi
    failures = []

    class Emitter(WindowsApiEmitter):
        def __init__(self, *args, **kwargs):
            super().__init__(*args, **kwargs)
            self._closing = threading.Lock()

        def on_thread_start(self):
            try:
                super().on_thread_start()
            except OSError as exc:
                failures.append((self.watch.path, f'{type(exc).__name__}: {exc}'))
                self.stop()  # the thread then ends at once

        def on_thread_stop(self):
            with self._closing:
                handle, self._whandle = self._whandle, None
            if handle:
                winapi.close_directory_handle(handle)

        def _read_events(self):
            if not self._whandle:
                return []
            buffer = getattr(self, '_changes', None)
            if buffer is None:
                buffer = self._changes = ctypes.create_string_buffer(CHANGE_BUFFER_BYTES)
            length = wintypes.DWORD()
            started = READ_CLOCK()
            try:
                winapi.ReadDirectoryChangesW(self._whandle, ctypes.byref(buffer), len(buffer),
                                             self.watch.is_recursive, winapi.WATCHDOG_FILE_NOTIFY_FLAGS,
                                             ctypes.byref(length), None, None)
            except OSError as exc:
                self._stamp(started)
                if exc.winerror == winapi.ERROR_OPERATION_ABORTED:
                    return []
                if winapi._is_observed_path_deleted(self._whandle, self.watch.path):
                    data, size = winapi._generate_observed_path_deleted_event()
                    return [winapi.WinAPINativeEvent(action, name) for action, name in parse_changes(data, size)]
                raise
            self._stamp(started)
            data = ctypes.string_at(buffer, length.value)
            return [winapi.WinAPINativeEvent(action, name) for action, name in parse_changes(data, length.value)]

        def _stamp(self, started):
            returned = READ_CLOCK()
            previous = getattr(self, '_returned', None)
            waiting = previous is not None and returned - started < ALREADY_WAITING_SECONDS
            self._read_at = previous if waiting else returned
            self._returned = returned

        def queue_event(self, event):
            event.read_at = getattr(self, '_read_at', None)
            super().queue_event(event)

    result = BaseObserver(Emitter)
    result.failures = failures
    return result


class Follower(FileSystemEventHandler):
    """Schedules the scope's watches, delivers in-scope events to `handler`, and follows container changes.

    A folder created or moved into a container is watched; a watched folder
    that is deleted or moved away is unwatched, so its path can be watched
    again. Call start() before the observer starts; after that only the
    observer's thread, one event at a time, changes the watches.

    D-091: a folder created in a container is watched only once its creation
    is noticed, so a file written into it before then has no event of its own
    (stress v2, Level 1, lost the first load file this way). Its contents are
    therefore delivered as created events when the watch is added, as watchdog
    does for a folder created inside a folder it already watches.
    """

    def __init__(self, scope, handler, observer):
        self.scope, self.handler, self.observer = scope, handler, observer
        self.watches = {}    # folder key -> ObservedWatch
        self.shallow = set()  # keys of watched containers
        self.unreadable = []

    def start(self):
        """Schedule the plan; returns (recursive, shallow) folders."""
        recursive, shallow, self.unreadable = self.scope.plan()
        for folder in shallow:
            self._watch(folder, recursive=False)
        for folder in recursive:
            self._watch(folder, recursive=True)
        return recursive, shallow

    def _watch(self, folder, *, recursive):
        name = key(folder)
        if name in self.watches:
            return
        self.watches[name] = self.observer.schedule(self, str(folder), recursive=recursive)
        if not recursive:
            self.shallow.add(name)

    def _unwatch(self, folder):
        name = key(folder)
        for watched in [w for w in self.watches if inside(w, name)]:  # a container's watches below it too
            try:
                self.observer.unschedule(self.watches.pop(watched))
            except KeyError:  # already gone from the observer
                pass
            self.shallow.discard(watched)

    def _add(self, folder):
        recursive, shallow = [], []
        self.scope.expand(folder, recursive, shallow, self.unreadable)
        for each in shallow:
            self._watch(each, recursive=False)
        for each in recursive:
            self._watch(each, recursive=True)

    def _in_container(self, path):
        return key(os.path.dirname(path)) in self.shallow

    def _follow(self, event, source, destination):
        if event.event_type in ('deleted', 'moved') and key(source) in self.watches:
            self._unwatch(source)
        if event.is_directory and event.event_type in ('created', 'moved'):
            target = destination if event.event_type == 'moved' else source
            if self._in_container(target) and self.scope.contains(target) and not is_link(target):
                self._add(Path(target))
                if event.event_type == 'created':
                    self._catch_up(target)

    def _catch_up(self, folder):
        """Created events for what was written into a new folder before its watch started (D-091)."""
        for count, created in enumerate(generate_sub_created_events(folder)):
            if count >= CATCH_UP_LIMIT:
                break
            if self.scope.contains(created.src_path):
                self.handler.dispatch(created)

    def dispatch(self, event):
        source = event.src_path
        destination = getattr(event, 'dest_path', '') or ''
        try:
            self._follow(event, source, destination)
        except OSError:  # an exception here would end the observer's thread, and all watching with it
            self.unreadable.append(Path(destination or source))
        if self.scope.contains(source) or (destination and self.scope.contains(destination)):
            self.handler.dispatch(event)
