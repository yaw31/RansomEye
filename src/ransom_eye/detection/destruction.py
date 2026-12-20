"""Existing files destroyed in the trailing interval (D-045).

A file counts as destroyed when it is deleted, renamed away, or replaced by a rename onto it, unless it was
created (or arrived by a rename) within the last `new_within` seconds. Copying, unpacking and generating only
create files; encryption that renames or deletes the originals destroys existing ones. MODIFIED events are not
counted: Windows also reports a last-access update as MODIFIED (a Python import made 99 in the VM), so a
modification alone is not proof of a write. This is evidence for the response gate, not a model feature (D-002).
"""
from collections import deque
import ntpath
import threading
import time

VERSION = 'destroyed-0.1'


def _key(path):
    return ntpath.normcase(ntpath.normpath(str(path))) if path else None


class DestructionTracker:
    MEMORY_SECONDS = 600   # how long a creation is remembered, for renames onto files seen earlier
    MAX_REMEMBERED = 100_000

    def __init__(self, history_seconds=5, new_within=5.0, *, clock=time.monotonic):
        self.history, self.new_within, self.clock = history_seconds, new_within, clock
        self.lock = threading.Lock()
        self.created = {}         # path key -> when it was created or arrived by a rename
        self.destroyed = deque()  # (when, path key)

    def _existing(self, path, now):
        born = self.created.get(path)
        return born is None or now - born > self.new_within

    def receive(self, record):
        now = self.clock()
        kind, src, dest = record.get('event_type'), _key(record.get('src_path')), _key(record.get('dest_path'))
        with self.lock:
            if kind == 'CREATED' and src:
                self.created[src] = now
            elif kind == 'DELETED' and src:
                if self._existing(src, now):
                    self.destroyed.append((now, src))
                self.created.pop(src, None)
            elif kind == 'RENAMED' and src:
                if self._existing(src, now):
                    self.destroyed.append((now, src))
                if dest:
                    born = self.created.get(dest)
                    if born is not None and now - born > self.new_within:
                        self.destroyed.append((now, dest))  # a rename replacing a file seen earlier
                    self.created[dest] = now
            self._prune(now)

    def _prune(self, now):
        while self.destroyed and self.destroyed[0][0] <= now - self.history:
            self.destroyed.popleft()
        if len(self.created) > self.MAX_REMEMBERED:
            horizon = now - self.MEMORY_SECONDS
            self.created = {k: t for k, t in self.created.items() if t > horizon}
            if len(self.created) > self.MAX_REMEMBERED:  # still too many: keep the newest
                keep = sorted(self.created.items(), key=lambda item: item[1])[-self.MAX_REMEMBERED // 2:]
                self.created = dict(keep)

    def snapshot(self):
        now = self.clock()
        with self.lock:
            self._prune(now)
            count = len({path for _, path in self.destroyed})
        return {'version': VERSION, 'existing_files_destroyed': count, 'history_seconds': self.history,
                'new_within_seconds': self.new_within, 'counted_events': ['DELETED', 'RENAMED']}
