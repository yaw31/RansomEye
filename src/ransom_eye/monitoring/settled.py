"""Settled sampling of rename destinations, protocol 0.9.1 (D-023).

Opening a just-written file costs tens of milliseconds while it is scanned,
and a reader that holds an atomic-save target can make the writer's next
replace fail. Queued destinations are therefore read on one background
thread `delay` seconds after the rename, and only if nothing touched the
path in between: a file saved again within the delay is never opened. A read
that would start more than `lateness` seconds after it was due expires
unread. The event handler never waits for a read.
"""
from collections import Counter
import heapq
import itertools
import threading
import time


class DeferredSampler:
    def __init__(self, sample, deliver, *, delay, lateness, capacity=5000, clock=time.monotonic):
        self._sample = sample          # path -> EntropySamplingResult
        self._deliver = deliver        # (path, result) -> None, called on the worker thread
        self.delay = delay
        self.lateness = lateness
        self.capacity = capacity
        self._clock = clock
        self._heap = []                # (due, sequence, key)
        self._pending = {}             # key -> (sequence, path, due)
        self._sequence = itertools.count()
        self._condition = threading.Condition()
        self._thread = None
        self._stopping = False
        self.counts = Counter()

    def schedule(self, key, path):
        """Queue a destination; a newer request for the same path replaces an older one."""
        with self._condition:
            if self._stopping:
                self.counts["dropped"] += 1
                return
            if self._pending.pop(key, None) is not None:
                self.counts["superseded"] += 1
            if len(self._pending) >= self.capacity:
                self.counts["dropped"] += 1
                return
            sequence = next(self._sequence)
            due = self._clock() + self.delay
            self._pending[key] = (sequence, path, due)
            heapq.heappush(self._heap, (due, sequence, key))
            self.counts["scheduled"] += 1
            self._condition.notify()

    def touch(self, key):
        """Anything happened to the path: a queued read is no longer about the renamed content."""
        with self._condition:
            if self._pending.pop(key, None) is not None:
                self.counts["superseded"] += 1

    def _take_due(self):
        """Due items still current, oldest first; expired ones are counted and dropped."""
        now = self._clock()
        due = []
        while self._heap and self._heap[0][0] <= now:
            _, sequence, key = heapq.heappop(self._heap)
            item = self._pending.get(key)
            if item is None or item[0] != sequence:
                continue  # superseded or replaced since it was queued
            del self._pending[key]
            if now - item[2] > self.lateness:
                self.counts["expired"] += 1
                continue
            due.append(item[1])
        return due

    def process_due(self):
        """Read and deliver every due item (the worker's step; tests call it directly)."""
        with self._condition:
            paths = self._take_due()
        for path in paths:
            result = self._sample(path)
            with self._condition:
                self.counts[f"sampled_{result.status}"] += 1
            self._deliver(path, result)
        return len(paths)

    def _run(self):
        while True:
            with self._condition:
                if self._stopping:
                    return
                wait = None if not self._heap else max(0.0, self._heap[0][0] - self._clock())
                if wait is None or wait > 0:
                    self._condition.wait(wait)
                    continue
            self.process_due()

    def start(self):
        if self._thread is None:
            self._thread = threading.Thread(target=self._run, name="ransomeye-settled-sampler", daemon=True)
            self._thread.start()

    def stop(self, timeout=10):
        """Stop the worker; whatever is still queued is dropped and counted. Returns the counts."""
        with self._condition:
            self._stopping = True
            self._condition.notify_all()
        if self._thread is not None:
            self._thread.join(timeout)
        with self._condition:
            self.counts["dropped"] += len(self._pending)
            self._pending.clear()
            self._heap.clear()
            return {name: count for name, count in sorted(self.counts.items()) if count}
