"""Ordered parallel intake of file events (D-091).

Reading a newly written file for its entropy waits for the antivirus scan of that file: about 7 ms on the
development host, against 0.7 ms for a second read. One reader at a time therefore caps the monitor at about
140 files a second, and the stress test (D-090) left it minutes behind above that. Here each event's read runs on a
pool of threads, while a single emitter hands the events on strictly in the order they arrived, so the event log,
the window builder and the detectors see exactly the sequence they saw before, only sooner.

`status()` says how far behind intake is, for the response gate (D-091): the age of the oldest event not yet handed
on, and the longest wait between an event's arrival and its hand-over since the previous call. An event's arrival is
when the monitor read it from Windows, where the observer stamped it, so time spent waiting to be read and in the
observer's queue counts too; stress v3 (Level 2) paused the wrong program while this stage alone showed 4.9 s and
the monitor as a whole was about 13 s behind.
"""
from collections import deque
from concurrent.futures import Future, ThreadPoolExecutor
import threading
import time
import traceback


class OrderedIntake:
    def __init__(self, workers, *, clock=time.monotonic, pool=None):
        if workers < 1:
            raise ValueError('At least one worker is needed')
        self.workers = workers
        self._pool = pool or ThreadPoolExecutor(max_workers=workers, thread_name_prefix='ransomeye-intake')
        self._clock = clock
        self._queue = deque()  # (arrived, future, emit), oldest first
        self._condition = threading.Condition()
        self._closed = False
        self._abandon = False
        self._thread = None
        self._max_delay = 0.0
        self.emitted = 0
        self.errors = 0

    def start(self):
        self._thread = threading.Thread(target=self._run, name='ransomeye-intake-emitter', daemon=True)
        self._thread.start()
        return self

    def submit(self, work, emit, *, arrived=None):
        """Run `work()` on the pool (None: nothing to do), then `emit(result)` in arrival order.

        `arrived` is when the event was read from Windows, on this intake's clock; None means now.
        """
        now = self._clock()
        arrived = now if arrived is None else min(arrived, now)
        if work is None:
            future = Future()
            future.set_result(None)
        else:
            future = self._pool.submit(work)
        with self._condition:
            if self._closed:
                raise RuntimeError('Intake is stopped')
            self._queue.append((arrived, future, emit))
            self._condition.notify_all()

    def _run(self):
        while True:
            with self._condition:
                while not self._queue and not self._closed:
                    self._condition.wait()
                if not self._queue or self._abandon:
                    return
                arrived, future, emit = self._queue[0]
            try:
                emit(future.result())
            except Exception:  # one event's fault must not stop intake
                self.errors += 1
                traceback.print_exc()
            with self._condition:
                if self._queue:
                    self._queue.popleft()
                self._max_delay = max(self._max_delay, self._clock() - arrived)
                self.emitted += 1
                self._condition.notify_all()

    def status(self):
        """How far behind intake is now; resets the longest wait."""
        with self._condition:
            now = self._clock()
            oldest = now - self._queue[0][0] if self._queue else 0.0
            delay, self._max_delay = self._max_delay, 0.0
            return {'workers': self.workers, 'pending': len(self._queue), 'oldest_pending_s': round(oldest, 3),
                    'max_delay_s': round(delay, 3)}

    def drain(self, timeout=None):
        """Wait until every submitted event has been handed on; False on timeout."""
        deadline = None if timeout is None else self._clock() + timeout
        with self._condition:
            while self._queue:
                remaining = None if deadline is None else deadline - self._clock()
                if remaining is not None and remaining <= 0:
                    return False
                self._condition.wait(remaining if remaining is None else min(remaining, 0.1))
        return True

    def stop(self, timeout=30.0):
        """Hand on what is queued (up to `timeout`), then stop; returns how many events were dropped."""
        drained = self.drain(timeout)
        with self._condition:
            self._closed = True
            self._abandon = not drained
            self._condition.notify_all()
        if self._thread is not None:
            self._thread.join(5.0)
        with self._condition:
            dropped = len(self._queue)
            self._queue.clear()
        self._pool.shutdown(wait=False, cancel_futures=True)
        return dropped
