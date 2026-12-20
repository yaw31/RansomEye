"""Six behavioural features over (window_end - history, window_end].

Live ingestion uses monotonic time, independent of CSV wall-clock timestamps.
Sampling and CSV writing finish before ingestion; these are observation times,
not kernel event times. Entropy is weighted by successfully sampled block count.
Samples come from MODIFIED events and, under protocol 0.9.1, from SAMPLED
events: settled reads of rename destinations (D-023). SAMPLED events carry
entropy only; the legacy 0.8.0 view ignores them.
"""

from collections import deque
from dataclasses import asdict, dataclass
import math
import ntpath
import threading
import time


FEATURE_NAMES = (
    "mean_sampled_entropy", "modification_rate", "rename_rate",
    "extension_change_rate", "unique_files_affected",
    "max_process_write_io_increase",
)


@dataclass(frozen=True)
class WindowFeatures:
    history_seconds: float
    observed_seconds: float
    window_ready: bool
    mean_sampled_entropy: float | None
    modification_rate: float
    rename_rate: float
    extension_change_rate: float
    unique_files_affected: int
    max_process_write_io_increase: int | None
    event_count: int
    entropy_sample_count: int
    entropy_unavailable_events: int
    entropy_status: str
    process_io_status: str
    process_io_poll_count: int
    process_io_valid_deltas: int
    process_io_unavailable_measurements: int

    def as_record(self):
        return asdict(self)

    def as_features(self):
        """Exactly six ordered inputs; availability metadata stays separate."""
        return {name: getattr(self, name) for name in FEATURE_NAMES}


@dataclass(frozen=True)
class _Observation:
    observed_at: float
    event_type: str
    src_path: str
    dest_path: str
    extension_changed: bool
    entropy: float | None
    sample_count: int
    sampling_requested: bool = False


class RollingWindowBuilder:
    """Thread-safe collector. Rates always use the configured history length.

    Snapshots before a full history are marked window_ready=False. The live
    monitor waits for a full history before writing its first observation.
    Unavailable process I/O is None, distinct from a measured zero-byte increase.
    """

    EVENT_TYPES = frozenset({"CREATED", "MODIFIED", "RENAMED", "DELETED", "SAMPLED"})

    def __init__(self, history_seconds=5.0, *, clock=time.monotonic, process_stale_seconds=2.5):
        if not math.isfinite(history_seconds) or history_seconds <= 0:
            raise ValueError("history_seconds must be finite and positive")
        self.history_seconds = float(history_seconds)
        if not math.isfinite(process_stale_seconds) or process_stale_seconds <= 0:
            raise ValueError("process_stale_seconds must be finite and positive")
        self.process_stale_seconds = process_stale_seconds
        self._clock = clock
        self._started_at = clock()
        self._events = deque()
        self._process_polls = deque()
        self._last_process_poll = None
        self._lock = threading.Lock()

    @staticmethod
    def _path(value):
        return ntpath.normcase(ntpath.normpath(str(value))) if value else ""

    def _prune(self, now):
        cutoff = now - self.history_seconds
        while self._events and self._events[0].observed_at <= cutoff:
            self._events.popleft()
        while self._process_polls and self._process_polls[0][0] <= cutoff:
            self._process_polls.popleft()

    def add_process_poll(self, poll, *, return_ingestion_time=False):
        with self._lock:
            now = self._clock()
            self._prune(now)
            self._process_polls.append((now, poll))
            self._last_process_poll = now
        if return_ingestion_time:
            return now

    def add_event(self, record):
        event_type = record["event_type"]
        if event_type not in self.EVENT_TYPES:
            raise ValueError(f"Unsupported filesystem event: {event_type}")
        src = self._path(record["src_path"])
        dest = self._path(record.get("dest_path", ""))
        if not src or (event_type == "RENAMED" and not dest):
            raise ValueError("Source path and rename destination must be present")
        changed = record.get("extension_changed", False)
        if changed not in (True, False, "True", "False", "true", "false", ""):
            raise ValueError("extension_changed must be a boolean")
        changed = changed is True or changed in ("True", "true")

        entropy = None
        sample_count = 0
        requested = event_type in ("MODIFIED", "SAMPLED")
        if requested and record.get("entropy_status") == "SUCCESS":
            try:
                value = float(record["sampled_entropy"])
                count_value = float(record["entropy_sample_count"])
                if (math.isfinite(value) and 0 <= value <= 8
                        and math.isfinite(count_value) and count_value > 0
                        and count_value.is_integer()):
                    entropy, sample_count = value, int(count_value)
            except (KeyError, ValueError, TypeError, OverflowError):
                pass  # Invalid entropy remains explicitly unavailable.

        with self._lock:
            now = self._clock()
            self._prune(now)
            self._events.append(_Observation(
                now, event_type, src, dest, changed, entropy, sample_count, requested,
            ))

    def _contents(self):
        with self._lock:
            now = self._clock()
            self._prune(now)
            return now, tuple(self._events), tuple(poll for _, poll in self._process_polls), self._last_process_poll

    def snapshot(self, *, return_snapshot_time=False):
        now, events, polls, last_poll = self._contents()
        result = self._features(now, events, polls, last_poll, include_settled=True)
        return (result, now) if return_snapshot_time else result

    def snapshot_views(self):
        """(current, legacy 0.8.0, snapshot time) from the same events at the same moment (D-023)."""
        now, events, polls, last_poll = self._contents()
        return (self._features(now, events, polls, last_poll, include_settled=True),
                self._features(now, events, polls, last_poll, include_settled=False), now)

    def _features(self, now, events, polls, last_poll, *, include_settled):
        totals = {}
        valid_deltas = unavailable_measurements = 0
        for poll in polls:
            for measurement in poll.measurements:
                if measurement.status == "SUCCESS" and measurement.write_bytes_delta is not None:
                    identity = (measurement.pid, measurement.create_time)
                    totals[identity] = totals.get(identity, 0) + measurement.write_bytes_delta
                    valid_deltas += 1
                elif measurement.status not in ("BASELINE", "PROCESS_EXITED"):
                    unavailable_measurements += 1
        max_write = max(totals.values()) if totals else None
        if last_poll is None:
            io_status = "NOT_REQUESTED"
        elif now - last_poll > self.process_stale_seconds:
            io_status, max_write = "STALE", None
        elif not totals:
            io_status = "NO_SAMPLES"
        elif unavailable_measurements:
            io_status = "PARTIAL"
        else:
            io_status = "SUCCESS"

        modifications = sum(e.event_type == "MODIFIED" for e in events)
        renames = sum(e.event_type == "RENAMED" for e in events)
        extension_changes = sum(
            e.event_type == "RENAMED" and e.extension_changed for e in events
        )
        sampled = [e for e in events if e.sampling_requested
                   and (include_settled or e.event_type == "MODIFIED")]
        files = [e for e in events if e.event_type != "SAMPLED"]  # SAMPLED adds entropy only
        samples = sum(e.sample_count for e in sampled)
        unavailable = sum(e.entropy is None for e in sampled)
        mean_entropy = (
            sum(e.entropy * e.sample_count for e in sampled if e.entropy is not None)
            / samples if samples else None
        )
        status = "NO_SAMPLES" if not samples else ("PARTIAL" if unavailable else "SUCCESS")

        # Follow observed rename chains within this window so a -> b -> c is
        # one affected file. Path reuse after deletion/rename creates a new
        # identity. This is path-based inference, not a Windows file-ID sensor.
        paths = {}
        affected = set()
        next_identity = 0
        for event in files:
            if event.src_path not in paths or event.event_type == "CREATED":
                paths[event.src_path] = next_identity
                next_identity += 1
            identity = paths[event.src_path]
            affected.add(identity)
            if event.event_type == "RENAMED":
                paths.pop(event.src_path)
                paths[event.dest_path] = identity
            elif event.event_type == "DELETED":
                paths.pop(event.src_path)

        result = WindowFeatures(
            history_seconds=self.history_seconds,
            observed_seconds=min(self.history_seconds, max(0.0, now - self._started_at)),
            window_ready=now - self._started_at >= self.history_seconds,
            mean_sampled_entropy=mean_entropy,
            modification_rate=modifications / self.history_seconds,
            rename_rate=renames / self.history_seconds,
            extension_change_rate=extension_changes / self.history_seconds,
            unique_files_affected=len(affected),
            max_process_write_io_increase=max_write,
            event_count=len(files),
            entropy_sample_count=samples,
            entropy_unavailable_events=unavailable,
            entropy_status=status,
            process_io_status=io_status,
            process_io_poll_count=len(polls),
            process_io_valid_deltas=valid_deltas,
            process_io_unavailable_measurements=unavailable_measurements,
        )

        return result
