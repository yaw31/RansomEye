"""Read-only current-user process I/O sampling; no attribution or response."""

from dataclasses import dataclass
import math
import os
import time

import psutil


@dataclass(frozen=True)
class ProcessMeasurement:
    pid: int
    create_time: float | None = None
    process_name: str = ""
    executable_path: str = ""
    previous_write_bytes: int | None = None
    write_bytes: int | None = None
    write_bytes_delta: int | None = None
    interval_start: float | None = None
    interval_end: float | None = None
    status: str = "BASELINE"
    metadata_status: str = "SUCCESS"


@dataclass(frozen=True)
class ProcessPoll:
    started_at: float
    completed_at: float
    measurements: tuple[ProcessMeasurement, ...]
    status: str
    excluded_count: int = 0


class ProcessIOMonitor:
    """Compare consecutive readable counters for (PID, creation time).

    The default scope is the account running RansomEye, excluding its own PID
    and Windows Idle/System. Injected readers support deterministic tests.
    A failed read drops that process's baseline. Gaps over max_gap_seconds
    establish a fresh baseline rather than attributing old writes to now.
    """

    def __init__(self, *, username=None, pid_source=psutil.pids,
                 process_factory=psutil.Process, clock=time.monotonic,
                 excluded_pids=None, max_gap_seconds=2.5):
        if not math.isfinite(max_gap_seconds) or max_gap_seconds <= 0:
            raise ValueError("max_gap_seconds must be finite and positive")
        self.max_gap_seconds = max_gap_seconds
        self._pid_source = pid_source
        self._process_factory = process_factory
        self._clock = clock
        self._excluded = {0, 4, os.getpid()} | set(excluded_pids or ())
        self._previous = {}
        self.scope_status = "SUCCESS"
        if username is None:
            try:
                username = process_factory(os.getpid()).username()
            except (psutil.Error, OSError):
                self.scope_status = "SCOPE_UNAVAILABLE"
        self.username = username
        if not username:
            self.scope_status = "SCOPE_UNAVAILABLE"

    @staticmethod
    def _error_status(error):
        if isinstance(error, psutil.AccessDenied):
            return "ACCESS_DENIED"
        if isinstance(error, psutil.NoSuchProcess):
            return "PROCESS_EXITED"
        if isinstance(error, NotImplementedError):
            return "UNSUPPORTED"
        return "OS_ERROR"

    def poll(self):
        started = self._clock()
        if self.scope_status != "SUCCESS":
            self._previous = {}
            return ProcessPoll(started, self._clock(), (), self.scope_status)
        try:
            pids = set(self._pid_source())
        except (psutil.Error, OSError) as error:
            self._previous = {}
            return ProcessPoll(started, self._clock(), (), self._error_status(error))

        current = {}
        measurements = []
        excluded = 0
        for pid in sorted(pids):
            if pid in self._excluded:
                excluded += 1
                continue
            created = None
            name = executable = ""
            metadata_status = "SUCCESS"
            try:
                # Fresh object per poll avoids process_iter's cached identity.
                process = self._process_factory(pid)
                try:
                    proc_user = process.username()
                except (psutil.AccessDenied, psutil.NoSuchProcess, OSError):
                    excluded += 1
                    continue
                if proc_user.casefold() != self.username.casefold():
                    excluded += 1
                    continue
                created = process.create_time()
                if not math.isfinite(created) or created < 0:
                    measurements.append(ProcessMeasurement(pid, status="INVALID_IDENTITY"))
                    continue
                try:
                    name = process.name()
                    executable = process.exe()
                except (psutil.Error, OSError) as error:
                    metadata_status = self._error_status(error)
                written = process.io_counters().write_bytes
                observed = self._clock()
                if not process.is_running():
                    raise psutil.NoSuchProcess(pid)
                if not isinstance(written, int) or isinstance(written, bool) or written < 0:
                    measurements.append(ProcessMeasurement(pid, created, name, executable,
                                                           status="INVALID_COUNTER"))
                    continue
            except (psutil.Error, OSError, NotImplementedError) as error:
                measurements.append(ProcessMeasurement(
                    pid, created, name, executable, status=self._error_status(error),
                    metadata_status=metadata_status,
                ))
                continue

            identity = (pid, created)
            previous = self._previous.get(identity)
            previous_bytes = previous[0] if previous else None
            previous_time = previous[1] if previous else None
            delta = None
            status = "BASELINE"
            if previous is not None:
                if written < previous_bytes:
                    status = "COUNTER_RESET"
                elif observed <= previous_time or observed - previous_time > self.max_gap_seconds:
                    status = "POLL_GAP"
                else:
                    delta = written - previous_bytes
                    status = "SUCCESS"
            current[identity] = (written, observed)
            measurements.append(ProcessMeasurement(
                pid, created, name, executable, previous_bytes, written, delta,
                previous_time, observed, status, metadata_status,
            ))

        # Missing final counters are explicit. Do not retain dead baselines.
        for pid, created in self._previous:
            if pid not in pids:
                measurements.append(ProcessMeasurement(pid, created, status="PROCESS_EXITED"))
        self._previous = current
        successes = sum(m.status == "SUCCESS" for m in measurements)
        if successes:
            status = "SUCCESS" if successes == len(measurements) else "PARTIAL"
        elif measurements and all(m.status == "BASELINE" for m in measurements):
            status = "BASELINE"
        else:
            status = "NO_SAMPLES"
        return ProcessPoll(started, self._clock(), tuple(measurements), status, excluded)
