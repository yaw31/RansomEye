"""Opt-in observed-process research sidecars. No admission or response API.

The strict monitor supplies every poll unchanged. Diagnostics wrap its existing
reads, without retrying them or adding independent process queries.
"""
from collections import Counter, deque
from dataclasses import asdict
import hashlib
import json
import math
from pathlib import Path

from ransom_eye.features.window_builder import FEATURE_NAMES
from ransom_eye.monitoring.process_monitor import ProcessIOMonitor

PROTOCOL = '0.9-observed-experimental.1'


def finite(value):
    return isinstance(value, (int, float)) and not isinstance(value, bool) and math.isfinite(value)


def integer(value):
    return type(value) is int and value >= 0


def error_detail(stage, error):
    return {'stage': stage, 'exception': type(error).__name__,
            'winerror': getattr(error, 'winerror', None), 'errno': getattr(error, 'errno', None)}


class _TracedProcess:
    STAGES = {'username': 'account', 'create_time': 'identity', 'name': 'metadata',
              'exe': 'metadata', 'io_counters': 'counter', 'is_running': 'liveness'}

    def __init__(self, process, trace):
        self.process, self.trace = process, trace

    def __getattr__(self, name):
        method = getattr(self.process, name)
        if name not in self.STAGES:
            return method

        def read(*args, **kwargs):
            try:
                value = method(*args, **kwargs)
            except Exception as error:
                self.trace['errors'].append(error_detail(self.STAGES[name], error))
                raise
            if name == 'username':
                self.trace['account'] = value
            elif name == 'create_time':
                self.trace['create_time'] = value
            elif name == 'is_running':
                self.trace['alive'] = value
            return value
        return read


class DiagnosticProcessMonitor(ProcessIOMonitor):
    """Same reads and ProcessPoll values as the strict monitor, with a side log."""

    def __init__(self, **kwargs):
        import psutil
        self.last_diagnostics = []
        factory = kwargs.pop('process_factory', psutil.Process)
        pid_source = kwargs.pop('pid_source', psutil.pids)

        def process_factory(pid):
            trace = {'pid': pid, 'account': None, 'create_time': None, 'alive': None, 'errors': []}
            self.last_diagnostics.append(trace)
            try:
                return _TracedProcess(factory(pid), trace)
            except Exception as error:
                trace['errors'].append(error_detail('identity', error))
                raise

        def enumerate_pids():
            try:
                return list(pid_source())
            except Exception as error:
                self.last_diagnostics.append({'pid': None, 'errors': [error_detail('enumeration', error)]})
                raise

        super().__init__(process_factory=process_factory, pid_source=enumerate_pids, **kwargs)
        self._initial_diagnostics = self.last_diagnostics
        self.excluded_pids = sorted(self._excluded)

    def poll(self):
        self.last_diagnostics = list(self._initial_diagnostics) if self.scope_status != 'SUCCESS' else []
        return super().poll()


def json_safe(value):
    if isinstance(value, float) and not math.isfinite(value):
        return {'invalid_numeric': repr(value)}
    if isinstance(value, dict):
        return {key: json_safe(item) for key, item in value.items()}
    if isinstance(value, (tuple, list)):
        return [json_safe(item) for item in value]
    return value


class ObservedSidecar:
    """JSONL audit plus bounded rolling observations; strict CSVs are untouched."""

    def __init__(self, path, *, session_id, run_id, history_seconds=5.0,
                 max_gap_seconds=2.5, stale_seconds=2.5, account=None, excluded_pids=()):
        if any(not finite(v) or v <= 0 for v in (history_seconds, max_gap_seconds, stale_seconds)):
            raise ValueError('Positive finite observation timings required')
        self.path = Path(path)
        self.path.parent.mkdir(parents=True, exist_ok=True)
        self.path.open('x', encoding='utf-8').close()
        self.history, self.max_gap, self.stale = history_seconds, max_gap_seconds, stale_seconds
        self.account = account
        self._polls, self._previous, self._ids = deque(), {}, set()
        self._last_ingestion = self._last_window = None
        self._closed = False
        self._digest = hashlib.sha256()
        self._records = 0
        self.configuration = {'record_type': 'CONFIGURATION', 'protocol': PROTOCOL,
                              'strict_protocol': '0.8.0', 'session_id': session_id, 'run_id': run_id,
                              'history_seconds': history_seconds, 'max_gap_seconds': max_gap_seconds,
                              'stale_seconds': stale_seconds, 'feature_order': list(FEATURE_NAMES),
                              'account': account, 'excluded_pids': list(excluded_pids),
                              'membership': 'monotonic_ingestion_endpoints',
                              'population': 'verified_current_account_adjacent_readable_intervals',
                              'training_release': False, 'response_enabled': False,
                              'implementation_sha256': hashlib.sha256(Path(__file__).read_bytes()).hexdigest()}
        self._write(self.configuration)

    def _write(self, record):
        if self._closed:
            raise ValueError('Sidecar already finished')
        payload = (json.dumps(json_safe(record), ensure_ascii=True, allow_nan=False) + '\n').encode('utf-8')
        with self.path.open('ab') as stream:
            stream.write(payload)
        self._digest.update(payload)
        self._records += 1

    def _prune(self, now):
        while self._polls and self._polls[0]['ingested_at'] <= now - self.history:
            self._polls.popleft()

    def add_poll(self, poll, reference, ingested_at, diagnostics):
        if self._closed:
            raise ValueError('Sidecar already finished')
        poll_id = reference['poll_id']
        if (not isinstance(poll_id, str) or not poll_id or poll_id in self._ids
                or not finite(ingested_at) or (self._last_ingestion is not None and ingested_at <= self._last_ingestion)
                or (self._last_window is not None and ingested_at < self._last_window)):
            raise ValueError('Invalid, duplicate or out-of-order poll ingestion')
        self._ids.add(poll_id)
        traces = {}
        corrupt = []
        for item in diagnostics:
            pid = item.get('pid')
            if pid is not None:
                if pid in traces:
                    corrupt.append('DUPLICATE_DIAGNOSTIC_PID')
                traces[pid] = item
        if not (finite(poll.started_at) and finite(poll.completed_at) and poll.started_at <= poll.completed_at <= ingested_at):
            corrupt.append('INVALID_POLL_TIMING')
        current, intervals, scopes = {}, [], Counter()
        seen = set()
        for row in poll.measurements:
            if row.status in {'INVALID_COUNTER', 'INVALID_IDENTITY'}:
                corrupt.append('INVALID_SOURCE_SAMPLE')
            trace = traces.get(row.pid, {})
            owner = trace.get('account')
            scope = ('CURRENT_ACCOUNT' if isinstance(owner, str) and isinstance(self.account, str)
                     and owner.casefold() == self.account.casefold() else
                     'OTHER_ACCOUNT' if isinstance(owner, str) and owner else 'UNKNOWN')
            scopes[scope] += 1
            valid_key = integer(row.pid) and row.pid > 0 and finite(row.create_time) and row.create_time >= 0
            key = (row.pid, row.create_time) if valid_key else None
            if row.pid in seen:
                corrupt.append('DUPLICATE_MEASUREMENT_PID')
            seen.add(row.pid)
            readable = (valid_key and scope == 'CURRENT_ACCOUNT' and trace.get('create_time') == row.create_time
                        and trace.get('alive') is True and integer(row.write_bytes)
                        and finite(row.interval_end) and poll.started_at <= row.interval_end <= poll.completed_at)
            if row.status in {'BASELINE', 'SUCCESS', 'COUNTER_RESET', 'POLL_GAP'}:
                if not readable:
                    corrupt.append('INVALID_READABLE_SAMPLE')
                    continue
                current[key] = (row.write_bytes, row.interval_end)
            if row.status == 'SUCCESS':
                previous = self._previous.get(key)
                valid = (readable and integer(row.previous_write_bytes) and integer(row.write_bytes_delta)
                         and finite(row.interval_start) and finite(row.interval_end)
                         and 0 < row.interval_end - row.interval_start <= self.max_gap
                         and previous == (row.previous_write_bytes, row.interval_start)
                         and row.write_bytes - row.previous_write_bytes == row.write_bytes_delta)
                if not valid:
                    corrupt.append('UNVERIFIED_SUCCESS_DELTA')
                else:
                    intervals.append({'pid': row.pid, 'create_time': row.create_time,
                                      'start': row.interval_start, 'end': row.interval_end,
                                      'write_bytes_delta': row.write_bytes_delta})
        # Any structurally corrupt poll invalidates adjacency for the next poll.
        self._previous = {} if corrupt else current
        errors = [e for item in diagnostics for e in item.get('errors', [])]
        status_counts = dict(Counter(row.status for row in poll.measurements))
        item = {'record_type': 'POLL', 'poll_id': poll_id, 'ingested_at': ingested_at,
                'strict_poll': asdict(poll), 'diagnostics': diagnostics, 'scope_counts': dict(scopes),
                'other_account_exclusions': sum(isinstance(t.get('account'), str) and bool(t['account']) and
                    isinstance(self.account, str) and t['account'].casefold() != self.account.casefold() for t in diagnostics),
                'verified_intervals': intervals, 'corrupt_reasons': sorted(set(corrupt)),
                'has_gaps': bool(poll.status != 'SUCCESS' or errors or corrupt or
                                 any(row.status != 'SUCCESS' for row in poll.measurements)),
                'status_counts': status_counts}
        self._write(item)
        self._polls.append(item)
        self._last_ingestion = ingested_at
        self._prune(ingested_at)

    def add_window(self, strict_record, snapshot_at):
        if (not finite(snapshot_at) or (self._last_ingestion is not None and snapshot_at < self._last_ingestion)
                or (self._last_window is not None and snapshot_at <= self._last_window)):
            raise ValueError('Invalid or out-of-order snapshot endpoint')
        if strict_record['session_id'] != self.configuration['session_id'] or strict_record['run_id'] != self.configuration['run_id']:
            raise ValueError('Window provenance does not match this session')
        self._prune(snapshot_at)
        polls = list(self._polls)
        corrupt = sorted({reason for p in polls for reason in p['corrupt_reasons']})
        totals, support = Counter(), {}
        for poll in polls:
            for interval in poll['verified_intervals']:
                key = (interval['pid'], interval['create_time'])
                totals[key] += interval['write_bytes_delta']
                support.setdefault(key, []).append({**interval, 'poll_id': poll['poll_id'],
                                                   'ingested_at': poll['ingested_at'],
                                                   'crosses_window_start': interval['start'] < snapshot_at - self.history})
        status = 'VALID_OBSERVED'
        if corrupt:
            status = 'CORRUPT'
        elif self._last_ingestion is None:
            status = 'NOT_REQUESTED'
        elif snapshot_at - self._last_ingestion > self.stale:
            status = 'STALE'
        elif not totals:
            status = 'NO_SAMPLES'
        elif strict_record['window_ready'] is not True:
            status = 'INCOMPLETE_HISTORY'
        maximum = max(totals.values()) if status == 'VALID_OBSERVED' else None
        coverage = 'INCOMPLETE' if (status != 'VALID_OBSERVED' or any(p['has_gaps'] for p in polls)) else 'NO_DETECTED_GAPS_IN_ENUMERATED_SAMPLES'
        features = {name: strict_record[name] for name in FEATURE_NAMES}
        features[FEATURE_NAMES[-1]] = maximum
        record = {'record_type': 'WINDOW', 'protocol': PROTOCOL, 'window_id': strict_record['window_id'],
                  'session_id': strict_record['session_id'], 'run_id': strict_record['run_id'],
                  'window_start_monotonic': snapshot_at - self.history, 'window_end_monotonic': snapshot_at,
                  'poll_ids': [p['poll_id'] for p in polls], 'features': features,
                  'observed_metric_status': status, 'coverage_status': coverage,
                  'total_machine_coverage': 'UNKNOWN', 'corrupt_reasons': corrupt,
                  'identity_interval_support': [{'pid': k[0], 'create_time': k[1], 'observed_bytes': totals[k],
                                                 'intervals': values} for k, values in sorted(support.items())],
                  'strict_record': strict_record, 'training_release': False, 'response_enabled': False}
        self._write(record)
        self._last_window = snapshot_at
        return record

    def finish(self, outcome):
        if outcome not in {'COMPLETED', 'STOPPED', 'FAILED'}:
            raise ValueError('Invalid completion status')
        self._write({'record_type': 'END', 'outcome': outcome, 'preceding_records': self._records,
                     'preceding_bytes_sha256': self._digest.hexdigest(), 'training_release': False})
        self._closed = True
