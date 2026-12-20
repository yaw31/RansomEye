"""Rank observed account-scoped writes without claiming file-to-process causality."""
from collections import deque
from dataclasses import asdict, dataclass, replace
import math
import ntpath
import os
import time

PROTECTED_NAMES = frozenset({'system', 'registry', 'smss.exe', 'csrss.exe', 'wininit.exe',
                             'winlogon.exe', 'services.exe', 'lsass.exe'})


def path_key(path):
    return ntpath.normcase(ntpath.normpath(path))


@dataclass(frozen=True)
class Identity:
    pid: int
    create_time: float
    executable_path: str

    def __post_init__(self):
        if (type(self.pid) is not int or self.pid <= 4 or type(self.create_time) not in (float, int)
                or not math.isfinite(self.create_time) or self.create_time <= 0 or
                not isinstance(self.executable_path, str) or not ntpath.isabs(self.executable_path)
                or not ntpath.basename(self.executable_path)):
            raise ValueError('PID, creation time and absolute executable path are required')

    def matches(self, other):
        return (self.pid == other.pid and self.create_time == other.create_time
                and path_key(self.executable_path) == path_key(other.executable_path))


class CandidateTracker:
    MAX_POLLS = 16
    MAX_MEASUREMENTS = 4096

    def __init__(self, history_seconds=5, *, clock=time.monotonic, excluded_pids=(), skipped=frozenset):
        if not math.isfinite(history_seconds) or not 0 < history_seconds <= 5:
            raise ValueError('Candidate history must be in (0, 5] seconds')
        self.history = history_seconds
        self.clock = clock
        self.excluded = {0, 4, os.getpid(), *excluded_pids}
        self.skipped = skipped  # D-034: (PID, start time) of RansomEye's own desktops, read each window
        self.polls = deque()
        self.dropped_at = None
        self.last_observed = None

    def _expire(self, now):
        while self.polls and self.polls[0][0] <= now - self.history:
            self.polls.popleft()

    def receive(self, poll, reference):
        now = self.clock(); self._expire(now)
        if not isinstance(reference.get('poll_id'), str) or not reference['poll_id']:
            raise ValueError('Persisted poll identity is required')
        if any(ref['poll_id'] == reference['poll_id'] for _, _, ref in self.polls):
            raise ValueError('Duplicate process poll')
        if len(self.polls) >= self.MAX_POLLS:
            self.polls.popleft(); self.dropped_at = now
        if len(poll.measurements) > self.MAX_MEASUREMENTS:
            poll=replace(poll,measurements=poll.measurements[:self.MAX_MEASUREMENTS],status='PARTIAL')
            self.dropped_at=now
        self.polls.append((now, poll, dict(reference)))
        self.last_observed = now

    def evaluate(self, window_id):
        now = self.clock(); self._expire(now)
        totals = {}; latest = {}; invalid = 0; excluded = 0; reasons = []; skipped = self.skipped()
        if self.dropped_at is not None and self.dropped_at > now - self.history:
            reasons.append('Candidate poll buffer overflow')
        if self.last_observed is None or now - self.last_observed > 2.5:
            reasons.append('Process observations unavailable or stale')
        for _, poll, reference in self.polls:
            if poll.status != 'SUCCESS':
                reasons.append('Incomplete account process coverage: ' + poll.status)
            if len(poll.measurements) > self.MAX_MEASUREMENTS:
                reasons.append('Process measurement limit exceeded')
            for m in poll.measurements[:self.MAX_MEASUREMENTS]:
                if (m.pid in self.excluded or m.process_name.casefold() in PROTECTED_NAMES
                        or (m.pid, m.create_time) in skipped):
                    excluded += 1; continue
                latest[m.pid] = (m.create_time, m.status, m.metadata_status)
                try:
                    identity = Identity(m.pid, m.create_time, m.executable_path)
                    if (m.status != 'SUCCESS' or m.metadata_status != 'SUCCESS' or
                            type(m.write_bytes_delta) is not int or m.write_bytes_delta < 0 or
                            any(type(v) not in (int, float) or not math.isfinite(v) for v in (m.interval_start, m.interval_end)) or
                            not 0 < m.interval_end - m.interval_start <= 2.5 or m.interval_end > now or now - m.interval_end > self.history):
                        raise ValueError('Unavailable or stale measurement')
                except (ValueError, TypeError):
                    invalid += 1; continue
                key = (identity.pid, identity.create_time)
                prior = totals.get(key)
                if prior and (not identity.matches(Identity(**prior['identity'])) or m.interval_start < prior['interval_end']):
                    prior['invalid'] = True; invalid += 1; continue
                if prior is None:
                    prior = totals[key] = {'identity':asdict(identity), 'process_name':m.process_name,
                        'observed_write_bytes':0, 'valid_intervals':0, 'interval_end':m.interval_end,
                        'poll_ids':[], 'invalid':False}
                prior['observed_write_bytes'] += m.write_bytes_delta
                prior['valid_intervals'] += 1
                prior['interval_end'] = m.interval_end
                prior['poll_ids'].append(reference['poll_id'])
        candidates = [value for value in totals.values() if not value.pop('invalid') and value['observed_write_bytes'] > 0
                      and now - value['interval_end'] <= 2.5 and latest[value['identity']['pid']] ==
                      (value['identity']['create_time'], 'SUCCESS', 'SUCCESS')]
        candidates.sort(key=lambda value:(-value['observed_write_bytes'], value['identity']['pid'], value['identity']['create_time']))
        if invalid:
            reasons.append(f'{invalid} measurements lack usable identity, metadata or valid recent intervals')
        tied = len(candidates) > 1 and candidates[0]['observed_write_bytes'] == candidates[1]['observed_write_bytes']
        stale = self.last_observed is None or now - self.last_observed > 2.5
        top = None if tied or stale or not candidates else candidates[0]
        if tied:reasons.append('Highest observed write count is tied')
        reasons.append('Account-scoped write ranking is not evidence that a process changed a watched file')
        return {'status':'AMBIGUOUS' if tied else 'UNAVAILABLE' if top is None else 'RANKED_LOW_CONFIDENCE',
                'version':'attribution-0.1', 'window_id':window_id, 'candidate':top,
                'candidates':candidates[:10], 'candidate_count':len(candidates), 'confidence':'LOW' if top else 'NONE',
                'confidence_probability':None, 'file_link':None, 'automatic_response_eligible':False,
                'coverage':'INCOMPLETE' if len(reasons)>1 else 'AVAILABLE_OBSERVED_INTERVALS',
                'invalid_measurements':invalid, 'excluded_measurements':excluded,
                'observed_at_monotonic':now, 'history_seconds':self.history,
                'reasons':list(dict.fromkeys(reasons))}
