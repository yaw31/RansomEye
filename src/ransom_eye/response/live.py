"""Gated automatic suspension of a live process (D-007, D-008).

Every condition must hold, otherwise nothing is attempted:
- ML evidence: an admissible window scored at or above the validated
  Malicious threshold, or, when the window also has a clue (below), at or
  above the fixed Suspicious level of 0.5 (D-051). Static matches or threat
  state alone never suffice.
- Corroboration: a non-fixture decoy, ransom-note or recovery finding in this
  window. Persistence (ML evidence in N consecutive windows) is recorded as
  an alert but never suspends on its own (D-008: it suspended a legitimate
  encryption workload in the Phase 4 VM check), except with a model validated
  for it (D-044): then ML evidence in 3 consecutive windows, with the same
  dominant writer at the strict floor in all three and at least 10 existing
  files deleted or renamed away in the current window (D-045), may stand in
  for corroboration. D-097 (user, 7 December): that path acts. A Malicious
  check had paused nothing without a clue; in the recorded Phase 5e and
  stress runs it would have paused no benign workload (9,680 benign windows
  and the idle hour). The D-045 VM hard negative it still meets, a script
  atomically re-saving 2,000 photos, is a stated limit: the pause is
  recoverable (resume, Trust list) and verified like any other.
- A confident candidate: the same process identity is the dominant observed
  writer in each of the windows the decision rests on. This is a dominance
  heuristic, not file-to-process causality. When the current window is
  corroborated the byte floor is lower (D-009), so slow, throttled
  encryption can still be attributed; the dominance ratio is unchanged.
- A non-protected process of the same account (not RansomEye or its
  ancestors, not a Windows system process). Writers whose exact executable
  is on the administrator's trust list are skipped (D-017).
- Automatic response enabled by an administrator.
The decision is computed and recorded even when automatic response is off,
so would-be suspensions can be counted without acting.

Every suspension is then verified (D-010). After a grace period that lets the
window history drain, the next scored windows are checked: if ML evidence
continues (3 of the next 10), the suspended process was not the encryptor, so it
is resumed and excluded from candidacy for a while. Otherwise it stays
suspended. Windows without a model score decide nothing.

D-011: no new suspension while another one's verification is pending, so
each verification judges one suspension (a second suspension during the
check had masked a wrong first pick). If windows stop arriving for a few seconds (a
stalled monitor), pending verifications restart their grace period, so a
processed backlog cannot count as continuing activity. Console hosts are
protected: suspending one froze the monitor that prints to it.

D-091 (stress test, D-090): while the monitor's event intake is more than a
few seconds behind, nothing is paused (MONITOR_BEHIND): a clue that arrives
late would otherwise pause whichever program is writing by then, and pending
verifications restart as after a stall. After a pause, activity counts as
continuing only if it still looks like encryption (existing files destroyed,
a clue, or sampled entropy at or above a floor, or entropy unavailable), so
another program's high score on ordinary files no longer undoes a correct
pause.
"""
from collections import deque
from dataclasses import asdict
import math
import os
import sqlite3
import time
import uuid

import psutil

from .attribution import Identity, PROTECTED_NAMES, path_key

POLICY = {'version': 'response-live-1.1', 'persistence_windows': 3, 'corroboration_windows': 2,
          'dominance_ratio': 2.0, 'min_candidate_bytes': 256 * 1024,
          'corroborated_min_candidate_bytes': 32 * 1024,
          # D-051: with a clue (decoy, ransom note or recovery) in the window, ML at the Suspicious level is enough.
          # Fixed, not the sensitivity's threshold; checked offline on 67 benign runs and 14 days of VM windows.
          'corroborated_ml_threshold': 0.5,
          # D-044: 'off', 'record' (would-pause recorded only) or 'act'; only with a model listed below,
          # by manifest SHA-256, whose validation supports it. D-097: 'act' (it was 'record').
          'persistence_pause': 'act',
          'persistence_models': ('1f58a8bf704477cc10725152bbff57b475412922c75fe9fe75c12bd7b10f7e68',),  # D-038
          # D-045: bulk copying and unpacking also hold ML >= 0.8 for many windows; they create files,
          # while encryption that renames or deletes the originals destroys existing ones.
          'persistence_min_destroyed': 10,
          # D-010: in VM checks 1-3 ML evidence lasted at most 6.8 s after a correct suspension,
          # and continuing slow encryption had at least 4 ML windows in any 10.
          'verify_grace_seconds': 8.0, 'verify_span_windows': 10, 'verify_continued_windows': 3,
          'resume_exclusion_seconds': 60.0,
          # D-011: windows normally arrive every second; a longer gap means the monitor stalled.
          'stall_reset_seconds': 3.0,
          # D-091: events older than the five-second window history describe activity the current attribution
          # no longer matches, so the gate does not act on them.
          'max_intake_delay_seconds': 5.0,
          # D-091: ordinary text samples about 4.5 bits per byte; every Phase 5d attack alert window was 5.8 or more.
          'verify_continued_entropy': 5.5}
VERIFY_ACTOR = 'automatic-verification'
LIVE_PROTECTED_NAMES = PROTECTED_NAMES | frozenset({
    'explorer.exe', 'svchost.exe', 'dwm.exe', 'sihost.exe', 'taskhostw.exe', 'ctfmon.exe',
    'runtimebroker.exe', 'searchhost.exe', 'startmenuexperiencehost.exe', 'shellexperiencehost.exe',
    'msmpeng.exe', 'conhost.exe', 'fontdrvhost.exe', 'spoolsv.exe', 'lsaiso.exe', 'audiodg.exe',
    'securityhealthservice.exe', 'textinputhost.exe',
    # D-011: console hosts render RansomEye's own output; suspending one stalls the monitor.
    'openconsole.exe', 'windowsterminal.exe'})
CORROBORATING = ('decoy', 'ransom_note', 'recovery')


def _system_root():
    return path_key(os.environ.get('SystemRoot', r'C:\Windows'))


def _ancestry(pid, process_factory):
    chain = set()
    try:
        process = process_factory(pid)
        while process is not None and process.pid not in chain:
            chain.add(process.pid)
            process = process.parent()
    except (psutil.Error, OSError):
        pass
    return chain


def admin_resumed(journal):
    """D-099: (pid, create_time) of every program resumed from outside the gate (an administrator, D-041/D-060), from
    the journal's results. RansomEye's own verification resumes (D-010) are not decisions about the program."""
    try:
        rows = journal.rows()
    except (OSError, ValueError, sqlite3.Error):
        return set()
    allowed = set()
    for row in rows:
        payload = row['payload']
        identity = payload.get('identity') or {}
        if (row['phase'] == 'RESULT' and payload.get('action') == 'resume' and payload.get('status') == 'RESUMED'
                and payload.get('actor') != VERIFY_ACTOR and 'pid' in identity):
            allowed.add((identity['pid'], identity.get('create_time')))
    return allowed


class LiveResponder:
    def __init__(self, journal, *, enabled, enabled_by=None, clock=time.monotonic,
                 process_factory=psutil.Process, own_pid=None, policy=POLICY, desktops=frozenset):
        if enabled and not enabled_by:
            raise ValueError('Automatic response must record which administrator enabled it')
        self.journal, self.enabled, self.enabled_by = journal, bool(enabled), enabled_by
        self.desktops = desktops  # D-034: RansomEye's own desktops are never paused, however the monitor started
        self.clock, self.process_factory, self.policy = clock, process_factory, dict(policy)
        self.own_pid = os.getpid() if own_pid is None else own_pid
        self.protected_pids = _ancestry(self.own_pid, process_factory) | {0, 4, self.own_pid}
        self.account = process_factory(self.own_pid).username()
        self.history = deque(maxlen=max(policy['persistence_windows'], policy['corroboration_windows']))
        self.suspended = {}
        self.pending = {}   # suspension request ID -> verification state (D-010)
        self.excluded = {}  # (pid, create_time) -> clock time the exclusion ends
        # D-099: programs an administrator resumed, read back from the journal so a restart keeps them.
        self.allowed = admin_resumed(journal)
        self.last_window_at = None

    @staticmethod
    def _ml_at(evidence, threshold):
        """An admissible ensemble score (validated, non-provisional, finite) at or above the threshold."""
        model, fusion = evidence.get('model') or {}, evidence.get('fusion') or {}
        probability = model.get('ensemble_probability')
        return (model.get('status') == 'AVAILABLE' and fusion.get('provisional') is False
                and type(probability) in (int, float) and math.isfinite(probability)
                and probability >= threshold)

    @staticmethod
    def _ml(evidence):
        return LiveResponder._ml_at(evidence, (evidence.get('fusion') or {}).get('high_threshold', math.inf))

    def _persistence_model(self, evidence):
        """Whether this window's model is validated for the persistence path (D-044)."""
        diagnostics = (evidence.get('model') or {}).get('diagnostics') or {}
        return (self.policy.get('persistence_pause', 'off') != 'off'
                and diagnostics.get('manifest_sha256') in self.policy.get('persistence_models', ()))

    @staticmethod
    def _corroborated(evidence):
        detectors = evidence.get('detectors') or {}
        return any(detectors.get(name, {}).get('status') in ('OK', 'PARTIAL')
                   and any(f.get('fixture') is False for f in detectors[name].get('findings', []))
                   for name in CORROBORATING)

    def _dominant(self, attribution, floor):
        candidates = (attribution or {}).get('candidates') or []
        if not candidates or attribution.get('status') != 'RANKED_LOW_CONFIDENCE':
            return None
        top = candidates[0]
        second = candidates[1]['observed_write_bytes'] if len(candidates) > 1 else 0
        if (top['observed_write_bytes'] < floor
                or top['observed_write_bytes'] < self.policy['dominance_ratio'] * second):
            return None
        return top

    @staticmethod
    def _key(top):
        return (top['identity']['pid'], top['identity']['create_time']) if top else None

    def _without_excluded(self, attribution, now):
        """Drop candidates resumed after a failed verification, until their exclusion ends,
        and writers whose exact executable an administrator trusted (D-017)."""
        self.excluded = {key: until for key, until in self.excluded.items() if until > now}
        if not attribution:
            return attribution
        candidates = [c for c in attribution.get('candidates') or [] if self._key(c) not in self.excluded
                      and (c.get('trust') or {}).get('status') != 'TRUSTED']
        return dict(attribution, candidates=candidates)

    @staticmethod
    def _trusted(attribution):
        return [{'pid': c['identity']['pid'], 'create_time': c['identity']['create_time'],
                 'entry_id': c['trust'].get('entry_id')}
                for c in (attribution or {}).get('candidates') or [] if (c.get('trust') or {}).get('status') == 'TRUSTED']

    def _behind(self, evidence):
        """Whether the monitor's event intake is too far behind for this window to justify a pause (D-091)."""
        intake = evidence.get('intake') or {}
        delays = [value for value in (intake.get('oldest_pending_s'), intake.get('max_delay_s'))
                  if type(value) in (int, float) and math.isfinite(value)]
        return bool(delays) and max(delays) > self.policy.get('max_intake_delay_seconds', math.inf)

    def _still_encrypting(self, evidence):
        """After a pause, whether this window's activity still looks like encryption (D-091)."""
        if ((evidence.get('destruction') or {}).get('existing_files_destroyed') or 0) > 0:
            return True
        if self._corroborated(evidence):
            return True
        entropy = (evidence.get('features') or {}).get('mean_sampled_entropy')
        return (type(entropy) not in (int, float) or not math.isfinite(entropy)
                or entropy >= self.policy.get('verify_continued_entropy', 0.0))

    def _verify(self, evidence, now, behind=False):
        """Resolve pending suspensions from this window's ML evidence."""
        stalled = (self.last_window_at is not None
                   and now - self.last_window_at > self.policy['stall_reset_seconds'])
        self.last_window_at = now
        scored = (evidence.get('model') or {}).get('status') == 'AVAILABLE'
        ml, records = self._ml(evidence) and self._still_encrypting(evidence), []
        needed, span = self.policy['verify_continued_windows'], self.policy['verify_span_windows']
        for request_id, item in list(self.pending.items()):
            if stalled or behind:
                # Windows after a stall, or while intake is behind, carry the monitor's backlog: start again.
                item.update(suspended_at=now, continued=0, stopped=0, grace_restarts=item['grace_restarts'] + 1)
            # During the grace period the window history still holds the pre-suspension activity.
            if scored and now - item['suspended_at'] > self.policy['verify_grace_seconds']:
                item['continued' if ml else 'stopped'] += 1
            record = {'suspension_id': request_id, 'identity': item['identity'],
                      'continued_windows': item['continued'], 'stopped_windows': item['stopped'],
                      'grace_restarts': item['grace_restarts']}
            if item['continued'] >= needed:
                status = 'ACTIVITY_CONTINUED'
            elif item['stopped'] > span - needed:
                status = 'ACTIVITY_STOPPED'
            else:
                records.append(dict(record, status='PENDING'))
                continue
            del self.pending[request_id]
            record['status'] = status
            if status == 'ACTIVITY_CONTINUED':
                # Not the encryptor: resume it, and keep the gate from picking it straight back.
                self.excluded[item['key']] = now + self.policy['resume_exclusion_seconds']
                result = resume(self.journal, request_id, actor=VERIFY_ACTOR,
                                process_factory=self.process_factory, trigger='ACTIVITY_CONTINUED')
                if result['status'] == 'RESUMED':
                    self.suspended.pop(item['key'], None)
                record['resume'] = {'request_id': result['request_id'], 'status': result['status']}
            records.append(record)
        return records

    def _resumed_elsewhere(self, now):
        """D-075: programs this service paused that were resumed outside the gate (an administrator on Response,
        D-041/D-060), read from the journal both write. They are no longer held, verified or reported as paused;
        like a program verification resumed, each is then skipped for resume_exclusion_seconds, so the evidence
        that paused it does not pause it again at once. A later clue can pause it again."""
        if not self.suspended:
            return []
        try:
            done = {(row['payload'].get('suspension_id'), row['payload'].get('action')) for row in self.journal.rows()
                    if row['phase'] == 'RESULT' and (row['payload'].get('action'), row['payload'].get('status'))
                    in (('resume', 'RESUMED'), ('terminate', 'TERMINATED'))}
        except (OSError, ValueError, sqlite3.Error):
            return []  # read again at the next window
        noticed = []
        for key, request_id in list(self.suspended.items()):
            ended = (request_id, 'terminate') in done  # D-077: an administrator ended it; nothing is left to hold
            if ended or (request_id, 'resume') in done:
                del self.suspended[key]
                self.pending.pop(request_id, None)
                if not ended:
                    self.excluded[key] = now + self.policy['resume_exclusion_seconds']
                    self.allowed.add(key)  # D-099: the administrator's decision outlasts the minute
                noticed.append({'suspension_id': request_id, 'pid': key[0], 'create_time': key[1],
                                'action': 'terminate' if ended else 'resume'})
        return noticed

    def _protection(self, identity):
        """Reason the live process may not be suspended, or None."""
        if identity.pid in self.protected_pids or (identity.pid, identity.create_time) in self.desktops():
            return 'PROTECTED_RANSOMEYE_PROCESS'
        return protection_reason(identity, process_factory=self.process_factory, account=self.account)

    def consider(self, evidence):
        started = self.clock()
        resumed_elsewhere = self._resumed_elsewhere(started)  # before verification, which must not count them
        behind = self._behind(evidence)
        verification = self._verify(evidence, started, behind)
        attribution = self._without_excluded(evidence.get('attribution') or {}, started)
        ml, corroborated = self._ml(evidence), self._corroborated(evidence)
        # With a clue in this window, a score at the fixed Suspicious level is enough ML evidence. It is a
        # policy constant, so the sensitivity setting never moves the gate. Persistence still needs the Malicious level.
        clue_ml = ml or self._ml_at(evidence, self.policy.get('corroborated_ml_threshold', math.inf))
        strict =self._dominant(attribution, self.policy['min_candidate_bytes'])
        relaxed = self._dominant(attribution, self.policy['corroborated_min_candidate_bytes'])
        self.history.append((ml, self._key(strict), self._key(relaxed)))
        recent = list(self.history)
        persistent = (len(recent) >= self.policy['persistence_windows']
                      and all(m for m, _, _ in recent[-self.policy['persistence_windows']:]))
        # Lower floor only when this window is corroborated.
        top, column = (relaxed, 2) if corroborated else (strict, 1)
        key = self._key(top)
        # With a validated model, sustained ML evidence may stand in for corroboration; the writer
        # must then hold at the strict floor across all the persistent windows, not just the last two.
        destroyed = (evidence.get('destruction') or {}).get('existing_files_destroyed') or 0
        sustained = (not corroborated and persistent and self._persistence_model(evidence)
                     and destroyed >= self.policy.get('persistence_min_destroyed', math.inf))
        path = 'corroboration' if clue_ml and corroborated else 'persistence' if sustained else None
        needed = self.policy['persistence_windows' if sustained else 'corroboration_windows']
        reasons = []
        if not (clue_ml if corroborated else ml):
            reasons.append('NO_ML_EVIDENCE')
        if not corroborated and not sustained:
            # Without a validated model, persistence alone stays an alert; it is recorded below.
            reasons.append('PERSISTENT_ML_WITHOUT_CORROBORATION' if persistent else 'NO_CORROBORATION')
        stable = (key is not None and len(recent) >= needed
                  and all(entry[column] == key for entry in recent[-needed:]))
        if not stable:
            reasons.append('NO_CONFIDENT_CANDIDATE')
        identity = None
        if top:
            try:
                identity = Identity(**top['identity'])
            except (TypeError, ValueError):
                reasons.append('INVALID_PROCESS_IDENTITY')
        if identity and not reasons:
            protection = self._protection(identity)
            if protection:
                reasons.append(protection)
        if key in self.suspended:
            reasons.append('ALREADY_SUSPENDED_BY_SERVICE')
        if self.pending:
            # One suspension at a time, so its verification judges it alone.
            reasons.append('VERIFICATION_PENDING')
        if behind:
            # A late clue would pause whoever is writing now, not the program that caused it.
            reasons.append('MONITOR_BEHIND')
        if path == 'persistence' and key in self.allowed:
            # An administrator resumed this program, so sustained Malicious checks alone
            # do not pause it again; a clue still can.
            reasons.append('RESUMED_BY_ADMINISTRATOR')
        if path == 'persistence' and self.policy.get('persistence_pause') == 'record':
            reasons.append('PERSISTENCE_RECORD_ONLY')  # record mode: a would-pause is only recorded
        if not self.enabled:
            reasons.append('AUTOMATIC_RESPONSE_DISABLED')
        decision = {'policy_version': self.policy['version'], 'policy': self.policy,
                    'path': path, 'ml_evidence': ml, 'corroborated': corroborated, 'persistent': persistent,
                    'ml_level': 'MALICIOUS' if ml else 'SUSPICIOUS' if clue_ml else 'NONE',
                    'existing_files_destroyed': destroyed, 'intake': evidence.get('intake'),
                    'candidate': top, 'candidate_confidence': 'DOMINANT_PERSISTENT_WRITER' if stable else 'NONE',
                    'candidate_floor_bytes': self.policy['corroborated_min_candidate_bytes' if corroborated
                                                         else 'min_candidate_bytes'],
                    'enabled': self.enabled, 'enabled_by': self.enabled_by, 'window_id': evidence.get('window_id'),
                    'verification': verification,
                    'excluded_candidates': [{'pid': pid, 'create_time': created} for pid, created in self.excluded],
                    'resumed_candidates': [{'pid': c['identity']['pid'], 'create_time': c['identity']['create_time']}
                                           for c in (evidence.get('attribution') or {}).get('candidates') or []
                                           if self._key(c) in self.allowed],  # only this window's writers
                    'trusted_candidates': self._trusted(evidence.get('attribution'))}
        if resumed_elsewhere:
            decision['resumed_elsewhere'] = resumed_elsewhere  # the window in which the gate noticed it
        would_act = not [r for r in reasons if r not in ('AUTOMATIC_RESPONSE_DISABLED', 'PERSISTENCE_RECORD_ONLY')]
        if reasons:
            return dict(decision, status='NOT_ATTEMPTED', authorized=False, would_suspend=would_act,
                        reason_codes=reasons, reason='; '.join(reasons))
        request_id = str(uuid.uuid4())
        payload = dict(decision, action='suspend', identity=asdict(identity), scope='LIVE_PROCESS')
        # No OS change happens unless the intent is durably recorded first.
        self.journal.append(request_id, 'INTENT', payload)
        try:
            process = self.process_factory(identity.pid)
            if not identity.matches(Identity(process.pid, process.create_time(), process.exe())):
                raise ValueError('Process identity changed before suspension')
            process.suspend()
            verified = process.status() == psutil.STATUS_STOPPED
            status, reason = 'SUSPENDED', ('OS suspend completed and the process reports stopped.' if verified
                                           else 'OS suspend completed; stopped state not yet reported.')
            self.suspended[key] = request_id
            self.pending[request_id] = {'key': key, 'identity': asdict(identity), 'suspended_at': self.clock(),
                                        'continued': 0, 'stopped': 0, 'grace_restarts': 0}
        except psutil.AccessDenied as exc:
            status, reason = 'DENIED', str(exc)
        except (psutil.Error, OSError, ValueError) as exc:
            status, reason = 'FAILED', str(exc)
        result = dict(payload, request_id=request_id, status=status, reason=reason, authorized=True,
                      would_suspend=True, reason_codes=[], elapsed_ms=(self.clock() - started) * 1000)
        self.journal.append(request_id, 'RESULT', result)
        return result


def protection_reason(identity, *, process_factory=psutil.Process, account=None, protected_pids=()):
    """Why a live process may not be paused, or None; shared by the gate and the manual pause (D-046)."""
    if identity.pid in protected_pids:
        return 'PROTECTED_RANSOMEYE_PROCESS'
    try:
        process = process_factory(identity.pid)
        current = Identity(process.pid, process.create_time(), process.exe())
        if not identity.matches(current):
            return 'PROCESS_IDENTITY_CHANGED'
        if account is not None and process.username().casefold() != account.casefold():
            return 'DIFFERENT_ACCOUNT'
        if process.name().casefold() in LIVE_PROTECTED_NAMES:
            return 'PROTECTED_PROCESS_NAME'
        if path_key(current.executable_path).startswith(_system_root() + '\\'):
            return 'PROTECTED_SYSTEM_EXECUTABLE'
        if process.status() == psutil.STATUS_STOPPED:
            return 'ALREADY_SUSPENDED'
    except psutil.AccessDenied:
        return 'PROCESS_ACCESS_DENIED'
    except (psutil.Error, OSError, ValueError):
        return 'PROCESS_UNAVAILABLE'
    return None


def suspend_manual(journal, identity, *, actor, window_id, account, protected_pids, process_factory=psutil.Process):
    """An administrator's pause of the program an alert names (D-046), journalled like the gate's.

    The gate's protection checks run first; a refusal changes nothing and journals nothing. The intent is recorded
    before the OS call, and the identity is checked again just before it."""
    reason = protection_reason(identity, process_factory=process_factory, account=account, protected_pids=protected_pids)
    if reason:
        return {'action': 'suspend', 'status': 'REFUSED', 'reason': reason, 'identity': asdict(identity)}
    request_id = str(uuid.uuid4())
    payload = {'action': 'suspend', 'trigger': 'MANUAL', 'path': 'manual', 'actor': actor, 'window_id': window_id,
               'identity': asdict(identity), 'scope': 'LIVE_PROCESS'}
    journal.append(request_id, 'INTENT', payload)
    try:
        process = process_factory(identity.pid)
        if not identity.matches(Identity(process.pid, process.create_time(), process.exe())):
            raise ValueError('Process identity changed before suspension')
        process.suspend()
        status, reason = 'SUSPENDED', 'Paused by an administrator.'
    except psutil.AccessDenied as exc:
        status, reason = 'DENIED', str(exc)
    except (psutil.Error, OSError, ValueError) as exc:
        status, reason = 'FAILED', str(exc)
    result = dict(payload, request_id=request_id, status=status, reason=reason)
    journal.append(request_id, 'RESULT', result)
    return result


def resume(journal, request_id, *, actor, process_factory=psutil.Process, trigger=None):
    """Resume a process this service suspended, by request ID: by an administrator,
    or automatically when verification shows it was not the encryptor."""
    rows = [r for r in journal.rows() if r['request_id'] == request_id and r['phase'] == 'RESULT']
    if not rows or rows[-1]['payload'].get('status') != 'SUSPENDED':
        raise ValueError('No recorded suspension with this request ID')
    identity = Identity(**rows[-1]['payload']['identity'])
    resume_id = str(uuid.uuid4())
    payload = {'action': 'resume', 'suspension_id': request_id, 'identity': asdict(identity), 'actor': actor}
    if trigger:
        payload['trigger'] = trigger
    journal.append(resume_id, 'INTENT', payload)
    try:
        process = process_factory(identity.pid)
        if not identity.matches(Identity(process.pid, process.create_time(), process.exe())):
            raise ValueError('Process identity changed; not resumed')
        process.resume()
        status, reason = 'RESUMED', 'OS resume completed.'
    except (psutil.Error, OSError, ValueError) as exc:
        status, reason = 'FAILED', str(exc)
    result = dict(payload, request_id=resume_id, status=status, reason=reason)
    journal.append(resume_id, 'RESULT', result)
    return result


def terminate(journal, request_id, *, actor, process_factory=psutil.Process):
    """An administrator ends a program that is still paused, by its pause's request ID.

    Automatic response stays a pause, which can be undone. Ending cannot, so it refuses a pause that was already
    resumed or ended and checks the identity again (PID, start time, executable). The intent is journalled before the
    OS call, as for a pause or a resume.

    RansomEye's record decides that the program is still paused, not Windows' thread states.
    After 82 minutes paused, a simulator that had written nothing since was reported running (psutil reads a process as
    stopped only while every thread waits suspended), so End refused while Response listed it as paused. What Windows
    reported is kept in the result."""
    rows = journal.rows()
    paused = [r for r in rows if r['request_id'] == request_id and r['phase'] == 'RESULT']
    if not paused or paused[-1]['payload'].get('status') != 'SUSPENDED':
        raise ValueError('No recorded pause with this request ID')
    if any(r['phase'] == 'RESULT' and r['payload'].get('suspension_id') == request_id
           and (r['payload'].get('action'), r['payload'].get('status')) in (('resume', 'RESUMED'), ('terminate', 'TERMINATED'))
           for r in rows):
        raise ValueError('This program was already resumed or ended')
    identity = Identity(**paused[-1]['payload']['identity'])
    end_id = str(uuid.uuid4())
    payload = {'action': 'terminate', 'suspension_id': request_id, 'identity': asdict(identity), 'actor': actor}
    journal.append(end_id, 'INTENT', payload)
    try:
        process = process_factory(identity.pid)
        if not identity.matches(Identity(process.pid, process.create_time(), process.exe())):
            raise ValueError('Process identity changed; not ended')
        try:
            payload['reported_status'] = process.status()
        except psutil.Error:
            payload['reported_status'] = None
        process.kill()
        process.wait(timeout=10)
        status, reason = 'TERMINATED', 'Ended by an administrator.'
    except psutil.AccessDenied as exc:
        status, reason = 'DENIED', str(exc)
    except (psutil.Error, OSError, ValueError) as exc:  # psutil.TimeoutExpired is a psutil.Error
        status, reason = 'FAILED', str(exc)
    result = dict(payload, request_id=end_id, status=status, reason=reason)
    journal.append(end_id, 'RESULT', result)
    return result


def main(argv=None):
    """List or resume live suspensions recorded in a response journal."""
    import argparse
    import json
    from pathlib import Path
    from .journal import ResponseJournal
    parser = argparse.ArgumentParser(prog='python -m ransom_eye.response.live', description=main.__doc__)
    parser.add_argument('--data-dir', type=Path, required=True)
    sub = parser.add_subparsers(dest='command', required=True)
    sub.add_parser('list')
    r = sub.add_parser('resume')
    r.add_argument('request_id')
    r.add_argument('--actor', required=True, help='Administrator name recorded in the journal')
    args = parser.parse_args(argv)
    with ResponseJournal(args.data_dir / 'application' / 'live_response.sqlite3') as journal:
        if args.command == 'list':
            result = [{'request_id': r['request_id'], 'action': r['payload'].get('action'),
                       'status': r['payload'].get('status'), 'identity': r['payload'].get('identity'),
                       **{k: r['payload'][k] for k in ('suspension_id', 'actor', 'trigger') if k in r['payload']}}
                      for r in journal.rows() if r['phase'] == 'RESULT']
        else:
            result = resume(journal, args.request_id, actor=args.actor)
    print(json.dumps(result, indent=2))
    return result


if __name__ == '__main__':
    main()
