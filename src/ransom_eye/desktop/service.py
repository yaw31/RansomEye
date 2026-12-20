"""Permission-checked desktop boundary; collector evidence stays immutable."""
import hashlib
import hmac
import json
import ntpath
import os
from pathlib import Path
import re
import secrets
import sqlite3
import subprocess
import sys
import tempfile
import time
import uuid
from datetime import datetime, timedelta, timezone

import psutil

from ransom_eye.detection.config import load_config
from ransom_eye.detection.fusion import SENSITIVITIES
from ransom_eye.detection import standards
from ransom_eye.detection import decoys as decoy_files, defaults as detection_defaults, indicators
from ransom_eye.monitoring.file_access import open_shared_reader
from ransom_eye.monitoring.scope import COMPUTER, FOLDER, KINDS, WatchScope
from ransom_eye.application.lifecycle import observe, probe
from ransom_eye.application.storage import read_only
from ransom_eye.models.availability import summary as model_summary
from ransom_eye.response.attribution import Identity
from ransom_eye.response.live import POLICY as RESPONSE_POLICY, admin_resumed
from ransom_eye.response.trust import is_script_host, write_trust_file
from ransom_eye.notify import config as notify_config
from ransom_eye.chatbot import reports as chat_reports
from .words import (EVIDENCE_NAMES, PLAIN_MEANINGS, READINGS_SENTENCES, READINGS_WORDS, behaviour_words,
                    plain_model_line, review_words)
from ransom_eye.models import registry as model_registry, retrain as model_retrain
from .security import SecurityStore, username
from . import autostart
from . import first_run
from . import diagnostics
from . import incident_review
from . import incident_report
from . import incident_history

STATES = ('Benign', 'Suspicious', 'Malicious', 'Unknown')
MAX_DECOY_FOLDERS = 20
ALERT_WINDOWS = 100  # the Overview groups the newest alert windows into episodes (D-032)
# D-096 (user): each check measures the last 5 seconds, the window the models were trained on. It was a setting
# (1, 3 or 5), but the monitor refuses a model with any other length, so it is fixed and no longer shown.
HISTORY_SECONDS = 5
# D-034: an alert names a program only at the gate's corroborated floor; a console host's few hundred
# bytes after the encryptor exited were named in the D-033 VM check.
NAMED_WRITER_BYTES = RESPONSE_POLICY['corroborated_min_candidate_bytes']
# D-033: each user's own alerts. Codes expire, and an email code allows five wrong tries.
ALERT_CODE_SECONDS, ALERT_CODE_TRIES = 15 * 60, 5
EMAIL_ADDRESS = re.compile(r'[^@\s]{1,64}@[^@\s]+\.[^@\s.]{2,}')
LINK_CODE_LETTERS = 'ABCDEFGHJKLMNPQRSTUVWXYZ23456789'  # no 0/O or 1/I to misread
# D-041: a resume request's state, in words.
REQUEST_WORDS = {'PENDING': 'Waiting for an administrator', 'RESUMED': 'Resumed', 'DECLINED': 'Declined',
                 'ENDED': 'Program no longer paused'}
# Exports may go anywhere outside the data folder; with one folder protected, also outside it (D-030).
EXPORT_FOLDER_TITLE = "Choose a local export folder outside RansomEye's data folder"


def protection_chosen(settings):
    """Whether the monitor settings say what to protect: the whole computer or a folder (D-030)."""
    return settings.get('scope', FOLDER) == COMPUTER or bool(settings['watch_path'])
MEANINGS = {'Benign':'Available evidence supports benign activity.',
    'Suspicious':'Indicators need investigation.', 'Malicious':'The provisional evidence policy found a threat.',
    'Unknown':'Evidence is insufficient for a verdict.'}


NEXT_STEPS = {
    ('Malicious', True): 'RansomEye paused the program that was changing these files. Leave it paused, save your '
                         'work in other programs, and ask an administrator to review this incident before it is resumed.',
    ('Malicious', 'trusted'): 'The program writing the most data is on the trusted list, so RansomEye did not pause '
                              'it. If you are running it, check the affected files; if not, or if alerts continue, ask '
                              'an administrator to review this incident now.',
    # D-098: a standard user is not shown the files, so the step says what to do without them.
    ('Malicious', False): 'No program was paused for this alert yet. Save your work, close programs you do not '
                          'recognise, do not open unexpected files or email attachments, and ask an administrator to '
                          'review this incident now.',
    'Suspicious': 'The evidence is incomplete. If you were not running a program that changes many files, such as '
                  'a backup, sync or compression tool, ask an administrator to review this incident.',
    'Unknown': 'RansomEye could not measure everything at this moment, so it cannot judge the activity. No action '
               'is needed unless more alerts follow.',
    'Benign': 'No action is needed.',
    # D-059: the program RansomEye paused is no longer paused, so "leave it paused" no longer applies.
    ('Malicious', 'released'): 'RansomEye paused the program that was changing these files; it is no longer paused '
                               '(it was resumed or it has ended). Check the affected files, and ask an administrator to '
                               'review this incident if that has not happened yet.'}
# D-032 amendment: an administrator is told what they can do, not to ask an administrator.
ADMIN_NEXT_STEPS = {
    **NEXT_STEPS,
    ('Malicious', True): 'RansomEye paused the program that was changing these files. Leave it paused, save your '
                         'work in other programs, and review this incident before you resume the program on the '
                         'Response page.',
    ('Malicious', 'trusted'): 'The program writing the most data is on the trusted list, so RansomEye did not pause '
                              'it. If you are running it, check the affected files; if not, or if alerts continue, '
                              'review this incident now and consider removing the program from the trusted list.',
    ('Malicious', False): 'No program was paused for this alert yet. If you do not recognise the program named, press '
                          'Pause program… on the alert to pause it now; then review this incident.',
    'Suspicious': 'The evidence is incomplete. If you were not running a program that changes many files, such as '
                  'a backup, sync or compression tool, review this incident.',
    ('Malicious', 'released'): 'RansomEye paused the program that was changing these files; it is no longer paused '
                               '(it was resumed or it has ended). Check the affected files and review this incident '
                               'if that has not happened yet.'}


def channel_off_text(channel, role):
    """Why a user cannot add their own alerts on a channel (D-033), worded for the reader (D-032 amendment)."""
    if role == 'admin':
        return f'{channel} alerts are off. Turn them on in Notifications; the sending account is set in notifications.env.'
    return f'{channel} alerts are off. Ask an administrator to turn them on.'


def next_step(state, response_status, trusted=False, paused=False, role='standard', paused_now=True):
    """Plain-language guidance for the alert (UR5), worded for the reader's role; RansomEye never restores files itself.

    `paused`: a program RansomEye suspended is still held in this window, although
    the window's own decision was not a new suspension (VM check 6).
    `paused_now`: False once that program is no longer paused (D-059); a new alert's pop-up keeps the default.
    """
    steps = ADMIN_NEXT_STEPS if role == 'admin' else NEXT_STEPS
    suspended = response_status == 'SUSPENDED' or paused
    if suspended and state in ('Malicious', 'Suspicious'):
        return steps[('Malicious', True if paused_now else 'released')]
    if state == 'Malicious':
        return steps[('Malicious', 'trusted' if trusted else False)]
    return steps.get(state, steps['Unknown'])


def _program(identity):
    identity = identity or {}
    return {'name': ntpath.basename(identity.get('executable_path') or '') or 'Unknown program',
            'pid': identity.get('pid')}


# D-052: the Review page's filters and the summary fields each listed alert carries.
REVIEW_FILTERS = ('needs', 'ACKNOWLEDGED', 'CLOSED', 'all')
REVIEW_QUEUE_FIELDS = ('window_id', 'timestamp', 'operational_state', 'evidence_sources', 'response', 'response_text',
                       'paused', 'candidate', 'fixture')

# D-046: why "Pause now" did not pause, in plain words.
PAUSE_REFUSALS = {
    'PROTECTED_RANSOMEYE_PROCESS': 'it is part of RansomEye',
    'DIFFERENT_ACCOUNT': 'it runs under another account',
    'PROTECTED_PROCESS_NAME': 'it is a Windows program RansomEye never pauses',
    'PROTECTED_SYSTEM_EXECUTABLE': 'it is a Windows program RansomEye never pauses',
    'ALREADY_SUSPENDED': 'it is already paused',
    'PROCESS_IDENTITY_CHANGED': 'it is no longer running',
    'PROCESS_UNAVAILABLE': 'it is no longer running',
    'PROCESS_ACCESS_DENIED': 'Windows denied access to it',
}


def paused_process(evidence):
    """The program RansomEye holds paused in this window, if any.

    After a suspension, the next windows are held while it is verified (D-011),
    so their own decision is NOT_ATTEMPTED although a program is paused (found in
    VM check 6). Stage: SUSPENDED (this window), VERIFYING or PAUSED.
    """
    response = evidence.get('response') or {}
    if response.get('status') == 'SUSPENDED':
        return dict(_program(response.get('identity')), stage='SUSPENDED')
    pending = [r for r in response.get('verification') or [] if r.get('status') == 'PENDING']
    if pending:
        return dict(_program(pending[-1].get('identity')), stage='VERIFYING')
    if 'ALREADY_SUSPENDED_BY_SERVICE' in (response.get('reason_codes') or []):
        return dict(_program((response.get('candidate') or {}).get('identity')), stage='PAUSED')
    return None


def response_text(evidence):
    """The response line of an alert, naming the paused or resumed program."""
    response = evidence.get('response') or {}
    paused = paused_process(evidence)
    if paused:
        program = f"{paused['name']} (PID {paused['pid']})"
        return {'SUSPENDED': f'Paused {program}',
                'VERIFYING': f'{program} is paused; RansomEye is checking that it was the right program',
                'PAUSED': f'{program} stays paused'}[paused['stage']]
    resumed = [r for r in response.get('verification') or [] if (r.get('resume') or {}).get('status') == 'RESUMED']
    if resumed:
        program = _program(resumed[-1].get('identity'))
        return f"Resumed {program['name']} (PID {program['pid']}): the activity continued, so it was not the cause"
    # Plain words for the gate's other outcomes; the raw code showed on alerts (Phase 6 dry run).
    status = response.get('status', 'NOT_ATTEMPTED')
    if status == 'NOT_ATTEMPTED':
        reason = not_paused_reason(evidence)
        return 'No program was paused' + (f': {reason[1]}' if reason else '')
    return {'DENIED': 'Pausing the program was refused by Windows',
            'FAILED': 'Pausing the program failed'}.get(status, status)


# D-068: why an alert's program was not paused, as (Incidents column, at most 128 px; sentence). The gate records codes (D-051).
NOT_PAUSED = {
    'off': ('None: pausing off', 'automatic pausing is off'),
    'match': ('None: file match', 'a known-file or pattern match alone never pauses a program'),
    'clue': ('None: no clue', 'no clue (a changed decoy, a ransom note or backup deletion) backed the '
             "model's score"),
    # D-097 (user, 7 December): Malicious pauses on its own once it holds (3 checks in a row, the same program, at
    # least 10 files renamed or deleted), and a Suspicious check is only recorded, so the two read differently.
    'watch': ('Watching', 'RansomEye pauses the program if this continues for 3 checks in a row'),
    'kept': ('None: files kept', 'the program changed files but did not rename or delete 10 of them in one '
             'check, as encrypting ransomware does; programs that rewrite files in place look like this too'),
    'suspicious': ('Recorded only', 'a Suspicious check is recorded for review; it pauses a program only with a '
                   'clue (a changed decoy, a ransom note or backup deletion)'),
    'score': ('None: low score', "the model's score was below {level:g}, the level a clue needs to pause"),
    'trusted': ('None: trusted', 'the program writing the most is on the trusted list'),
    'writer': ('None: writer unclear', 'no single program stood out as the writer'),
    'ended': ('None: it had ended', 'the program had already ended'),
    'windows': ('None: Windows app', 'the program writing the most is a Windows program RansomEye never '
                'pauses'),
    'ransomeye': ('None: RansomEye', 'the program writing the most is part of RansomEye'),
    'account': ('None: other user', 'the program runs under another Windows account'),
    'denied': ('None: denied', 'Windows denied access to the program'),
    'already': ('None: was paused', 'the program was already paused'),
    'unknown': ('None: no writer ID', 'the program could not be identified'),
    'checking': ('None: checking', 'RansomEye was still checking an earlier pause'),
    'resumed': ('None: just resumed', 'the program was resumed less than a minute ago, by an administrator or by '
                "RansomEye's own check, so it is not paused again straight away"),  # D-075
    # D-099 (user, 7 December): the administrator's resume is a decision about this run of the program.
    'allowed': ('None: resumed', 'an administrator resumed this program, so RansomEye pauses it again only on '
                'a clue (a changed decoy, a ransom note or backup deletion), and it raises no new pop-ups'),
}
NOT_PAUSED_CODES = (('PROCESS_UNAVAILABLE', 'ended'), ('PROCESS_IDENTITY_CHANGED', 'ended'),
                    ('PROTECTED_PROCESS_NAME', 'windows'), ('PROTECTED_SYSTEM_EXECUTABLE', 'windows'),
                    ('PROTECTED_RANSOMEYE_PROCESS', 'ransomeye'), ('DIFFERENT_ACCOUNT', 'account'),
                    ('PROCESS_ACCESS_DENIED', 'denied'), ('ALREADY_SUSPENDED', 'already'),
                    ('INVALID_PROCESS_IDENTITY', 'unknown'), ('VERIFICATION_PENDING', 'checking'))
# Sustained model evidence without a clue was only recorded (D-044), so those alerts read as having no clue (user,
# 11 November, after the v3 re-test showed "writer unclear" and "record only" beside "no clue" in the same run).
# D-097: where the gate pauses on sustained Malicious checks, they read as watching, or as files kept.
UNCORROBORATED = {'NO_CORROBORATION', 'PERSISTENT_ML_WITHOUT_CORROBORATION', 'PERSISTENCE_RECORD_ONLY'}


def persistence_acts(evidence):
    """Whether this check's gate pauses on sustained Malicious checks without a clue (D-044, D-097): its policy acts
    and the check's model is one validated for it."""
    policy = (evidence.get('response') or {}).get('policy') or {}
    manifest = (((evidence.get('model') or {}).get('diagnostics') or {}).get('manifest_sha256'))
    return policy.get('persistence_pause') == 'act' and manifest in (policy.get('persistence_models') or ())


def not_paused_reason(evidence):
    """D-068 (user, 11 November): the first condition that kept an alert's program running, as (short, sentence).

    In the gate's order: pausing off; then the evidence (a static match alone, no clue, or a score below what a clue
    needs); then the writer (trusted, or none stood out); then the program itself (ended, protected and so on).
    Sustained evidence without a clue, which the gate only records, also reads as no clue.
    None for a check that is not an alert, or that paused or holds a program."""
    response = evidence.get('response') or {}
    codes = set(response.get('reason_codes') or [])
    if response.get('status', 'NOT_ATTEMPTED') != 'NOT_ATTEMPTED' or paused_process(evidence):
        return None
    if response.get('would_suspend') and 'AUTOMATIC_RESPONSE_DISABLED' in codes:
        return NOT_PAUSED['off']
    if evidence.get('operational_state') not in ('Suspicious', 'Malicious'):
        return None
    detectors = evidence.get('detectors') or {}
    top = ((evidence.get('attribution') or {}).get('candidate') or {}).get('identity') or {}
    if any(entry.get('pid') == top.get('pid') and entry.get('create_time') == top.get('create_time')
           for entry in response.get('resumed_candidates') or []):
        return NOT_PAUSED['allowed']  # D-099
    if codes & UNCORROBORATED:
        static = any((detectors.get(name) or {}).get('findings') for name in ('hash', 'yara'))
        if static and 'NO_ML_EVIDENCE' in codes:
            return NOT_PAUSED['match']
        if 'NO_ML_EVIDENCE' in codes and evidence.get('operational_state') == 'Suspicious':
            return NOT_PAUSED['suspicious']
        if 'NO_ML_EVIDENCE' not in codes and 'PERSISTENCE_RECORD_ONLY' not in codes and persistence_acts(evidence):
            return NOT_PAUSED['kept' if 'PERSISTENT_ML_WITHOUT_CORROBORATION' in codes else 'watch']
        return NOT_PAUSED['clue']
    if 'NO_ML_EVIDENCE' in codes:
        short, sentence = NOT_PAUSED['score']
        level = (response.get('policy') or {}).get('corroborated_ml_threshold', 0.5)
        return short, sentence.format(level=level if isinstance(level, (int, float)) else 0.5)
    if 'NO_CONFIDENT_CANDIDATE' in codes:
        if candidate_trusted(evidence):
            return NOT_PAUSED['trusted']
        top = ((evidence.get('attribution') or {}).get('candidate') or {}).get('identity') or {}
        if any(entry.get('pid') == top.get('pid') and entry.get('create_time') == top.get('create_time')
               for entry in response.get('excluded_candidates') or []):
            return NOT_PAUSED['resumed']  # D-075: skipped for a minute after a resume
        return NOT_PAUSED['writer']
    return next((NOT_PAUSED[key] for code, key in NOT_PAUSED_CODES if code in codes), None)


def process_present(identity, process_factory=psutil.Process):
    """Whether a paused process still exists as the same process (PID, start time and executable).

    A process that cannot be inspected counts as present, so an access error never hides a pause.
    """
    try:
        process = process_factory(identity['pid'])
        return Identity(**identity).matches(Identity(process.pid, process.create_time(), process.exe()))
    except psutil.AccessDenied:
        return True
    except (psutil.Error, OSError, ValueError, TypeError, KeyError):
        return False


def _instant(text):
    try:
        value = datetime.fromisoformat(str(text).replace('Z', '+00:00'))
    except ValueError:
        return None
    return value if value.tzinfo else value.replace(tzinfo=timezone.utc)


def pause_outcomes(rows):
    """D-081 (user, 19 November): what became of each pause in the response journal's RESULT rows.

    Incidents said "Paused" after an administrator had ended the program, and a pause by hand did not show at all.
    Keyed ('window', window_id) for the check that paused (or that an administrator paused from), and
    ('program', pid, name) with every pause of that program in journal order. Each says how it was paused (automatic
    or by hand: by whom, when) and what came next (resumed or ended: by whom, when), or None so far."""
    later = {}
    for row in rows:
        payload = row['payload']
        key = (payload.get('action'), payload.get('status'))
        if payload.get('suspension_id') and key in (('resume', 'RESUMED'), ('terminate', 'TERMINATED')):
            later.setdefault(payload['suspension_id'], {'then': 'resumed' if key[0] == 'resume' else 'ended',
                                                        'by': payload.get('actor'), 'at': row['recorded_at']})
    outcomes = {}
    for row in rows:
        payload = row['payload']
        if (payload.get('action'), payload.get('status')) != ('suspend', 'SUSPENDED'):
            continue
        identity = payload.get('identity') or {}
        manual = payload.get('trigger') == 'MANUAL'
        outcome = {'how': 'manual' if manual else 'automatic', 'paused_by': payload.get('actor') if manual else None,
                   'paused_at': row['recorded_at'], 'then': None, 'by': None, 'at': None,
                   'identity': identity, **later.get(row['request_id'], {})}
        if payload.get('window_id'):
            outcomes[('window', payload['window_id'])] = outcome
        name = ntpath.basename(identity.get('executable_path') or '').casefold()
        outcomes.setdefault(('program', identity.get('pid'), name), []).append(outcome)
    return outcomes


def pause_outcome(evidence, outcomes, present=None):
    """The pause outcome an incident shows (D-081): the pause its own check made (linked 'window'), or else the pause
    holding the program a later check names (linked 'held'). A pause nobody resumed or ended whose process is gone
    reads 'exited'. None when the check is about no pause."""
    own = outcomes.get(('window', evidence.get('window_id')))
    linked = 'window'
    if own is None:
        paused = paused_process(evidence)
        if not paused:
            return None
        at = _instant(evidence.get('timestamp'))
        earlier = [o for o in outcomes.get(('program', paused['pid'], str(paused['name']).casefold()), [])
                   if at is None or (_instant(o['paused_at']) or at) <= at + timedelta(seconds=5)]
        if not earlier:
            return None
        own, linked = earlier[-1], 'held'
    if own['then'] is None and 'present' not in own:  # once per call: outcomes are shared by the incidents listed
        own['present'] = (present or process_present)(own['identity'])
    then = own['then'] or (None if own.get('present', True) else 'exited')
    return {key: own[key] for key in ('how', 'paused_by', 'paused_at', 'by', 'at')} | {'then': then, 'linked': linked}


def model_line(summary):
    """Header text from the newest window: whether the monitor loaded models (D-007)."""
    if summary is None:
        return 'No windows seen yet'
    if summary.get('policy') == 'validated':
        return 'Latest window: models loaded · validated thresholds'
    return 'Latest window: no models · provisional evidence policy'


def model_word(summary):
    """model_line in plain words, for the status bar's last-check chip (D-032)."""
    return 'ML model' if summary.get('policy') == 'validated' else 'no ML model'


def alert_episodes(summaries, *, gap=chat_reports.EPISODE_GAP, shown=5):
    """Alert windows (approved summaries) grouped into episodes as the reports group them, newest first (D-032).

    An episode ends when the next alert window is more than `gap` seconds
    later. `files` is the most files one window touched, so the episode
    touched at least that many. An episode opens on its newest window of its
    most severe state.
    """
    episodes = []
    for item in sorted(summaries, key=lambda summary: summary['timestamp']):
        moment = datetime.fromisoformat(item['timestamp'].replace('Z', '+00:00'))
        if not episodes or (moment - episodes[-1]['moment']).total_seconds() > gap:
            episodes.append({'windows': []})
        episodes[-1].update(moment=moment)
        episodes[-1]['windows'].append(item)
    result = []
    for episode in reversed(episodes[-shown:]):
        windows = episode['windows']
        state = 'Malicious' if any(w['operational_state'] == 'Malicious' for w in windows) else 'Suspicious'
        paused = next((w['paused'] for w in reversed(windows) if w['paused']), None)
        candidate = heaviest_writer(windows)
        result.append({'window_id': [w for w in windows if w['operational_state'] == state][-1]['window_id'],
                       'first': windows[0]['timestamp'], 'last': windows[-1]['timestamp'], 'state': state,
                       'windows': len(windows),
                       'program': paused['name'] if paused else candidate['name'] if candidate else None,
                       'files': max((w['affected_files'].get('count') or 0) for w in windows),
                       'decoy': any('decoy' in w['evidence_sources'] for w in windows),
                       'paused': paused is not None,
                       # User, 7 December: why nothing was paused, from the newest check of the episode's state.
                       'reason': None if paused else next(
                           (w.get('response_reason') for w in reversed(windows)
                            if w['operational_state'] == state and w.get('response_reason')), None)})
    return result


def writer_key(evidence):
    """The (pid, create_time) of the program a check names as its main writer, or None (D-099)."""
    identity = ((evidence.get('attribution') or {}).get('candidate') or {}).get('identity') or {}
    return (identity['pid'], identity.get('create_time')) if 'pid' in identity else None


def candidate_trusted(evidence):
    """Whether the top ranked writer's executable is on the trust list (D-017)."""
    candidate = (evidence.get('attribution') or {}).get('candidate') or {}
    return (candidate.get('trust') or {}).get('status') == 'TRUSTED'


def affected_summary(evidence, shown=3):
    """How many files the window touched and a few of their names, never their folders."""
    affected = evidence.get('affected_files') or {}
    names = [Path(item.get('path') or '').name for item in affected.get('files', [])[:shown]]
    return {'count': affected.get('count'), 'names': [name for name in names if name]}


def heaviest_writer(summaries):
    """The named writer that wrote most among these alert summaries, or None (D-034)."""
    return max((s['candidate'] for s in summaries if s.get('candidate')), key=lambda c: c.get('bytes') or 0, default=None)


# D-052 amendment (user, 5 November): "Some missing" showed on 73% of Phase 5c windows, 99% of them scored as usual.
# Almost always only entropy was absent because nothing could be sampled, which is normal in a quiet second.
READINGS_NOTHING_TO_SAMPLE = ('Entropy measurement status: NO_SAMPLES.', 'No confirmed entropy_sample_count.',
                              'Unavailable features: mean_sampled_entropy.')


def readings_status(evidence):
    """What "Readings" means for one window, from the measurement reasons the monitor recorded:
    COMPLETE; NOTHING_TO_SAMPLE (entropy had no changed content to sample; the rest measured and scored);
    SOME_UNREADABLE (entropy from only some changed files); NOT_SCORED (the model gave no score);
    SOME_MISSING (another gap, still scored)."""
    measurement = evidence.get('measurement') or {}
    if measurement.get('status') == 'AVAILABLE':
        return 'COMPLETE'
    if (evidence.get('model') or {}).get('status') != 'AVAILABLE':
        return 'NOT_SCORED'
    reasons = measurement.get('reasons') or []
    unreadable = [r for r in reasons if r == 'Entropy measurement status: PARTIAL.' or r.startswith('entropy_unavailable_events:')]
    if [r for r in reasons if r not in READINGS_NOTHING_TO_SAMPLE and r not in unreadable]:
        return 'SOME_MISSING'
    return 'SOME_UNREADABLE' if unreadable else 'NOTHING_TO_SAMPLE'


def local_display(stamp):
    """A stored UTC time as this computer's local time with its offset, e.g. 2026-10-31 22:13:18 (UTC+08:00)."""
    moment = datetime.fromisoformat(stamp.replace('Z', '+00:00')).astimezone()
    offset = moment.strftime('%z')
    return f"{moment:%Y-%m-%d %H:%M:%S} (UTC{offset[:3]}:{offset[3:]})"


def export_name(created, report_id):
    """The saved report's file name (D-055): readable, sortable and unique enough not to collide."""
    return f"RansomEye report {created.astimezone():%Y-%m-%d %H%M%S} {report_id[:6]}"


def plain_facts(row, evidence, role, review):
    """One alert in the words Incidents shows this role (D-055), stored in the report so every format agrees."""
    summary = approved_summary(row, evidence, role)
    affected = summary['affected_files'] or {}
    model = evidence.get('model') or {}
    score = model.get('ensemble_probability') if model.get('status') == 'AVAILABLE' else None
    candidate = summary['candidate'] or {}
    status = readings_status(evidence)
    return {'window_id': evidence['window_id'], 'timestamp': evidence['timestamp'],
            'local_time': local_display(evidence['timestamp']), 'state': evidence['operational_state'],
            'program': candidate.get('name'), 'pid': candidate.get('pid'),
            'files_changed': affected.get('count'), 'example_files': list(affected.get('names') or [])[:5],
            'clues': [EVIDENCE_NAMES[name] for name in summary['evidence_sources']],
            'action': summary['response_text'],
            'model_score': None if score is None or role != 'admin' else round(float(score), 3),  # scores: administrators
            'readings': READINGS_WORDS[status], 'readings_sentence': READINGS_SENTENCES[status],
            'review': review_words(review['status'], review['revision'] > 0), 'fixture': summary['fixture']}


def approved_summary(row, evidence, role='standard'):
    """Allowlist projection: never forward source rows, folder paths, errors or config.

    Affected files appear as a count and up to three file names (UR5); full paths
    stay in the administrator's technical detail. The top writer is named only
    when it wrote at least NAMED_WRITER_BYTES (D-034).
    """
    state = evidence['operational_state']
    attribution = evidence.get('attribution') or {}
    candidate = attribution.get('candidate') or {}
    written = candidate.get('observed_write_bytes')
    if type(written) is not int or written < NAMED_WRITER_BYTES:
        candidate = {}
    response = evidence.get('response',{}).get('status','NOT_ATTEMPTED')
    paused = paused_process(evidence)
    summary = {'row_id':row['row_id'], 'window_id':evidence['window_id'], 'timestamp':evidence['timestamp'],
        'operational_state':state,
        # D-059: standard users read what the state means in plain words; administrators keep the policy's wording.
        'meaning':(PLAIN_MEANINGS.get(state, PLAIN_MEANINGS['Unknown']) if role!='admin'
                   else 'The evidence policy found a threat (validated thresholds).'
                   if state=='Malicious' and evidence.get('fusion',{}).get('provisional') is False
                   else MEANINGS.get(state, MEANINGS['Unknown'])),
        'measurement':evidence['measurement']['status'], 'readings':readings_status(evidence),
        'model_summary':(model_summary(evidence.get('model')) if role=='admin'
                         else plain_model_line(model_summary(evidence.get('model')))),
        'evidence_sources':[name for name in ('hash','decoy','ransom_note','recovery','yara')
            if evidence.get('detectors',{}).get(name,{}).get('findings')],
        'fixture':bool(evidence.get('fusion',{}).get('fixture_evidence',False)),
        'candidate':None if not candidate else {'name':Path(candidate.get('process_name') or 'Unavailable').name,
            'pid':candidate.get('identity',{}).get('pid'), 'confidence':attribution.get('confidence','NONE'),
            'trusted':candidate_trusted(evidence), 'bytes':written},
        'response':response, 'response_text':response_text(evidence), 'paused':paused,
        'response_reason':(not_paused_reason(evidence) or (None,))[0],  # D-068: the Incidents column's short reason
        'standards':standards.mappings(evidence,technical=role=='admin'),  # D-049: descriptive framework mapping
        'policy':'provisional' if evidence.get('fusion',{}).get('provisional',True) else 'validated',
        'affected_files':affected_summary(evidence),
        'behaviour':behaviour_words(evidence.get('features'), role=='admin'),  # D-100: why it was flagged, in words
        'next_step':next_step(state, response, candidate_trusted(evidence), paused is not None, role)}
    return summary if role=='admin' else limited(summary)


# D-098 (user, 7 December): a standard user is the person who uses the computer every day, not its administrator.
# With whole-computer monitoring an alert's file names can come from someone else's folders and its clues name the
# decoys, so a standard user is told what happened, whether it was stopped and what to do: the program's name,
# without its PID, and how many files changed. File names, clues, PIDs and the framework mapping are for
# administrators; scores and readings already were (D-059).
PID_TEXT = re.compile(r' \(PID \d+\)')


def limited(summary):
    # The bytes written stay: they pick the program an episode names (heaviest_writer) and are never shown.
    candidate = summary['candidate'] and dict(summary['candidate'], pid=None)
    paused = summary['paused'] and dict(summary['paused'], pid=None)
    return dict(summary, limited=True, evidence_sources=[], standards=[], candidate=candidate, paused=paused,
                affected_files={'count': (summary['affected_files'] or {}).get('count'), 'names': []},
                response_text=PID_TEXT.sub('', summary['response_text'] or ''))


class SetupFailed(ValueError):
    """Protection setup stopped at a named step; the finished steps were undone (D-026)."""

    def __init__(self,step,error,not_undone=()):
        self.step=step;self.not_undone=tuple(not_undone)
        text=f'Protection was not set up: {step} failed ({error}).'
        super().__init__(text+(' Could not '+' or '.join(self.not_undone)+'; check by hand.' if self.not_undone
                               else ' No settings were changed.'))


class DesktopService:
    def __init__(self,data_dir,**security_options):
        self.data = Path(data_dir).resolve()
        self.area = self.data/'application'
        self.security = SecurityStore(self.area/'security.sqlite3',**security_options)
        self.run_key = autostart.RunKey()  # D-018; replaced by a fake in tests
        self.bundled_model = first_run.BUNDLED_MODEL  # D-026; tests point it elsewhere
        # D-030: what "the whole computer" is and where setup offers decoys; tests use temporary folders.
        self.computer_scope = lambda: WatchScope.computer(extra=[self.data])
        self.decoy_defaults = first_run.decoy_folders

    def close(self):self.security.close()

    def context(self,token):
        with self.security.permitted(token,'notifications.read') as user:
            quiet=self._notification_settings()
            return {'username':user['username'],'role':user['role'],
                    'quiet_mode':notify_config.quiet_active(quiet,self.security.clock()),
                    'quiet_until':quiet['quiet_until']}

    def _rows(self,where,parameters):
        path = self.area/'incidents.sqlite3'
        if not path.exists():return []
        db = read_only(path)  # D-034: the alert query's sort stays in memory
        db.row_factory = sqlite3.Row
        try:
            return db.execute('SELECT rowid AS row_id,evidence_json,evidence_sha256 FROM incidents '+where,parameters).fetchall()
        finally:db.close()

    @staticmethod
    def _decode(row):
        raw=row['evidence_json']
        if hashlib.sha256(raw.encode()).hexdigest()!=row['evidence_sha256']:
            raise ValueError('Incident integrity check failed')
        return json.loads(raw)

    def incidents(self,token,*,state=None,limit=100,offset=0,after=None):
        with self.security.permitted(token,'incidents.read') as actor:
            if state is not None and state not in STATES:raise ValueError('Invalid state filter')
            if type(limit) is not int or not 1<=limit<=100:raise ValueError('Limit must be 1–100')
            if type(offset) is not int or offset<0 or (after is not None and (type(after) is not int or after<0)):raise ValueError('Invalid cursor')
            clause='WHERE rowid>?';values=[after or 0]
            if state:clause+=' AND operational_state=?';values.append(state)
            # A forward cursor is used for alerts so batches cannot skip older unseen incidents.
            order='ASC' if after is not None else 'DESC'
            rows=self._rows(clause+f' ORDER BY rowid {order} LIMIT ? OFFSET ?',[*values,limit,offset])
            outcomes=self._pause_outcomes() if rows else {}
            resumed=self._resumed_programs() if rows else set()
            items=[]
            for row in rows:
                evidence=self._decode(row)
                # D-099: a check naming a program an administrator resumed raises no pop-up (ui.should_alert).
                items.append(dict(self._incident_summary(row,evidence,actor['role'],outcomes),
                                  resumed_by_admin=writer_key(evidence) in resumed))
            return items

    def _resumed_programs(self):
        """D-099: (pid, create_time) of the programs an administrator resumed, from the response journal."""
        journal=self._live_journal()
        if journal is None:return set()
        with journal:return admin_resumed(journal)

    def _incident_summary(self,row,evidence,role,outcomes=None):
        review=incident_review.load(self.security.db,evidence['window_id'],row['evidence_sha256'])
        return {**approved_summary(row,evidence,role),'review_status':review['status'],'reviewed':review['revision']>0,
                'outcome':pause_outcome(evidence,outcomes) if outcomes else None}  # D-081

    def _pause_outcomes(self):
        """D-081: every pause in the response journal and what became of it (see pause_outcomes)."""
        journal=self._live_journal()
        if journal is None:return {}
        with journal:rows=[r for r in journal.rows() if r['phase']=='RESULT']
        return pause_outcomes(rows)

    def incident_pause_outcome(self,token,window_id):
        """D-081: what became of the pause an incident shows, for its detail (both roles), or None."""
        with self.security.permitted(token,'incidents.read'):
            rows=self._rows('WHERE window_id=?',(window_id,))
            if not rows:raise ValueError('Incident not found')
            return pause_outcome(self._decode(rows[0]),self._pause_outcomes())

    def validate_incident_query(self,token,*,state=None,start_date=None,end_date=None,window_id=None,
                               limit=100,snapshot=None,before=None,start_time=None,end_time=None):
        """start_time and end_time (D-041) are exact instants with a UTC offset: From inclusive, To exclusive."""
        with self.security.permitted(token,'incidents.read'):
            options=dict(state=state,start_date=start_date,end_date=end_date,window_id=window_id,
                         limit=limit,snapshot=snapshot,before=before,start_time=start_time,end_time=end_time)
            incident_history.validate(states=STATES,**options)
            return options

    def incident_page(self,token,*,cancel=None,**options):
        options=self.validate_incident_query(token,**options)
        # Do not hold the account write lock while scanning the evidence database.
        rows,bound,more=incident_history.read(self.area/'incidents.sqlite3',cancel=cancel,**options)
        decoded=[]
        for row in rows:
            if cancel is not None and cancel.is_set():raise incident_history.QueryCancelled('History search cancelled')
            evidence=self._decode(row)
            if (row['window_id']!=evidence['window_id'] or row['observed_at']!=evidence['timestamp']
                    or row['operational_state']!=evidence['operational_state']):
                raise ValueError('Incident search columns disagree with recorded evidence')
            decoded.append((row,evidence))
        with self.security.permitted(token,'incidents.read') as actor:
            if cancel is not None and cancel.is_set():raise incident_history.QueryCancelled('History search cancelled')
            outcomes=self._pause_outcomes() if decoded else {}
            summaries=[self._incident_summary(row,evidence,actor['role'],outcomes) for row,evidence in decoded]
            return {'items':summaries,'snapshot':bound,
                    'next_before':rows[-1]['row_id'] if more else None}

    def incident(self,token,window_id):
        with self.security.permitted(token,'incidents.read') as actor:
            rows=self._rows('WHERE window_id=?',(window_id,))
            if not rows:raise ValueError('Incident not found')
            evidence=self._decode(rows[0])
            self.security.audit(actor['username'],'INCIDENT_READ','SUCCESS',{'window_id':window_id})
            if actor['role']=='admin':return evidence
            summary=self._incident_summary(rows[0],evidence,actor['role'],self._pause_outcomes())
            # D-041: whether the program is still paused now, so a request is offered only while it can be resumed.
            # D-098: from the record, since a standard user's summary carries no PID.
            summary['paused_now']=bool(summary['paused']) and self._still_paused(paused_process(evidence)) is not None
            if summary['paused'] and not summary['paused_now']:  # D-059: no "leave it paused" once it is not
                summary['next_step']=next_step(summary['operational_state'],summary['response'],
                                               candidate_trusted(evidence),True,actor['role'],paused_now=False)
            return summary

    def paused_now(self,token,window_id):
        """Whether the program an incident's window paused is still paused now (D-059); False when it paused none."""
        with self.security.permitted(token,'incidents.read'):
            rows=self._rows('WHERE window_id=?',(window_id,))
            if not rows:raise ValueError('Incident not found')
            paused=paused_process(self._decode(rows[0]))
            return bool(paused) and self._still_paused(paused) is not None

    def _review_source(self,window_id):
        if not isinstance(window_id,str) or not 1<=len(window_id)<=512:
            raise ValueError('Invalid incident reference')
        rows=self._rows('WHERE window_id=?',(window_id,))
        if not rows:raise ValueError('Incident not found')
        return rows[0],self._decode(rows[0])

    def incident_review(self,token,window_id,*,before=None):
        with self.security.permitted(token,'incidents.review') as actor:
            row,evidence=self._review_source(window_id)
            current=incident_review.load(self.security.db,window_id,row['evidence_sha256'])
            history=incident_review.history(self.security.db,current,before)
            self.security.audit(actor['username'],'INCIDENT_REVIEW_READ','SUCCESS',{'window_id':window_id})
            summary=approved_summary(row,evidence,actor['role'])  # the Review page's readable heading (D-052)
            return {**current,**history,'operational_state':evidence['operational_state'],
                    'incident':{key:summary[key] for key in REVIEW_QUEUE_FIELDS}}

    def review_queue(self,token,*,show='needs',limit=200):
        """The Review page's list (D-052): the newest alert windows, filtered by review status. 'needs' is every
        alert not yet acknowledged or closed. Read-only and not audited, like the Incidents list."""
        if show not in REVIEW_FILTERS:raise ValueError('Invalid review filter')
        if type(limit) is not int or not 1<=limit<=500:raise ValueError('Limit must be 1–500')
        with self.security.permitted(token,'incidents.review') as actor:
            rows=self._rows("WHERE operational_state IN ('Malicious','Suspicious') ORDER BY rowid DESC LIMIT ?",(limit,))
            found=[]
            for row in rows:
                item=self._incident_summary(row,self._decode(row),actor['role'])
                if show=='all' or item['review_status']==('OPEN' if show=='needs' else show):
                    found.append({**{key:item[key] for key in REVIEW_QUEUE_FIELDS},
                                  'review_status':item['review_status'],'reviewed':item['reviewed']})
            return found

    def save_incident_review(self,token,window_id,*,expected_revision,status,note):
        with self.security.permitted(token,'incidents.review') as actor:
            row,_=self._review_source(window_id)
            current=incident_review.load(self.security.db,window_id,row['evidence_sha256'])
            value,event=incident_review.next_state(current,expected_revision,status,note,self.security.clock())
            self.security.db.execute('INSERT INTO settings(key,value) VALUES (?,?) ON CONFLICT(key) DO UPDATE SET value=excluded.value',
                (incident_review.key(window_id),json.dumps(value,sort_keys=True,allow_nan=False)))
            self.security.audit(actor['username'],'INCIDENT_REVIEW','SUCCESS',event)
            return value

    def export_report(self,token,query,destination,*,fmt=None,verification=True):
        """Export a chatbot report (D-021): recomputed from the databases for the same query,
        so the file holds the counts the chat showed, never values passed back by the UI.

        D-052: every role may export a report. An administrator's also holds the incident windows behind the
        counts; a standard user's holds the summary that user was shown (program names left out), with no
        incident evidence, local paths or private notes."""
        actor=self.security.authorize(token,'reports.export')
        report=chat_reports.build(self.data,chat_reports.validate(query),actor['role'])
        if actor['role']=='admin':
            return self.export_incidents(token,report['window_ids'],destination,fmt=fmt,summary=report['summary'],
                                         verification=verification)
        return self._export(token,'reports.export',[],destination,include_notes=False,fmt=fmt,summary=report['summary'],
                            verification=verification)

    def export_incidents(self,token,window_ids,destination,*,include_notes=False,fmt=None,summary=None,verification=True):
        """Selected incidents as a report (D-055: every role). An administrator's adds the technical details and, on
        request, private review notes; a standard user's holds what Incidents shows that user, without either.

        The chosen file is saved in `destination`. With `verification`, a folder beside it also holds report.json,
        report.html and a manifest of checksums, which report_verify checks."""
        role=self.security.authorize(token,'reports.export')['role']
        if role!='admin' and include_notes is not False:raise PermissionError('Private review notes are for administrators')
        return self._export(token,'incidents.export' if role=='admin' else 'reports.export',window_ids,destination,
                            include_notes=include_notes,fmt=fmt,summary=summary,verification=verification)

    def _export(self,token,permission,window_ids,destination,*,include_notes,fmt,summary,verification=True):
        bundle=None;written=[]
        try:
            with self.security.permitted(token,permission) as actor:
                if (not isinstance(window_ids,(list,tuple))
                        or not (0 if summary is not None else 1)<=len(window_ids)<=incident_report.MAX_WINDOWS
                        or any(not isinstance(key,str) or not 1<=len(key)<=512 for key in window_ids)
                        or len(set(window_ids))!=len(window_ids) or type(include_notes) is not bool):
                    raise ValueError('Select 1–100 distinct incident windows and a boolean notes option')
                if summary is not None and (not isinstance(summary,list) or len(summary)>incident_report.MAX_SUMMARY_ROWS
                        or any(not isinstance(row,list) or len(row)!=3 or any(not isinstance(c,str) for c in row) for row in summary)):
                    raise ValueError('Invalid report summary')
                if fmt is not None and fmt not in incident_report.report_formats.FORMATS:
                    raise ValueError('Choose CSV, PDF or DOCX')
                parent=Path(destination).resolve();settings=self.security._settings()
                if not parent.is_dir() or parent.is_relative_to(self.data):
                    raise ValueError('Choose an existing export folder outside the application data directory')
                # With the whole computer protected (D-030), every folder outside the data folder is watched.
                if (settings.get('scope',FOLDER)==FOLDER and settings['watch_path']
                        and parent.is_relative_to(Path(settings['watch_path']).resolve())):
                    raise ValueError('Choose an export folder outside the monitored directory')
                if type(verification) is not bool:raise ValueError('Verification copy must be true or false')
                admin=actor['role']=='admin'
                entries=[];note_count=0
                for window_id in sorted(window_ids):
                    row,evidence=self._review_source(window_id)
                    if (evidence['window_id']!=window_id or
                            incident_report.digest(incident_report.encode(evidence).encode('utf-8'))!=row['evidence_sha256']):
                        raise ValueError('Incident source serialization or identity mismatch')
                    review=incident_review.load(self.security.db,window_id,row['evidence_sha256'])
                    plain=plain_facts(row,evidence,actor['role'],review)
                    if not admin:  # D-055: what Incidents shows a standard user, never the recorded evidence
                        entries.append({'plain':plain,'review':{'status':review['status'],'reviewed':review['revision']>0},
                                        'standards':standards.mappings(evidence,technical=False)})
                        continue
                    entry={'source_evidence_sha256':row['evidence_sha256'],'evidence':evidence,'review':review,
                           'standards':standards.mappings(evidence),'plain':plain}  # D-049, D-055
                    if include_notes:
                        events=[];before=None
                        while True:
                            page=incident_review.history(self.security.db,review,before)
                            events.extend(page['events']);note_count+=len(page['events'])
                            if note_count>incident_report.MAX_NOTES:raise ValueError('Selected report exceeds 1000 private review events')
                            before=page['next_before']
                            if before is None:break
                        if (len(events)!=review['revision'] or
                                any(event['revision']!=review['revision']-index for index,event in enumerate(events))):
                            raise ValueError('Private review history is incomplete')
                        entry['review_events']=events
                    entries.append(entry)
                created=datetime.fromtimestamp(self.security.clock(),timezone.utc)
                report={'schema':incident_report.SCHEMA_PLAIN,'audience':'admin' if admin else 'standard',
                        'report_id':uuid.uuid4().hex,'created_at':created.isoformat(),
                        'created_local':local_display(created.isoformat()),
                        'created_by':actor['username'],'purpose':'APPLICATION_INCIDENT_REVIEW','training_release':False,
                        'include_private_notes':include_notes,'incidents':entries,
                        **({'summary':summary} if summary is not None else {})}
                files=incident_report.prepare(report,fmt)  # Validate limits before creating output.
                verified=incident_report.verify_files(files)  # D-055: checked before anything is written
                name=export_name(created,report['report_id']);path=None
                if verification:
                    bundle=incident_report.Bundle(parent,report['report_id'],name=name+' - verification copy')
                    path=bundle.write(files)
                    verified=incident_report.verify_bundle(path)
                for suffix,raw in incident_report.visible_files(report,files,fmt).items():
                    target=parent/(name+suffix)
                    with target.open('xb') as stream:  # never replaces an existing file
                        written.append(target)
                        stream.write(raw);stream.flush();os.fsync(stream.fileno())
                self.security.audit(actor['username'],'INCIDENT_REPORT_EXPORT','SUCCESS',
                    {'report_id':report['report_id'],'window_count':len(entries),'include_private_notes':include_notes,
                     'manifest_sha256':incident_report.digest(files['manifest.json']),'format':fmt,
                     'audience':report['audience'],'verification_copy':verification,'file':written[0].name})
                result={**verified,'file':str(written[0]),'files':[str(target) for target in written],
                        'directory':str(path) if path else None,'html':str(path/'report.html') if path else None,
                        'json':str(path/'report.json') if path else None}
            return result
        except BaseException:
            for target in reversed(written):target.unlink(missing_ok=True)
            if bundle is not None:bundle.rollback()
            raise

    def settings(self,token):
        with self.security.permitted(token,'settings.manage'):return self.security._settings()

    def _scope(self,settings):
        """The protected area of the monitor settings (D-030), or None before one is chosen."""
        if settings.get('scope',FOLDER)==COMPUTER:return self.computer_scope()
        return WatchScope.folder(settings['watch_path']) if settings['watch_path'] else None

    def _monitored(self,watch_path):
        watch=Path(watch_path).resolve()
        if not watch_path or not watch.is_dir():raise ValueError('Choose an existing monitored directory')
        if watch.is_relative_to(self.data) or self.data.is_relative_to(watch):
            raise ValueError('Monitored directory and data directory must be separate')
        return watch

    def save_settings(self,token,*,watch_path,bcrypt_cost,history_seconds=HISTORY_SECONDS,quiet_mode=None,
                      sensitivity=None,config_path=None,clear_config=False,scope=None):
        """quiet_mode, sensitivity and scope left as None keep their saved values.
        scope is 'computer' (watch_path is then ignored) or 'folder' (D-030). history_seconds is fixed (D-096)."""
        with self.security.permitted(token,'settings.manage') as actor:
            return self._save_settings(actor['username'],watch_path=watch_path,history_seconds=history_seconds,
                quiet_mode=quiet_mode,sensitivity=sensitivity,bcrypt_cost=bcrypt_cost,config_path=config_path,
                clear_config=clear_config,scope=scope)

    def _save_settings(self,actor,*,watch_path,bcrypt_cost,history_seconds=HISTORY_SECONDS,quiet_mode=None,
                       sensitivity=None,config_path=None,clear_config=False,scope=None):
        previous=self.security._settings()
        if scope is None:scope=previous.get('scope',FOLDER)
        if scope not in KINDS:raise ValueError('Protect the whole computer or one folder')
        if scope==COMPUTER:area,watch='',self.computer_scope()
        else:
            watch=self._monitored(watch_path);area=str(watch)
        if quiet_mode is None:quiet_mode=previous['quiet_mode']
        if sensitivity is None:sensitivity=previous.get('sensitivity','standard')
        if type(history_seconds) is not int or history_seconds!=HISTORY_SECONDS:
            raise ValueError('Each check measures 5 seconds, the length the models were trained on')
        if type(quiet_mode) is not bool or type(bcrypt_cost) is not int or not 12<=bcrypt_cost<=14:
            raise ValueError('Quiet mode must be boolean; bcrypt cost must be 12–14')
        if sensitivity not in SENSITIVITIES:raise ValueError('Sensitivity must be low, standard or high')
        config=None if clear_config else previous['detection_config']
        if config_path:config=load_config(Path(config_path),watch)[0]
        if config and not config_path and (area!=previous['watch_path'] or scope!=previous.get('scope',FOLDER)):
            raise ValueError('Reselect or clear the detection configuration when changing the monitored directory')
        value=dict(watch_path=area,history_seconds=history_seconds,quiet_mode=quiet_mode,
                   bcrypt_cost=bcrypt_cost,detection_config=config,sensitivity=sensitivity,scope=scope)
        self.security.db.execute('UPDATE settings SET value=? WHERE key=?',(json.dumps(value),'monitor'))
        self.security.audit(actor,'SETTINGS_CHANGED','SUCCESS',{'fields':list(value)})
        return value

    def set_password_cost(self,token,cost):
        """D-057: the bcrypt work factor for new passwords, set on the Users page; every other setting is kept."""
        with self.security.permitted(token,'users.manage') as actor:
            if type(cost) is not int or not 12<=cost<=14:raise ValueError('bcrypt cost must be 12–14')
            value=dict(self.security._settings(),bcrypt_cost=cost)
            self.security.db.execute('UPDATE settings SET value=? WHERE key=?',(json.dumps(value),'monitor'))
            self.security.audit(actor['username'],'SETTINGS_CHANGED','SUCCESS',{'fields':['bcrypt_cost']})
            return cost

    def indicator_changes(self,token,*,hashes=None,yara=None,ransom_note_names=None):
        """D-036: what replacing these indicator lists from files would change; nothing is saved."""
        with self.security.permitted(token,'settings.manage'):
            return self._indicators(hashes,yara,ransom_note_names)[1]

    def update_indicators(self,token,*,hashes=None,yara=None,ransom_note_names=None,expected=None):
        """D-036: replace the chosen lists and keep decoys and the other settings. `expected` is the
        preview that was confirmed: the update is refused when the files or the saved configuration
        changed after it."""
        with self.security.permitted(token,'settings.manage') as actor:
            config,changes=self._indicators(hashes,yara,ransom_note_names)
            if expected is not None and expected!=changes:
                raise ValueError('The files or the saved configuration changed after the preview. Choose Update indicators again.')
            settings=self.security._settings()
            config['version']=changes['version']=datetime.fromtimestamp(
                self.security.clock(),timezone.utc).strftime('indicators-%Y%m%dT%H%M%SZ')
            with tempfile.TemporaryDirectory() as folder:
                path=Path(folder)/'detection.json';path.write_text(json.dumps(config),encoding='utf-8')
                self._save_settings(actor['username'],watch_path=settings['watch_path'],
                    bcrypt_cost=settings['bcrypt_cost'],config_path=path)
            counts={kind:{key:len(value) if isinstance(value,list) else value for key,value in changes[kind].items()}
                    for kind in indicators.KINDS if kind in changes}
            self.security.audit(actor['username'],'INDICATORS_UPDATED','SUCCESS',
                {'version':changes['version'],'previous_version':changes['previous_version'],'files':changes['files'],**counts})
            return changes

    def _indicators(self,hashes,yara,ransom_note_names):
        settings=self.security._settings();current=settings['detection_config']
        if not current:raise ValueError('Set up protection first: there is no saved detection configuration to update')
        if not any((hashes,yara,ransom_note_names)):raise ValueError('Choose at least one indicator file')
        read,files={},{}
        if hashes:read['hashes'],files['hashes']=indicators.read_hashes(hashes)
        if yara:read['yara'],files['yara']=indicators.read_yara(yara)
        if ransom_note_names:read['ransom_note_names'],files['ransom_note_names']=indicators.read_note_names(ransom_note_names)
        config,changes=indicators.replace(current,**read)
        if not indicators.changed(changes):raise ValueError('These files match the saved indicators: nothing would change')
        with tempfile.TemporaryDirectory() as folder:  # refused now, as the save would refuse it
            path=Path(folder)/'detection.json';path.write_text(json.dumps(config),encoding='utf-8')
            load_config(path,self._scope(settings))
        changes['files']=files
        changes['previous_sha256']=hashlib.sha256(json.dumps(current,sort_keys=True).encode()).hexdigest()
        return config,changes

    def detection_in_use(self,token):
        """D-036: whether the running monitor uses the saved detection configuration.
        state is 'current', 'older' (restart to use the saved one), 'stopped' or 'unknown';
        version is the running monitor's configuration version."""
        with self.security.permitted(token,'settings.manage'):
            agent=self._agent()
            if probe(agent)!='LIVE':return {'state':'stopped','version':None}
            try:used=self._started_with(agent['launch_id'])
            except (KeyError,OSError,ValueError):return {'state':'unknown','version':None}
            saved=self.security._settings()['detection_config']
            return {'state':'current' if used==saved else 'older','version':(used or {}).get('version')}

    def _started_with(self,launch_id):
        """The detection configuration a monitor start snapshotted (None without one); read once per start."""
        cached=getattr(self,'_start_snapshot',None)
        if cached and cached[0]==launch_id:return cached[1]
        if not re.fullmatch('agent_[0-9a-f]{32}',launch_id):raise ValueError('Unexpected monitor launch ID')
        path=self.area/launch_id/'detection.json'
        used=json.loads(path.read_text(encoding='utf-8')) if path.is_file() else None
        self._start_snapshot=(launch_id,used)
        return used

    def _response_settings(self):
        row=self.security.db.execute("SELECT value FROM settings WHERE key='response'").fetchone()
        return json.loads(row[0]) if row else {'model_dir':None,'automatic_response':False,'enabled_by':None}

    def response_settings(self,token):
        with self.security.permitted(token,'settings.manage'):return self._response_settings()

    def set_response_settings(self,token,*,model_dir,automatic_response):
        """Admin only (D-007): live models and whether gated automatic suspension is allowed."""
        with self.security.permitted(token,'settings.manage') as actor:
            return self._set_response(actor['username'],model_dir=model_dir,automatic_response=automatic_response)

    def _set_response(self,actor,*,model_dir,automatic_response):
        if type(automatic_response) is not bool:raise ValueError('automatic_response must be boolean')
        if automatic_response and not model_dir:raise ValueError('Automatic pausing needs a model folder')
        manifest=None
        if model_dir:
            from ransom_eye.models.inference import ModelBundle
            if not (Path(model_dir)/'model_manifest.json').is_file():  # D-083: in words, not "[Errno 2] No such file"
                raise ValueError(f'{model_dir} is not a model folder: it has no model_manifest.json, the fingerprint list '
                                 'of its model files')
            bundle=ModelBundle.load(Path(model_dir))  # Verifies frozen hashes before use.
            model_dir,manifest=str(Path(model_dir).resolve()),bundle.manifest_sha256
        value={'model_dir':model_dir or None,'model_manifest_sha256':manifest,'automatic_response':automatic_response,
               'enabled_by':actor if automatic_response else None}
        self.security.db.execute('INSERT OR REPLACE INTO settings VALUES (?,?)',('response',json.dumps(value)))
        self.security.audit(actor,'RESPONSE_SETTINGS_CHANGED','SUCCESS',value)
        return value

    def trusts(self,token):
        with self.security.permitted(token,'trust.manage'):
            return [dict(row) for row in self.security.db.execute('SELECT * FROM trust ORDER BY id DESC')]

    def add_trust(self,token,path,reason):
        with self.security.permitted(token,'trust.manage') as actor:
            text=str(path or '').strip().strip('"').strip()  # Explorer's Copy as path adds quotes
            if not text:raise ValueError("Enter the program file's path, or choose it with Browse…")
            path=Path(text).resolve()
            if not isinstance(reason,str) or not 1<=len(reason.strip())<=500:raise ValueError('A reason of 1–500 characters is required')
            # D-017: a trusted executable is never suspended automatically; detection and alerts are unchanged.
            if is_script_host(path.name):raise ValueError('Script hosts such as python.exe or powershell.exe cannot be trusted: '
                                                          'that would trust every script they run')
            # D-071 (user, 12 November): in words, not Windows' own error ("[WinError 3] The system cannot find …").
            try:before=path.stat()
            except FileNotFoundError:raise ValueError(f'No file at {path}. Check the path, or choose the file with Browse…') from None
            except OSError as exc:raise ValueError(f'{path} could not be read: {exc.strerror or exc}') from None
            if path.is_dir():raise ValueError(f'{path} is a folder. Choose the program file itself.')
            if not path.is_file() or before.st_size>128*1024*1024:raise ValueError('Select a file no larger than 128 MiB')
            digest=hashlib.sha256()
            try:
                with open_shared_reader(path) as stream:
                    remaining=128*1024*1024+1
                    while remaining:
                        chunk=stream.read(min(1024*1024,remaining))
                        if not chunk:break
                        digest.update(chunk);remaining-=len(chunk)
                    if not remaining:raise ValueError('File grew beyond the size limit')
            except OSError as exc:raise ValueError(f'{path.name} could not be read: {exc.strerror or exc}') from None
            after=path.stat()
            if (before.st_size,before.st_mtime_ns,before.st_ino)!=(after.st_size,after.st_mtime_ns,after.st_ino):
                raise ValueError('File changed during hashing; retry when stable')
            try:
                cursor=self.security.db.execute('INSERT INTO trust(path,sha256,reason) VALUES (?,?,?)',(str(path),digest.hexdigest(),reason.strip()))
            except sqlite3.IntegrityError as exc:raise ValueError('This file version is already listed') from exc
            self.security.audit(actor['username'],'TRUST_ADDED','SUCCESS',{'id':cursor.lastrowid,'sha256':digest.hexdigest()})
            self._publish_trust()
            return {'id':cursor.lastrowid,'path':str(path),'sha256':digest.hexdigest()}

    def remove_trust(self,token,entry_id):
        with self.security.permitted(token,'trust.manage') as actor:
            if self.security.db.execute('DELETE FROM trust WHERE id=?',(entry_id,)).rowcount!=1:raise ValueError('Entry not found')
            self.security.audit(actor['username'],'TRUST_REMOVED','SUCCESS',{'id':entry_id})
            self._publish_trust()

    def _publish_trust(self):
        """The monitor reloads this file when it changes, so trust applies without a restart (D-017)."""
        write_trust_file(self.area/'trusted_applications.json',
                         self.security.db.execute('SELECT id,path,sha256 FROM trust ORDER BY id'))

    def request_resume(self,token,window_id):
        with self.security.permitted(token,'response.resume') as actor:
            self.security.audit(actor['username'],'RESUME','BLOCKED',{'window_id':window_id,'reason':'NO_REGISTERED_OWNED_TARGET'})
            return {'status':'BLOCKED','reason':'General response is disabled. No registered suspended target can be safely resumed.'}

    # Resume requests (D-041): a standard user asks, an administrator resumes or declines on Response.
    # Each request is a settings row (no schema change); its state follows the live journal.
    def _requests(self,where='',values=()):
        rows=self.security.db.execute("SELECT value FROM settings WHERE key GLOB 'resume_request:*'"+where+
                                      ' ORDER BY key DESC LIMIT 200',values)
        return [self._settle(json.loads(row[0])) for row in rows]

    def _store_request(self,value):
        self.security.db.execute('INSERT OR REPLACE INTO settings VALUES (?,?)',('resume_request:'+value['id'],json.dumps(value)))

    def _settle(self,value):
        """A waiting request whose program was resumed elsewhere or has ended is no longer waiting."""
        if value['status']!='PENDING':return value
        journal=self._live_journal()
        rows=[]
        if journal is not None:
            with journal:rows=[r for r in journal.rows() if r['phase']=='RESULT']
        live=self._response_rows(rows)
        if any(r['request_id']==value['suspension_id'] and r['still_suspended'] for r in live):return value
        resume=next((r for r in live if r['action']=='resume' and r['status']=='RESUMED'
                     and r['suspension_id']==value['suspension_id']),None)
        value=dict(value,status='RESUMED' if resume else 'ENDED',decided_by=resume['actor'] if resume else None,
                   decided_at=self.security.clock())
        self._store_request(value)
        return value

    def submit_resume_request(self,token,window_id):
        with self.security.permitted(token,'response.request') as actor:
            if actor['role']=='admin':raise ValueError('Administrators resume paused programs on the Response page')
            rows=self._rows('WHERE window_id=?',(window_id,))
            if not rows:raise ValueError('Incident not found')
            paused=paused_process(self._decode(rows[0]))
            if paused is None:raise ValueError('No program was paused in this incident, so there is nothing to resume')
            live=self._still_paused(paused)
            if live is None:raise ValueError(f"{paused['name']} is no longer paused: it was resumed or it has ended")
            waiting=next((r for r in self._requests() if r['status']=='PENDING' and r['suspension_id']==live['request_id']),None)
            if waiting:
                since=datetime.fromtimestamp(waiting['requested_at']).strftime('%H:%M')
                return {'status':'PENDING','new':False,'request':waiting,
                        'reason':f"A request to resume {waiting['program']} has been waiting for an administrator since {since}."}
            now=self.security.clock()
            value={'id':f'{int(now*1000):015d}-{secrets.token_hex(4)}','window_id':window_id,
                   'requested_by':actor['username'],'requested_at':now,'program':live['program'],'pid':live['pid'],
                   'suspension_id':live['request_id'],'status':'PENDING','decided_by':None,'decided_at':None}
            self._store_request(value)
            self.security.audit(actor['username'],'RESUME_REQUEST','PENDING',
                {key:value[key] for key in ('id','window_id','program','pid','suspension_id')})
            return {'status':'PENDING','new':True,'request':value,
                    'reason':f"Request sent to the administrators. {value['program']} (PID {value['pid']}) stays paused "
                             'until an administrator resumes it on the Response page.'}

    def resume_requests(self,token):
        """Every request, newest first (administrators)."""
        with self.security.permitted(token,'response.resume'):
            return self._requests()

    def resume_request_for(self,token,window_id):
        """The newest request for an incident: the requester's own, or anyone's for an administrator."""
        with self.security.permitted(token,'response.request') as actor:
            mine=[r for r in self._requests() if r['window_id']==window_id
                  and (actor['role']=='admin' or r['requested_by']==actor['username'])]
            return mine[0] if mine else None

    def decide_resume_request(self,token,request_id,approve):
        """Resume (the live gate's identity checks run again) or decline a waiting request."""
        with self.security.permitted(token,'response.resume'):
            value=next((r for r in self._requests() if r['id']==request_id),None)
            if value is None:raise ValueError('Request not found')
            if value['status']!='PENDING':raise ValueError(f"This request is already settled: {REQUEST_WORDS[value['status']]}")
        result=self.resume_live(token,value['suspension_id']) if approve else None  # its own transaction and audit
        with self.security.permitted(token,'response.resume') as actor:
            status='DECLINED' if not approve else 'RESUMED' if result['status']=='RESUMED' else 'ENDED'
            value=dict(self._peek_request(request_id) or value,status=status,decided_by=actor['username'],
                       decided_at=self.security.clock())
            self._store_request(value)
            self.security.audit(actor['username'],'RESUME_REQUEST_DECIDED',status,
                {'id':request_id,'requested_by':value['requested_by'],'pid':value['pid']})
            return {'request':value,'result':result}

    def _peek_request(self,request_id):
        row=self.security.db.execute('SELECT value FROM settings WHERE key=?',('resume_request:'+request_id,)).fetchone()
        return json.loads(row[0]) if row else None

    def request_notification(self,token,request_id):
        """A sender for a new request's messages: the owner recipient and administrators with their own alerts (D-033)
        on each enabled channel. The credentials stay inside it; run it off the UI thread."""
        from ransom_eye.notify.dispatcher import send_message
        import socket
        with self.security.permitted(token,'response.request') as actor:
            value=self._peek_request(request_id)
            if value is None or (actor['role']!='admin' and value['requested_by']!=actor['username']):
                raise ValueError('Request not found')
            usable,env=self._alert_channels()
            admins={row[0] for row in self.security.db.execute("SELECT username FROM users WHERE role='admin' AND enabled=1")}
            targets=[]
            for name in notify_config.CHANNELS:
                if not usable[name]:continue
                if env.get(notify_config.OWNER[name]):targets.append((name,name,env))
                for admin in sorted(admins):
                    address=self._alerts(admin)[name]
                    if address:targets.append((name,f'{name}:{admin}',dict(env,**{notify_config.OWNER[name]:address})))
        host=socket.gethostname()
        when=datetime.fromtimestamp(value['requested_at']).strftime('%Y-%m-%d %H:%M')
        subject=f'RansomEye on {host}: resume requested for {value["program"]}'
        text=(f"{value['requested_by']} asked at {when} to resume {value['program']} (PID {value['pid']}), which RansomEye "
              'paused. It stays paused until an administrator acts. Review the incident first, then resume or decline '
              'the request on the Response page.')
        return lambda:[(label,*send_message(name,target,subject,text)) for name,label,target in targets]

    def finish_request_notification(self,token,request_id,results):
        with self.security.permitted(token,'response.request') as actor:
            sent=[label for label,ok,_ in results if ok]
            self.security.audit(actor['username'],'RESUME_REQUEST_NOTIFIED','SENT' if sent else 'NONE',
                {'id':request_id,'sent':sent,'failed':{label:message[:200] for label,ok,message in results if not ok}})

    def _live_journal(self):
        from ransom_eye.response.journal import ResponseJournal
        path=self.area/'live_response.sqlite3'
        return ResponseJournal(path) if path.exists() else None

    def live_responses(self,token):
        """Suspensions and resumes recorded by the live gate (D-007, D-010), newest first."""
        with self.security.permitted(token,'response.resume'):
            journal=self._live_journal()
            if journal is None:return []
            with journal:rows=[r for r in journal.rows() if r['phase']=='RESULT']
        return self._response_rows(rows)

    def _still_paused(self,paused):
        """The live gate's open suspension of an incident's paused program, or None (D-041).

        Read only and without a permission of its own: callers check theirs first. The program must match
        by PID and executable name; the journal row then carries the full identity resume re-checks."""
        journal=self._live_journal()
        if journal is None or not paused or paused.get('pid') is None:return None
        with journal:rows=[r for r in journal.rows() if r['phase']=='RESULT']
        for row in self._response_rows(rows):
            if (row['still_suspended'] and row['pid']==paused['pid']
                    and row['program'].casefold()==str(paused.get('name') or '').casefold()):
                return row
        return None

    @staticmethod
    def _response_rows(rows):
        # D-077: a pause that was resumed, or that an administrator ended, no longer holds a program.
        resumed={r['payload'].get('suspension_id') for r in rows
                 if (r['payload'].get('action'),r['payload'].get('status')) in (('resume','RESUMED'),('terminate','TERMINATED'))}
        result=[]
        for row in reversed(rows):
            payload=row['payload'];identity=payload.get('identity') or {}
            unresumed=(payload.get('action')=='suspend' and payload.get('status')=='SUSPENDED'
                       and row['request_id'] not in resumed)
            # A paused process that has since ended (closed or killed) is not "still suspended" (Phase 6 dry run).
            present=unresumed and process_present(identity)
            result.append({'request_id':row['request_id'],'recorded_at':row['recorded_at'],'action':payload.get('action'),
                'status':payload.get('status'),'pid':identity.get('pid'),
                'program':Path(identity.get('executable_path') or '').name,'actor':payload.get('actor'),
                'trigger':payload.get('trigger'),'suspension_id':payload.get('suspension_id'),
                'still_suspended':present,'ended':unresumed and not present})
        return result

    def resume_live(self,token,request_id):
        """Administrator resume of a process the live gate suspended; identity is re-checked first."""
        from ransom_eye.response.live import resume
        with self.security.permitted(token,'response.resume') as actor:
            journal=self._live_journal()
            if journal is None:raise ValueError('No live response has been recorded')
            with journal:
                if any(r['phase']=='RESULT' and r['payload'].get('suspension_id')==request_id
                       and r['payload'].get('status')=='RESUMED' for r in journal.rows()):
                    raise ValueError('This process has already been resumed')
                result=resume(journal,request_id,actor=actor['username'])
            self.security.audit(actor['username'],'LIVE_RESUME',result['status'],
                {'suspension_id':request_id,'pid':result['identity']['pid'],'reason':result['reason']})
            return result

    def end_live(self,token,request_id):
        """D-077: an administrator ends a program that is still paused; the identity is checked again first, and
        unlike a resume it cannot be undone."""
        from ransom_eye.response.live import terminate
        with self.security.permitted(token,'response.resume') as actor:
            journal=self._live_journal()
            if journal is None:raise ValueError('No live response has been recorded')
            with journal:result=terminate(journal,request_id,actor=actor['username'])
            self.security.audit(actor['username'],'LIVE_TERMINATE',result['status'],
                {'suspension_id':request_id,'pid':result['identity']['pid'],'reason':result['reason']})
            return result

    # The writer a window names is whoever writes at that moment. While the monitor works through a backlog its
    # windows hold minutes-old file events, so they can name a bystander (QuickBuck, 30 October: msedge.exe after
    # the attacker had exited). An episode's program is therefore the one named in most of its Malicious windows.
    def _episode_bounds(self,moment):
        """(first, last) timestamps of the alert episode around an alert window's timestamp, grouped as D-032 groups."""
        path=self.area/'incidents.sqlite3'
        db=read_only(path)
        try:
            alerts="SELECT observed_at FROM incidents WHERE operational_state IN ('Malicious','Suspicious') AND observed_at"
            before=[row[0] for row in db.execute(alerts+'<=? ORDER BY observed_at DESC LIMIT 5000',(moment,))]
            after=[row[0] for row in db.execute(alerts+'>=? ORDER BY observed_at LIMIT 5000',(moment,))]
        finally:db.close()
        def walk(stamps):
            edge=moment
            for stamp in stamps:
                if abs((datetime.fromisoformat(stamp)-datetime.fromisoformat(edge)).total_seconds())>chat_reports.EPISODE_GAP:break
                edge=stamp
            return edge
        return walk(before),walk(after)

    def _episode_writer(self,first,last):
        """The program named (D-034 floor) in most Malicious windows from `first` to `last`, as its newest such
        window's integrity-checked candidate with that count, or None."""
        db=read_only(self.area/'incidents.sqlite3')
        named="json_extract(evidence_json,'$.attribution.candidate."
        try:
            top=db.execute(f"SELECT {named}identity.pid') AS pid,{named}identity.create_time') AS created,"
                           'COUNT(*) AS windows,MAX(rowid) AS newest FROM incidents '
                           "WHERE operational_state='Malicious' AND observed_at>=? AND observed_at<=? "
                           f"AND {named}observed_write_bytes')>=? GROUP BY pid,created ORDER BY windows DESC,newest DESC LIMIT 1",
                           (first,last,NAMED_WRITER_BYTES)).fetchone()
        finally:db.close()
        if top is None or top[0] is None:return None
        evidence=self._decode(self._rows('WHERE rowid=?',(top[3],))[0])
        return {'candidate':evidence['attribution']['candidate'],'windows':top[2]}

    def _episode_program(self,episode):
        """The main writer's name for an Overview episode, cached while the episode is unchanged."""
        cache=self.__dict__.setdefault('_episode_names',{})
        key=(episode['first'],episode['last'])
        if key not in cache:
            writer=self._episode_writer(*self._episode_bounds(episode['last']))
            cache[key]=Path(writer['candidate'].get('process_name') or 'Unknown program').name if writer else None
            if len(cache)>64:cache.pop(next(iter(cache)))
        return cache[key]

    def episode_program(self,token,window_id):
        """The program named in most Malicious windows of the alert episode around this window, or None; the
        alert pop-up names it rather than a bystander its own window may name during a backlog."""
        with self.security.permitted(token,'incidents.read'):
            rows=self._rows('WHERE window_id=?',(window_id,))
            if not rows:return None
            writer=self._episode_writer(*self._episode_bounds(self._decode(rows[0])['timestamp']))
            return Path(writer['candidate'].get('process_name') or 'Unknown program').name if writer else None

    # D-046: an administrator pauses the program a Malicious alert names; the automatic gate is unchanged.
    def _pause_target(self,evidence):
        """The episode's main writer if it can be paused now, else (None, why not); never a bystander that a
        backlogged window happens to name."""
        if evidence.get('operational_state')!='Malicious':return None,'Only a Malicious alert offers a pause'
        if paused_process(evidence) is not None:return None,'RansomEye already paused a program in this alert'
        writer=self._episode_writer(*self._episode_bounds(evidence['timestamp']))
        if writer is None:return None,'This alert names no program to pause'
        candidate=writer['candidate']
        identity=candidate.get('identity') or {}
        name=Path(candidate.get('process_name') or identity.get('executable_path') or 'Unknown program').name
        if (candidate.get('trust') or {}).get('status')=='TRUSTED':
            return None,f'{name} is on the trust list; remove it there first'
        if not process_present(identity):
            return None,f'{name}, the program named in most of these alerts, is no longer running'
        try:
            if psutil.Process(identity['pid']).status()==psutil.STATUS_STOPPED:
                return None,f'{name} is already paused'  # by "Pause now" or the gate in a later window
        except psutil.Error:pass
        return {'program':name,'pid':identity.get('pid'),'identity':identity,'windows':writer['windows']},None

    def pause_offer(self,token,window_id):
        """{'program','pid'} when the incident's named program can be paused now, else {'reason'}."""
        with self.security.permitted(token,'response.resume'):
            rows=self._rows('WHERE window_id=?',(window_id,))
            if not rows:raise ValueError('Incident not found')
            target,reason=self._pause_target(self._decode(rows[0]))
            return {key:target[key] for key in ('program','pid','windows')} if target else {'reason':reason}

    def _protected_pids(self):
        """The desktop, what started it, and the monitor: never paused by hand (D-046)."""
        from ransom_eye.response.live import _ancestry
        protected=set(_ancestry(os.getpid(),psutil.Process))
        agent=self._agent()
        if agent and agent.get('pid'):protected.add(agent['pid'])
        return frozenset(protected)

    def pause_candidates(self,token,*,hours=24,limit=10):
        """D-082 (user, 20 November): programs named in recent Malicious alerts that can still be paused, newest alert
        first, for Response's Pause program…; closing the alert pop-up no longer loses the chance (D-080).

        One row per program: an episode's main writer, as the pop-up offers it, that is still running, not paused (by
        RansomEye's record or Windows), not trusted, and not one the pause would refuse (part of Windows or RansomEye,
        or another account's). Each row names the newest Malicious check of its episode, which Pause program… uses."""
        from ransom_eye.response.live import protection_reason
        with self.security.permitted(token,'response.resume'):
            path=self.area/'incidents.sqlite3'
            if not path.exists():return []
            since=(datetime.now(timezone.utc)-timedelta(hours=hours)).isoformat()
            db=read_only(path)
            try:
                rows=db.execute("SELECT window_id,observed_at FROM incidents WHERE operational_state='Malicious' "
                                'AND observed_at>=? ORDER BY observed_at DESC LIMIT 2000',(since,)).fetchall()
            finally:db.close()
            newest,edge=[],None  # the newest Malicious check of each run of them
            for window_id,observed in rows:
                moment=_instant(observed)
                if moment is None:continue
                if edge is None or (edge-moment).total_seconds()>chat_reports.EPISODE_GAP:newest.append((window_id,observed))
                edge=moment
            journal=self._live_journal()
            held=set()
            if journal is not None:
                with journal:results=[r for r in journal.rows() if r['phase']=='RESULT']
                held={(r['pid'],r['program'].casefold()) for r in self._response_rows(results) if r['still_suspended']}
            protected=self._protected_pids();account=psutil.Process().username()
            found,seen=[],set()
            for window_id,observed in newest[:30]:
                target,_=self._pause_target(self._decode(self._rows('WHERE window_id=?',(window_id,))[0]))
                if target is None:continue
                identity=target['identity'];key=(identity.get('pid'),identity.get('create_time'))
                if key in seen:continue
                seen.add(key)
                if (target['pid'],target['program'].casefold()) in held:continue
                if protection_reason(Identity(**identity),account=account,protected_pids=protected):continue
                found.append({'window_id':window_id,'last_alert':observed,'program':target['program'],
                              'pid':target['pid'],'windows':target['windows']})
                if len(found)>=limit:break
            return found

    def pause_now(self,token,window_id):
        """Pause the incident's named program after the gate's own protection checks, journalled for Response."""
        from ransom_eye.response.journal import ResponseJournal
        from ransom_eye.response.live import suspend_manual
        with self.security.permitted(token,'response.resume') as actor:
            rows=self._rows('WHERE window_id=?',(window_id,))
            if not rows:raise ValueError('Incident not found')
            target,reason=self._pause_target(self._decode(rows[0]))
            if target is None:raise ValueError(reason)
            protected=self._protected_pids()  # the desktop and what started it, and the monitor
            with ResponseJournal(self.area/'live_response.sqlite3') as journal:
                result=suspend_manual(journal,Identity(**target['identity']),actor=actor['username'],window_id=window_id,
                                      account=psutil.Process().username(),protected_pids=protected)
            self.security.audit(actor['username'],'LIVE_MANUAL_PAUSE',result['status'],
                {'window_id':window_id,'pid':target['pid'],'program':target['program'],'reason':result['reason']})
            words=PAUSE_REFUSALS.get(result['reason'],result['reason']) if result['status']=='REFUSED' else result['reason']
            return dict(result,program=target['program'],pid=target['pid'],text=words)

    def _agent(self):
        row=self.security.db.execute("SELECT value FROM settings WHERE key='agent'").fetchone()
        return json.loads(row[0]) if row else None

    @staticmethod
    def _alive(agent):
        if not agent:return False
        try:
            process=psutil.Process(agent['pid'])
            return (process.is_running() and process.status()!=psutil.STATUS_ZOMBIE and
                process.create_time()==agent['created'] and os.path.normcase(process.exe())==os.path.normcase(agent['exe']))
        except (psutil.Error,KeyError):return False

    def agent_status(self,token):
        with self.security.permitted(token,'agent.status') as actor:
            agent=self._agent();observation=observe(agent,self.area)
            diagnostics.remember(self.security.db,agent,observation,self.security.clock())
            result={key:observation[key] for key in ('running','ready','status','summary')}
            if agent and agent.get('last_observed_status')!=result['status']:
                agent['last_observed_status']=result['status']
                self.security.db.execute('UPDATE settings SET value=? WHERE key=?',(json.dumps(agent),'agent'))
                self.security.audit(actor['username'],'AGENT_STATE',result['status'],
                    {'pid':agent.get('pid'),'launch_id':agent.get('launch_id')})
            if actor['role']=='admin':result['details']={'registration':agent,'health':observation['health']}
            return result

    def monitor_history(self,token,*,limit=25,offset=0):
        with self.security.permitted(token,'agent.diagnostics'):
            if type(limit) is not int or not 1<=limit<=100 or type(offset) is not int or offset<0:
                raise ValueError('Invalid monitor history page')
            agent=self._agent()
            current=diagnostics.launch_key(agent) if agent else None
            if agent:
                diagnostics.remember(self.security.db,agent,observe(agent,self.area),self.security.clock(),force=True)
            rows=self.security.db.execute("SELECT value FROM settings WHERE key GLOB 'agent_history:*' ORDER BY rowid DESC LIMIT ? OFFSET ?",(limit,offset))
            result=[]
            for row in rows:
                entry=json.loads(row[0])
                result.append({key:entry[key] for key in ('id','first_seen_at','observed_at','retired_at')} |
                    {'current':entry['id']==current,'status':entry['observation']['status'],
                     'launch_id':entry['registration'].get('launch_id','Legacy launch')})
            return result

    def monitor_diagnostics(self,token,key):
        with self.security.permitted(token,'agent.diagnostics') as actor:
            entry=diagnostics.lookup(self.security.db,key)
            agent=self._agent()
            current=bool(agent and diagnostics.launch_key(agent)==key)
            if current:
                diagnostics.remember(self.security.db,agent,observe(agent,self.area),self.security.clock(),force=True)
                entry=diagnostics.lookup(self.security.db,key)
            result={**entry,'current':current,
                    'guidance':diagnostics.guidance(entry['observation']['status'],not current),
                    'log':diagnostics.log_tail(self.area,entry['registration'])}
            self.security.audit(actor['username'],'MONITOR_DIAGNOSTICS_READ','SUCCESS',{'history_id':key,'log_status':result['log']['status']})
            return result

    def start_agent(self,token):
        with self.security.permitted(token,'agent.start') as actor:
            return self._launch_agent(actor['username'])

    def _launch_agent(self,actor,trigger=None):
        previous=self._agent();existing=probe(previous)
        if existing=='LIVE':raise ValueError('Monitoring is already running or starting; stop it before starting another monitor')
        if existing in ('UNKNOWN','INVALID'):raise ValueError('Monitor identity is uncertain; another start is blocked')
        config=self.security._settings();scope=self._scope(config)
        if scope is None or (scope.kind==FOLDER and not scope.roots[0].is_dir()):raise ValueError('Save a monitored directory first')
        if scope.kind==FOLDER:
            watch=scope.roots[0];protected=['--watch',str(watch)]
            if watch.is_relative_to(self.data) or self.data.is_relative_to(watch):raise ValueError('Unsafe monitored directory')
        else:
            watch=None;protected=['--whole-computer']  # D-030: the monitor leaves the data folder out
        folder=self.area/('agent_'+uuid.uuid4().hex);folder.mkdir()
        command=[sys._base_executable,'-B','-m','ransom_eye.application.managed','--control-dir',str(folder),*protected,
                 '--data-dir',str(self.data),'--history-seconds',str(HISTORY_SECONDS),  # D-096: an older 1 or 3 too
                 '--no-dashboard','--stop-file',str(folder/'stop'),'--trust-list',str(self.area/'trusted_applications.json'),
                 '--notifications',str(self.area/'notifications.json')]
        # D-026: setup's decoys stay hidden. Done before the monitor starts, so the
        # attribute change is never observed as decoy activity.
        setup=self._setting('protection',None);rehidden,not_rehidden=[],[]
        if setup and setup['decoys'] and setup.get('scope',FOLDER)==scope.kind==COMPUTER:
            rehidden,not_rehidden=decoy_files.rehide_paths(setup['decoys'])
        elif setup and setup['decoys'] and setup.get('scope',FOLDER)==scope.kind and setup['watch_path']==str(watch):
            rehidden,not_rehidden=decoy_files.rehide(watch,setup['decoys'])
        self._publish_trust()
        notify_config.write_json_atomic(self.area/'notifications.json',self._notification_settings())
        self._publish_recipients()  # D-033
        if config['detection_config']:
            snapshot=folder/'detection.json';snapshot.write_text(json.dumps(config['detection_config']),encoding='utf-8')
            load_config(snapshot,scope)
            command+=['--detection-config',str(snapshot)]
        response=self._response_settings()
        if response['model_dir']:
            command+=['--models',response['model_dir'],'--sensitivity',config.get('sensitivity','standard')]
            if response['automatic_response']:
                command+=['--automatic-response','--response-enabled-by',response['enabled_by']]
        env=os.environ.copy()
        # Base Python avoids the Windows venv launcher indirection; explicitly retain its packages.
        env['PYTHONPATH']=os.pathsep.join([str(Path(__file__).resolve().parents[2]),
            str(Path(sys.prefix)/'Lib'/'site-packages'),*filter(None,[env.get('PYTHONPATH')])])
        with (folder/'agent.log').open('wb') as log:
            child=psutil.Popen(command,stdin=subprocess.DEVNULL,stdout=log,stderr=subprocess.STDOUT,
                cwd=str(folder),env=env,creationflags=getattr(subprocess,'CREATE_NO_WINDOW',0))
        try:
            value={'pid':child.pid,'created':child.create_time(),'exe':child.exe(),
                   'stop_file':str(folder/'stop'),'log':str(folder/'agent.log'),
                   'launch_id':folder.name,'launched_monotonic':time.monotonic(),
                   'stop_requested_monotonic':None,'last_observed_status':'STARTING'}
            if previous:
                diagnostics.remember(self.security.db,previous,observe(previous,self.area),self.security.clock(),retired=True)
            self.security.db.execute('INSERT OR REPLACE INTO settings VALUES (?,?)',('agent',json.dumps(value)))
            diagnostics.remember(self.security.db,value,observe(value,self.area),self.security.clock())
            self.security.audit(actor,'AGENT_START','REQUESTED',{'pid':child.pid,'launch_id':folder.name,
                                **({'trigger':trigger} if trigger else {}),
                                **({'decoys_rehidden':rehidden} if rehidden else {}),
                                **({'decoys_not_rehidden':not_rehidden} if not_rehidden else {})})
        except BaseException:
            # Only the child just created by this call is eligible for failed-start cleanup.
            try:child.terminate();child.wait(timeout=5)
            except psutil.Error:pass
            raise
        return value

    # Retraining (D-022): a low-priority job writes a version; activation needs a confirmed admin action.
    @property
    def models_root(self):return self.area/'models'

    def _setting(self,key,default):
        row=self.security.db.execute('SELECT value FROM settings WHERE key=?',(key,)).fetchone()
        return json.loads(row[0]) if row else default

    def model_versions(self,token):
        with self.security.permitted(token,'settings.manage'):
            entries=model_registry.versions(self.models_root)
            active,history,job=self._response_settings(),self._setting('model_history',[]),self._retraining_job()
            for entry in entries:
                entry['activatable'],entry['blocked']=model_registry.activatable(entry)
                entry['headline']=model_registry.headline(entry)
                entry['delete_blocked']=self._delete_blocked(entry,active['model_dir'],history,job)  # D-086
            return {'versions':entries,'active':active,'history':history,'job':job}

    def _retraining_job(self):
        job=self._setting('retrain_job',None)
        if not job:return None
        status=model_registry._read(self.models_root/job['version']/'status.json') or {}
        phase=status.get('phase','STARTING');state=probe(job)
        if state!='LIVE' and phase not in ('DONE','FAILED','CANCELLED'):
            if job.get('cancelled_by'):  # D-060: cancelled before the job had written its folder
                phase,status['message']='CANCELLED','Cancelled by '+job['cancelled_by']
            else:
                phase,status['message']='FAILED','The training process ended unexpectedly; see '+job['version']+'.log'
        return dict(job,phase=phase,message=status.get('message'),running=state=='LIVE')

    def start_retraining(self,token,*,dataset,comparison,model_type):
        """Starts the training job in its own low-priority process; live detection is not touched."""
        with self.security.permitted(token,'settings.manage') as actor:
            if model_type not in model_retrain.MODEL_TYPES:raise ValueError('Choose ensemble, Random Forest or XGBoost')
            folders=[Path(dataset).resolve(),Path(comparison).resolve()]
            for folder in folders:
                if not (folder/'accepted.csv').is_file() or not (folder/'summary.json').is_file():
                    raise ValueError(f'{folder} is not a prepared dataset (accepted.csv and summary.json)')
            if folders[0]==folders[1]:raise ValueError('The comparison set must be a different, separately collected dataset')
            job=self._retraining_job()
            if job and job['running']:raise ValueError('A training job is already running')
            version='v'+datetime.now(timezone.utc).strftime('%Y%m%dT%H%M%SZ')
            self.models_root.mkdir(parents=True,exist_ok=True)
            if (self.models_root/version).exists():raise ValueError('Wait a second before starting another job')
            command=[sys._base_executable,'-B','-m','ransom_eye.models.retrain','--dataset',str(folders[0]),
                     '--comparison',str(folders[1]),'--output',str(self.models_root/version),'--model-type',model_type,
                     '--created-by',actor['username']]
            active=self._response_settings()['model_dir']
            if active:command+=['--active',active]
            env=os.environ.copy()
            env['PYTHONPATH']=os.pathsep.join([str(Path(__file__).resolve().parents[2]),
                str(Path(sys.prefix)/'Lib'/'site-packages'),*filter(None,[env.get('PYTHONPATH')])])
            flags=getattr(subprocess,'CREATE_NO_WINDOW',0)|getattr(subprocess,'BELOW_NORMAL_PRIORITY_CLASS',0)
            with (self.models_root/(version+'.log')).open('wb') as log:
                child=psutil.Popen(command,stdin=subprocess.DEVNULL,stdout=log,stderr=subprocess.STDOUT,
                                   cwd=str(self.models_root),env=env,creationflags=flags)
            job={'pid':child.pid,'created':child.create_time(),'exe':child.exe(),'version':version,
                 'model_type':model_type,'started_by':actor['username']}
            self.security.db.execute('INSERT OR REPLACE INTO settings VALUES (?,?)',('retrain_job',json.dumps(job)))
            self.security.audit(actor['username'],'MODEL_TRAINING_STARTED','REQUESTED',
                                {'version':version,'model_type':model_type,'dataset':str(folders[0]),'comparison':str(folders[1])})
            return job

    def cancel_retraining(self,token):
        with self.security.permitted(token,'settings.manage') as actor:
            job=self._retraining_job()
            if not job or not job['running']:raise ValueError('No training job is running')
            folder=self.models_root/job['version']
            if folder.is_dir():(folder/'stop').write_text('stop',encoding='utf-8')
            # D-060: recorded on the job too, so a cancel in the first seconds (before the job writes its folder and
            # status) reads as cancelled, not as a crash (found in the 8 Nov rehearsal).
            saved={key:value for key,value in job.items() if key not in ('phase','message','running')}
            self.security.db.execute('INSERT OR REPLACE INTO settings VALUES (?,?)',
                                     ('retrain_job',json.dumps(dict(saved,cancelled_by=actor['username']))))
            try:psutil.Process(job['pid']).terminate()  # identity verified by probe() in _retraining_job
            except psutil.Error:pass
            if folder.is_dir():
                model_retrain.write_json(folder/'status.json',{'phase':'CANCELLED','message':'Cancelled by '+actor['username']})
            self.security.audit(actor['username'],'MODEL_TRAINING_CANCELLED','SUCCESS',{'version':job['version']})

    def activate_model(self,token,version):
        """Replace the live model after the administrator confirmed it; the previous one is kept for rollback."""
        self.security.authorize(token,'settings.manage')
        entry=next((e for e in model_registry.versions(self.models_root) if e['version']==version),None)
        if entry is None:raise ValueError('Unknown model version')
        allowed,reason=model_registry.activatable(entry)
        if not allowed:raise ValueError(reason)
        return self._switch_model(token,entry['path'],'MODEL_ACTIVATED',{'version':version})

    def rollback_model(self,token):
        self.security.authorize(token,'settings.manage')
        history=self._setting('model_history',[])
        if not history:raise ValueError('No earlier model to roll back to')
        return self._switch_model(token,history[-1]['model_dir'],'MODEL_ROLLED_BACK',{},rollback=True)

    def _delete_blocked(self,entry,active,history,job):
        """Why a version may not be deleted now, or None (D-086): never the model in use, one Roll back can return to,
        or a job still running."""
        folder=Path(entry['path']).resolve()
        if active and Path(active).resolve()==folder:
            return 'This version is the model in use. Activate or choose another model first'
        if any(Path(h.get('model_dir') or '').resolve()==folder for h in history if h.get('model_dir')):
            return 'Roll back can still return to this version. Roll back past it first'
        if job and job.get('running') and job.get('version')==entry['version']:
            return 'This version is still training. Cancel training first'
        return None

    def delete_model_version(self,token,version):
        """D-086 (user, 26 November): remove a trained version that is no longer needed: its folder (models, figures,
        status) and its job log. Never the model in use, one Roll back can return to, or a running job; the datasets
        it was trained and compared on are not touched. The audit keeps what the version was."""
        import shutil
        with self.security.permitted(token,'settings.manage') as actor:
            entry=next((e for e in model_registry.versions(self.models_root) if e['version']==version),None)
            if entry is None:raise ValueError('Unknown model version')
            folder=Path(entry['path'])
            if (folder.parent.resolve()!=self.models_root.resolve() or folder.is_symlink()
                    or getattr(folder.lstat(),'st_file_attributes',0)&0x400):  # a link or junction is never followed
                raise ValueError('This version folder is not a plain folder in the models folder; it was not deleted')
            reason=self._delete_blocked(entry,self._response_settings()['model_dir'],self._setting('model_history',[]),
                                        self._retraining_job())
            if reason:raise ValueError(reason)
            metadata=entry.get('metadata') or {}
            shutil.rmtree(folder)
            log=self.models_root/(version+'.log')
            if log.is_file():log.unlink()
            self.security.audit(actor['username'],'MODEL_VERSION_DELETED','SUCCESS',
                {'version':version,'phase':entry['phase'],'model_type':metadata.get('model_type'),
                 'target_met':(metadata.get('target') or {}).get('candidate_meets'),'created_at':metadata.get('created_at'),
                 'training_dataset':(metadata.get('training_dataset') or {}).get('path')})

    def _switch_model(self,token,model_dir,action,detail,rollback=False):
        current=self._response_settings()
        # Loads the bundle and checks every file hash before saving (as the Response tab does).
        value=self.set_response_settings(token,model_dir=model_dir,automatic_response=current['automatic_response'])
        with self.security.permitted(token,'settings.manage') as actor:
            history=self._setting('model_history',[])
            if rollback:history=history[:-1]
            elif current['model_dir'] and current['model_dir']!=value['model_dir']:
                history.append({'model_dir':current['model_dir'],'manifest_sha256':current.get('model_manifest_sha256'),
                                'replaced_at':datetime.now(timezone.utc).isoformat(),'replaced_by':actor['username']})
            self.security.db.execute('INSERT OR REPLACE INTO settings VALUES (?,?)',('model_history',json.dumps(history[-20:])))
            self.security.audit(actor['username'],action,'SUCCESS',
                                dict(detail,model_dir=value['model_dir'],previous=current['model_dir']))
        return value

    def _autostart(self):
        row=self.security.db.execute("SELECT value FROM settings WHERE key='autostart'").fetchone()
        return json.loads(row[0]) if row else {'enabled':False,'enabled_by':None,'enabled_at':None}

    def autostart_settings(self,token):
        with self.security.permitted(token,'settings.manage'):
            value=self._autostart()
            try:registered=self.run_key.get()==autostart.command(self.data)
            except OSError:registered=False
            return dict(value,registered=registered)

    def set_autostart(self,token,enabled):
        """Start monitoring at this Windows account's sign-in with the saved settings (D-018)."""
        if type(enabled) is not bool:raise ValueError('Autostart must be on or off')
        with self.security.permitted(token,'settings.manage') as actor:
            return self._set_autostart(actor['username'],enabled)

    def _set_autostart(self,actor,enabled):
        if enabled:
            settings=self.security._settings()
            if settings.get('scope',FOLDER)==FOLDER and (not settings['watch_path'] or not Path(settings['watch_path']).is_dir()):
                raise ValueError('Save a monitored directory first')
            value={'enabled':True,'enabled_by':actor,'enabled_at':datetime.now(timezone.utc).isoformat()}
        else:value={'enabled':False,'enabled_by':None,'enabled_at':None}
        self.security.db.execute('INSERT OR REPLACE INTO settings VALUES (?,?)',('autostart',json.dumps(value)))
        self.security.audit(actor,'AUTOSTART_ENABLED' if enabled else 'AUTOSTART_DISABLED','SUCCESS',
                            {'command':autostart.command(self.data)} if enabled else {})
        # Registry last: if it fails, the setting change rolls back with the transaction.
        if enabled:self.run_key.set(autostart.command(self.data))
        else:self.run_key.delete()
        return dict(value,registered=enabled)

    # First-run protection (D-026): the setup page shows every default; setup applies them all or nothing.
    def protection_defaults(self,token,*,model_dir=None):
        """What the setup page offers. Display only; setup_protection checks everything again."""
        with self.security.permitted(token,'settings.manage'):
            settings=self.security._settings();setup=self._setting('protection',None)
            model=Path(model_dir) if model_dir else self.bundled_model
            state=first_run.model_check(model)
            chosen=protection_chosen(settings)
            folders=(setup or {}).get('decoy_folders') or [str(folder) for folder in self.decoy_defaults()]
            return {'scope':settings.get('scope',FOLDER) if chosen else COMPUTER,  # D-030: the whole computer first
                    'drives':[str(root) for root in self.computer_scope().roots],'decoy_folders':folders,
                    'watch_path':settings['watch_path'] or str(first_run.documents_folder()),'data_dir':str(self.data),
                    'decoys':setup['decoys_enabled'] if setup else True,
                    'autostart':self._autostart()['enabled'] if setup else True,
                    'automatic_response':state=='AVAILABLE' and (setup['automatic_response'] if setup else True),
                    'model_dir':str(model),'model':state,
                    'bundled':model_dir is None,'configured':chosen,
                    'sensitivity':settings.get('sensitivity','standard')}

    def _decoy_folders(self,scope,folders):
        """Existing folders inside the protected area, each once (D-030)."""
        if not isinstance(folders,(list,tuple)) or not 1<=len(folders)<=MAX_DECOY_FOLDERS:
            raise ValueError(f'Choose 1–{MAX_DECOY_FOLDERS} decoy folders, or turn the decoys off')
        chosen=[]
        for folder in folders:
            path=Path(str(folder)).resolve()
            if not path.is_dir():raise ValueError(f'Decoy folder {folder} does not exist')
            if not scope.contains(path):raise ValueError(f'Decoy folder {folder} is not protected (a system or data folder)')
            if path not in chosen:chosen.append(path)
        return chosen

    def setup_protection(self,token,*,watch_path=None,scope=None,decoy_folders=None,decoys=True,automatic_response=True,
                         autostart=True,model_dir=None,sensitivity='standard'):
        """Apply the setup page and start the monitor, all or nothing (D-026).

        scope 'computer' protects every fixed drive with system folders excluded,
        with decoys in each of decoy_folders (default: the offered ones); 'folder'
        protects watch_path, with decoys in its top level (D-030). scope None means
        'folder' when watch_path is given, else 'computer'.
        model_dir None means the bundled model, or no model if it is missing.
        Each step is audited. If one fails, the database changes roll back, the
        decoys planted here are removed, the sign-in entry is restored and a
        monitor started here is stopped.
        """
        for name,value in (('decoys',decoys),('automatic_response',automatic_response),('autostart',autostart)):
            if type(value) is not bool:raise ValueError(f'{name} must be on or off')
        if sensitivity not in SENSITIVITIES:raise ValueError('Sensitivity must be low, standard or high')
        if scope is None:scope=FOLDER if watch_path is not None else COMPUTER
        if scope not in KINDS:raise ValueError('Protect the whole computer or one folder')
        actor=watch=launched=previous=run_key_before=None;planted=[];restore_run_key=False;folders=[]
        step='checking the monitor'
        try:
            with self.security.permitted(token,'settings.manage') as user:
                actor=user['username']
                if probe(self._agent()) in ('LIVE','UNKNOWN','INVALID'):
                    raise ValueError('stop monitoring before setting up protection')
                settings=self.security._settings();previous=self._setting('protection',None)
                if scope==FOLDER:
                    step='checking the folder'
                    watch=self._monitored(watch_path);area=WatchScope.folder(watch)
                else:
                    step='checking the decoy folders'
                    area=self.computer_scope()
                    if decoys:
                        folders=self._decoy_folders(area,self.decoy_defaults() if decoy_folders is None else decoy_folders)
                step='checking the model'
                if model_dir is None and first_run.model_check(self.bundled_model)!='MISSING':model_dir=self.bundled_model
                if automatic_response and not model_dir:
                    raise ValueError('automatic pausing needs a detection model; choose a model folder or turn it off')
                if model_dir:
                    from ransom_eye.models.inference import ModelBundle
                    ModelBundle.load(Path(model_dir))  # frozen hashes, before anything is changed
                step='planting decoys'
                kept=[];earlier=previous.get('scope',FOLDER) if previous else None
                if scope==COMPUTER:
                    # Decoys an earlier whole-computer setup left intact in a chosen folder are kept.
                    old=previous['decoys'] if earlier==COMPUTER else []
                    fresh=[]
                    for folder in folders:
                        mine=[path for path in old if Path(path).parent==folder]
                        if mine and all(Path(path).is_file() for path in mine):kept+=mine
                        else:fresh.append(folder)
                    planted=decoy_files.plant_in(fresh)
                elif (decoys and earlier==FOLDER and previous['watch_path']==str(watch) and previous['decoys']
                        and all((watch/name).is_file() for name in previous['decoys'])):
                    kept=list(previous['decoys'])  # this folder still has the decoys an earlier setup planted
                elif decoys:
                    planted=decoy_files.plant(watch,top_level_only=True,hidden=True)
                step='saving the folder and detection configuration'
                with tempfile.TemporaryDirectory() as folder:
                    config=Path(folder)/'detection.json'
                    detection_defaults.write_default(area,kept+planted,config)
                    self._save_settings(actor,watch_path=str(watch) if watch else '',scope=scope,
                        bcrypt_cost=settings['bcrypt_cost'],
                        sensitivity=sensitivity,config_path=config)
                step='saving the response settings'
                response=self._set_response(actor,model_dir=str(model_dir) if model_dir else None,
                                            automatic_response=automatic_response)
                step='setting start at sign-in'
                run_key_before=self.run_key.get();restore_run_key=True
                self._set_autostart(actor,autostart)
                record={'scope':scope,'watch_path':str(watch) if watch else '',
                        'decoy_folders':[str(folder) for folder in folders],'decoys_enabled':decoys,'decoys':kept+planted,
                        'model_dir':response['model_dir'],'automatic_response':automatic_response,'autostart':autostart,
                        'sensitivity':sensitivity,
                        'configured_by':actor,'configured_at':datetime.now(timezone.utc).isoformat()}
                self.security.db.execute('INSERT OR REPLACE INTO settings VALUES (?,?)',('protection',json.dumps(record)))
                self.security.audit(actor,'PROTECTION_SET_UP','SUCCESS',{k:v for k,v in record.items() if k!='configured_at'})
                step='starting the monitor'
                launched=self._launch_agent(actor,trigger='SETUP')
        except BaseException as exc:
            if actor is None:raise  # refused before any change; already audited
            not_undone=[]
            if launched:
                try:
                    process=psutil.Process(launched['pid'])
                    if process.create_time()==launched['created']:process.terminate()
                except psutil.Error:not_undone.append('stop the monitor')
            if planted:
                try:
                    if scope==COMPUTER:decoy_files.remove_paths(planted)
                    else:decoy_files.remove(watch,planted)
                except OSError:not_undone.append('remove the planted decoys')
            if restore_run_key:
                try:
                    if run_key_before is None:self.run_key.delete()
                    else:self.run_key.set(run_key_before)
                except OSError:not_undone.append('restore the sign-in entry')
            try:self.security.audit(actor,'PROTECTION_SET_UP','FAILED',{'step':step,'error':f'{type(exc).__name__}: {exc}',
                                                                      'not_undone':not_undone})
            except sqlite3.Error:pass
            if not isinstance(exc,Exception):raise
            raise SetupFailed(step,exc,not_undone) from exc
        result=dict(record,agent=launched,removed_decoys=[])
        # Decoys of an earlier setup that are no longer used; after the commit, so nothing has to undo this.
        earlier=previous.get('scope',FOLDER) if previous else None
        unused=[]
        if earlier==COMPUTER:
            unused=[path for path in previous['decoys'] if path not in record['decoys']]
        elif previous and previous['decoys'] and (not decoys or scope!=FOLDER or previous['watch_path']!=str(watch)):
            unused=previous['decoys']
        if unused:
            try:
                result['removed_decoys']=(decoy_files.remove_paths(unused) if earlier==COMPUTER
                                          else decoy_files.remove(previous['watch_path'],unused))
            except OSError as exc:result['removed_decoys_error']=str(exc)
            self.security.audit(actor,'DECOYS_REMOVED','FAILED' if 'removed_decoys_error' in result else 'SUCCESS',
                                {'watch_path':previous['watch_path'],'decoy_folders':previous.get('decoy_folders',[]),
                                 'removed':result['removed_decoys']})
        return result

    def autostart_agent(self):
        """The sign-in start, authorized by the stored administrator enablement instead of a session."""
        try:
            with self.security.transaction():
                value=self._autostart()
                if not value['enabled']:
                    self.security.audit(None,'AGENT_START','SKIPPED',{'trigger':'SIGN_IN','reason':'AUTOSTART_OFF'})
                    return {'status':'DISABLED'}
                user=self.security.db.execute('SELECT role,enabled FROM users WHERE username=?',(value['enabled_by'],)).fetchone()
                if not user or user['role']!='admin' or not user['enabled']:
                    self.security.audit(value['enabled_by'],'AGENT_START','BLOCKED',
                                        {'trigger':'SIGN_IN','reason':'ENABLING_ADMINISTRATOR_NOT_ACTIVE'})
                    return {'status':'BLOCKED','reason':'The administrator who enabled autostart is no longer an enabled administrator'}
                if probe(self._agent())=='LIVE':
                    self.security.audit(value['enabled_by'],'AGENT_START','SKIPPED',{'trigger':'SIGN_IN','reason':'ALREADY_RUNNING'})
                    return {'status':'ALREADY_RUNNING'}
                return {'status':'STARTED','agent':self._launch_agent(value['enabled_by'],trigger='SIGN_IN')}
        except (ValueError,OSError,psutil.Error) as exc:
            self.security.audit(None,'AGENT_START','FAILED',{'trigger':'SIGN_IN','error':f'{type(exc).__name__}: {exc}'})
            return {'status':'FAILED','error':str(exc)}

    # Notifications (D-020): settings here, credentials only in notifications.env.
    @property
    def notification_env(self):return self.area/'notifications.env'

    def _notification_settings(self):
        row=self.security.db.execute("SELECT value FROM settings WHERE key='notifications'").fetchone()
        try:value=notify_config.validate(json.loads(row[0])) if row else dict(notify_config.DEFAULTS)
        except ValueError:value=dict(notify_config.DEFAULTS)
        if self.security._settings()['quiet_mode'] and not value['quiet']:
            value=dict(value,quiet=True,quiet_until=None)  # D-027: the old admin quiet mode, until turned off
        return value

    def _store_notifications(self,actor,action,value,detail):
        self.security.db.execute('INSERT OR REPLACE INTO settings VALUES (?,?)',('notifications',json.dumps(value)))
        self.security.audit(actor,action,'SUCCESS',detail)
        # Published last: if the write fails, the change rolls back with the transaction.
        notify_config.write_json_atomic(self.area/'notifications.json',value)
        return value

    def notification_settings(self,token):
        with self.security.permitted(token,'settings.manage'):
            env=notify_config.load_env(self.notification_env)
            return dict(self._notification_settings(),env_path=str(self.notification_env),
                        missing={name:notify_config.missing(env,name) for name in notify_config.CHANNELS},
                        owner={name:bool(env.get(notify_config.OWNER[name])) for name in notify_config.CHANNELS})

    def set_notification_settings(self,token,*,email,telegram,sound,minimum_state,include_details,summary=None):
        """summary (D-028): off, weekly or monthly; None keeps it. The first summary covers the first period
        that ends after it is turned on."""
        with self.security.permitted(token,'settings.manage') as actor:
            current=self._notification_settings()
            summary=current['summary'] if summary is None else summary
            since=(current['summary_since'] if summary==current['summary']
                   else None if summary=='off' else self.security.clock())
            value=notify_config.validate(dict(current,sound=sound,minimum_state=minimum_state,include_details=include_details,
                channels={'email':email,'telegram':telegram},summary=summary,summary_since=since))
            return self._store_notifications(actor['username'],'NOTIFICATIONS_CHANGED',value,
                {key:value[key] for key in ('sound','minimum_state','include_details','channels','summary')})

    # Each user's own alerts (D-033). The sending accounts stay in notifications.env; a person adds only
    # where their alerts go, and a code confirms the address or links the chat before any alert is sent.
    def _alerts(self,name):
        value=self._setting('alerts:'+name,None) or {}
        return {'email':value.get('email'),'telegram':value.get('telegram'),
                'minimum_state':value.get('minimum_state','Malicious')}

    def _store_alerts(self,name,value):
        self.security.db.execute('INSERT OR REPLACE INTO settings VALUES (?,?)',('alerts:'+name,json.dumps(value)))

    def _pending(self,name):
        return self._setting('alerts_pending:'+name,None) or {}

    def _store_pending(self,name,value):
        if value:self.security.db.execute('INSERT OR REPLACE INTO settings VALUES (?,?)',('alerts_pending:'+name,json.dumps(value)))
        else:self.security.db.execute('DELETE FROM settings WHERE key=?',('alerts_pending:'+name,))

    @staticmethod
    def _code_hash(name,code):
        return hashlib.sha256(f'{name}\x00{code}'.encode()).hexdigest()

    def _alert_channels(self):
        """Which channels a person can use now (turned on by an administrator, able to send), and the credentials."""
        settings=self._notification_settings();env=notify_config.load_env(self.notification_env)
        return {name:settings['channels'][name] and not notify_config.missing(env,name)
                for name in notify_config.CHANNELS},env

    def _publish_recipients(self):
        """The people the monitor sends to: enabled accounts with a confirmed address or a linked chat."""
        enabled={row[0] for row in self.security.db.execute('SELECT username FROM users WHERE enabled=1')}
        people=[]
        for key,raw in self.security.db.execute("SELECT key,value FROM settings WHERE key GLOB 'alerts:*' ORDER BY key"):
            name=key.split(':',1)[1];value=json.loads(raw)
            if name in enabled and (value.get('email') or value.get('telegram')):
                people.append({'username':name,'minimum_state':value.get('minimum_state','Malicious'),
                               'email':value.get('email'),'telegram':value.get('telegram')})
        notify_config.write_json_atomic(self.area/'alert_recipients.json',
                                        {'schema':notify_config.RECIPIENTS_SCHEMA,'people':people})

    def my_alerts(self,token):
        """The signed-in user's own alerts: the confirmed address, whether Telegram is linked, the level."""
        with self.security.permitted(token,'alerts.own') as actor:
            name,now=actor['username'],self.security.clock()
            value,pending=self._alerts(name),self._pending(name)
            available,_=self._alert_channels()
            return {'email':value['email'],'telegram':value['telegram'] is not None,'minimum_state':value['minimum_state'],
                    'pending_email':pending.get('email') if pending.get('email_expires',0)>now else None,
                    'telegram_pending':pending.get('telegram_expires',0)>now,'available':available}

    def set_my_alert_level(self,token,minimum_state):
        if minimum_state not in notify_config.STATES:raise ValueError('Choose Malicious, or Malicious and Suspicious')
        with self.security.permitted(token,'alerts.own') as actor:
            name=actor['username'];value=self._alerts(name)
            self._store_alerts(name,dict(value,minimum_state=minimum_state))
            self.security.audit(name,'ALERT_LEVEL_CHANGED','SUCCESS',{'minimum_state':minimum_state})
            self._publish_recipients()

    def request_password_reset(self,name):
        """D-049 forgot password: a code for the address this account confirmed for its own alerts (D-033).

        D-066: the outcome is said plainly, as {'status': ...}. SEND carries what the caller sends off the UI thread
        (env, address, code, username). EMAIL_OFF (email off or incomplete on this computer) is checked before the
        account, so it says nothing about it. NO_ADDRESS covers an unknown, waiting or disabled account and one without
        a confirmed address alike. TOO_SOON: a code was sent less than a minute ago. Each refusal is audited."""
        try:name=username(str(name or '').strip())
        except ValueError:name=None
        available,env=self._alert_channels()
        status,code='EMAIL_OFF',None
        if available['email']:
            status='NO_ADDRESS'
            address=self._alerts(name)['email'] if name else None
            if address:
                status,code=self.security.create_reset_code(name)
                status={'INACTIVE':'NO_ADDRESS','CREATED':'SEND'}.get(status,status)
        if status=='SEND':return {'status':status,'env':env,'address':address,'code':code,'username':name}
        reason={'EMAIL_OFF':'email is off','NO_ADDRESS':'no active account with a confirmed address',
                'TOO_SOON':'asked again within a minute'}[status]
        self.security.audit(name,'PASSWORD_RESET_CODE','NOT_SENT',{'reason':reason})
        return {'status':status}

    def finish_reset_code(self,name,ok,message):
        self.security.audit(name,'PASSWORD_RESET_CODE','SENT' if ok else 'FAILED',{} if ok else {'detail':str(message)[:300]})

    def begin_email_code(self,token,address):
        """Store a hashed 6-digit code for `address`; returns what the caller sends off the UI thread.

        Alerts go to the address only after confirm_email; the code is never shown or logged.
        """
        address=str(address or '').strip()
        if len(address)>254 or not EMAIL_ADDRESS.fullmatch(address):
            raise ValueError('Enter an email address such as name@example.com')
        with self.security.permitted(token,'alerts.own') as actor:
            name=actor['username'];available,env=self._alert_channels()
            if not available['email']:raise ValueError(channel_off_text('Email',actor['role']))
            code=f'{secrets.randbelow(10**6):06d}'
            self._store_pending(name,dict(self._pending(name),email=address,email_code=self._code_hash(name,code),
                                          email_expires=self.security.clock()+ALERT_CODE_SECONDS,email_tries=0))
            self.security.audit(name,'ALERT_EMAIL_CODE','REQUESTED',{'email':notify_config.mask(address)})
            return {'env':env,'address':address,'code':code}

    def finish_email_code(self,token,ok,message):
        with self.security.permitted(token,'alerts.own') as actor:
            name=actor['username'];pending=self._pending(name)
            if not ok:  # nothing waits for a code that never left
                self._store_pending(name,{key:value for key,value in pending.items() if not key.startswith('email')})
            self.security.audit(name,'ALERT_EMAIL_CODE','SENT' if ok else 'FAILED',
                                {'email':notify_config.mask(pending.get('email')),**({} if ok else {'detail':str(message)[:300]})})

    def confirm_email(self,token,code):
        """Alerts go to the waiting address once its code is typed in; five wrong codes end the attempt."""
        problem=None
        with self.security.permitted(token,'alerts.own') as actor:
            name,now=actor['username'],self.security.clock();pending=self._pending(name)
            rest={key:value for key,value in pending.items() if not key.startswith('email')}
            if not pending.get('email') or pending.get('email_expires',0)<=now:
                self._store_pending(name,rest);problem='No code is waiting, or it has expired. Send a new code.'
            elif not hmac.compare_digest(pending['email_code'],self._code_hash(name,str(code or '').strip())):
                tries=pending.get('email_tries',0)+1
                if tries>=ALERT_CODE_TRIES:
                    self._store_pending(name,rest);problem='Too many wrong codes. Send a new code.'
                else:
                    self._store_pending(name,dict(pending,email_tries=tries))
                    problem='That code is not right. Check the email and try again.'
                self.security.audit(name,'ALERT_EMAIL_CONFIRMED','DENIED',{'email':notify_config.mask(pending['email'])})
            else:
                self._store_alerts(name,dict(self._alerts(name),email=pending['email']));self._store_pending(name,rest)
                self.security.audit(name,'ALERT_EMAIL_CONFIRMED','SUCCESS',{'email':notify_config.mask(pending['email'])})
                self._publish_recipients()
        if problem:raise ValueError(problem)  # after the transaction, so a wrong try is still counted

    def begin_telegram_link(self,token):
        """A one-time code the user sends to the bot; returns it and the credentials for reading the bot's messages."""
        with self.security.permitted(token,'alerts.own') as actor:
            name=actor['username'];available,env=self._alert_channels()
            if not available['telegram']:raise ValueError(channel_off_text('Telegram',actor['role']))
            code='RE'+''.join(secrets.choice(LINK_CODE_LETTERS) for _ in range(6))
            self._store_pending(name,dict(self._pending(name),telegram_code=self._code_hash(name,code),
                                          telegram_expires=self.security.clock()+ALERT_CODE_SECONDS))
            self.security.audit(name,'ALERT_TELEGRAM_LINK','REQUESTED')
            return {'env':env,'code':code}

    def finish_telegram_link(self,token,messages):
        """Link the chat that sent the waiting code, from the bot's messages (update id, chat, text).

        Returns 'LINKED', 'WAITING' or 'EXPIRED'.
        """
        with self.security.permitted(token,'alerts.own') as actor:
            name,now=actor['username'],self.security.clock();pending=self._pending(name)
            rest={key:value for key,value in pending.items() if not key.startswith('telegram')}
            if not pending.get('telegram_code') or pending.get('telegram_expires',0)<=now:
                self._store_pending(name,rest);return 'EXPIRED'
            for _,chat,text in messages:
                words=str(text).strip().split()
                sent=words[-1].upper() if words else ''  # the code alone, or after /start
                if chat and hmac.compare_digest(pending['telegram_code'],self._code_hash(name,sent)):
                    self._store_alerts(name,dict(self._alerts(name),telegram=str(chat)));self._store_pending(name,rest)
                    self.security.audit(name,'ALERT_TELEGRAM_LINK','SUCCESS',{'chat':notify_config.mask(chat)})
                    self._publish_recipients()
                    return 'LINKED'
            return 'WAITING'

    def cancel_alert_code(self,token,channel):
        """D-066: drop a waiting email code or Telegram link code; a confirmed address or linked chat stays."""
        if channel not in notify_config.CHANNELS:raise ValueError('Unknown channel')
        with self.security.permitted(token,'alerts.own') as actor:
            name=actor['username'];pending=self._pending(name)
            if any(key.startswith(channel) for key in pending):
                self._store_pending(name,{key:value for key,value in pending.items() if not key.startswith(channel)})
                self.security.audit(name,'ALERT_CODE_CANCELLED','SUCCESS',{'channel':channel})

    def remove_my_alert(self,token,channel):
        if channel not in notify_config.CHANNELS:raise ValueError('Unknown channel')
        with self.security.permitted(token,'alerts.own') as actor:
            name=actor['username']
            self._store_alerts(name,dict(self._alerts(name),**{channel:None}))
            self.security.audit(name,'ALERT_RECIPIENT_REMOVED','SUCCESS',{'channel':channel,'username':name})
            self._publish_recipients()

    def alert_people(self,token):
        """Administrators: who has their own alerts, with addresses masked."""
        with self.security.permitted(token,'settings.manage'):
            accounts={row['username']:row for row in self.security.db.execute('SELECT username,role,enabled FROM users')}
            people=[]
            for key,raw in self.security.db.execute("SELECT key,value FROM settings WHERE key GLOB 'alerts:*' ORDER BY key"):
                name=key.split(':',1)[1];value=json.loads(raw);account=accounts.get(name)
                if account is None or not (value.get('email') or value.get('telegram')):continue
                people.append({'username':name,'role':account['role'],'enabled':bool(account['enabled']),
                               'email':notify_config.mask(value['email']) if value.get('email') else None,
                               'telegram':bool(value.get('telegram')),'minimum_state':value.get('minimum_state','Malicious')})
            return people

    def remove_alert_person(self,token,name):
        """Administrators: stop a person's own alerts on both channels."""
        with self.security.permitted(token,'settings.manage') as actor:
            if self._setting('alerts:'+str(name),None) is None:raise ValueError('That account has no alerts of its own')
            self.security.db.execute('DELETE FROM settings WHERE key IN (?,?)',('alerts:'+name,'alerts_pending:'+name))
            self.security.audit(actor['username'],'ALERT_RECIPIENT_REMOVED','SUCCESS',{'channel':'all','username':name})
            self._publish_recipients()

    def update_user(self,token,name,role,enabled):
        """The account change, then the recipients again: a disabled account gets no alerts (D-033)."""
        self.security.update_user(token,name,role,enabled)
        self._publish_recipients()  # already authorized; the change may have ended the caller's own session

    # Periodic summaries (D-028): the monitor records them; the desktop offers the latest once to each user.
    def _summary(self,period=None):
        path=self.area/'notifications.sqlite3'
        if not path.exists():return None
        try:
            db=read_only(path)
            try:
                row=(db.execute('SELECT period,kind,label,query FROM summaries ORDER BY created_at DESC LIMIT 1').fetchone()
                     if period is None else
                     db.execute('SELECT period,kind,label,query FROM summaries WHERE period=?',(period,)).fetchone())
            finally:db.close()
        except sqlite3.Error:return None  # a log from before D-028 has no summaries table
        return None if row is None else {'period':row[0],'kind':row[1],'label':row[2],'query':json.loads(row[3])}

    def _seen_summary(self,username,period):
        self.security.db.execute('INSERT OR REPLACE INTO settings VALUES (?,?)',('summary_seen:'+username,json.dumps(period)))

    def pending_summary(self,token):
        """The latest summary if this user has not seen or dismissed it."""
        with self.security.permitted(token,'notifications.read') as actor:
            latest=self._summary()
            if latest is None or self._setting('summary_seen:'+actor['username'],None)==latest['period']:return None
            return {key:latest[key] for key in ('period','kind','label')}

    def summary_report(self,token,period):
        """The D-021 report for a recorded summary period; program names only for administrators."""
        with self.security.permitted(token,'chat.read') as actor:
            found=self._summary(period)
            if found is None:raise ValueError('That summary is not available')
            self._seen_summary(actor['username'],period)
            return chat_reports.build(self.data,found['query'],actor['role'])

    def dismiss_summary(self,token,period):
        with self.security.permitted(token,'notifications.read') as actor:
            self._seen_summary(actor['username'],period)

    # Overview (D-029): read-only figures for the dashboard. It refreshes every few seconds, so it is not audited.
    def dashboard(self,token,*,windows=60):
        """Counts for every user (from D-021's report builder); the latest windows' measurements for administrators.

        D-095 (user, 3 December): a standard user sees the Live activity chart too, so the latest windows carry for
        that role only what it draws: the modification and rename rates and the model score. The other readings, the
        states and the monitor's uptime stay for administrators."""
        if type(windows) is not int or not 1<=windows<=200:raise ValueError('Invalid window count')
        with self.security.permitted(token,'incidents.read') as actor:
            admin=actor['role']=='admin'
            now=datetime.now().astimezone()
            midnight=min(now.replace(hour=0,minute=0,second=0,microsecond=0),now-timedelta(seconds=1))
            utc=lambda moment:moment.astimezone(timezone.utc).isoformat(timespec='milliseconds')
            def period(start,label):
                report=chat_reports.build(self.data,{'start':utc(start),'end':utc(now),'label':label,
                                                     'states':['Malicious','Suspicious']},actor['role'])
                rows={(section,item):value for section,item,value in report['summary']}
                return {'episodes':int(rows[('Totals','Alert episodes')]),'windows':int(rows[('Totals','Windows recorded')]),
                        'suspensions':int(rows[('Totals','Suspensions')]),
                        **{state:int(rows[('Totals',f'{state} windows')]) for state in STATES}}
            alerts=[approved_summary(row,self._decode(row),actor['role']) for row in
                    self._rows(f"WHERE operational_state IN ('Malicious','Suspicious') ORDER BY rowid DESC LIMIT {ALERT_WINDOWS}",())]
            recent=[{key:summary[key] for key in ('window_id','timestamp','operational_state','response_text','paused')}
                    for summary in alerts[:6]]
            result={'today':period(midnight,'today'),'day':period(now-timedelta(hours=24),'last 24 hours'),
                    'recent':recent,'episodes':[dict(e,program=e['program'] if e['paused'] else self._episode_program(e) or e['program'])
                                                for e in alert_episodes(alerts)],'protection':self._protection_facts(admin),
                    'windows':None,'uptime_s':None}
            names=(('mean_sampled_entropy','modification_rate','rename_rate','extension_change_rate',
                    'unique_files_affected','max_process_write_io_increase') if admin else ('modification_rate','rename_rate'))
            latest=[]
            for row in reversed(self._rows('ORDER BY rowid DESC LIMIT ?',(windows,))):
                evidence=self._decode(row);model=evidence.get('model') or {}
                latest.append({'timestamp':evidence['timestamp'],
                               **({'state':evidence['operational_state']} if admin else {}),
                               'features':{name:(evidence.get('features') or {}).get(name) for name in names},
                               'ensemble':model.get('ensemble_probability') if model.get('status')=='AVAILABLE' else None})
            result['windows']=latest  # D-095: every role sees the chart
            if admin:
                agent=self._agent()
                if probe(agent)=='LIVE':result['uptime_s']=max(0.0,time.time()-agent['created'])
            return result

    def _protection_facts(self,admin):
        """What the saved settings protect and how many setup decoys belong to it (D-032); the folder for administrators."""
        settings=self.security._settings();setup=self._setting('protection',None) or {}
        scope=settings.get('scope',FOLDER) if protection_chosen(settings) else None
        current=(scope is not None and setup.get('decoys_enabled') and setup.get('scope',FOLDER)==scope
                 and (scope==COMPUTER or setup.get('watch_path')==settings['watch_path']))
        return {'scope':scope,'folder':settings['watch_path'] if admin and scope==FOLDER else None,
                'decoys':len(setup.get('decoys') or []) if current else 0,
                'decoy_folders':(len(setup.get('decoy_folders') or []) if scope==COMPUTER else 1) if current else 0}

    def decoy_status(self,token):
        """D-057: where the setup decoys are and their state now, for administrators only (the locations stay private).
        Only attributes are read, which never counts as touching a decoy (D-035)."""
        with self.security.permitted(token,'settings.manage') as actor:
            facts=self._protection_facts(True);setup=self._setting('protection',None) or {}
            base=Path(self.security._settings()['watch_path'] or '.')
            rows=[]
            for name in (setup.get('decoys') or []) if facts['decoys'] else []:
                target=Path(name) if Path(name).is_absolute() else base/name
                try:
                    if not target.is_file():state='Missing'
                    elif os.name=='nt' and not os.stat(target).st_file_attributes&0x2:state='Not hidden'
                    else:state='In place, hidden'
                except OSError:state='Cannot be checked'
                rows.append({'path':str(target),'state':state})
            self.security.audit(actor['username'],'DECOYS_VIEWED','SUCCESS',{'decoys':len(rows)})
            return rows

    def period_report(self,token,days=7):
        """D-057: the Overview's Weekly report, the same report the Assistant gives for this question."""
        if type(days) is not int or not 1<=days<=31:raise ValueError('Choose 1 to 31 days')
        with self.security.permitted(token,'chat.read') as actor:
            query=chat_reports.parse(f'Summarise detections from the last {days} days',datetime.now().astimezone())
            return chat_reports.build(self.data,query,actor['role'])

    # Desktop theme (D-029): a per-user display preference, nothing else.
    def ui_theme(self,token):
        with self.security.permitted(token,'notifications.read') as actor:
            value=self._setting('ui_theme:'+actor['username'],'dark')
            return value if value in ('dark','light') else 'dark'

    def set_ui_theme(self,token,theme):
        if theme not in ('dark','light'):raise ValueError('Theme must be dark or light')
        with self.security.permitted(token,'notifications.read') as actor:
            self.security.db.execute('INSERT OR REPLACE INTO settings VALUES (?,?)',('ui_theme:'+actor['username'],json.dumps(theme)))
            return theme

    def muted(self,token):
        with self.security.permitted(token,'notifications.read'):return self._notification_settings()['muted']

    def set_muted(self,token,muted):
        """Any signed-in user may silence alert sounds; other channels are unaffected."""
        if type(muted) is not bool:raise ValueError('Mute must be on or off')
        with self.security.permitted(token,'notifications.read') as actor:
            return self._store_notifications(actor['username'],'ALERT_SOUND_MUTED' if muted else 'ALERT_SOUND_UNMUTED',
                dict(self._notification_settings(),muted=muted),{})

    def set_quiet(self,token,on,hours=None):
        """Any signed-in user: quiet mode for 1 or 4 hours or until turned off, or off (D-027).

        It holds back Suspicious alerts on every channel; Malicious alerts, suspensions
        and resumes are always delivered, and detection and response are unchanged.
        """
        if type(on) is not bool or (hours is not None and (not on or type(hours) is not int or hours not in (1,4))):
            raise ValueError('Quiet mode lasts 1 hour, 4 hours or until turned off')
        with self.security.permitted(token,'notifications.read') as actor:
            settings=self.security._settings()
            if settings['quiet_mode']:  # the old admin setting is replaced by this one
                self.security.db.execute('UPDATE settings SET value=? WHERE key=?',
                                         (json.dumps(dict(settings,quiet_mode=False)),'monitor'))
            until=self.security.clock()+hours*3600 if hours else None
            value=notify_config.validate(dict(self._notification_settings(),quiet=on,quiet_until=until))
            detail={'until':datetime.fromtimestamp(until,timezone.utc).isoformat(timespec='seconds') if until else None}
            return self._store_notifications(actor['username'],'QUIET_MODE_ON' if on else 'QUIET_MODE_OFF',value,
                                             detail if on else {})

    def begin_notification_test(self,token,channel):
        """Checks permission and audits in the caller's thread; returns credentials for a background send."""
        if channel not in notify_config.CHANNELS:raise ValueError('Unknown notification channel')
        with self.security.permitted(token,'settings.manage') as actor:
            self.security.audit(actor['username'],'NOTIFICATION_TEST','REQUESTED',{'channel':channel})
        return notify_config.load_env(self.notification_env)

    def finish_notification_test(self,token,channel,ok,message):
        with self.security.permitted(token,'settings.manage') as actor:
            self.security.audit(actor['username'],'NOTIFICATION_TEST','SENT' if ok else 'FAILED',
                                {'channel':channel,'detail':str(message)[:300]})

    def stop_agent(self,token):
        with self.security.permitted(token,'agent.stop') as actor:
            agent=self._agent()
            if probe(agent)!='LIVE':raise ValueError('No verified registered live monitor; stop was not sent')
            stop=Path(agent['stop_file']).resolve()
            if not stop.is_relative_to(self.area) or stop.name!='stop':raise ValueError('Invalid stop signal location')
            if agent.get('launch_id') and (stop.parent.name!=agent['launch_id'] or stop.parent.parent!=self.area):
                raise ValueError('Invalid monitor control directory')
            if agent.get('stop_requested_monotonic') is not None:return {'status':'STOP_REQUESTED'}
            stop.touch()
            agent['stop_requested_monotonic']=time.monotonic()
            self.security.db.execute('UPDATE settings SET value=? WHERE key=?',(json.dumps(agent),'agent'))
            self.security.audit(actor['username'],'AGENT_STOP_REQUEST','SUCCESS',{'pid':agent['pid']})
            return {'status':'STOP_REQUESTED'}
