"""Plain words the desktop and its reports share (D-052, D-055), so a report says what the screen says."""

# D-052 (user, 5 November): column names and values a user can read without the technical terms.
EVIDENCE_NAMES = {'hash': 'Known ransomware file', 'decoy': 'Decoy changed', 'ransom_note': 'Ransom note',
                  'recovery': 'Backup deletion', 'yara': 'Ransomware pattern'}
MEASUREMENT_WORDS = {'AVAILABLE': 'All readings', 'INCOMPLETE': 'Some missing'}
# D-052 amendment: the five cases readings_status tells apart (MEASUREMENT_WORDS covers rows without one).
READINGS_WORDS = {'COMPLETE': 'All readings', 'NOTHING_TO_SAMPLE': 'Nothing to sample',
                  'SOME_UNREADABLE': 'Some unreadable', 'NOT_SCORED': 'Not scored', 'SOME_MISSING': 'Some missing'}
READINGS_SENTENCES = {
    'COMPLETE': 'All six behaviour readings were taken.',
    'NOTHING_TO_SAMPLE': 'Entropy was not measured: no changed file content could be sampled in this second, which is '
                         'normal when little is written. The other five readings were taken and the model scored it.',
    'SOME_UNREADABLE': 'Entropy comes from only some of the changed files; the others could not be read (locked, '
                       'renamed or deleted first). The model scored it.',
    'NOT_SCORED': 'A reading failed, so the model gave no score for this window.',
    'SOME_MISSING': 'Some readings are missing, but the model still scored it.'}
def _measured(features, name):
    value = (features or {}).get(name)
    return value if type(value) in (int, float) and value == value and abs(value) != float('inf') else None


def behaviour_words(features, admin=False):
    """D-100 (user, 7 December): what stood out in a check's behaviour readings, so "Why was this flagged?" is
    answered with what the program did. Administrators get the numbers; a standard user the same facts in words
    (D-059: readings are for administrators). A reading that was not taken is left out, never read as zero."""
    files, changes = _measured(features, 'unique_files_affected'), _measured(features, 'modification_rate')
    renames, types = _measured(features, 'rename_rate'), _measured(features, 'extension_change_rate')
    entropy = _measured(features, 'mean_sampled_entropy')
    parts = []
    if files:
        parts.append(f"{int(files)} different file{'s' if files != 1 else ''} changed"
                     + (f' (about {changes:.1f} changes a second)' if admin and changes else ''))
    elif changes:
        parts.append(f'about {changes:.1f} file changes a second' if admin else 'files changed')
    if renames:
        renamed = f'about {renames:.1f} renames a second' if admin else 'files renamed'
        parts.append(renamed + (' to a new file type' if types else ''))
    if entropy is not None:
        look = ('the new content looked random, as encrypted files do' if entropy >= 7.0 else
                'the new content was partly random' if entropy >= 5.5 else 'the new content looked like ordinary data')
        parts.append(look + (f' (entropy {entropy:.1f} of 8)' if admin else ''))
    if not parts:
        return 'No file activity was measured in this check.'
    return 'In the 5 seconds this check measured: ' + '; '.join(parts) + '.'


def pause_words(paused, reason=None):
    """An alert episode's pause line on the Overview (user, 7 December: say why it was not paused), from the
    Incidents column's short reason (D-068, D-097): 'paused', 'not paused: writer unclear', 'not paused yet (watching)'."""
    if paused:
        return 'paused'
    if not reason:
        return 'not paused'
    if reason == 'Watching':
        return 'not paused yet (watching)'
    if reason == 'Recorded only':
        return 'not paused: Suspicious, recorded only'
    return 'not paused: ' + (reason[len('None: '):] if reason.startswith('None: ') else reason)


RESPONSE_WORDS = {'SUSPENDED': 'Paused', 'NOT_ATTEMPTED': 'No action', 'DENIED': 'Pause refused by Windows',
                  'FAILED': 'Pause failed'}
REVIEW_WORDS = {'OPEN': 'Open', 'ACKNOWLEDGED': 'Acknowledged', 'CLOSED': 'Closed'}
# D-081 (user, 19 November): the Action taken column follows a pause after its check, so a program that was ended
# never still reads "Paused". Keyed (the check: the pause's own, by hand, or a later check while it was held; then).
OUTCOME_WORDS = {('automatic', None): 'Paused', ('automatic', 'ended'): 'Paused, then ended',
                 ('automatic', 'resumed'): 'Paused, then resumed', ('automatic', 'exited'): 'Paused, then exited',
                 ('manual', None): 'Admin paused', ('manual', 'ended'): 'Admin paused, ended',
                 ('manual', 'resumed'): 'Admin paused, resumed', ('manual', 'exited'): 'Admin paused, exited',
                 ('held', None): 'Already paused', ('held', 'ended'): 'Already paused, ended',
                 ('held', 'resumed'): 'Already paused, resumed', ('held', 'exited'): 'Already paused, exited'}


def outcome_words(outcome):
    """The Action taken column for a check about a pause (D-081), or None for any other check."""
    if not outcome:
        return None
    return OUTCOME_WORDS.get(('held' if outcome['linked'] == 'held' else outcome['how'], outcome['then']))


def outcome_sentence(outcome, stamp):
    """The incident detail's line on what became of the pause (D-081); stamp formats a recorded time."""
    if not outcome:
        return ''
    text = (f"Paused by hand by {outcome['paused_by'] or 'an administrator'} at {stamp(outcome['paused_at'])}. "
            if outcome['how'] == 'manual' and outcome['linked'] == 'window' else '')
    then = outcome['then']
    if then == 'ended':
        return text + f"Then ended by {outcome['by'] or 'an administrator'} at {stamp(outcome['at'])}; it cannot run again."
    if then == 'resumed':
        return text + (f"Then resumed by {outcome['by']} at {stamp(outcome['at'])}." if outcome['by'] else
                       f"Then resumed by RansomEye's own check at {stamp(outcome['at'])}: the activity went on, so it "
                       'was not the cause.')
    if then == 'exited':
        return text + 'It is no longer running: it exited or was closed outside RansomEye.'
    return text + 'It is still paused.'


def review_words(status, reviewed):
    """The Review column's value for an alert: Not reviewed until someone saves a review."""
    return REVIEW_WORDS.get(status, status) if reviewed else 'Not reviewed'


# D-057: why a changed file's content could not be read for entropy (monitoring/entropy.py statuses).
UNREADABLE_REASONS = {'FILE_NOT_FOUND': 'gone before it could be read', 'PERMISSION_DENIED': 'access denied',
                      'NO_SAMPLES': 'empty', 'OS_ERROR': 'could not be read'}


def unreadable_text(unreadable, shown=5):
    """'a.tmp (gone before it could be read), b.docx (access denied) and 3 more', from a window's unreadable_files."""
    import ntpath
    files = (unreadable or {}).get('files') or []
    if not files:
        return ''
    names = [f"{ntpath.basename(item.get('path') or '') or '?'} "
             f"({UNREADABLE_REASONS.get(item.get('status'), 'could not be read')})" for item in files[:shown]]
    more = (unreadable.get('count') or len(files)) - len(names)
    return ', '.join(names) + (f' and {more} more' if more > 0 else '')


# D-059: what a state means, for standard users (administrators keep the policy's own wording).
PLAIN_MEANINGS = {'Malicious': 'RansomEye found ransomware-like activity.',
                  'Suspicious': 'There are some signs of ransomware-like activity; it needs a look.',
                  'Benign': 'Nothing ransomware-like was found.',
                  'Unknown': 'RansomEye could not measure enough to judge this activity.'}


RECORDED_SCORES = 'Model probabilities were recorded; this does not establish detection effectiveness.'


def plain_model_line(summary):
    """The model line for standard users (D-059): a scored window in plain words, without the evaluation caveat;
    the safe explanations of a missing score (models/availability.py) are kept as they are."""
    return 'The detection model scored this check.' if summary == RECORDED_SCORES else summary


def candidate_words(candidate, admin=False):
    """The program that wrote the most, worded for the reader (D-059): administrators keep the confidence code."""
    if candidate is None:
        return 'Unavailable' if admin else 'Not known'
    if admin:
        return (f"{candidate['name']} (PID {candidate['pid']}; {candidate['confidence']} confidence"
                + ('; trusted' if candidate.get('trusted') else '') + ')')
    pid = f" (PID {candidate['pid']})" if candidate.get('pid') is not None else ''  # D-098: none for standard users
    return (f"{candidate['name']}{pid}, the program that wrote the most here"
            + ('; it is on the trust list' if candidate.get('trusted') else '')
            + '. RansomEye picks it by how much it wrote, which is a strong sign but not proof.')


# D-059: the Audit page in words. The stored codes are unchanged; unknown codes read as their words.
AUDIT_ACTIONS = {
    'ACCOUNT_APPROVED': 'Account request approved', 'ACCOUNT_REJECTED': 'Account request rejected',
    'ACCOUNT_REQUESTED': 'Account requested', 'ACCOUNT_STORE_UPGRADED': 'Account database upgraded',
    'AGENT_START': 'Monitoring started', 'AGENT_STATE': 'Monitor state checked',
    'AGENT_STOP_REQUEST': 'Monitoring stop requested', 'ALERT_EMAIL_CODE': 'Alert email code sent',
    'ALERT_EMAIL_CONFIRMED': 'Alert email confirmed', 'ALERT_LEVEL_CHANGED': 'Own alert level changed',
    'ALERT_RECIPIENT_REMOVED': "A person's alerts removed", 'ALERT_TELEGRAM_LINK': 'Telegram linked',
    'AUTOSTART_ENABLED': 'Startup changed', 'BOOTSTRAP': 'First administrator created',
    'CHAT_QUERY': 'Assistant question', 'DECOYS_REMOVED': 'Decoys removed', 'DECOYS_VIEWED': 'Decoy list viewed',
    'INCIDENT_READ': 'Incident opened', 'INCIDENT_REPORT_EXPORT': 'Report exported', 'INCIDENT_REVIEW': 'Review saved',
    'INCIDENT_REVIEW_READ': 'Review history read', 'INDICATORS_UPDATED': 'Indicator lists changed',
    'LIVE_MANUAL_PAUSE': 'Program paused by an administrator', 'LIVE_RESUME': 'Program resumed',
    'LIVE_TERMINATE': 'Paused program ended by an administrator',  # D-077
    'LOGIN': 'Sign-in', 'LOGOUT': 'Sign-out', 'MFA_REQUIRED': 'Two-step sign-in requirement changed',
    'MFA_RESET': 'Two-step sign-in reset', 'MFA_SETUP': 'Two-step sign-in set up',
    'MODEL_ACTIVATED': 'Model activated', 'MODEL_ROLLED_BACK': 'Model rolled back',
    'MODEL_TRAINING_CANCELLED': 'Model training cancelled', 'MODEL_TRAINING_STARTED': 'Model training started',
    'MODEL_VERSION_DELETED': 'Model version deleted',  # D-086
    'MONITOR_DIAGNOSTICS_READ': 'Diagnostics opened', 'NOTIFICATION_TEST': 'Test notification',
    'PASSWORD_CHANGED': 'Password changed', 'PASSWORD_RESET': 'Password reset',
    'PASSWORD_RESET_CODE': 'Password reset code', 'PROTECTION_SET_UP': 'Protection set up',
    'RECOVERY_CODE_USED': 'Recovery code used', 'RECOVERY_CODES_RENEWED': 'Recovery codes renewed',
    'RESPONSE_SETTINGS_CHANGED': 'Response settings changed', 'RESUME': 'Resume refused (no paused program)',
    'RESUME_REQUEST': 'Resume requested', 'RESUME_REQUEST_DECIDED': 'Resume request answered',
    'RESUME_REQUEST_NOTIFIED': 'Resume request sent to administrators', 'SETTINGS_CHANGED': 'Settings changed',
    'TRUST_ADDED': 'Trusted program added', 'TRUST_REMOVED': 'Trusted program removed',
    'USER_CREATED': 'Account created', 'USER_UPDATED': 'Account updated',
    'NOTIFICATIONS_CHANGED': 'Notification settings changed', 'ALERT_SOUND_MUTED': 'Alert sound muted or unmuted',
    'QUIET_MODE_ON': 'Quiet mode turned on', 'QUIET_MODE_OFF': 'Quiet mode turned off'}
AUDIT_OUTCOMES = {'SUCCESS': 'Succeeded', 'FAILED': 'Failed', 'DENIED': 'Denied',
                  'BLOCKED': 'Blocked', 'PENDING': 'Waiting', 'REQUESTED': 'Requested',
                  'SECOND_FACTOR': 'Needs two-step code', 'SENT': 'Sent', 'SKIPPED': 'Skipped', 'STARTED': 'Started',
                  'ON': 'On', 'OFF': 'Off', 'RESUMED': 'Resumed', 'DECLINED': 'Declined', 'ENDED': 'Program had ended'}


def code_words(code, words):
    """A stored code in words: the table's entry, else the code itself as a sentence ('USER_CREATED' -> 'User created')."""
    code = str(code or '')
    if code not in words and '.' in code:  # a refused permission check records the permission's name
        return f'Not allowed: {code}'
    return words.get(code) or code.replace('_', ' ').capitalize() or '—'


def audit_detail(detail):
    """An audit record's detail as 'role: standard · username: reader' instead of JSON; '—' when empty."""
    import json
    try:
        value = json.loads(detail) if isinstance(detail, str) else detail
    except ValueError:
        return str(detail)
    if not isinstance(value, dict):
        return '—' if value in (None, '', []) else str(value)

    def word(item):
        if isinstance(item, bool):
            return 'yes' if item else 'no'
        if isinstance(item, (dict, list)):
            return json.dumps(item, ensure_ascii=False, separators=(', ', ': '))
        return str(item)
    return ' · '.join(f"{str(key).replace('_', ' ')}: {word(item)}" for key, item in value.items()) or '—'


# D-059: what notifications.env lacks, in words (the example file lists the exact names).
ENV_WORDS = {'RANSOMEYE_SMTP_HOST': 'mail server', 'RANSOMEYE_SMTP_PORT': 'port',
             'RANSOMEYE_SMTP_USER': 'user name', 'RANSOMEYE_SMTP_PASSWORD': 'password',
             'RANSOMEYE_SMTP_FROM': 'sender address', 'RANSOMEYE_TELEGRAM_TOKEN': 'bot token'}


def missing_words(names):
    """'mail server, port and password' for the missing notifications.env entries."""
    words = [ENV_WORDS.get(name, name) for name in names]
    return ', '.join(words[:-1]) + ' and ' + words[-1] if len(words) > 1 else ''.join(words)
