"""Deterministic chatbot reports from the local databases (D-021).

A question such as "summarise detections from the last 7 days" is matched by
fixed rules, never by the language model. Every number comes from SQL over
incidents.sqlite3 and live_response.sqlite3 and is placed into fixed
sentences; the parsed period is always shown with the answer. The same
summary table feeds the chat answer and the CSV, PDF and DOCX export.
"""
from datetime import datetime, timedelta, timezone
import json
import ntpath
from pathlib import Path
import re

from ransom_eye.application.storage import read_only

MAX_DAYS = 90
EPISODE_GAP = 60          # seconds between alert windows that start a new episode (as D-020)
EXPORT_WINDOWS = 100      # the report bundle limit
LISTED = 50               # episodes and suspensions listed one by one
STATES = ('Malicious', 'Suspicious', 'Unknown', 'Benign')
ALERT_STATES = ('Malicious', 'Suspicious')

ASKS_FOR_REPORT = re.compile(r'\b(reports?|summar(?:y|ies|ise|ize)|overview|how\s+many|statistics|stats|count|what\s+happened)\b', re.I)
REPORT_SUBJECT = re.compile(r'\b(detections?|alerts?|incidents?|suspensions?|paused|windows?|activity|malicious|suspicious|'
                            r'threats?|attacks?|warnings?)\b', re.I)  # D-073: "Were there any threats last week?"
MONTHS = ('january', 'february', 'march', 'april', 'may', 'june', 'july', 'august', 'september', 'october', 'november',
          'december')
# D-073: one named day, as "12 November", "12 Nov 2026", "November 12", "2026-11-12" or "12/11" (day first).
DAY = re.compile(r'\b(?:(?P<d1>\d{1,2})(?:st|nd|rd|th)?\s+(?:of\s+)?(?P<m1>' + '|'.join(m[:3] for m in MONTHS)
                 + r')[a-z]*\.?(?:\s+(?P<y1>\d{4}))?|(?P<m2>' + '|'.join(m[:3] for m in MONTHS)
                 + r')[a-z]*\.?\s+(?P<d2>\d{1,2})(?:st|nd|rd|th)?(?:,?\s+(?P<y2>\d{4}))?|'
                 r'(?P<y3>\d{4})-(?P<m3>\d{1,2})-(?P<d3>\d{1,2})|(?P<d4>\d{1,2})/(?P<m4>\d{1,2})(?:/(?P<y4>\d{4}))?)\b', re.I)
# A period is a time span, not the bare words: "get past the decoys" is not one.
PERIOD = re.compile(r'\b((?:last|past|previous)\s+(?:\d{1,3}\s*)?(?:hours?|hrs?|days?|weeks?|months?)|today|yesterday|'
                    r'this\s+week)\b', re.I)
# "Give me a report" names no subject or period; it is a report only if it asks for nothing else.
BARE_REPORT_WORDS = frozenset(
    'a an the me my our us i you we it this that please can could would like want need to see have get give show make '
    'create generate produce export print of for on and so far now report reports summary summaries summarise summarize '
    'overview weekly monthly daily full short quick brief latest recent everything all computer pc machine ransomeye '
    'about what happened has been is there any anything in with here status statistics stats'.split())
HELP_QUESTION = re.compile(r'^\s*(how\s+(?:do|does|can|to|should|is|are)|what\s+(?:is|are|does|do)|why|where|explain|tell\s+me\s+about)\b', re.I)
UNITS = {'hour': 1 / 24, 'hr': 1 / 24, 'day': 1, 'week': 7, 'month': 30}


def _utc(moment):
    return moment.astimezone(timezone.utc).isoformat(timespec='milliseconds')


def named_day(question, now):
    """The local calendar day a question names, or None. Without a year it is the latest such day not in the future."""
    match = DAY.search(question)
    if not match:
        return None
    found = match.groupdict()
    for day, month, year in (('d1', 'm1', 'y1'), ('d2', 'm2', 'y2'), ('d3', 'm3', 'y3'), ('d4', 'm4', 'y4')):
        if found[day] is None:
            continue
        name = found[month].casefold()
        number = int(name) if name.isdigit() else 1 + [m[:3] for m in MONTHS].index(name[:3])
        try:
            moment = now.replace(year=int(found[year]) if found[year] else now.year, month=number, day=int(found[day]),
                                 hour=0, minute=0, second=0, microsecond=0)
            if not found[year] and moment > now:
                moment = moment.replace(year=now.year - 1)
        except ValueError:
            return None  # 31 February, 12/13
        return moment
    return None


def parse(question, now=None):
    """A report query for a report question, else None (the question goes to help)."""
    asks, subject = ASKS_FOR_REPORT.search(question), REPORT_SUBJECT.search(question)
    now = (now or datetime.now(timezone.utc)).astimezone()
    day = named_day(question, now)
    period = PERIOD.search(question) or (day is not None and DAY.search(question))
    named = re.search(r'\b(reports?|summar)', question, re.I)
    # "How many alerts today?", "summarise detections", "a report", "alerts in the last hour" -- not
    # "What does Suspicious mean?" or "How many files are encrypted?", which go to help.
    if not ((asks and (subject or named or period)) or (subject and period)):
        return None
    if not subject and not period and not set(re.findall(r'[a-z]+', question.casefold())) <= BARE_REPORT_WORDS:
        return None  # "Summarise the plot of Hamlet" asks for something else
    if HELP_QUESTION.search(question) and not period and not re.search(r'\bhow\s+many\b', question, re.I):
        return None  # "How do I read the incident report?" is a help question
    text = question.casefold()
    midnight = now.replace(hour=0, minute=0, second=0, microsecond=0)
    if day is not None:
        start, end, label = day, day + timedelta(days=1), f'{day.day} {MONTHS[day.month - 1].capitalize()} {day.year}'
    elif re.search(r'\byesterday\b', text):
        start, end, label = midnight - timedelta(days=1), midnight, 'yesterday'
    elif re.search(r'\btoday\b', text):
        start, end, label = midnight, now, 'today'
    elif re.search(r'\bthis\s+week\b', text):
        start, end, label = midnight - timedelta(days=midnight.weekday()), now, 'this week'
    else:
        match = re.search(r'\b(?:last|past|previous)\s+(\d{1,3})\s*(hours?|hrs?|days?|weeks?|months?)\b', text)
        single = re.search(r'\b(?:last|past|previous)\s+(hour|day|week|month)\b', text)
        if match:
            amount, unit = max(1, int(match.group(1))), match.group(2).rstrip('s')
        elif single:
            amount, unit = 1, single.group(1)
        else:
            amount, unit = 7, 'day'  # a report without a period covers the last 7 days
        days = min(max(amount * UNITS[unit], 1 / 24), MAX_DAYS)
        start, end = now - timedelta(days=days), now
        shown = unit if amount == 1 else unit + 's'
        label = f'last {amount} {shown}' if days < MAX_DAYS else f'last {MAX_DAYS} days (the longest report)'
    states = [state for state in STATES if re.search(r'\b' + state.casefold() + r'\b', text)]
    return {'start': _utc(start), 'end': _utc(end), 'label': label, 'states': states or list(ALERT_STATES)}


def validate(query):
    """A query passed back for export must be one this module could have produced."""
    try:
        start, end = datetime.fromisoformat(query['start']), datetime.fromisoformat(query['end'])
        if (set(query) != {'start', 'end', 'label', 'states'} or start.tzinfo is None or not start < end
                or end - start > timedelta(days=MAX_DAYS, minutes=1) or not isinstance(query['label'], str)
                or len(query['label']) > 80 or not query['states'] or any(s not in STATES for s in query['states'])):
            raise ValueError
    except (KeyError, TypeError, ValueError):
        raise ValueError('Invalid report query') from None
    return query


def _connect(path):
    if not Path(path).exists():
        return None
    return read_only(path)  # D-034: sorts stay in memory, so a report never writes


def _local(stamp):
    return datetime.fromisoformat(stamp).astimezone().strftime('%Y-%m-%d %H:%M:%S')


def build(data_dir, query, role):
    """The report for `query`: summary rows, answer text and the windows an export would include."""
    query = validate(query)
    area = Path(data_dir) / 'application'
    counts, runs, alerts = {state: 0 for state in STATES}, 0, []
    db = _connect(area / 'incidents.sqlite3')
    if db is not None:
        try:
            span = (query['start'], query['end'])
            for state, number in db.execute('SELECT operational_state, COUNT(*) FROM incidents WHERE observed_at >= ? '
                                            'AND observed_at < ? GROUP BY operational_state', span):
                counts[state] = counts.get(state, 0) + number
            runs = db.execute('SELECT COUNT(*) FROM app_runs WHERE started_at < ? AND (ended_at IS NULL OR ended_at >= ?)',
                              (query['end'], query['start'])).fetchone()[0]
            marks = ','.join('?' * len(query['states']))
            alerts = db.execute(f'SELECT window_id, observed_at, operational_state FROM incidents WHERE observed_at >= ? '
                                f'AND observed_at < ? AND operational_state IN ({marks}) ORDER BY observed_at',
                                (*span, *query['states'])).fetchall()
        finally:
            db.close()
    episodes = []
    for window_id, observed, state in alerts:
        moment = datetime.fromisoformat(observed)
        if not episodes or (moment - episodes[-1]['last']).total_seconds() > EPISODE_GAP:
            episodes.append({'first': moment, 'last': moment, 'start': observed, 'end': observed, 'windows': 0, 'malicious': 0})
        episode = episodes[-1]
        episode.update(last=moment, end=observed, windows=episode['windows'] + 1,
                       malicious=episode['malicious'] + (state == 'Malicious'))
    actions = []
    journal = _connect(area / 'live_response.sqlite3')
    if journal is not None:
        try:
            for recorded, payload in journal.execute("SELECT recorded_at, payload FROM response_audit WHERE phase='RESULT' "
                                                     'AND recorded_at >= ? AND recorded_at < ? ORDER BY sequence',
                                                     (query['start'], query['end'])):
                payload = json.loads(payload)
                if payload.get('status') in ('SUSPENDED', 'RESUMED'):
                    identity = payload.get('identity') or {}
                    actions.append({'time': recorded, 'action': payload.get('action'), 'actor': payload.get('actor'),
                                    'program': ntpath.basename(identity.get('executable_path') or '') or 'Unknown program',
                                    'pid': identity.get('pid'), 'request_id': payload.get('request_id'),
                                    'suspension_id': payload.get('suspension_id')})
        finally:
            journal.close()
    suspensions = [a for a in actions if a['action'] == 'suspend']
    resumed = {a['suspension_id']: a for a in actions if a['action'] == 'resume'}
    automatic = sum(1 for a in resumed.values() if a['actor'] == 'automatic-verification')
    show_programs = role == 'admin'

    rows = [('Query', 'Period', query['label']), ('Query', 'From (local time)', _local(query['start'])),
            ('Query', 'To (local time)', _local(query['end'])), ('Query', 'Alert states', ', '.join(query['states'])),
            ('Totals', 'Windows recorded', str(sum(counts.values()))),
            *[('Totals', f'{state} windows', str(counts.get(state, 0))) for state in STATES],
            ('Totals', 'Monitor runs', str(runs)), ('Totals', 'Alert episodes', str(len(episodes))),
            ('Totals', 'Suspensions', str(len(suspensions))),
            ('Totals', 'Resumed after verification', str(automatic)),
            ('Totals', 'Resumed by an administrator', str(len(resumed) - automatic))]
    for number, episode in enumerate(episodes[-LISTED:], start=max(1, len(episodes) - LISTED + 1)):
        rows += [(f'Episode {number}', 'Start', _local(episode['start'])), (f'Episode {number}', 'End', _local(episode['end'])),
                 (f'Episode {number}', 'Alert windows', str(episode['windows'])),
                 (f'Episode {number}', 'Malicious windows', str(episode['malicious']))]
    for number, action in enumerate(suspensions[-LISTED:], start=max(1, len(suspensions) - LISTED + 1)):
        outcome = resumed.get(action['request_id'])
        rows += [(f'Suspension {number}', 'Time', _local(action['time'])),
                 (f'Suspension {number}', 'Outcome', 'not resumed' if outcome is None else
                  'resumed after verification' if outcome['actor'] == 'automatic-verification' else 'resumed by an administrator')]
        if show_programs:
            rows.append((f'Suspension {number}', 'Program', f"{action['program']} (PID {action['pid']})"))

    by_severity = sorted(alerts, key=lambda row: (row[2] != 'Malicious', row[1]))
    rows.insert(4, ('Query', 'Alert windows in an export', f'{min(len(alerts), EXPORT_WINDOWS)} of {len(alerts)} '
                                                           '(Malicious first, then by time)'))
    # "Report for today", "Report for 12 November 2026", but "Report for the last 7 days" and "the week of ...".
    label = query['label'] if re.match(r'(today|yesterday|this\s|\d)', query['label']) else 'the ' + query['label']
    text = (f"Report for {label} ({_local(query['start'])} to {_local(query['end'])}, local time). "
            f"{sum(counts.values())} windows were recorded in {runs} monitor run(s): "
            + ', '.join(f'{counts.get(s, 0)} {s}' for s in STATES) + '. '
            + f"{len(episodes)} alert episode(s) ({', '.join(query['states'])} windows); {len(suspensions)} suspension(s)"
            + (f" ({', '.join(a['program'] for a in suspensions[-5:])})" if show_programs and suspensions else '')
            + f'; {automatic} resumed after verification and {len(resumed) - automatic} by an administrator. ')
    if episodes:
        last = episodes[-1]
        text += f"The latest episode ran from {_local(last['start'])} to {_local(last['end'])} with {last['windows']} alert window(s). "
    text += 'Counts come from the local incident database; this is not a new diagnosis.'
    return {'query': query, 'summary': [list(row) for row in rows], 'text': text,
            'alert_windows': len(alerts), 'window_ids': [row[0] for row in by_severity[:EXPORT_WINDOWS]]}
