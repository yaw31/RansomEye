"""Optional weekly or monthly summaries (D-028).

Each summary covers a period that has ended, in local time: Monday to Sunday,
or a calendar month. Its numbers come from D-021's report builder, so they
match a chat answer or an export for the same period. Messages keep D-020's
minimal content: counts and times, program names only with "Include
details", never file names or folders.
"""
from datetime import datetime, time, timedelta, timezone
import socket

from ransom_eye.chatbot.reports import ALERT_STATES, validate

KINDS = ('off', 'weekly', 'monthly')
CHECK_SECONDS = 600  # how often the monitor looks for a completed period
TITLES = {'weekly': 'Weekly summary', 'monthly': 'Monthly summary'}


def _midnight(day, tz):
    """Local midnight of `day`, with that day's offset (daylight saving included)."""
    naive = datetime.combine(day, time())
    return naive.replace(tzinfo=tz) if tz is not None else naive.astimezone()


def last_completed(kind, now, tz=None):
    """(start, end, label) of the latest `kind` period that has ended at `now`; tz None means the system's."""
    today = (now.astimezone(tz) if tz is not None else now.astimezone()).date()
    if kind == 'weekly':
        end_day = today - timedelta(days=today.weekday())
        start_day, last = end_day - timedelta(days=7), end_day - timedelta(days=1)
        label = (f'week of {start_day.day}–{last.day} {last:%B %Y}' if start_day.month == last.month
                 else f'week of {start_day.day} {start_day:%B} – {last.day} {last:%B %Y}' if start_day.year == last.year
                 else f'week of {start_day.day} {start_day:%B %Y} – {last.day} {last:%B %Y}')
    elif kind == 'monthly':
        end_day = today.replace(day=1)
        start_day = (end_day - timedelta(days=1)).replace(day=1)
        label = f'month of {start_day:%B %Y}'
    else:
        raise ValueError('Summaries are weekly or monthly')
    return _midnight(start_day, tz), _midnight(end_day, tz), label


def key(kind, start):
    return f'{kind}:{start.date().isoformat()}'


def query(start, end, label):
    """The D-021 report query for a period."""
    utc = lambda moment: moment.astimezone(timezone.utc).isoformat(timespec='milliseconds')  # noqa: E731
    return validate({'start': utc(start), 'end': utc(end), 'label': label, 'states': list(ALERT_STATES)})


def compose(report, kind, host=None):
    """(subject, text) for a summary message."""
    host = host or socket.gethostname()
    windows = int(next(value for section, item, value in report['summary']
                       if section == 'Totals' and item == 'Windows recorded'))
    return (f'RansomEye on {host}: {TITLES[kind]}',
            '\n'.join([report['text'],
                       f'The monitor recorded {windows} windows, about {windows / 3600:.1f} h of monitoring.',
                       'Open RansomEye on that computer and sign in for details.']))
