"""Read-only incident browsing; alert delivery keeps its separate forward cursor."""
from datetime import date,datetime,timedelta,timezone
import re
import sqlite3
import time

from ransom_eye.application.storage import read_only

MAX_ROW_ID = 2**63 - 1
QUERY_SECONDS = 2.0
BUSY_SECONDS = 0.1
# Only timestamps that start with an extended date are placed in time, so the raw-text range in
# search() holds every match. RansomEye writes nothing else; 20261029T… and week dates are not placed.
EXTENDED_DATE = re.compile(r'[0-9]{4}-[0-9]{2}-[0-9]{2}')
# RansomEye stores window times as UTC with milliseconds (2026-10-22T12:03:33.119+00:00). For such a
# value with valid fields the UTC instant is its first 23 characters, so SQLite compares it directly
# (demo prep, 8 November: the Python check on every row timed out). Any other value uses that check.
UTC_MILLISECONDS = (
    "observed_at GLOB '[1-9][0-9][0-9][0-9]-[01][0-9]-[0-3][0-9]T[0-2][0-9]:[0-5][0-9]:[0-5][0-9].[0-9][0-9][0-9]+00:00'"
    " AND substr(observed_at,6,2) BETWEEN '01' AND '12' AND substr(observed_at,9,2)>='01'"
    " AND substr(observed_at,12,2)<'24'"
    " AND (substr(observed_at,9,2)<='28' OR date(substr(observed_at,1,10))=substr(observed_at,1,10))")


class QueryCancelled(ValueError):pass
class QueryTimeout(ValueError):pass


def utc_day(value):
    """Calendar-day comparisons avoid SQLite's rounding at submillisecond midnight."""
    if not isinstance(value,str) or len(value)>64 or not EXTENDED_DATE.match(value):return None
    try:
        observed=datetime.fromisoformat(value)
        if observed.tzinfo is None:return None
        return observed.astimezone(timezone.utc).date().isoformat()
    except (ValueError,OverflowError):return None


def utc_instant(value):
    """A timestamp as a sortable UTC string, or None for missing, invalid or naive values (D-041)."""
    if not isinstance(value,str) or len(value)>64 or not EXTENDED_DATE.match(value):return None
    try:
        observed=datetime.fromisoformat(value.replace('Z','+00:00'))
        if observed.tzinfo is None:return None
        return observed.astimezone(timezone.utc).strftime('%Y-%m-%dT%H:%M:%S.%f')
    except (ValueError,OverflowError):return None


def time_bound(value):
    """A From or To instant from the Find dialog: ISO 8601 with a UTC offset (D-041)."""
    if value is None:return None
    instant=utc_instant(value)
    if instant is None:raise ValueError('Use a date and time with a UTC offset, such as 2026-10-29T13:45:00+08:00')
    return instant


def date_bound(value):
    if value is None:return None
    if not isinstance(value,str) or len(value)!=10:
        raise ValueError('Use UTC dates in YYYY-MM-DD format')
    try:parsed=date.fromisoformat(value)
    except ValueError:raise ValueError('Use valid UTC dates in YYYY-MM-DD format') from None
    if parsed.isoformat()!=value:raise ValueError('Use UTC dates in YYYY-MM-DD format')
    return value


def validate(*,state,states,start_date,end_date,window_id,limit,snapshot,before,start_time=None,end_time=None):
    if state is not None and state not in states:raise ValueError('Invalid state filter')
    start_date=date_bound(start_date);end_date=date_bound(end_date)
    if start_date and end_date and start_date>=end_date:
        raise ValueError('Before date must be later than From date')
    start_time=time_bound(start_time);end_time=time_bound(end_time)
    if start_time and end_time and start_time>=end_time:
        raise ValueError('To must be later than From')
    if window_id is not None and (not isinstance(window_id,str) or not 1<=len(window_id)<=512
                                 or any(ord(c)<32 for c in window_id)):
        raise ValueError('Use an exact window ID of 1–512 characters without control characters')
    if type(limit) is not int or not 1<=limit<=100:raise ValueError('Limit must be 1–100')
    if snapshot is not None and (type(snapshot) is not int or not 0<=snapshot<=MAX_ROW_ID):
        raise ValueError('Invalid history snapshot')
    if before is not None and (snapshot is None or type(before) is not int or not 1<=before<=snapshot):
        raise ValueError('Invalid history cursor')


def raw_bounds(lows,highs):
    """Bounds on the raw observed_at text that every value inside the UTC bounds meets.

    A placed value starts with its local date, within a day of its UTC date (offsets are under 24
    hours; 24:00 is the next day), so two days of margin cover it. An open side uses '0' or ':',
    between which every placed value lies, so SQLite still searches the index range."""
    low,high='0',':'
    try:
        if lows:low=(max(date.fromisoformat(v[:10]) for v in lows)-timedelta(days=2)).isoformat()
    except (ValueError,OverflowError):pass
    try:
        if highs:high=(min(date.fromisoformat(v[:10]) for v in highs)+timedelta(days=2)).isoformat()
    except (ValueError,OverflowError):pass
    return low,high


def search(*,snapshot,state,window_id,before,start_date,end_date,start_time,end_time,limit):
    """The page query. Rowids are chosen from the indexes first, then only those rows are read."""
    clauses=['rowid<=?'];values=[snapshot]
    for column,value in [('operational_state',state),('window_id',window_id)]:
        if value is not None:clauses.append(column+'=?');values.append(value)
    if before is not None:clauses.append('rowid<?');values.append(before)
    start_time=None if start_time is None else utc_instant(start_time)
    end_time=None if end_time is None else utc_instant(end_time)
    # D-041: From inclusive, To exclusive, as exact UTC instants; the UTC-day options compare UTC dates.
    bounds=[(fast,exact,value) for fast,exact,value in [
        ("substr(observed_at,1,10)>=?",'history_utc_day(observed_at)>=?',start_date),
        ("substr(observed_at,1,10)<?",'history_utc_day(observed_at)<?',end_date),
        ("substr(observed_at,1,23)||'000'>=?",'history_utc_instant(observed_at)>=?',start_time),
        ("substr(observed_at,1,23)||'000'<?",'history_utc_instant(observed_at)<?',end_time),
    ] if value is not None]
    if bounds:
        clauses.append('observed_at>=? AND observed_at<?')
        values+=raw_bounds([v for v in (start_date,start_time) if v is not None],
                           [v for v in (end_date,end_time) if v is not None])
        clauses.append(f'CASE WHEN {UTC_MILLISECONDS} THEN {" AND ".join(b[0] for b in bounds)} '
                       f'ELSE {" AND ".join(b[1] for b in bounds)} END')
        values+=[b[2] for b in bounds]*2
    return ('SELECT rowid AS row_id,window_id,observed_at,operational_state,evidence_json,evidence_sha256 '
            'FROM incidents WHERE rowid IN (SELECT rowid FROM incidents WHERE '+' AND '.join(clauses)+
            ' ORDER BY rowid DESC LIMIT ?) ORDER BY rowid DESC',[*values,limit+1])


def read(path,*,state,start_date,end_date,window_id,limit,snapshot,before,cancel=None,start_time=None,end_time=None):
    """One SQLite read transaction fixes the upper row boundary and selected page."""
    deadline=time.monotonic()+QUERY_SECONDS
    def checkpoint():
        if cancel is not None and cancel.is_set():raise QueryCancelled('History search cancelled')
        if time.monotonic()>=deadline:raise QueryTimeout('History search exceeded its time limit. Narrow the filters or use an exact window ID.')
    def interrupted():
        return (cancel is not None and cancel.is_set()) or time.monotonic()>=deadline
    checkpoint()
    if not path.exists():return [],0 if snapshot is None else snapshot,False
    db=read_only(path,BUSY_SECONDS)  # D-034: filtered sorts stay in memory
    db.row_factory=sqlite3.Row
    try:
        db.set_progress_handler(interrupted,1000)
        db.create_function('history_utc_day',1,utc_day,deterministic=True)
        db.create_function('history_utc_instant',1,utc_instant,deterministic=True)
        db.execute('BEGIN')
        if snapshot is None:snapshot=db.execute('SELECT COALESCE(MAX(rowid),0) FROM incidents').fetchone()[0]
        rows=db.execute(*search(snapshot=snapshot,state=state,window_id=window_id,before=before,start_date=start_date,
                                end_date=end_date,start_time=start_time,end_time=end_time,limit=limit)).fetchall()
        checkpoint()
        return rows[:limit],snapshot,len(rows)>limit
    except sqlite3.OperationalError as exc:
        checkpoint()
        if 'locked' in str(exc).lower() or 'busy' in str(exc).lower():
            raise ValueError('History database is busy. Retry with Latest when it is available.') from None
        raise
    finally:db.close()
