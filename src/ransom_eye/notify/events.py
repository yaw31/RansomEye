"""Turn saved windows into a few alert events and plain messages (D-020).

The monitor saves one window per second, so a burst would otherwise send a
message per second. Events: the start of an alert episode (no alert window
for `quiet_seconds`), each suspension, and each resume after verification.
An hourly cap bounds the rest; suppressed events are counted in the next
message. Messages never contain paths or file names.
"""
from collections import deque
from datetime import datetime
import ntpath
import socket
import time

from .config import STATES

QUIET_SECONDS = 60.0
HOURLY_CAP = 20


class AlertEvents:
    def __init__(self, *, clock=time.monotonic, quiet_seconds=QUIET_SECONDS, hourly_cap=HOURLY_CAP):
        self.clock, self.quiet, self.cap = clock, quiet_seconds, hourly_cap
        self.last_alert = None
        self.sent = deque()
        self.suppressed = 0

    def events(self, evidence, minimum_state):
        """Events for this window, after the hourly cap."""
        from ransom_eye.desktop.service import paused_process  # one reading of the response record
        now = self.clock()
        state = evidence.get('operational_state')
        alerting = state == 'Malicious' or (minimum_state == 'Suspicious' and state == 'Suspicious')
        found = []
        if alerting:
            if self.last_alert is None or now - self.last_alert > self.quiet:
                found.append(state.upper())
            self.last_alert = now
        response = evidence.get('response') or {}
        if response.get('status') == 'SUSPENDED':
            found.append('SUSPENDED')
        if any((r.get('resume') or {}).get('status') == 'RESUMED' for r in response.get('verification') or []):
            found.append('RESUMED')
        while self.sent and now - self.sent[0] > 3600:
            self.sent.popleft()
        resumed = [r for r in response.get('verification') or [] if (r.get('resume') or {}).get('status') == 'RESUMED']
        result = []
        for kind in found:
            if len(self.sent) >= self.cap:
                self.suppressed += 1
                continue
            self.sent.append(now)
            program = paused_process(evidence)
            if kind == 'RESUMED':
                identity = resumed[-1].get('identity') or {}
                program = {'name': ntpath.basename(identity.get('executable_path') or '') or 'Unknown program',
                           'pid': identity.get('pid')}
            result.append({'kind': kind, 'window_id': evidence.get('window_id'), 'timestamp': evidence.get('timestamp'),
                           'state': state, 'paused': program,
                           'affected': (evidence.get('affected_files') or {}).get('count'),
                           'suppressed_before': self.suppressed})
            self.suppressed = 0
        return result


TITLES = {'MALICIOUS': 'Malicious activity detected', 'SUSPICIOUS': 'Suspicious activity detected',
          'SUSPENDED': 'A program was paused', 'RESUMED': 'A paused program was resumed'}


def _local(timestamp):
    try:
        return datetime.fromisoformat(timestamp).astimezone().isoformat(sep=' ', timespec='seconds')
    except (TypeError, ValueError):
        return 'unknown time'


def compose(event, include_details, host=None):
    """(subject, text). Minimal by default: what happened, where and when."""
    host = host or socket.gethostname()
    subject = f"RansomEye on {host}: {TITLES[event['kind']]}"
    lines = [f"{TITLES[event['kind']]} on {host} at {_local(event['timestamp'])}."]
    if include_details:
        if event['paused']:
            verb = 'Resumed' if event['kind'] == 'RESUMED' else 'Paused'
            lines.append(f"{verb} program: {event['paused']['name']} (PID {event['paused']['pid']}).")
        if event['affected'] is not None:
            lines.append(f"Files changed in the last few seconds: {event['affected']}.")
    if event['suppressed_before']:
        lines.append(f"{event['suppressed_before']} earlier alert(s) were not sent (hourly limit).")
    lines.append('Open RansomEye on that computer and sign in to review the incident.')
    return subject, '\n'.join(lines)
