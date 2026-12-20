"""Background delivery (D-020): offer() never blocks the monitor.

Each external channel has its own worker thread and bounded queue, so a slow
or failing channel cannot delay detection or the other channels. Sends are
retried; every outcome is recorded in a delivery log without message bodies
or credentials.
"""
from datetime import datetime
import json
from pathlib import Path
import queue
import socket
import sqlite3
import threading
import time

from ransom_eye.application.storage import write_ahead
from . import channels as transports
from . import summary as summaries
from .config import CHANNELS, OWNER, STATES, SettingsFile, load_env, missing, quiet_active, recipients_file, redact
from .events import AlertEvents, compose

QUEUE_SIZE = 50
ATTEMPTS = 3


class DeliveryLog:
    def __init__(self, path):
        self.lock = threading.Lock()
        self.db = None
        if path is not None:
            try:  # Without a log file, outcomes stay in memory only; the monitor never stops for it.
                Path(path).parent.mkdir(parents=True, exist_ok=True)
                self.db = sqlite3.connect(path, timeout=5, check_same_thread=False)
                write_ahead(self.db)  # D-031: a reader never blocks a delivery being logged
                self.db.execute('CREATE TABLE IF NOT EXISTS deliveries(id INTEGER PRIMARY KEY, recorded_at REAL NOT NULL,'
                                ' channel TEXT NOT NULL, event TEXT NOT NULL, window_id TEXT, status TEXT NOT NULL,'
                                ' attempts INTEGER NOT NULL, error TEXT)')
                # D-028: one row per summarised period, so each is sent once, also across restarts.
                self.db.execute('CREATE TABLE IF NOT EXISTS summaries(period TEXT PRIMARY KEY, created_at REAL NOT NULL,'
                                ' kind TEXT NOT NULL, label TEXT NOT NULL, query TEXT NOT NULL, channels TEXT NOT NULL)')
                self.db.commit()
            except (OSError, sqlite3.Error):
                self.db = None
        self.rows = []  # in-memory copy for status and tests
        self.summaries = {}

    def record(self, channel, event, status, attempts, error=None):
        row = (time.time(), channel, event['kind'], event.get('window_id'), status, attempts, error)
        with self.lock:
            self.rows.append(row)
            if self.db is not None:
                try:
                    self.db.execute('INSERT INTO deliveries(recorded_at, channel, event, window_id, status, attempts, error)'
                                    ' VALUES (?,?,?,?,?,?,?)', row)
                    self.db.commit()
                except sqlite3.Error:
                    pass  # The log must never stop delivery.

    def summarised(self, period):
        with self.lock:
            if period in self.summaries:
                return True
            if self.db is None:
                return False
            try:
                return self.db.execute('SELECT 1 FROM summaries WHERE period=?', (period,)).fetchone() is not None
            except sqlite3.Error:
                return True  # unknown: never risk sending a period twice

    def record_summary(self, period, kind, label, query, channels):
        row = (period, time.time(), kind, label, json.dumps(query), json.dumps(channels))
        with self.lock:
            self.summaries[period] = row
            if self.db is not None:
                try:
                    self.db.execute('INSERT OR IGNORE INTO summaries VALUES (?,?,?,?,?,?)', row)
                    self.db.commit()
                except sqlite3.Error:
                    pass

    def close(self):
        with self.lock:
            if self.db is not None:
                self.db.close()
                self.db = None


class Notifier:
    def __init__(self, settings_path=None, env_path=None, log_path=None, *, build=None,
                 sound=None, events=None, sleep=time.sleep, host=None, wall=time.time, data_dir=None, tz=None,
                 summary_check_seconds=summaries.CHECK_SECONDS, recipients_path=None, people_events=None):
        self.settings = SettingsFile(settings_path)
        self.env_path = None if env_path is None else Path(env_path)
        self.build = build or transports.build
        self.sound = sound or transports.SoundChannel()
        self.events = events or AlertEvents()  # the owner recipient's level (D-020)
        # D-033: people with their own alerts, and one event stream for each level they can choose,
        # so a Malicious-only person still hears of a Malicious episode that began as Suspicious.
        self.recipients = recipients_file(recipients_path)
        self.people_events = people_events or {level: AlertEvents() for level in STATES}
        self.sleep, self.host, self.wall = sleep, host, wall
        self.log = DeliveryLog(log_path)
        self.queues, self.threads = {}, {}
        self.stopping = threading.Event()
        self.dropped = 0
        # D-028: with the data folder, a background thread sends each completed period's summary once.
        self.data_dir, self.tz, self.summary_thread = None if data_dir is None else Path(data_dir), tz, None
        if self.data_dir is not None and summary_check_seconds:
            self.summary_thread = threading.Thread(target=self._summaries, args=(summary_check_seconds,),
                                                   name='RansomEye-summaries', daemon=True)
            self.summary_thread.start()

    def offer(self, evidence):
        """Queue alerts for this window; returns at once. Returns the owner recipient's events."""
        settings = self.settings.current()
        # Quiet mode holds back Suspicious alerts; Malicious alerts, suspensions and resumes still go out.
        quiet = quiet_active(settings, self.wall())
        found = self.events.events(evidence, 'Malicious' if quiet else settings['minimum_state'])
        people = self.recipients.current()
        by_level = {level: stream.events(evidence, 'Malicious' if quiet else level)
                    for level, stream in self.people_events.items()}
        if not found and not any(by_level.values()):
            return []
        if found and settings['sound'] and not settings['muted']:
            try:
                self.sound.send('', '')
            except Exception:
                pass  # No sound is better than no detection.
        env = load_env(self.env_path) if self.env_path else {}
        for name in CHANNELS:
            if not settings['channels'][name] or missing(env, name):
                continue
            # (log label, the recipient replacing the owner's, event): the owner first, then each person.
            deliveries = [(name, None, event) for event in found] if env.get(OWNER[name]) else []
            for person in people:
                if person[name]:
                    deliveries += [(f"{name}:{person['username']}", person[name], event)
                                   for event in by_level[person['minimum_state']]]
            for label, address, event in deliveries:
                subject, text = compose(event, settings['include_details'], self.host)
                target = env if address is None else dict(env, **{OWNER[name]: address})
                try:
                    self._queue(name).put_nowait((event, subject, text, target, label))
                except queue.Full:
                    self.dropped += 1
                    self.log.record(label, event, 'DROPPED_QUEUE_FULL', 0)
        return found

    def check_summary(self):
        """Build and queue the latest completed period's summary if it is due; returns it, or None."""
        settings = self.settings.current()
        kind = settings['summary']
        if kind == 'off' or self.data_dir is None:
            return None
        start, end, label = summaries.last_completed(kind, datetime.fromtimestamp(self.wall()).astimezone(), self.tz)
        since, period = settings['summary_since'], summaries.key(kind, start)
        if (since is not None and end.timestamp() <= since) or self.log.summarised(period):
            return None  # the first summary covers the first period that ends after it was turned on
        from ransom_eye.chatbot.reports import build
        query = summaries.query(start, end, label)
        report = build(self.data_dir, query, 'admin' if settings['include_details'] else 'standard')
        subject, text = summaries.compose(report, kind, self.host)
        env = load_env(self.env_path) if self.env_path else {}
        queued = []
        for name in CHANNELS:  # summaries go to the owner recipient only (D-033)
            if not settings['channels'][name] or missing(env, name) or not env.get(OWNER[name]):
                continue
            try:
                self._queue(name).put_nowait(({'kind': 'SUMMARY', 'window_id': period}, subject, text, env, name))
                queued.append(name)
            except queue.Full:
                self.log.record(name, {'kind': 'SUMMARY', 'window_id': period}, 'DROPPED_QUEUE_FULL', 0)
        self.log.record_summary(period, kind, label, query, queued)  # the desktop shows it at the next sign-in
        return {'period': period, 'kind': kind, 'label': label, 'query': query, 'channels': queued,
                'subject': subject, 'text': text}

    def _summaries(self, interval):
        while not self.stopping.is_set():
            try:
                self.check_summary()
            except Exception as exc:  # A summary fault must never stop the monitor.
                print(f'Summary error: {type(exc).__name__}', flush=True)
            self.stopping.wait(interval)

    def _queue(self, name):
        if name not in self.queues:
            self.queues[name] = queue.Queue(maxsize=QUEUE_SIZE)
            thread = threading.Thread(target=self._work, args=(name,), name=f'RansomEye-notify-{name}', daemon=True)
            self.threads[name] = thread
            thread.start()
        return self.queues[name]

    def _work(self, name):
        work = self.queues[name]
        while True:  # On close, alerts already queued are still sent (close() bounds the wait).
            try:
                event, subject, text, env, label = work.get(timeout=0.2)
            except queue.Empty:
                if self.stopping.is_set():
                    return
                continue
            error = None
            for attempt in range(1, ATTEMPTS + 1):
                try:
                    self.build(name, env).send(subject, text)
                    self.log.record(label, event, 'SENT', attempt)
                    break
                except Exception as exc:
                    error = redact(f'{type(exc).__name__}: {exc}', env)
                    if attempt < ATTEMPTS and not self.stopping.is_set():
                        self.sleep(2 ** (attempt - 1))
            else:
                self.log.record(label, event, 'FAILED', ATTEMPTS, error)

    def close(self, timeout=2.0):
        self.stopping.set()
        for thread in [*self.threads.values(), *filter(None, [self.summary_thread])]:
            thread.join(timeout)
        self.log.close()


def send_test(name, env, *, build=None, host=None):
    """One synchronous test message to the owner recipient; returns (ok, redacted message). Run it off the UI thread."""
    gaps = missing(env, name) + ([] if env.get(OWNER[name]) else [OWNER[name]])
    if gaps:
        return False, 'Missing in notifications.env: ' + ', '.join(gaps)
    host = host or socket.gethostname()
    try:
        (build or transports.build)(name, env).send(f'RansomEye on {host}: Test notification',
                                                    f'This is a RansomEye test message from {host}. No incident occurred.')
        return True, 'Sent'
    except Exception as exc:
        return False, redact(f'{type(exc).__name__}: {exc}', env)


def send_message(name, env, subject, text, *, build=None):
    """One synchronous message to the recipient in env (D-041); returns (ok, redacted message). Off the UI thread."""
    gaps = missing(env, name) + ([] if env.get(OWNER[name]) else [OWNER[name]])
    if gaps:
        return False, 'Missing in notifications.env: ' + ', '.join(gaps)
    try:
        (build or transports.build)(name, env).send(subject, text)
        return True, 'Sent'
    except Exception as exc:
        return False, redact(f'{type(exc).__name__}: {exc}', env)


def send_code(env, address, code, *, build=None, host=None, purpose='alerts'):
    """D-033: a confirmation code to the address a user entered; returns (ok, redacted message). Off the UI thread.

    purpose='reset' (D-049) words it as a password-reset code for the account's confirmed address."""
    gaps = missing(env, 'email')
    if gaps:
        return False, 'Missing in notifications.env: ' + ', '.join(gaps)
    host = host or socket.gethostname()
    if purpose == 'reset':
        subject = f'RansomEye on {host}: your password reset code'
        body = (f'Your RansomEye password reset code is {code}. Type it into RansomEye on {host} within 15 minutes '
                'to choose a new password. Your two-step sign-in code is still needed afterwards. If you did not ask '
                'for it, ignore this message and tell your administrator.')
    else:
        subject = f'RansomEye on {host}: your confirmation code'
        body = (f'Your RansomEye confirmation code is {code}. Type it into RansomEye on {host} within 15 minutes to '
                'receive its alerts at this address. If you did not ask for it, ignore this message.')
    try:
        (build or transports.build)('email', dict(env, **{OWNER['email']: address})).send(subject, body)
        return True, 'Sent'
    except Exception as exc:
        return False, redact(f'{type(exc).__name__}: {exc}', env)


def telegram_waiting(env, offset=None, *, channel=None):
    """D-033: the bot's name and its waiting messages, for linking a chat; returns (ok, name or error, messages).

    Run it off the UI thread.
    """
    gaps = missing(env, 'telegram')
    if gaps:
        return False, 'Missing in notifications.env: ' + ', '.join(gaps), []
    telegram = channel or transports.TelegramChannel(env)
    try:
        return True, telegram.bot_name(), telegram.messages(offset)
    except Exception as exc:
        return False, redact(f'{type(exc).__name__}: {exc}', env), []
