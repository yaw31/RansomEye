"""Notification settings and credentials (D-020).

Settings (which channels, sound, mute, detail level) are published by the
desktop as a JSON file the monitor reloads when it changes. Credentials live
only in a separate .env file that is never committed, logged or shown.
"""
import json
import math
import os
from pathlib import Path
import time

SCHEMA = 'ransomeye-notifications/1'
CHANNELS = ('email', 'telegram')
STATES = ('Malicious', 'Suspicious')
DEFAULTS = {'schema': SCHEMA, 'sound': True, 'muted': False, 'minimum_state': 'Malicious',
            'include_details': False, 'channels': {name: False for name in CHANNELS},
            # D-027: quiet mode holds back Suspicious alerts on every channel; None means until turned off.
            'quiet': False, 'quiet_until': None,
            # D-028: periodic summaries; the first covers the first period ending after summary_since.
            'summary': 'off', 'summary_since': None}
SUMMARIES = ('off', 'weekly', 'monthly')
# What a channel needs to send at all. D-033: the recipient set here (OWNER) is optional, since each
# user can add their own address or Telegram chat.
REQUIRED = {
    'email': ('RANSOMEYE_SMTP_HOST', 'RANSOMEYE_SMTP_PORT', 'RANSOMEYE_SMTP_USER',
              'RANSOMEYE_SMTP_PASSWORD', 'RANSOMEYE_SMTP_FROM'),
    'telegram': ('RANSOMEYE_TELEGRAM_TOKEN',)}
OWNER = {'email': 'RANSOMEYE_SMTP_TO', 'telegram': 'RANSOMEYE_TELEGRAM_CHAT_ID'}
SECRET_KEYS = ('RANSOMEYE_SMTP_PASSWORD', 'RANSOMEYE_TELEGRAM_TOKEN')
RECIPIENTS_SCHEMA = 'ransomeye-recipients/1'


def validate(value):
    """A complete settings dict, or ValueError."""
    if not isinstance(value, dict) or value.get('schema') != SCHEMA:
        raise ValueError('Unsupported notification settings')
    channels = value.get('channels')
    if (type(value.get('sound')) is not bool or type(value.get('muted')) is not bool
            or type(value.get('include_details')) is not bool or value.get('minimum_state') not in STATES
            or not isinstance(channels, dict) or set(channels) != set(CHANNELS)
            or any(type(flag) is not bool for flag in channels.values())):
        raise ValueError('Invalid notification settings')
    value = {'quiet': False, 'quiet_until': None, 'summary': 'off', 'summary_since': None, **value}  # older files
    if type(value['quiet']) is not bool or not _moment(value['quiet_until']):
        raise ValueError('Invalid quiet mode settings')
    if value['summary'] not in SUMMARIES or not _moment(value['summary_since']):
        raise ValueError('Invalid summary settings')
    return {key: value[key] for key in DEFAULTS}


def _moment(value):
    """None or a positive, finite epoch time."""
    return value is None or (type(value) in (int, float) and value > 0 and math.isfinite(value))


def quiet_active(settings, now=None):
    """Whether quiet mode holds back Suspicious alerts now (D-027); a timed one ends by itself."""
    now = time.time() if now is None else now
    return bool(settings.get('quiet')) and (settings.get('quiet_until') is None or now < settings['quiet_until'])


def load_env(path):
    """KEY=VALUE lines; blank lines and # comments ignored; optional quotes. Missing file: empty."""
    values = {}
    try:
        text = Path(path).read_text(encoding='utf-8-sig')
    except FileNotFoundError:
        return values
    for line in text.splitlines():
        line = line.strip()
        if not line or line.startswith('#') or '=' not in line:
            continue
        key, value = line.split('=', 1)
        key, value = key.strip(), value.strip()
        if len(value) >= 2 and value[0] == value[-1] and value[0] in '"\'':
            value = value[1:-1]
        values[key] = value
    return values


def missing(env, channel):
    return [key for key in REQUIRED[channel] if not env.get(key)]


def mask(address):
    """An address or chat as audit records and lists show it: 'a***@example.com', '***4567'."""
    address = str(address or '')
    if '@' in address:
        local, domain = address.split('@', 1)
        return f'{local[:1]}***@{domain}'
    return '***' + address[-4:]


def validate_recipients(value):
    """The people who get their own alerts (D-033), or ValueError."""
    if not isinstance(value, dict) or value.get('schema') != RECIPIENTS_SCHEMA or not isinstance(value.get('people'), list):
        raise ValueError('Unsupported recipients file')
    people = []
    for person in value['people']:
        if (not isinstance(person, dict) or not isinstance(person.get('username'), str)
                or person.get('minimum_state') not in STATES
                or not all(person.get(name) is None or (isinstance(person[name], str) and person[name])
                           for name in CHANNELS)):
            raise ValueError('Invalid recipient')
        people.append({key: person.get(key) for key in ('username', 'minimum_state', *CHANNELS)})
    return people


def redact(text, env):
    """Remove every credential value from an error text before it is stored or shown."""
    text = str(text)
    for key in SECRET_KEYS:
        if env.get(key):
            text = text.replace(env[key], '***')
    return text[:300]


def write_json_atomic(path, value, *, attempts=20, delay=0.05):
    """Replace the file whole; retried because Windows refuses a replace while a reader has it open."""
    path = Path(path)
    temporary = path.with_name(path.name + '.tmp')
    temporary.write_text(json.dumps(value, indent=2), encoding='utf-8')
    for attempt in range(attempts):
        try:
            os.replace(temporary, path)
            return
        except PermissionError:
            if attempt == attempts - 1:
                raise
            time.sleep(delay)


class SettingsFile:
    """The monitor's copy of the settings, reloaded when the file changes.

    A missing or invalid file falls back to the defaults: sound on, no
    external channel, so a broken file never sends data off the machine.
    """

    def __init__(self, path=None, *, check=validate, empty=lambda: dict(DEFAULTS)):
        self.path = None if path is None else Path(path)
        self.check, self.empty = check, empty
        self.value, self.signature, self.error = empty(), None, None

    def current(self):
        if self.path is None:
            return self.value
        try:
            stat = self.path.stat()
        except FileNotFoundError:
            self.value, self.signature, self.error = self.empty(), None, None
            return self.value
        signature = (stat.st_size, stat.st_mtime_ns, stat.st_ino)
        if signature != self.signature:
            try:
                self.value, self.error = self.check(json.loads(self.path.read_text(encoding='utf-8'))), None
            except (OSError, ValueError) as exc:
                self.value, self.error = self.empty(), f'{type(exc).__name__}: {exc}'
            self.signature = signature
        return self.value


def recipients_file(path=None):
    """The monitor's copy of the people with their own alerts (D-033); a missing or invalid file is nobody."""
    return SettingsFile(path, check=validate_recipients, empty=list)
