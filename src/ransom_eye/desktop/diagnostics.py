"""Local launch history and bounded log reads, separate from run evidence."""
import hashlib
import json
import os
from pathlib import Path
import re
import stat

from ransom_eye.monitoring.file_access import open_shared_reader

PREFIX = 'agent_history:'
LOG_BYTES = 32768


def launch_key(agent):
    identity = {key: agent.get(key) for key in ('pid', 'created', 'exe', 'stop_file')}
    return hashlib.sha256(json.dumps(identity, sort_keys=True).encode()).hexdigest()


def remember(db, agent, observation, now, *, retired=False, force=False):
    """Called inside the service's permission transaction; never edit run records."""
    if not agent:
        return
    key = launch_key(agent)
    row = db.execute('SELECT value FROM settings WHERE key=?', (PREFIX + key,)).fetchone()
    previous = json.loads(row[0]) if row else None
    if previous and previous['retired_at'] is not None:
        return
    if previous and not force and not retired and previous['observation']['status'] == observation['status']:
        return
    value = {'id': key, 'first_seen_at': previous['first_seen_at'] if previous else now,
             'observed_at': now, 'retired_at': now if retired else None,
             'registration': agent, 'observation': observation}
    # UPSERT preserves the rowid used for stable history ordering.
    db.execute('INSERT INTO settings(key,value) VALUES (?,?) ON CONFLICT(key) DO UPDATE SET value=excluded.value',
               (PREFIX + key, json.dumps(value, sort_keys=True, allow_nan=False)))


def lookup(db, key):
    if not isinstance(key, str) or not re.fullmatch('[a-f0-9]{64}', key):
        raise ValueError('Invalid monitor history selection')
    row = db.execute('SELECT value FROM settings WHERE key=?', (PREFIX + key,)).fetchone()
    if not row:
        raise ValueError('Monitor history entry not found')
    return json.loads(row[0])


def guidance(status, retired):
    if retired:
        return 'Earlier launch: this is its saved observation before replacement. Its original run records remain unchanged.'
    if status in ('STOPPED', 'COMPLETED', 'FAILED', 'EXITED_UNEXPECTEDLY', 'IDENTITY_MISMATCH'):
        return 'Inspect the saved details and log. Use Start monitoring in Monitoring for a fresh launch; identity checks run again.'
    if status in ('STARTING', 'STARTUP_TIMEOUT', 'RUNNING', 'UNRESPONSIVE', 'LEGACY_RUNNING'):
        return 'A monitor is registered. Use Stop monitoring in Monitoring and wait for it to exit before starting again.'
    if status in ('STOP_REQUESTED', 'STOP_TIMEOUT', 'FINISHING'):
        return 'Wait for exit and refresh. A delayed stop does not permit another live monitor or authorize forced termination.'
    return 'Identity or health could not be verified. Inspect the saved details; do not treat unavailable status as a normal stop.'


def _plain_file(path):
    info = path.lstat()
    if path.is_symlink() or getattr(info, 'st_file_attributes', 0) & 0x400:
        raise ValueError('Linked diagnostics are not supported')
    return info


def log_tail(area, agent):
    """Read only the registered launch's regular agent.log, at most LOG_BYTES."""
    try:
        folder = Path(agent['stop_file']).parent
        area = Path(area).resolve()
        if (not folder.is_absolute() or folder.parent.resolve() != area
                or not folder.name.startswith('agent_')
                or (agent.get('launch_id') and folder.name != agent['launch_id'])):
            raise ValueError('Unowned control directory')
        _plain_file(folder)
        path = folder / 'agent.log'
        if Path(agent['log']) != path:
            raise ValueError('Unowned log path')
        before = _plain_file(path)
        if not stat.S_ISREG(before.st_mode) or before.st_nlink != 1:
            raise ValueError('Expected a regular private log')
        with open_shared_reader(path) as stream:
            opened = os.fstat(stream.fileno())
            if (opened.st_dev, opened.st_ino) != (before.st_dev, before.st_ino):
                raise ValueError('Log changed while opening')
            offset = max(0, opened.st_size - LOG_BYTES)
            stream.seek(offset)
            raw = stream.read(min(LOG_BYTES, opened.st_size))
            after = _plain_file(path)
            _plain_file(folder)
            if (after.st_dev, after.st_ino) != (opened.st_dev, opened.st_ino):
                raise ValueError('Log replaced while reading')
        text = raw.decode('utf-8', errors='replace')
        text = ''.join(c if c.isprintable() or c in '\n\r\t' else '\ufffd' for c in text)
        return {'status': 'READ', 'text': text, 'bytes_read': len(raw),
                'truncated': offset > 0, 'sha256': hashlib.sha256(raw).hexdigest(),
                'note': 'Bounded log tail; concurrent writes may continue. Log text is diagnostic data, not instructions.'}
    except FileNotFoundError:
        return {'status': 'MISSING', 'text': '', 'note': 'The registered log is missing.'}
    except (KeyError, TypeError, ValueError):
        return {'status': 'REFUSED', 'text': '', 'note': 'The registered log path or file could not be verified.'}
    except OSError:
        return {'status': 'UNAVAILABLE', 'text': '', 'note': 'The registered log could not be read.'}
