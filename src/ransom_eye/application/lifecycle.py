"""Monitor progress metadata, separate from immutable measurement evidence."""
from datetime import datetime, timezone
import json
import math
import os
from pathlib import Path
import time

import psutil
from ransom_eye.monitoring.file_access import open_shared_reader

SCHEMA = 'ransomeye-monitor-health/1'
STARTUP_TIMEOUT = 75.0
PROGRESS_TIMEOUT = 15.0
STOP_TIMEOUT = 20.0


def identity(process=None):
    process = process or psutil.Process()
    return {'pid': process.pid, 'created': process.create_time(), 'exe': process.exe()}


def probe(agent):
    """Unreadable identity is unknown, never proof that another start is safe."""
    if agent is None:
        return 'ABSENT'
    try:
        if (type(agent['pid']) is not int or agent['pid'] <= 0
                or type(agent['created']) not in (int, float) or not math.isfinite(agent['created'])
                or agent['created'] <= 0 or not isinstance(agent['exe'], str) or not agent['exe']):
            return 'INVALID'
        process = psutil.Process(agent['pid'])
        if not process.is_running() or process.status() == psutil.STATUS_ZOMBIE:
            return 'DEAD'
        if (process.create_time() != agent['created']
                or os.path.normcase(process.exe()) != os.path.normcase(agent['exe'])):
            return 'MISMATCH'
        return 'LIVE'
    except (psutil.NoSuchProcess, psutil.ZombieProcess):
        return 'DEAD'
    except psutil.AccessDenied:
        return 'UNKNOWN'
    except (KeyError, TypeError, ValueError):
        return 'INVALID'


class MonitorLock:
    """Cooperative per-data-directory OS lock; stale files do not hold the lock."""
    def __init__(self, path):
        self.path = Path(path)
        self.stream = None

    def __enter__(self):
        self.stream = self.path.open('a+b')
        if self.path.stat().st_size == 0:
            self.stream.write(b'0')
            self.stream.flush()
        self.stream.seek(0)
        try:
            if os.name == 'nt':
                import msvcrt
                msvcrt.locking(self.stream.fileno(), msvcrt.LK_NBLCK, 1)
            else:
                import fcntl
                fcntl.flock(self.stream.fileno(), fcntl.LOCK_EX | fcntl.LOCK_NB)
        except OSError as exc:
            self.stream.close()
            self.stream = None
            raise RuntimeError('Another managed monitor holds this data directory') from exc
        return self

    def __exit__(self, *exc):
        try:
            self.stream.seek(0)
            if os.name == 'nt':
                import msvcrt
                msvcrt.locking(self.stream.fileno(), msvcrt.LK_UNLCK, 1)
            else:
                import fcntl
                fcntl.flock(self.stream.fileno(), fcntl.LOCK_UN)
        finally:
            self.stream.close()


class HealthJournal:
    def __init__(self, folder, *, clock=time.monotonic):
        self.folder = Path(folder)
        self.clock = clock
        self.record = {'schema': SCHEMA, 'launch_id': self.folder.name,
                       'identity': identity(), 'phase': 'STARTING',
                       'app_run_id': None, 'polls': 0, 'windows': 0,
                       'last_window_id': None, 'outcome': None, 'error': None}
        self._write()

    def _write(self):
        self.record['updated_monotonic'] = self.clock()
        self.record['updated_at'] = datetime.now(timezone.utc).isoformat()
        temporary = self.folder / 'health.tmp'
        with temporary.open('w', encoding='utf-8', newline='\n') as stream:
            json.dump(self.record, stream, sort_keys=True, allow_nan=False)
            stream.flush()
            os.fsync(stream.fileno())
        # On Windows a reader holding health.json open makes the replace fail. This is
        # progress metadata: retry briefly, then skip this update rather than stop the
        # monitor (it crashed the first Phase 5 batch). The next update carries the count.
        for _ in range(20):
            try:
                temporary.replace(self.folder / 'health.json')
                return
            except PermissionError:
                time.sleep(0.05)
        self.record['skipped_writes'] = self.record.get('skipped_writes', 0) + 1

    def started(self, app_run_id):
        self.record['app_run_id'] = app_run_id
        self._write()

    def poll(self):
        self.record['polls'] += 1
        self.record['phase'] = 'COLLECTING'
        self._write()

    def window(self, window_id):
        self.record['windows'] += 1
        self.record['last_window_id'] = window_id
        self._write()

    def finish(self, outcome, error=None):
        if outcome not in ('STOPPED', 'COMPLETED', 'FAILED'):
            raise ValueError('Invalid monitor outcome')
        self.record.update(phase='FAILED' if outcome == 'FAILED' else 'FINISHED',
                           outcome=outcome, error=error)
        self._write()


def read_health(agent, area):
    """Reject another launch's metadata rather than misreporting its progress."""
    folder = Path(agent['stop_file']).parent
    if (folder.parent.resolve() != Path(area).resolve() or folder.name != agent['launch_id']
            or not folder.name.startswith('agent_') or folder.is_symlink()
            or getattr(folder.lstat(), 'st_file_attributes', 0) & 0x400):
        raise ValueError('Invalid monitor metadata location')
    path = folder / 'health.json'
    if not path.exists():
        return None
    if path.is_symlink() or getattr(path.lstat(), 'st_file_attributes', 0) & 0x400 or path.stat().st_size > 16384:
        raise ValueError('Invalid monitor metadata file')
    def pairs(items):
        result = {}
        for key, value in items:
            if key in result:
                raise ValueError('Duplicate monitor metadata key')
            result[key] = value
        return result
    # Windows readers must permit the worker's atomic health-file replacement.
    with open_shared_reader(path) as stream:
        raw = stream.read(16385)
    if len(raw) > 16384:
        raise ValueError('Monitor metadata grew beyond its size limit')
    value = json.loads(raw.decode('utf-8'), object_pairs_hook=pairs)
    if (value['schema'] != SCHEMA or value['launch_id'] != agent['launch_id']
            or value['identity'] != {key: agent[key] for key in ('pid', 'created', 'exe')}
            or value['phase'] not in ('STARTING', 'COLLECTING', 'FINISHED', 'FAILED')
            or type(value['updated_monotonic']) not in (int, float)
            or not math.isfinite(value['updated_monotonic']) or value['updated_monotonic'] < 0):
        raise ValueError('Monitor metadata identity/schema mismatch')
    for key in ('polls', 'windows'):
        if type(value[key]) is not int or value[key] < 0:
            raise ValueError('Invalid monitor progress count')
    if value['phase'] == 'COLLECTING' and not value['polls']:
        raise ValueError('Monitor has no completed poll')
    if ((value['phase'] == 'FINISHED' and value['outcome'] not in ('STOPPED', 'COMPLETED'))
            or (value['phase'] == 'FAILED' and value['outcome'] != 'FAILED')):
        raise ValueError('Invalid monitor outcome')
    return value


MESSAGES = {
    'NOT_STARTED': 'Not started.', 'STARTING': 'Starting; waiting for the first completed poll.',
    'RUNNING': 'Collecting; recent progress confirmed.',
    'STARTUP_TIMEOUT': 'Startup is taking too long. An administrator should inspect the monitor log.',
    'UNRESPONSIVE': 'No recent collection progress. Monitoring health is uncertain.',
    'STOP_REQUESTED': 'Stop requested; waiting for collection to finish.',
    'STOP_TIMEOUT': 'Stop is taking too long. An administrator should inspect the monitor log.',
    'STOPPED': 'Stopped normally.', 'COMPLETED': 'Recording completed.',
    'FINISHING': 'Final records saved; the monitor is exiting.',
    'FAILED': 'The monitor reported a failure. An administrator should inspect the monitor log.',
    'EXITED_UNEXPECTEDLY': 'The monitor exited without a completion receipt.',
    'STATUS_UNAVAILABLE': 'Monitor identity could not be verified. Another start is blocked.',
    'IDENTITY_MISMATCH': 'The registered process identity no longer matches.',
    'HEALTH_UNAVAILABLE': 'Monitor progress metadata could not be verified.',
    'LEGACY_RUNNING': 'An earlier monitor is alive; progress reporting is unavailable.',
}


def observe(agent, area, *, clock=time.monotonic, process_probe=None):
    process_probe = process_probe or probe
    identity_state = process_probe(agent)
    now = clock()
    health = None
    if agent is None:
        status = 'NOT_STARTED'
    elif identity_state in ('UNKNOWN', 'INVALID'):
        status = 'STATUS_UNAVAILABLE'
    elif identity_state == 'MISMATCH':
        status = 'IDENTITY_MISMATCH'
    elif not agent.get('launch_id'):
        status = 'LEGACY_RUNNING' if identity_state == 'LIVE' else 'EXITED_UNEXPECTEDLY'
    else:
        try:
            health = read_health(agent, area)
            elapsed = now - agent['launched_monotonic']
            stop_at = agent.get('stop_requested_monotonic')
            if identity_state == 'LIVE':
                if (not math.isfinite(elapsed) or elapsed < 0
                        or (health and health['updated_monotonic'] > now)
                        or (stop_at is not None and (type(stop_at) not in (int, float)
                            or not math.isfinite(stop_at) or not agent['launched_monotonic'] <= stop_at <= now))):
                    raise ValueError('Invalid monitor clock')
            if identity_state != 'LIVE':
                status = (health['outcome'] if health and health['phase'] in ('FINISHED', 'FAILED')
                          else 'EXITED_UNEXPECTEDLY')
            elif health and health['phase'] in ('FINISHED', 'FAILED'):
                status = 'FAILED' if health['phase'] == 'FAILED' else 'FINISHING'
            elif stop_at is not None:
                status = 'STOP_TIMEOUT' if now - stop_at > STOP_TIMEOUT else 'STOP_REQUESTED'
            elif not health or health['phase'] == 'STARTING':
                status = 'STARTUP_TIMEOUT' if elapsed > STARTUP_TIMEOUT else 'STARTING'
            elif now - health['updated_monotonic'] > PROGRESS_TIMEOUT:
                status = 'UNRESPONSIVE'
            else:
                status = 'RUNNING'
        except (OSError, ValueError, KeyError, TypeError):
            status = 'HEALTH_UNAVAILABLE'
    return {'running': identity_state == 'LIVE', 'ready': status == 'RUNNING',
            'status': status, 'summary': MESSAGES[status], 'health': health}
