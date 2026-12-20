"""Versioned local SQLite evidence store with parameterized writes."""
from datetime import datetime, timezone
import hashlib
import json
from pathlib import Path
import sqlite3
import uuid

BUSY_SECONDS = 30  # how long a save waits for another writer to finish


def write_ahead(connection):
    """Switch to write-ahead logging, in which no reader blocks a writer (D-031); return the mode in use.

    In the default rollback journal any open read blocks a save. A copy of the
    incident database held one read for over a minute and stopped the monitor
    (D-030 VM check). The mode is stored in the database file, so it lasts. If a
    reader keeps the switch from happening, the old mode stays until the next open.
    """
    try:
        return connection.execute('PRAGMA journal_mode=WAL').fetchone()[0]
    except sqlite3.OperationalError:
        return connection.execute('PRAGMA journal_mode').fetchone()[0]


def read_only(path, timeout=5):
    """A read-only connection whose sorts and temporary tables stay in memory (D-034).

    A sort that outgrows SQLite's cache otherwise spills to a temp file: the
    Overview's alert query wrote 3 MB a refresh, which made the desktop a heavy
    writer next to the encryptor it was reporting (D-033 VM check).
    """
    connection = sqlite3.connect(Path(path).resolve().as_uri() + '?mode=ro', uri=True, timeout=timeout)
    connection.execute('PRAGMA temp_store=MEMORY')
    return connection


def now():
    return datetime.now(timezone.utc).isoformat(timespec='milliseconds')


def encode(value):
    return json.dumps(value, sort_keys=True, allow_nan=False, separators=(',', ':'))


class IncidentStore:
    def __init__(self, path):
        self.path = Path(path).resolve()
        self.path.parent.mkdir(parents=True, exist_ok=True)
        # Readers never block a save (D-031). A save still waits for another writer rather than
        # failing the monitor: before D-031 a cold read held the database past the default 5 s and
        # the monitor stopped (Phase 6 dry run).
        self.connection = sqlite3.connect(self.path, timeout=BUSY_SECONDS)
        self.connection.row_factory = sqlite3.Row
        self.connection.execute('PRAGMA foreign_keys=ON')
        try:
            self.journal_mode = write_ahead(self.connection)
            version = self.connection.execute('PRAGMA user_version').fetchone()[0]
            tables = {r[0] for r in self.connection.execute("SELECT name FROM sqlite_master WHERE type='table'")}
            if version == 0 and not tables:
                with self.connection:
                    self.connection.executescript('''
                        BEGIN;
                        CREATE TABLE app_runs (
                            app_run_id TEXT PRIMARY KEY, started_at TEXT NOT NULL,
                            ended_at TEXT, watch_path TEXT NOT NULL,
                            status TEXT NOT NULL CHECK(status IN ('RUNNING','COMPLETED','STOPPED','FAILED')));
                        CREATE TABLE incidents (
                            window_id TEXT PRIMARY KEY, app_run_id TEXT NOT NULL REFERENCES app_runs(app_run_id),
                            session_id TEXT NOT NULL, source_run_id TEXT NOT NULL, observed_at TEXT NOT NULL,
                            operational_state TEXT NOT NULL, measurement_status TEXT NOT NULL,
                            features_json TEXT NOT NULL, evidence_json TEXT NOT NULL,
                            source_json TEXT NOT NULL, evidence_sha256 TEXT NOT NULL);
                        CREATE INDEX incidents_run ON incidents(app_run_id);
                        PRAGMA user_version=1;
                        COMMIT;
                    ''')
            elif version != 1 or tables != {'app_runs', 'incidents'}:
                raise ValueError('Unsupported application database; use a new database path')
            # Verify the expected columns before accepting an existing version.
            self.connection.execute('SELECT window_id, app_run_id, evidence_sha256, evidence_json FROM incidents LIMIT 0')
            self.connection.execute('SELECT app_run_id, status, watch_path FROM app_runs LIMIT 0')
            # D-021: date-range reports. An index is not a table, so accepted databases simply gain it.
            # Counts by state over a period and lists of alert windows (reports, the Overview) read
            # these two indexes, never every window's row.
            with self.connection:
                self.connection.execute('CREATE INDEX IF NOT EXISTS incidents_observed ON incidents(observed_at)')
                self.connection.execute('CREATE INDEX IF NOT EXISTS incidents_time_state ON incidents(observed_at, operational_state)')
                self.connection.execute('CREATE INDEX IF NOT EXISTS incidents_state ON incidents(operational_state, observed_at)')
        except BaseException:
            self.connection.close()
            raise

    def start_run(self, watch_path):
        run_id = str(uuid.uuid4())
        with self.connection:
            self.connection.execute('INSERT INTO app_runs VALUES (?, ?, NULL, ?, ?)',
                                    (run_id, now(), str(watch_path), 'RUNNING'))
        return run_id

    def finish_run(self, run_id, status):
        if status not in ('COMPLETED', 'STOPPED', 'FAILED'):
            raise ValueError('Invalid run status')
        with self.connection:
            changed = self.connection.execute('UPDATE app_runs SET status=?, ended_at=? WHERE app_run_id=? AND status=?',
                                              (status, now(), run_id, 'RUNNING')).rowcount
            if changed != 1:
                raise ValueError('Run is missing or already finalized')

    def save(self, run_id, evidence):
        payload = encode(evidence)
        digest = hashlib.sha256(payload.encode()).hexdigest()
        with self.connection:
            run = self.connection.execute('SELECT status FROM app_runs WHERE app_run_id=?', (run_id,)).fetchone()
            if run is None or run['status'] != 'RUNNING':
                raise ValueError('An active application run is required')
            previous = self.connection.execute('SELECT app_run_id,evidence_sha256 FROM incidents WHERE window_id=?',
                                               (evidence['window_id'],)).fetchone()
            if previous is not None:
                if previous['app_run_id'] == run_id and previous['evidence_sha256'] == digest:
                    return False
                raise ValueError('Conflicting window identity; existing evidence preserved')
            self.connection.execute('INSERT INTO incidents VALUES (?,?,?,?,?,?,?,?,?,?,?)', (
                evidence['window_id'], run_id, evidence['session_id'], evidence['source_run_id'], evidence['timestamp'],
                evidence['operational_state'], evidence['measurement']['status'], encode(evidence['features']),
                payload, encode(evidence['source_window']), digest))
        return True

    def view(self, run_id, limit=50):
        if type(limit) is not int or not 1 <= limit <= 500:
            raise ValueError('View limit must be between 1 and 500')
        run = self.connection.execute('SELECT * FROM app_runs WHERE app_run_id=?', (run_id,)).fetchone()
        if run is None:
            raise ValueError('Unknown application run')
        summary = self.connection.execute('SELECT COUNT(*) AS total, SUM(measurement_status=?) AS incomplete FROM incidents WHERE app_run_id=?',
                                          ('INCOMPLETE', run_id)).fetchone()
        rows = self.connection.execute('SELECT evidence_json FROM incidents WHERE app_run_id=? ORDER BY rowid DESC LIMIT ?',
                                       (run_id, limit)).fetchall()
        return {'run': dict(run), 'total': summary['total'], 'incomplete': summary['incomplete'] or 0,
                'incidents': [json.loads(r['evidence_json']) for r in rows]}

    def close(self):
        self.connection.close()

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        self.close()
