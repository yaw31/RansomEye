"""Append-only local response audit, separate from immutable window evidence."""
from datetime import datetime, timezone
import json
from pathlib import Path
import sqlite3

from ransom_eye.application.storage import write_ahead


class ResponseJournal:
    def __init__(self,path):
        self.path=Path(path)
        self.path.parent.mkdir(parents=True,exist_ok=True)
        self.connection=sqlite3.connect(self.path)
        self.journal_mode=write_ahead(self.connection)  # D-031: a reader never blocks an intent being recorded
        tables={r[0] for r in self.connection.execute("SELECT name FROM sqlite_master WHERE type='table'")}
        version=self.connection.execute('PRAGMA user_version').fetchone()[0]
        if not tables and version==0:
            with self.connection:
                self.connection.execute('CREATE TABLE response_audit (sequence INTEGER PRIMARY KEY, request_id TEXT NOT NULL, phase TEXT NOT NULL, recorded_at TEXT NOT NULL, payload TEXT NOT NULL, UNIQUE(request_id,phase))')
                self.connection.execute('PRAGMA user_version=1')
        elif tables!={'response_audit'} or version!=1:
            self.connection.close();raise ValueError('Unsupported response journal')

    def append(self, request_id, phase, payload):
        if phase not in ('INTENT','RESULT'):
            raise ValueError('Invalid audit phase')
        encoded=json.dumps(payload,sort_keys=True,allow_nan=False)
        with self.connection:
            self.connection.execute('INSERT INTO response_audit(request_id,phase,recorded_at,payload) VALUES (?,?,?,?)',
                (request_id,phase,datetime.now(timezone.utc).isoformat(),encoded))

    def rows(self):
        return [{'request_id':r[0],'phase':r[1],'payload':json.loads(r[2]),'recorded_at':r[3]}
                for r in self.connection.execute('SELECT request_id,phase,payload,recorded_at FROM response_audit ORDER BY sequence')]

    def close(self):self.connection.close()

    def __enter__(self):return self

    def __exit__(self,*args):self.close()
