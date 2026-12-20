"""Trusted applications (UR6, D-017): exact executable versions an administrator verified.

Trust only removes a process from automatic-suspension candidacy. It never
changes detection, fusion or alerts: file changes are not tied to a process,
so a busy trusted program must not hide other activity. Script hosts are never
trusted, because trusting one would trust every script it runs.
"""
import json
import os
from pathlib import Path
import re
import time

SCHEMA = 'trusted-applications/1'
SCRIPT_HOSTS = frozenset({
    'python.exe', 'pythonw.exe', 'py.exe', 'pyw.exe', 'powershell.exe', 'powershell_ise.exe', 'pwsh.exe',
    'cmd.exe', 'wscript.exe', 'cscript.exe', 'mshta.exe', 'rundll32.exe', 'regsvr32.exe', 'msbuild.exe',
    'installutil.exe', 'wmic.exe', 'node.exe', 'java.exe', 'javaw.exe', 'bash.exe', 'wsl.exe'})
MAX_CHECKED = 10  # attribution keeps at most ten ranked writers


def is_script_host(name):
    return Path(str(name)).name.casefold() in SCRIPT_HOSTS


def write_trust_file(path, rows, *, attempts=20, delay=0.05):
    """Publish the desktop's trust entries for the monitor (atomic replace, retried
    because Windows refuses a replace while a reader has the file open)."""
    path = Path(path)
    body = json.dumps({'schema': SCHEMA, 'entries': [{'id': row['id'], 'sha256': row['sha256'], 'path': row['path']}
                                                     for row in rows]}, indent=2)
    temporary = path.with_name(path.name + '.tmp')
    temporary.write_text(body, encoding='utf-8')
    for attempt in range(attempts):
        try:
            os.replace(temporary, path)
            return
        except PermissionError:
            if attempt == attempts - 1:
                raise
            time.sleep(delay)


class TrustList:
    """The monitor's copy of the trust entries, reloaded when the file changes."""

    def __init__(self, path=None):
        self.path = None if path is None else Path(path)
        self.entries, self.signature = {}, None
        self.status, self.error = ('UNCONFIGURED' if path is None else 'EMPTY'), None

    def refresh(self):
        if self.path is None:
            return
        try:
            stat = self.path.stat()
        except FileNotFoundError:
            self.entries, self.signature, self.status, self.error = {}, None, 'EMPTY', None
            return
        signature = (stat.st_size, stat.st_mtime_ns, stat.st_ino)
        if signature == self.signature:
            return
        try:
            data = json.loads(self.path.read_text(encoding='utf-8'))
            if not isinstance(data, dict) or data.get('schema') != SCHEMA or not isinstance(data.get('entries'), list):
                raise ValueError('Unsupported trust file')
            entries = {}
            for entry in data['entries']:
                if (not isinstance(entry, dict) or type(entry.get('id')) is not int
                        or not re.fullmatch('[0-9a-f]{64}', str(entry.get('sha256')))):
                    raise ValueError('Invalid trust entry')
                entries[entry['sha256']] = {'id': entry['id'], 'path': str(entry.get('path', ''))}
        except (OSError, ValueError) as exc:
            # Fail toward detection: an unreadable list trusts nothing.
            self.entries, self.status, self.error = {}, 'ERROR', f'{type(exc).__name__}: {exc}'
        else:
            self.entries, self.status, self.error = entries, ('ACTIVE' if entries else 'EMPTY'), None
        self.signature = signature

    def annotate(self, attribution, hashes):
        """Mark ranked writers as trusted, stopping at the first untrusted one: the
        response gate picks the top remaining writer, so later ones need no check."""
        self.refresh()
        summary = {'status': self.status, 'entries': len(self.entries)}
        if self.error:
            summary['error'] = self.error
        attribution = attribution or {}
        candidates = [dict(c) for c in attribution.get('candidates') or []]
        if self.entries:
            for candidate in candidates[:MAX_CHECKED]:
                candidate['trust'] = self._check(candidate, hashes)
                if candidate['trust']['status'] != 'TRUSTED':
                    break
        # The tracker's single candidate, when present, is the top ranked writer.
        top = candidates[0] if attribution.get('candidate') is not None and candidates else attribution.get('candidate')
        return dict(attribution, candidate=top, candidates=candidates, trust=summary)

    def _check(self, candidate, hashes):
        path = (candidate.get('identity') or {}).get('executable_path')
        if any(is_script_host(name) for name in (candidate.get('process_name') or '', path or '')):
            return {'status': 'NOT_TRUSTED', 'reason': 'SCRIPT_HOST'}
        try:
            identity = hashes.identify(path)
        except (OSError, ValueError) as exc:
            # An unverified executable is not trusted.
            return {'status': 'UNVERIFIED', 'reason': f'{type(exc).__name__}: {exc}'}
        entry = self.entries.get(identity['sha256'])
        if entry is None:
            return {'status': 'NOT_TRUSTED', 'sha256': identity['sha256']}
        return {'status': 'TRUSTED', 'sha256': identity['sha256'], 'entry_id': entry['id']}
