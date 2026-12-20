"""Isolated metadata-only deployment preflight; never opens an application store."""
import argparse
from datetime import datetime, timezone
import json
import os
from pathlib import Path, PureWindowsPath
import stat
import subprocess
import sys

SCHEMA = 'ransomeye-deployment-preflight/1'
TIMEOUT_SECONDS = 20
BROAD_SIDS = {'S-1-1-0': 'Everyone', 'S-1-5-11': 'Authenticated Users',
              'S-1-5-32-545': 'Builtin Users', 'S-1-5-7': 'Anonymous'}
DIRECTORY_MASK = 0x1200af  # list/read attributes/EA, add file/subdirectory, traverse, synchronize
FILE_MASK = 0x12019f  # FILE_GENERIC_READ | FILE_GENERIC_WRITE
ROW_STATUSES = {'CHECKED', 'REVIEW_REQUIRED', 'BLOCKED', 'INCOMPLETE', 'REFUSED', 'NOT_CREATED', 'NOT_PRESENT'}
LIMITS = [
    'Read-only metadata and DACL evaluation; no actual create/write/delete/SQLite or locking test',
    'AccessCheck uses the current effective token; no result for a different Windows user or service identity',
    'SACL/mandatory integrity, EFS keys, sharing locks, security filters and future ACL inheritance are not verified',
    'No recursive descendant audit; historical runs, exports, other data folders and watched files are not inspected',
    'Path and metadata snapshots cannot eliminate concurrent replacement or later access changes',
    'Application roles share a Windows identity and do not isolate files from that identity',
    'No Windows service, reboot recovery, tamper protection or dataset/model readiness is established',
]


def describe(exc):
    return {'type': type(exc).__name__, 'message': str(exc)[:1500], 'winerror': getattr(exc, 'winerror', None)}


def local_path(value):
    raw = str(value)
    win = PureWindowsPath(raw)
    if (not raw or '\x00' in raw or raw.startswith(('\\\\', '//')) or '..' in win.parts
            or (win.drive and not win.root) or len(raw) > 240
            or any(':' in part or any(c in part for c in '*?"<>|') or part.endswith((' ', '.'))
                   or os.path.isreserved(part) for part in win.parts if part != win.anchor)):
        raise ValueError('Use an ordinary local path without devices, UNC, streams, wildcards or parent traversal')
    path = Path(os.path.abspath(raw))  # Lexical only: never resolve a junction before inspection.
    if len(path.parts) > 64 or len(str(path)) > 240:
        raise ValueError('Path exceeds preflight bound')
    return path


def layout(data, watch=None):
    result = [('data', data, 'directory', False), ('application', data / 'application', 'directory', False)]
    for name in ('security.sqlite3', 'incidents.sqlite3'):
        result.append((name, data / 'application' / name, 'file', False))
        for suffix in ('-wal', '-shm', '-journal'):
            result.append((name + suffix, data / 'application' / (name + suffix), 'file', True))
    result.append(('monitor.lock', data / 'application/monitor.lock', 'file', True))
    if watch is not None:
        result.append(('watch', watch, 'directory', False))
    return result


def walk_existing(path):
    """Inspect each lexical ancestor; do not follow existing reparse components."""
    previous = None
    for component in (*reversed(path.parents), path):
        try:
            info = component.lstat()
        except FileNotFoundError:
            if previous is None:
                raise ValueError('No existing local ancestor')
            return previous, None
        if getattr(info, 'st_file_attributes', 0) & 0x400 or stat.S_ISLNK(info.st_mode):
            raise ValueError('Reparse component refused: ' + str(component))
        if component != path and not stat.S_ISDIR(info.st_mode):
            raise ValueError('Non-directory ancestor: ' + str(component))
        previous = component
    return path, info


def acl_findings(metadata, user_sid):
    findings = []
    if metadata['owner_sid'] != user_sid:
        findings.append('OWNER_DIFFERS_FROM_CURRENT_USER')
    if metadata['links'] > 1 and not metadata['attributes'] & 0x10:
        findings.append('MULTIPLE_HARD_LINKS')
    if metadata['dacl'] is None:
        findings.append('UNRESTRICTED_NULL_DACL')
    else:
        for ace in metadata['dacl']:
            if ace['type'] not in (0, 1):
                findings.append('NONSTANDARD_ACE_REQUIRES_REVIEW')
            elif ace['type'] == 0 and not ace['flags'] & 0x08 and ace['sid'] in BROAD_SIDS:
                # This is an allow-entry observation, not effective access for another token.
                if ace['mask'] & 0xf00d019f:
                    findings.append('BROAD_ALLOW_ENTRY:' + BROAD_SIDS[ace['sid']])
    return sorted(set(findings))


def assessment(metadata, user_sid, name, kind, exists):
    findings = acl_findings(metadata, user_sid)
    directory = not exists or kind == 'directory'
    required = 0x120089 if name == 'watch' else DIRECTORY_MASK if directory else FILE_MASK
    present = metadata['effective_dacl_mask'] & required == required
    if not present:
        status = 'BLOCKED'
        findings.append('REQUIRED_DACL_RIGHTS_DENIED')
    elif not directory and metadata['attributes'] & 1:
        status = 'BLOCKED'
        findings.append('READ_ONLY_FILE_ATTRIBUTE')
    elif not exists:
        status = 'NOT_CREATED'
        findings.append('ANCESTOR_ACCESS_ONLY_FUTURE_OBJECT_UNVERIFIED')
    else:
        status = 'REVIEW_REQUIRED' if findings else 'CHECKED'
    if name == 'watch' and not exists:
        status = 'BLOCKED'
        findings.append('WATCH_DIRECTORY_MISSING')
    return {'status': status, 'findings': findings, 'required_dacl_mask': required, 'dacl_rights_present': present}


def inspect_target(api, name, path, kind, optional):
    row = {'name': name, 'path': str(path), 'kind': kind, 'status': 'INCOMPLETE', 'findings': []}
    try:
        observed, info = walk_existing(path)
        if info is None and optional:
            row['status'] = 'NOT_PRESENT'
            return row
        if info is not None and (stat.S_ISDIR(info.st_mode) != (kind == 'directory')
                                 or not (stat.S_ISDIR(info.st_mode) or stat.S_ISREG(info.st_mode))):
            raise ValueError('Unexpected object type')
        before = observed.lstat()
        metadata = api.inspect(observed)
        again, after = walk_existing(observed)
        if (again != observed or after is None or
                (before.st_dev, before.st_ino, before.st_mode) != (after.st_dev, after.st_ino, after.st_mode)
                or metadata['file_id'] != after.st_ino):
            raise ValueError('Object identity changed during preflight')
        row.update(observed_path=str(observed), metadata=metadata, exists=info is not None)
        row.update(assessment(metadata, api.identity['user_sid'], name, kind, info is not None))
    except ValueError as exc:
        row.update(status='REFUSED', error=describe(exc))
    except OSError as exc:
        row.update(status='INCOMPLETE', error=describe(exc))
    return row


def overall(rows):
    states = {r['status'] for r in rows}
    for status in ('REFUSED', 'INCOMPLETE', 'BLOCKED'):
        if status in states:
            return status
    if states & {'REVIEW_REQUIRED', 'NOT_CREATED'}:
        return 'REVIEW_REQUIRED'
    return 'CHECKED_WITH_LIMITATIONS'


def base_report():
    return {'schema': SCHEMA, 'checked_at': datetime.now(timezone.utc).isoformat(),
            'python_executable': sys.executable, 'scope': 'Metadata-only deployment preflight, not isolation certification',
            'status': 'INCOMPLETE', 'targets': [], 'limits': LIMITS,
            'application_store_opened': False, 'monitor_started': False, 'model_started': False,
            'training_release': False, 'permissions_changed': False,
            'os_isolation_established': False, 'actual_write_tested': False}


def probe(data_dir, watch_dir=None):
    report = base_report()
    try:
        if sys.platform != 'win32':
            raise OSError('Deployment preflight currently supports Windows only')
        data = local_path(data_dir)
        watch = local_path(watch_dir) if watch_dir is not None else None
        if data == Path(data.anchor):
            raise ValueError('A volume root cannot be the application data directory')
        if watch and (watch.is_relative_to(data) or data.is_relative_to(watch)):
            raise ValueError('Monitored and data directories must not overlap')
        from .windows_access import WindowsAccess
        with WindowsAccess() as api:
            for path in (data, watch):
                if path is not None and api.drive_type(path.anchor) != 3:
                    raise ValueError('Only fixed local volumes are supported; network/removable paths refused')
            report['identity'] = api.identity
            report['targets'] = [inspect_target(api, *item) for item in layout(data, watch)]
        report.update(data_dir=str(data), watch_dir=str(watch) if watch else None)
        report['status'] = overall(report['targets'])
    except ValueError as exc:
        report.update(status='REFUSED', error=describe(exc))
    except (OSError, RuntimeError) as exc:
        report.update(status='INCOMPLETE', error=describe(exc))
    return report


def failed(exc):
    return {**base_report(), 'error': describe(exc)}


def check_deployment(data_dir, *, watch_dir=None):
    command = [sys.executable, '-B', '-m', 'ransom_eye.desktop.deployment_check', '--probe', '--data-dir', str(data_dir)]
    if watch_dir is not None:
        command += ['--watch-dir', str(watch_dir)]
    try:
        result = subprocess.run(command, capture_output=True, text=True, encoding='utf-8', errors='replace',
                                stdin=subprocess.DEVNULL, timeout=TIMEOUT_SECONDS,
                                env={**os.environ, 'PYTHONPATH': str(Path(__file__).resolve().parents[2])},
                                creationflags=getattr(subprocess, 'CREATE_NO_WINDOW', 0))
        if result.returncode != 0 or len(result.stdout) > 512 * 1024:
            raise ValueError('Preflight child failed or returned oversized output: ' + result.stderr[:1000])
        report = json.loads(result.stdout)
        if (report['schema'] != SCHEMA or report['status'] not in
                ('REFUSED', 'INCOMPLETE', 'BLOCKED', 'REVIEW_REQUIRED', 'CHECKED_WITH_LIMITATIONS')
                or any(report[key] is not False for key in
                       ('application_store_opened', 'monitor_started', 'model_started', 'training_release',
                        'permissions_changed', 'os_isolation_established', 'actual_write_tested'))
                or report['limits'] != LIMITS):
            raise ValueError('Invalid preflight response')
        rows = report['targets']
        if rows:
            expected = layout(local_path(data_dir), local_path(watch_dir) if watch_dir is not None else None)
            if [r['name'] for r in rows] != [r[0] for r in expected] or any(r['status'] not in ROW_STATUSES for r in rows):
                raise ValueError('Invalid preflight target set')
            for row, (name, path, kind, optional) in zip(rows, expected):
                if row['path'] != str(path) or row['kind'] != kind:
                    raise ValueError('Mismatched preflight target')
                if row['status'] in ('CHECKED', 'REVIEW_REQUIRED', 'NOT_CREATED', 'BLOCKED'):
                    metadata = row['metadata']
                    if type(row['exists']) is not bool:
                        raise ValueError('Missing existence observation')
                    derived = assessment(metadata, report['identity']['user_sid'], name, kind, row['exists'])
                    if any(row[key] != value for key, value in derived.items()):
                        raise ValueError('Inconsistent access observation')
                elif row['status'] == 'NOT_PRESENT' and not optional:
                    raise ValueError('Required target claimed optional')
                elif row['status'] in ('REFUSED', 'INCOMPLETE') and not row.get('error'):
                    raise ValueError('Missing refusal detail')
            if report['status'] != overall(rows):
                raise ValueError('Inconsistent preflight status')
        elif report['status'] not in ('REFUSED', 'INCOMPLETE') or not report.get('error'):
            raise ValueError('Missing preflight observations')
        return report
    except (OSError, subprocess.TimeoutExpired, ValueError, KeyError, TypeError) as exc:
        return failed(exc)


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--probe', action='store_true', required=True)
    parser.add_argument('--data-dir', type=Path, required=True)
    parser.add_argument('--watch-dir', type=Path)
    args = parser.parse_args(argv)
    print(json.dumps(probe(args.data_dir, args.watch_dir), indent=2, ensure_ascii=True))
    return 0


if __name__ == '__main__':
    raise SystemExit(main())
