"""Strict, local, versioned configuration; no bundled malicious indicators."""
import hashlib
import json
from pathlib import Path
import re

from ransom_eye.monitoring.scope import COMPUTER, as_scope

MAX_CONFIG_BYTES = 1024 * 1024
# D-025: which touched files the hash and YARA detectors read.
SCAN_SCOPES = ('indicator_types', 'all')


def load_config(path, watch):
    """`watch` is the protected folder or a WatchScope (D-030). Decoys are relative
    to the folder, or absolute paths when the whole computer is protected."""
    scope = as_scope(watch)
    with Path(path).open('rb') as stream:
        raw = stream.read(MAX_CONFIG_BYTES + 1)
    if len(raw) > MAX_CONFIG_BYTES:
        raise ValueError('Detection configuration exceeds 1 MiB')
    config = json.loads(raw)
    allowed = {'schema', 'version', 'fixture', 'hashes', 'decoys', 'ransom_note_names', 'recovery_commands', 'yara',
               'scan_scope'}
    if not isinstance(config, dict) or set(config) - allowed:
        raise ValueError('Unknown detection configuration fields')
    if type(config.get('schema')) is not int or config['schema'] != 1:
        raise ValueError('Detection schema must be 1')
    if not isinstance(config.get('version'), str) or not config['version'].strip():
        raise ValueError('A configuration version is required')
    if type(config.get('fixture')) is not bool:
        raise ValueError('An explicit fixture boolean is required')
    for key in ('hashes', 'decoys', 'ransom_note_names'):
        if key in config and (not isinstance(config[key], list) or len(config[key]) > 4096):
            raise ValueError(f'{key} must be a list with at most 4096 entries')
    hashes = set(); identities = set()
    for entry in config.get('hashes', []):
        if not isinstance(entry, dict) or set(entry) != {'id', 'sha256', 'source'}:
            raise ValueError('Hash entries require id, sha256 and source')
        if any(not isinstance(v, str) or not v.strip() for v in entry.values()):
            raise ValueError('Hash provenance must contain nonempty strings')
        if not re.fullmatch('[0-9a-f]{64}', entry['sha256']):
            raise ValueError('Hash entries require lowercase SHA-256')
        if entry['sha256'] in hashes or entry['id'] in identities:
            raise ValueError('Duplicate hash or entry ID')
        hashes.add(entry['sha256']); identities.add(entry['id'])
    decoys = []
    computer = scope.kind == COMPUTER
    for name in config.get('decoys', []):
        if not isinstance(name, str) or not name or Path(name).is_absolute() != computer:
            raise ValueError('Decoys must be absolute file paths when the whole computer is protected'
                             if computer else 'Decoys must be relative file paths')
        if computer:
            target = Path(name).resolve()
            if not scope.contains(target) or target in scope.roots:
                raise ValueError('Decoy must be inside the protected area')
        else:
            watch = scope.roots[0]
            target = (watch / name).resolve()
            if not target.is_relative_to(watch) or target == watch:
                raise ValueError('Decoy must be inside the watched directory')
        decoys.append(str(target))
    for name in config.get('ransom_note_names', []):
        if not isinstance(name, str) or not name or '/' in name or '\\' in name or ':' in name:
            raise ValueError('Ransom-note names must be exact basenames')
    if 'recovery_commands' in config and type(config['recovery_commands']) is not bool:
        raise ValueError('recovery_commands must be boolean')
    if 'scan_scope' in config and config['scan_scope'] not in SCAN_SCOPES:
        raise ValueError(f'scan_scope must be one of {", ".join(SCAN_SCOPES)}')
    if 'yara' in config:
        rules = config['yara']
        if not isinstance(rules, dict) or set(rules) != {'version', 'source'}:
            raise ValueError('YARA requires version and inline source')
        if any(not isinstance(v, str) or not v.strip() for v in rules.values()) or len(rules['source'].encode()) > 65536:
            raise ValueError('Invalid YARA source or version (64 KiB maximum)')
    return config, {'path': str(Path(path).resolve()), 'sha256': hashlib.sha256(raw).hexdigest(),
                    'version': config['version'], 'fixture': config['fixture']}, tuple(decoys)
