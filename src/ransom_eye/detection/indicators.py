"""Replace the hashes, YARA rules or ransom-note names of a configuration from files (D-036).

Decoys, the recovery-command rule, the scan scope and the fixture flag are
kept. Static matches remain evidence only (D-008).
"""
import copy
import hashlib
import importlib
import json
from pathlib import Path
import re

from .config import MAX_CONFIG_BYTES
from .engine import DEFAULT_RANSOM_NOTE_NAMES

MAX_ENTRIES = 4096
MAX_YARA_BYTES = 65536
KINDS = ('hashes', 'yara', 'ransom_note_names')


def _read(path, limit):
    path = Path(path)
    with path.open('rb') as stream:
        raw = stream.read(limit + 1)
    if len(raw) > limit:
        raise ValueError(f'{path.name} is larger than {limit // 1024} KiB')
    try:
        text = raw.decode('utf-8-sig')
    except UnicodeDecodeError as exc:
        raise ValueError(f'{path.name} is not UTF-8 text') from exc
    return text, hashlib.sha256(raw).hexdigest()


def _lines(text):
    """(line number, text) for each line that is not blank or a # comment."""
    for number, line in enumerate(text.splitlines(), 1):
        line = line.strip()
        if line and not line.startswith('#'):
            yield number, line


def read_hashes(path):
    """A JSON list of {id, sha256, source}, or text with one SHA-256 per line."""
    text, digest = _read(path, MAX_CONFIG_BYTES)
    name = Path(path).name
    if Path(path).suffix.lower() == '.json':
        try:
            entries = json.loads(text)
        except json.JSONDecodeError as exc:
            raise ValueError(f'{name} is not valid JSON: {exc.msg} (line {exc.lineno})') from exc
        if not isinstance(entries, list):
            raise ValueError(f'{name} must hold a list of hash entries')
        numbered = []
        for number, entry in enumerate(entries, 1):
            if not isinstance(entry, dict) or set(entry) != {'id', 'sha256', 'source'} or any(
                    not isinstance(value, str) or not value.strip() for value in entry.values()):
                raise ValueError(f'Entry {number} of {name} needs nonempty id, sha256 and source')
            numbered.append((number, dict(entry, sha256=entry['sha256'].strip().lower())))
        where = 'Entry'
    else:
        numbered = []
        for number, line in _lines(text):
            sha256, *note = re.split(r'[\s,;]+', line, maxsplit=1)  # the hash, then an optional note
            sha256 = sha256.lower()
            numbered.append((number, {'id': f'{name}:{sha256[:16]}', 'sha256': sha256,
                                      'source': ''.join(note).strip() or name}))
        where = 'Line'
    seen = {}; identities = set(); entries = []
    for number, entry in numbered:
        if not re.fullmatch('[0-9a-f]{64}', entry['sha256']):
            raise ValueError(f'{where} {number} of {name} is not a SHA-256 (64 hexadecimal characters)')
        if entry['sha256'] in seen:
            raise ValueError(f'{where} {number} of {name} repeats the SHA-256 of {where.lower()} {seen[entry["sha256"]]}')
        if entry['id'] in identities:
            raise ValueError(f'{where} {number} of {name} repeats an id')
        seen[entry['sha256']] = number; identities.add(entry['id']); entries.append(entry)
    _check_count(entries, 'hashes', name)
    return entries, digest


def read_yara(path):
    """Rule text that compiles without includes; refused here rather than failing in the monitor."""
    text, digest = _read(path, MAX_YARA_BYTES)
    text = text.replace('\r\n', '\n')  # as setup reads the bundled rules.yar, so the same rules compare equal
    name = Path(path).name
    if not text.strip():
        raise ValueError(f'{name} lists no YARA rules')
    try:
        yara = importlib.import_module('yara')
    except (ImportError, OSError) as exc:
        raise ValueError('YARA is not installed here, so the rules cannot be checked') from exc
    try:
        rules = yara.compile(source=text, includes=False)
    except Exception as exc:  # yara.SyntaxError and friends
        raise ValueError(f'{name} does not compile: {exc}') from exc
    names = [rule.identifier for rule in rules]
    if not names:
        raise ValueError(f'{name} lists no YARA rules')
    return {'version': f'{name}@{hashlib.sha256(text.encode()).hexdigest()[:12]}', 'source': text}, digest


def read_note_names(path):
    """One exact file name per line."""
    text, digest = _read(path, MAX_CONFIG_BYTES)
    name = Path(path).name
    seen = {}; names = []
    for number, line in _lines(text):
        if '/' in line or '\\' in line or ':' in line or len(line) > 255:
            raise ValueError(f'Line {number} of {name} is not a file name (no folders, no colon, at most 255 characters)')
        key = line.casefold()  # the engine compares names without case
        if key in seen:
            raise ValueError(f'Line {number} of {name} repeats line {seen[key]}')
        seen[key] = number; names.append(line)
    _check_count(names, 'ransom-note names', name)
    return names, digest


def _check_count(items, label, name):
    if not items:
        raise ValueError(f'{name} lists no {label}')
    if len(items) > MAX_ENTRIES:
        raise ValueError(f'{name} lists more than {MAX_ENTRIES} {label}')


def rule_names(config):
    """The rule names of a configuration's YARA source, or () when it has none or they cannot be compiled."""
    source = (config.get('yara') or {}).get('source')
    if not source:
        return ()
    try:
        return tuple(rule.identifier for rule in importlib.import_module('yara').compile(source=source, includes=False))
    except Exception:
        return ()


def note_names(config):
    return list(config.get('ransom_note_names', DEFAULT_RANSOM_NOTE_NAMES))


def summary(config):
    """What a saved configuration holds, for the Protection page."""
    config = config or {}
    return {'version': config.get('version'), 'hashes': len(config.get('hashes', [])), 'yara_rules': len(rule_names(config)),
            'yara_version': (config.get('yara') or {}).get('version'), 'ransom_note_names': len(note_names(config)),
            'default_note_names': 'ransom_note_names' not in config, 'decoys': len(config.get('decoys', []))}


def _difference(before, after, key=lambda item: item):
    old = {key(item): item for item in before}; new = {key(item): item for item in after}
    return [new[k] for k in new if k not in old], [old[k] for k in old if k not in new]


def replace(config, *, hashes=None, yara=None, ransom_note_names=None):
    """The new configuration (a copy; the version is set by the caller) and what changed."""
    new = copy.deepcopy(config)
    changes = {'previous_version': config.get('version'), 'decoys': len(config.get('decoys', []))}
    if hashes is not None:
        added, removed = _difference(config.get('hashes', []), hashes, key=lambda entry: entry['sha256'])
        new['hashes'] = hashes
        changes['hashes'] = {'before': len(config.get('hashes', [])), 'after': len(hashes),
                             'added': len(added), 'removed': len(removed)}
    if yara is not None:
        before = rule_names(config); new['yara'] = yara; after = rule_names(new)
        added, removed = _difference(before, after)
        changes['yara'] = {'before': len(before), 'after': len(after), 'added': added, 'removed': removed,
                           'from_version': (config.get('yara') or {}).get('version'), 'to_version': yara['version'],
                           'source_changed': (config.get('yara') or {}).get('source') != yara['source']}
    if ransom_note_names is not None:
        before = note_names(config)
        added, removed = _difference(before, ransom_note_names, key=str.casefold)
        new['ransom_note_names'] = ransom_note_names
        changes['ransom_note_names'] = {'before': len(before), 'after': len(ransom_note_names), 'added': added,
                                        'removed': removed, 'was_default': 'ransom_note_names' not in config}
    return new, changes


def changed(changes):
    """Whether replacing would change anything the detectors use."""
    hashes, yara, notes = (changes.get(kind) for kind in KINDS)
    return bool((hashes and (hashes['added'] or hashes['removed'])) or (yara and yara['source_changed'])
                or (notes and (notes['added'] or notes['removed'])))
