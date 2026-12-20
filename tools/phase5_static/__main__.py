"""Curate a small public ransomware rule and hash set for Phase 5 (D-012).

Input is a directory of downloaded `.yar` files (untrusted text, never
executed). Each rule is compiled on its own the way RansomEye compiles
them — `includes=False`, no external variables — so a rule that needs
anything we do not provide is dropped with a reason rather than breaking
the set. Selected rules are concatenated within the 64 KiB the detection
configuration allows, and SHA-256 values published in rule metadata become
the hash set.

    build  <source dir> --out <dir>            curate rules.yar + hashes.json + report.json
    scan   --rules <rules.yar> <dir> [...]     scan files; Phase 5 expects zero matches
    merge  --config <decoys.json> --out <file> --rules <rules.yar> --hashes <hashes.json>

Static matches never authorize suspension (D-008); this set only adds
evidence to a window.
"""
import argparse
import hashlib
import json
from pathlib import Path
import re
import sys

MAX_SOURCE_BYTES = 64 * 1024
MAX_HASHES = 4096
RULE_START = re.compile(r'^[ \t]*(?:private[ \t]+|global[ \t]+)*rule[ \t]+([A-Za-z_]\w*)', re.MULTILINE)
IMPORT_LINE = re.compile(r'^[ \t]*import[ \t]+"[^"]+"', re.MULTILINE)
META_HASH = re.compile(r'\b(?:hash\w*|sha256)\s*=\s*"([0-9a-fA-F]{64})"')


def skip_to_rule_end(text, start):
    """End offset of the rule body that starts at `start`, or None.

    Braces inside strings and comments do not count, so a rule holding a
    lone brace in a string still splits correctly.
    """
    index, depth, opened = start, 0, False
    while index < len(text):
        char = text[index]
        if char == '"':
            index += 1
            while index < len(text) and text[index] != '"':
                index += 2 if text[index] == '\\' else 1
        elif text.startswith('//', index):
            index = text.find('\n', index)
            if index < 0:
                return None
        elif text.startswith('/*', index):
            index = text.find('*/', index)
            if index < 0:
                return None
            index += 1
        elif char == '{':
            depth, opened = depth + 1, True
        elif char == '}':
            depth -= 1
            if opened and depth == 0:
                return index + 1
        index += 1
    return None


def split_rules(text):
    """Every top-level rule in one file, as (name, source)."""
    rules = []
    for match in RULE_START.finditer(text):
        end = skip_to_rule_end(text, match.start())
        if end is not None:
            rules.append((match.group(1), text[match.start():end]))
    return rules


def compiles(source):
    """Compile exactly as the detector does, returning the error if any."""
    import yara
    try:
        yara.compile(source=source, includes=False)
    except Exception as exc:
        return f'{type(exc).__name__}: {exc}'.replace('\n', ' ')[:200]
    return None


def curate(source_dir, *, budget=MAX_SOURCE_BYTES):
    source_dir = Path(source_dir)
    selected, dropped, imports = [], [], []
    for path in sorted(source_dir.glob('*.yar')):
        text = path.read_text(encoding='utf-8', errors='replace')
        file_imports = IMPORT_LINE.findall(text)
        found = split_rules(text)
        if not found:
            dropped.append({'file': path.name, 'rule': None, 'reason': 'no rule found'})
        for name, body in found:
            error = compiles('\n'.join(file_imports + [body]))
            if error:
                dropped.append({'file': path.name, 'rule': name, 'reason': error})
                continue
            selected.append({'file': path.name, 'rule': name, 'body': body, 'imports': file_imports,
                             'bytes': len(body.encode())})
            imports += [line for line in file_imports if line not in imports]
    kept, used = [], len('\n'.join(imports).encode()) + 200
    for item in selected:
        if used + item['bytes'] + 2 > budget:
            dropped.append({'file': item['file'], 'rule': item['rule'], 'reason': 'over the 64 KiB budget'})
            continue
        used += item['bytes'] + 2
        kept.append(item)
    return kept, dropped, imports


def hashes_from(kept, limit=MAX_HASHES):
    """SHA-256 values the rule authors published in metadata."""
    entries, seen = [], set()
    for item in kept:
        for digest in META_HASH.findall(item['body']):
            digest = digest.lower()
            if digest in seen or len(entries) >= limit:
                continue
            seen.add(digest)
            entries.append({'id': f"{item['rule']}-{len(entries):04d}", 'sha256': digest,
                            'source': f"signature-base {item['file']} rule {item['rule']} (DRL 1.1)"})
    return entries


def bazaar_hashes(folder, start=0, limit=MAX_HASHES):
    """Hashes from saved MalwareBazaar `get_siginfo` responses (metadata only, never samples).

    The responses are fetched separately with the operator's own Auth-Key;
    this reads what was saved, so the set can be rebuilt without it.
    """
    entries, seen = [], set()
    for path in sorted(Path(folder).glob('*.json')):
        try:
            payload = json.loads(path.read_text(encoding='utf-8', errors='replace'))
        except json.JSONDecodeError:
            continue
        if payload.get('query_status') != 'ok':
            continue
        for item in payload.get('data') or []:
            digest = str(item.get('sha256_hash', '')).lower()
            family = item.get('signature') or path.stem
            if not re.fullmatch('[0-9a-f]{64}', digest) or digest in seen or len(entries) + start >= limit:
                continue
            seen.add(digest)
            entries.append({'id': f'mb-{family}-{len(entries):04d}', 'sha256': digest,
                            'source': f"MalwareBazaar signature={family} first_seen={item.get('first_seen')} (CC0)"})
    return entries


def combine_hashes(rules_path, bazaar_dir=None):
    rules_path = Path(rules_path)
    report = rules_path.with_name('report.json')
    origin = {}
    if report.is_file():  # Name the rule file each hash came from, not the curated bundle.
        origin = {item['rule']: item['file'] for item in json.loads(report.read_text(encoding='utf-8'))['rules_kept']}
    kept = [{'file': origin.get(name, rules_path.name), 'rule': name, 'body': body}
            for name, body in split_rules(rules_path.read_text(encoding='utf-8'))]
    entries = hashes_from(kept)
    known = {entry['sha256'] for entry in entries}
    for entry in bazaar_hashes(bazaar_dir, start=len(entries)) if bazaar_dir else []:
        if entry['sha256'] not in known:
            known.add(entry['sha256'])
            entries.append(entry)
    return entries


def header(provenance):
    return ('/*\n'
            '  RansomEye Phase 5 static set (D-012). Curated subset, not the whole rule set.\n'
            f"  Source: {provenance['source']}\n"
            f"  Commit: {provenance['commit']}  Retrieved: {provenance['retrieved']}\n"
            '  Licence: Detection Rule License 1.1; each rule keeps its author metadata.\n'
            '  Static matches never authorize suspension (D-008).\n'
            '*/\n')


def build(source_dir, out_dir, provenance):
    out_dir = Path(out_dir)
    out_dir.mkdir(parents=True, exist_ok=True)
    kept, dropped, imports = curate(source_dir)
    text = header(provenance) + '\n'.join(imports) + '\n\n' + '\n\n'.join(item['body'] for item in kept) + '\n'
    error = compiles(text)
    if error:
        raise SystemExit(f'The curated set does not compile: {error}')
    entries = hashes_from(kept)
    (out_dir / 'rules.yar').write_text(text, encoding='utf-8')
    (out_dir / 'hashes.json').write_text(json.dumps(entries, indent=1), encoding='utf-8')
    report = {'schema': 'ransomeye-phase5-static/1', 'provenance': provenance,
              'rules_kept': [{'file': item['file'], 'rule': item['rule']} for item in kept],
              'rules_dropped': dropped, 'rule_count': len(kept), 'dropped_count': len(dropped),
              'source_bytes': len(text.encode()), 'hash_count': len(entries),
              'rules_sha256': hashlib.sha256(text.encode()).hexdigest()}
    (out_dir / 'report.json').write_text(json.dumps(report, indent=1), encoding='utf-8')
    return report


def scan(rules_path, targets, *, max_bytes=16 * 1024 * 1024):
    """Scan every file under each target. Phase 5 expects no match at all."""
    import yara
    rules = yara.compile(source=Path(rules_path).read_text(encoding='utf-8'), includes=False)
    matches, scanned = [], 0
    for target in targets:
        for path in sorted(Path(target).rglob('*')):
            if not path.is_file() or path.stat().st_size > max_bytes:
                continue
            scanned += 1
            for match in rules.match(data=path.read_bytes(), timeout=10):
                matches.append({'file': str(path), 'rule': match.rule})
    return {'scanned': scanned, 'matches': matches}


def merge(config_path, rules_path, hashes_path, out_path, version):
    """Add the static set to a decoy configuration, then validate the result."""
    from ransom_eye.detection.config import load_config
    config = json.loads(Path(config_path).read_text(encoding='utf-8'))
    config['yara'] = {'version': version, 'source': Path(rules_path).read_text(encoding='utf-8')}
    config['hashes'] = json.loads(Path(hashes_path).read_text(encoding='utf-8'))
    config['version'] = version
    config['fixture'] = False
    Path(out_path).write_text(json.dumps(config, indent=1), encoding='utf-8')
    watch = Path(config['decoys'][0]).parent if config.get('decoys') else Path(out_path).parent
    load_config(out_path, watch.resolve())
    return config


def main(argv=None):
    parser = argparse.ArgumentParser(prog='python -m tools.phase5_static',
                                     description=__doc__.splitlines()[0])
    sub = parser.add_subparsers(dest='command', required=True)
    builder = sub.add_parser('build')
    builder.add_argument('source_dir')
    builder.add_argument('--out', required=True)
    builder.add_argument('--origin', default='https://github.com/Neo23x0/signature-base')
    builder.add_argument('--commit', required=True)
    builder.add_argument('--retrieved', required=True)
    hasher = sub.add_parser('hashes')
    hasher.add_argument('--rules', required=True)
    hasher.add_argument('--bazaar-dir', help='Directory of saved MalwareBazaar get_siginfo responses')
    hasher.add_argument('--out', required=True)
    scanner = sub.add_parser('scan')
    scanner.add_argument('targets', nargs='+')
    scanner.add_argument('--rules', required=True)
    merger = sub.add_parser('merge')
    merger.add_argument('--config', required=True)
    merger.add_argument('--rules', required=True)
    merger.add_argument('--hashes', required=True)
    merger.add_argument('--out', required=True)
    merger.add_argument('--version', required=True)
    args = parser.parse_args(argv)
    if args.command == 'build':
        report = build(args.source_dir, args.out,
                       {'source': args.origin, 'commit': args.commit, 'retrieved': args.retrieved})
        print(f"{report['rule_count']} rules ({report['source_bytes']} bytes), "
              f"{report['dropped_count']} dropped, {report['hash_count']} hashes")
        return report
    if args.command == 'hashes':
        entries = combine_hashes(args.rules, args.bazaar_dir)
        Path(args.out).write_text(json.dumps(entries, indent=1), encoding='utf-8')
        sources = {entry['source'].split()[0] for entry in entries}
        print(f"{len(entries)} hashes written to {args.out} from {', '.join(sorted(sources))}")
        return entries
    if args.command == 'scan':
        result = scan(args.rules, args.targets)
        print(f"{result['scanned']} files scanned, {len(result['matches'])} matches")
        for match in result['matches']:
            print(f"  MATCH {match['rule']} {match['file']}")
        return result
    config = merge(args.config, args.rules, args.hashes, args.out, args.version)
    print(f"{args.out} written: {len(config['hashes'])} hashes, "
          f"{len(config.get('decoys', []))} decoys, yara {config['yara']['version']}")
    return config


if __name__ == '__main__':
    sys.exit(0 if main() else 0)
