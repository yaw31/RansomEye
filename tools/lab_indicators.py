"""D-053: laboratory indicator lists for demos, so "Known ransomware file" and "Ransomware pattern" can be shown
with harmless files.

    python tools/lab_indicators.py          (re)build config/lab_indicators/ from config/phase5_static/

Writes:
- lab_known_file      the fixed harmless file whose SHA-256 is the lab hash (no extension, so it is scanned)
- hashes_with_lab.json the Phase 5 known-bad hashes plus the lab hash
- rules_with_lab.yar   the Phase 5 YARA rules plus a rule matching the lab marker

The marker is written as hex in the rule and built from two halves here and in the tests, so no RansomEye file
contains it and none can match its own rule. Neither lab entry is malware or a malware hash (D-001).
"""
import hashlib
import json
from pathlib import Path
import sys

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / 'src'))
from ransom_eye.detection import indicators  # noqa: E402

PAYLOAD = (b'RansomEye laboratory stand-in for a known ransomware file (D-053).\n'
           b'Not malware: this file is plain text and does nothing.\n')
MARKER = b'RANSOMEYE-LAB-' + b'YARA-MARKER-D053'
HASH_ID = 'RANSOMEYE-LAB-STAND-IN-D053'
RULE_NAME = 'RansomEye_Lab_Marker_D053'
SOURCE = ROOT / 'config' / 'phase5_static'
OUT = ROOT / 'config' / 'lab_indicators'


def lab_rule():
    hex_marker = ' '.join(f'{byte:02X}' for byte in MARKER)
    return (f'\nrule {RULE_NAME}\n{{\n'
            '    meta:\n'
            '        description = "RansomEye laboratory marker (D-053): matches a harmless demo file. Not malware."\n'
            '        author = "RansomEye lab"\n'
            '    strings:\n'
            f'        $marker = {{ {hex_marker} }}\n'
            '    condition:\n'
            '        $marker\n'
            '}\n')


def build(out=OUT):
    out.mkdir(parents=True, exist_ok=True)
    (out / 'lab_known_file').write_bytes(PAYLOAD)
    hashes = json.loads((SOURCE / 'hashes.json').read_text(encoding='utf-8'))
    hashes = [entry for entry in hashes if entry['id'] != HASH_ID] + [{
        'id': HASH_ID, 'sha256': hashlib.sha256(PAYLOAD).hexdigest(),
        'source': 'RansomEye laboratory stand-in (D-053): a harmless fixed text file, not malware'}]
    (out / 'hashes_with_lab.json').write_text(json.dumps(hashes, indent=1) + '\n', encoding='utf-8', newline='\n')
    rules = (SOURCE / 'rules.yar').read_text(encoding='utf-8')
    (out / 'rules_with_lab.yar').write_text(rules.rstrip('\n') + '\n' + lab_rule(), encoding='utf-8', newline='\n')
    # The same checks Protection's Update indicators uses (D-036).
    read_hashes, _ = indicators.read_hashes(out / 'hashes_with_lab.json')
    read_rules, _ = indicators.read_yara(out / 'rules_with_lab.yar')
    names = indicators.rule_names({'yara': read_rules})
    return {'hashes': len(read_hashes), 'yara_rules': len(names), 'lab_rule': RULE_NAME in names,
            'yara_bytes': len(read_rules['source'].encode('utf-8')), 'lab_sha256': hashlib.sha256(PAYLOAD).hexdigest()}


if __name__ == '__main__':
    print(json.dumps(build(), indent=1))
