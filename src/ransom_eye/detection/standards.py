"""What a recorded window's evidence corresponds to in public frameworks (D-049).

Descriptive only: it reads recorded evidence and never changes a state, a score or a response. It explains the
detected behaviour; it does not independently confirm that ransomware is present (D-056).
- The four labels are aligned with the STIX 2.1 malware-result-ov vocabulary (malicious, suspicious, benign,
  unknown). STIX supplies the words; RansomEye's model and fusion rules decide the label. No STIX objects are produced,
  so this is alignment, not full STIX compliance.
- Encryption-like behaviour and backup deletion are behaviour consistent with MITRE ATT&CK T1486 and T1490. They are
  named only for Suspicious or Malicious windows, so ordinary activity is never labelled as an attack.
- RansomEye's own checks that produced evidence, and a pause, are MITRE D3FEND defensive techniques.
- A Malicious window meets RansomEye-defined criteria for a potential security incident (NIST CSF 2.0 DE.AE-08);
  RansomEye does not itself declare an incident. A Suspicious one is a potentially adverse event to analyse (DE.AE-02).
"""

VERSION = 'standards-2'  # D-056 wording; standards-1 (D-049) said "Incident declared" and named techniques plainly
STIX_RESULT = {'Benign': 'benign', 'Suspicious': 'suspicious', 'Malicious': 'malicious', 'Unknown': 'unknown'}


def _found(evidence, name):
    """Whether a detector found something: full evidence has detectors, an approved summary lists its sources."""
    if 'detectors' in evidence:
        return bool(((evidence.get('detectors') or {}).get(name) or {}).get('findings'))
    return name in (evidence.get('evidence_sources') or ())


def mappings(evidence, technical=True):
    """[{framework, id, name, why}] for one window's recorded evidence (full evidence or an approved summary).

    technical=False words the reasons without the model score or the measured features, which only administrators
    see; a standard user's incident view uses it."""
    state = evidence.get('operational_state')
    items = [{'framework': 'STIX 2.1', 'id': 'malware-result-ov', 'name': STIX_RESULT.get(state, 'unknown'),
              'why': f'RansomEye\'s label, {state or "not recorded"}, aligned with the STIX malware result vocabulary'}]

    def add(framework, identifier, name, why):
        items.append({'framework': framework, 'id': identifier, 'name': name, 'why': why})
    if state in ('Suspicious', 'Malicious'):
        model = evidence.get('model') or {}
        fusion = evidence.get('fusion') or {}
        probability, low = model.get('ensemble_probability'), fusion.get('low_threshold')
        reasons = []
        if type(probability) in (int, float) and type(low) in (int, float) and probability >= low:
            reasons.append(f'behavioural score {probability:.3f} from entropy and file-change rates' if technical
                           else 'the model scored the file activity as encryption-like')
        if technical and ((evidence.get('features') or {}).get('extension_change_rate') or 0) > 0:
            reasons.append('files renamed to new extensions')
        if _found(evidence, 'ransom_note'):
            reasons.append('a ransom note')
        if _found(evidence, 'decoy'):
            reasons.append('a decoy file changed')
        if reasons:
            add('MITRE ATT&CK', 'T1486', 'Data Encrypted for Impact',
                'behaviour consistent with this technique: ' + '; '.join(reasons))
        if _found(evidence, 'recovery'):
            add('MITRE ATT&CK', 'T1490', 'Inhibit System Recovery',
                'behaviour consistent with this technique: a backup or shadow-copy deletion command')
    if _found(evidence, 'decoy'):
        add('MITRE D3FEND', 'D3-DF', 'Decoy File', 'a hidden decoy file changed')
    if _found(evidence, 'hash'):
        add('MITRE D3FEND', 'D3-FH', 'File Hashing', 'an exact SHA-256 match')
    if _found(evidence, 'yara'):
        add('MITRE D3FEND', 'D3-FCR', 'File Content Rules', 'a YARA rule matched')
    response = evidence.get('response')
    status = response.get('status') if isinstance(response, dict) else response
    if status == 'SUSPENDED':
        add('MITRE D3FEND', 'D3-PS', 'Process Suspension', 'the program was paused')
    if state == 'Malicious':
        add('NIST CSF 2.0', 'DE.AE-08', 'Incident criteria met',
            'meets RansomEye-defined criteria for a potential security incident (Malicious); RansomEye does not declare it')
    elif state == 'Suspicious':
        add('NIST CSF 2.0', 'DE.AE-02', 'Potentially adverse event', 'the window needs analysis (Suspicious)')
    return items


def lines(items):
    """One readable line per mapping, for the incident drawer and reports."""
    return [f"{item['framework']} {item['id']} · {item['name']}: {item['why']}" for item in items]
