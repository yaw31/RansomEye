"""Four-state fusion. Classification never grants response authority."""
import math

from .contracts import Evidence, Status

SOURCES = ('hash', 'decoy', 'ransom_note', 'recovery', 'yara')
PROVISIONAL_POLICY = {'version': 'fusion-0.1-provisional', 'provisional': True, 'low': 0.2, 'high': 0.8}
# D-007: chosen on the Phase 3 validation partition (seen workflows) only.
VALIDATED_POLICY = {'version': 'fusion-0.2-validation', 'provisional': False, 'low': 0.5, 'high': 0.8}
POLICY_VERSION = PROVISIONAL_POLICY['version']
# D-027: sensitivity moves only the Suspicious threshold, chosen on the same validation
# partition; the Malicious threshold, and with it the response gate, is the same at every level.
SENSITIVITIES = ('low', 'standard', 'high')
SENSITIVITY_POLICIES = {
    'low': dict(VALIDATED_POLICY, version='fusion-0.2-validation-low', low=0.7),
    'standard': VALIDATED_POLICY,
    'high': dict(VALIDATED_POLICY, version='fusion-0.2-validation-high', low=0.3),
}


def fuse(sources: dict[str, Evidence], model: dict, measurement_available: bool, policy=PROVISIONAL_POLICY):
    low, high = policy['low'], policy['high']
    label = 'provisional' if policy['provisional'] else 'validated'
    missing = [name for name in SOURCES if name not in sources or sources[name].status != Status.OK]
    findings = [(name, finding) for name in SOURCES if name in sources for finding in sources[name].findings]
    probability = model.get('ensemble_probability')
    model_valid = (model.get('status') == 'AVAILABLE' and bool(model.get('version')) and
                   type(probability) in (float, int) and math.isfinite(probability) and 0 <= probability <= 1
                   and measurement_available)
    if not model_valid:
        missing.append('model / valid measurements')
    strong = [(name, finding) for name, finding in findings
              if finding.confidence == 'HIGH' and name in ('hash', 'decoy', 'yara')]
    reasons = []
    if strong:
        state = 'Malicious'
        reasons.append('High-confidence independent indicator: ' + ', '.join(sorted({name for name, _ in strong})) + '.')
    elif model_valid and probability >= high:
        state = 'Malicious'
        reasons.append(f'Valid behavioural probability meets {label} {high} threshold.')
    elif findings:
        state = 'Suspicious'
        reasons.append('Supported rule indicator requires investigation.')
    elif model_valid and probability >= low:
        state = 'Suspicious'
        reasons.append(f'Behavioural probability is between {label} thresholds.')
    elif missing:
        state = 'Unknown'
        reasons.append('Insufficient evidence for a benign decision.')
    else:
        state = 'Benign'
        reasons.append('Valid low behavioural probability and all configured sources completed without indicators.')
    if missing:
        reasons.append('Incomplete sources: ' + ', '.join(missing) + '.')
    if any(f.fixture for _, f in findings):
        reasons.append('TEST FIXTURE evidence contributed; this is not a real malware detection or a training label.')
    return {'operational_state': state, 'decision_reasons': reasons,
            'confidence': None, 'fusion': {'version': policy['version'], 'provisional': policy['provisional'],
                'low_threshold': low, 'high_threshold': high, 'incomplete_sources': missing,
                'fixture_evidence': any(f.fixture for _, f in findings), 'response_authorized': False}}
