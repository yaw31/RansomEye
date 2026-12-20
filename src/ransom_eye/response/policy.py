"""Threat classification and action authorization have independent gates."""
import math
from .attribution import Identity, path_key


def assess(incident, attribution, *, authorized=False, owned_fixture=False, now):
    reasons=[]
    if not authorized:reasons.append('NO_ACTION_AUTHORIZATION')
    if not owned_fixture:reasons.append('LIVE_RESPONSE_DISABLED_OUTSIDE_OWNED_FIXTURES')
    if incident.get('operational_state')!='Malicious':reasons.append('INSUFFICIENT_THREAT_STATE')
    detectors=incident.get('detectors',{})
    if not any(detectors.get(name,{}).get('status') in ('OK','PARTIAL') and
               detectors[name].get('findings') for name in ('decoy','ransom_note','recovery')):
        reasons.append('NO_INDEPENDENT_BEHAVIOURAL_INDICATOR')
    if attribution.get('confidence')!='HIGH' or (attribution.get('file_link') or {}).get('source')!='OWNED_FIXTURE_LINK':
        reasons.append('INSUFFICIENT_FILE_ATTRIBUTION')
    candidate=attribution.get('candidate')
    try:
        identity=Identity(**candidate['identity'])
    except (TypeError,KeyError,ValueError):
        identity=None
        reasons.append('INVALID_PROCESS_IDENTITY')
    link=attribution.get('file_link') or {}
    try:
        linked=Identity(**link['writer_identity'])
        targets=[finding.get('target') for name in ('decoy','ransom_note')
                 for finding in detectors.get(name,{}).get('findings',[])]
        if (not identity or not identity.matches(linked) or link.get('fixture') is not True
                or not isinstance(link.get('target'),str) or not link['target']
                or not any(target and path_key(target)==path_key(link['target']) for target in targets)):
            raise ValueError('Fixture file link does not match the identity and observed target')
    except (KeyError,TypeError,ValueError):
        reasons.append('UNVERIFIED_FIXTURE_FILE_LINK')
    if not incident.get('window_id') or attribution.get('window_id')!=incident['window_id']:
        reasons.append('WINDOW_IDENTITY_MISMATCH')
    observed=attribution.get('observed_at_monotonic')
    if type(observed) not in (int,float) or not math.isfinite(observed) or not 0<=now-observed<=2.5:
        reasons.append('STALE_ATTRIBUTION')
    return {'status':'ELIGIBLE_OWNED_FIXTURE' if not reasons else 'NOT_ATTEMPTED',
            'policy_version':'response-0.1-owned-fixtures', 'authorized':not reasons,
            'reason_codes':reasons, 'reason':'; '.join(reasons) if reasons else 'Explicit owned-fixture test authorization; OS validation still required.'}
