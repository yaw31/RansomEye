"""Preserve measurements and independent evidence; fuse without response authority."""
import json
import math

from ransom_eye.features import protocol
from ransom_eye.features.window_builder import FEATURE_NAMES
from ransom_eye.detection.contracts import Evidence, Status
from ransom_eye.detection.fusion import PROVISIONAL_POLICY, SENSITIVITY_POLICIES, SOURCES, fuse
from ransom_eye.models.availability import unavailable_model


def describe_window(record, sources=None, predictor=None, sensitivity='standard'):
    # Copy the source to prevent later callback mutation, and reject values that
    # cannot be represented faithfully in the persisted JSON evidence.
    source = json.loads(json.dumps(record, allow_nan=False))
    for name in ('window_id', 'session_id', 'timestamp', 'run_id'):
        if not isinstance(source.get(name), str) or not source[name]:
            raise ValueError(f'Missing window provenance: {name}')
    features = {name: source[name] for name in FEATURE_NAMES}
    missing = []
    for name, value in features.items():
        if value is None:
            missing.append(name)
        elif type(value) not in (int, float) or not math.isfinite(value) or value < 0:
            raise ValueError(f'Invalid feature: {name}')
    if features['mean_sampled_entropy'] is not None and features['mean_sampled_entropy'] > 8:
        raise ValueError('Entropy outside [0, 8]')
    reasons = []
    if source.get('window_ready') is not True:
        reasons.append('Observation window is not ready.')
    for key, label in (('entropy_status', 'Entropy'), ('process_io_status', 'Process I/O')):
        if source.get(key) != 'SUCCESS':
            reasons.append(f'{label} measurement status: {source.get(key, "MISSING")}.')
    for key in ('entropy_unavailable_events', 'process_io_unavailable_measurements'):
        if source.get(key) != 0:
            reasons.append(f'{key}: {source.get(key, "MISSING")}.')
    for key in ('entropy_sample_count', 'process_io_valid_deltas'):
        value = source.get(key)
        if type(value) is not int or value <= 0:
            reasons.append(f'No confirmed {key}.')
    if missing:
        reasons.append('Unavailable features: ' + ', '.join(missing) + '.')
    measurement_status = 'INCOMPLETE' if reasons else 'AVAILABLE'
    # Without a predictor the disabled path is recorded as before. With one,
    # model admission follows D-002: absent entropy/I/O is NaN, failures block.
    model = unavailable_model(measurement_status) if predictor is None else predictor.evaluate(source)
    model_admissible = (measurement_status == 'AVAILABLE' if predictor is None
                        else model['diagnostics']['input_status'] == 'ADMISSIBLE')
    evidence = {
        # The monitor measures the way the loaded model expects (D-023); without a model, 0.8.0.
        'schema_version': 2, 'collection_protocol': getattr(predictor, 'collection_protocol', protocol.LEGACY),
        'window_id': source['window_id'], 'session_id': source['session_id'],
        'source_run_id': source['run_id'], 'timestamp': source['timestamp'],
        'features': features,
        'measurement': {'status': measurement_status, 'reasons': reasons},
        'model': model,
        'attribution': {'status': 'NOT_EVALUATED', 'candidate': None},
        'response': {'status': 'NOT_ATTEMPTED', 'reason': 'No authorised response decision.'},
        'source_window': source,
    }

    sources = sources if sources is not None else {name: Evidence(Status.UNCONFIGURED) for name in SOURCES}
    evidence['detectors'] = {name: result.as_dict() for name, result in sources.items()}
    evidence['hash'] = evidence['detectors'].get('hash', {'status': 'UNAVAILABLE'})
    evidence['yara'] = evidence['detectors'].get('yara', {'status': 'UNAVAILABLE'})
    evidence['rules'] = {name: evidence['detectors'].get(name, {'status': 'UNAVAILABLE'})
                         for name in ('decoy', 'ransom_note', 'recovery')}
    evidence.update(fuse(sources, evidence['model'], model_admissible,
                         SENSITIVITY_POLICIES[sensitivity] if predictor is not None else PROVISIONAL_POLICY))
    return evidence
