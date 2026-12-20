"""Recorded model availability, without model loading or response authority.

This module does not inspect corpus readiness or turn a claimed release into an
active model. The current application has no production inference adapter.
"""
import math

DIAGNOSTIC_SCHEMA = 'ransomeye-model-availability/1'
PROBABILITIES = ('rf_probability', 'xgboost_probability', 'ensemble_probability')


def unavailable_model(measurement_status):
    """Describe this application's actual disabled path for a new window."""
    if measurement_status not in ('AVAILABLE', 'INCOMPLETE'):
        raise ValueError('Unsupported application measurement status')
    reasons = ['PRODUCTION_INFERENCE_NOT_IMPLEMENTED', 'NO_RELEASED_MODEL_REGISTERED']
    if measurement_status == 'INCOMPLETE':
        reasons.append('WINDOW_MEASUREMENTS_INCOMPLETE')
    return {
        'status': 'NOT_IMPLEMENTED', **{name: None for name in PROBABILITIES},
        'version': None,
        'diagnostics': {
            'schema': DIAGNOSTIC_SCHEMA, 'inference_attempted': False,
            'input_status': measurement_status, 'reason_codes': reasons,
            'readiness_scope': 'APPLICATION_PATH_ONLY_NOT_A_CORPUS_GATE_REPLAY',
        },
    }


def summary(model):
    """Public allowlist: never expose stored errors, file paths or model names.

Display only; this function is not consulted by detection or authorization.
Version-1 diagnostic wording is also part of the reproducible report rendering.
"""
    if not isinstance(model, dict):
        return 'ML status was not recorded; prediction unavailable.'
    status = model.get('status')
    if status == 'AVAILABLE':
        values = [model.get(name) for name in PROBABILITIES]
        if (not isinstance(model.get('version'), str) or not model['version'].strip()
                or not all(type(value) in (int, float) and 0 <= value <= 1
                           and math.isfinite(value) for value in values)):
            return 'Recorded model evidence is inconsistent; prediction unavailable.'
        return 'Model probabilities were recorded; this does not establish detection effectiveness.'
    if any(model.get(name) is not None for name in PROBABILITIES):
        return 'Recorded model evidence is inconsistent; prediction unavailable.'
    if status == 'NOT_IMPLEMENTED':
        diagnostics = model.get('diagnostics')
        if (isinstance(diagnostics, dict) and diagnostics.get('schema') == DIAGNOSTIC_SCHEMA
                and diagnostics.get('inference_attempted') is False
                and diagnostics.get('input_status') in ('AVAILABLE', 'INCOMPLETE')
                and diagnostics.get('reason_codes') == unavailable_model(diagnostics['input_status'])['diagnostics']['reason_codes']):
            text = 'ML unavailable: no released model or production inference adapter is registered.'
            if diagnostics['input_status'] == 'INCOMPLETE':
                text += ' This window also has incomplete measurements.'
            return text
        # Historical records lack these diagnostics: do not invent their causes.
        return 'ML unavailable: this record has no implemented inference path.'
    if status == 'UNAVAILABLE':
        return 'ML prediction was unavailable for this record.'
    if status == 'ERROR':
        return 'ML inference reported an error; no prediction is available.'
    return 'ML status was not recognised; prediction unavailable.'
