"""Pure observed-scope input policy; no labels, probabilities or release decision.

Callers must first verify source provenance and poll adjacency. The offline
adapter does so through deterministic sidecar replay and strict CSV linkage.
Future inference must provide equally verified observations before calling this
function; accepting an arbitrary JSON object is not a provenance check.
"""
import math

from ransom_eye.features.window_builder import FEATURE_NAMES
from ransom_eye.monitoring.observed_process import PROTOCOL

POLICY_ID = 'observed-scope-applicability-1.0.0'


def policy_metadata():
    return {'policy_id': POLICY_ID, 'source_protocol': PROTOCOL,
            'feature_order': list(FEATURE_NAMES), 'history_seconds': 5.0,
            'evaluation_interval_seconds': 1.0, 'max_gap_seconds': 2.5,
            'stale_seconds': 2.5, 'membership': 'monotonic_ingestion_endpoints',
            'population': 'verified_current_account_adjacent_readable_intervals',
            'scope': 'watched_directory_and_observed_account_activity',
            'training_release': False, 'response_enabled': False}


def finite(value):
    return type(value) is int or (type(value) is float and math.isfinite(value))


def nonnegative_int(value):
    return type(value) is int and value >= 0


def require(condition, reason):
    if not condition:
        raise ValueError(reason)


def validate_configuration(config):
    policy = policy_metadata()
    for key in ('history_seconds', 'max_gap_seconds', 'stale_seconds'):
        require(finite(config.get(key)) and config[key] == policy[key], f'CONFIGURATION:{key}')
    for key in ('feature_order', 'membership', 'population'):
        require(config.get(key) == policy[key], f'CONFIGURATION:{key}')
    require(config.get('protocol') == PROTOCOL and config.get('strict_protocol') == '0.8.0',
            'CONFIGURATION:protocol')
    require(config.get('training_release') is False and config.get('response_enabled') is False,
            'CONFIGURATION:release')
    require(isinstance(config.get('account'), str) and bool(config['account'].strip()),
            'CONFIGURATION:account')
    exclusions = config.get('excluded_pids')
    require(isinstance(exclusions, list) and all(nonnegative_int(p) for p in exclusions)
            and len(set(exclusions)) == len(exclusions) and 0 in exclusions and 4 in exclusions
            and len(exclusions) == 3 and max(exclusions) > 4, 'CONFIGURATION:collector_exclusions')
    for key in ('session_id', 'run_id'):
        require(isinstance(config.get(key), str) and bool(config[key]), f'CONFIGURATION:{key}')


def assess_window(window, configuration):
    """Return applicability, separately retained coverage and reasons.

    Structural contradictions raise ValueError (reject the run). Unavailable or
    out-of-domain measurements abstain. No value is imputed or mutated. Labels,
    workload identities and experimental outcomes are deliberately not inputs.
    """
    validate_configuration(configuration)
    require(window.get('record_type') == 'WINDOW' and window.get('protocol') == PROTOCOL,
            'WINDOW_SCHEMA')
    require(window.get('training_release') is False and window.get('response_enabled') is False,
            'WINDOW_RELEASE')
    row = window['strict_record']
    for key in ('session_id', 'run_id'):
        require(window.get(key) == configuration[key] == row.get(key), f'WINDOW_PROVENANCE:{key}')
    require(isinstance(window.get('window_id'), str) and bool(window['window_id'])
            and window['window_id'] == row.get('window_id'), 'WINDOW_ID')
    values = window['features']
    require(list(values) == list(FEATURE_NAMES), 'FEATURE_SCHEMA_OR_ORDER')
    def same_measurement(a, b):
        return a == b or (type(a) is float and type(b) is float and math.isnan(a) and math.isnan(b))
    require(all(same_measurement(values[k], row.get(k)) for k in FEATURE_NAMES[:5]), 'FIRST_FIVE_DISAGREE')
    start, end = window['window_start_monotonic'], window['window_end_monotonic']
    require(finite(start) and finite(end) and math.isclose(end - start, 5.0, abs_tol=1e-9,
            rel_tol=0), 'WINDOW_TIMING')
    require(finite(row.get('history_seconds')) and row['history_seconds'] == 5.0,
            'WINDOW_HISTORY_CONFIGURATION')
    require(finite(row.get('observed_seconds')) and 0 <= row['observed_seconds'] <= 5.0
            and type(row.get('window_ready')) is bool, 'WINDOW_HISTORY_SCHEMA')
    require(not row['window_ready'] or row['observed_seconds'] == 5.0, 'CONTRADICTORY_HISTORY')
    coverage = window.get('coverage_status')
    require(coverage in ('INCOMPLETE', 'NO_DETECTED_GAPS_IN_ENUMERATED_SAMPLES')
            and window.get('total_machine_coverage') == 'UNKNOWN', 'COVERAGE_SCHEMA')
    status = window.get('observed_metric_status')
    require(status in ('VALID_OBSERVED', 'CORRUPT', 'NOT_REQUESTED', 'STALE', 'NO_SAMPLES',
                       'INCOMPLETE_HISTORY'), 'PROCESS_STATUS_SCHEMA')
    reasons = []
    if not row['window_ready']:
        reasons.append('INCOMPLETE_HISTORY')
    for name, value in values.items():
        if not finite(value) or value < 0 or (name == FEATURE_NAMES[0] and value > 8) or (
                name in FEATURE_NAMES[4:] and not nonnegative_int(value)):
            reasons.append('INVALID_OR_MISSING_INPUT:' + name)
    for key in ('event_count', 'entropy_sample_count', 'entropy_unavailable_events',
                'process_io_poll_count', 'process_io_valid_deltas', 'process_io_unavailable_measurements'):
        require(nonnegative_int(row.get(key)), 'COUNT_SCHEMA:' + key)
    if row['entropy_sample_count'] == 0:
        reasons.append('NO_ENTROPY_SAMPLES')
    if row.get('entropy_status') != 'SUCCESS' or row['entropy_unavailable_events'] != 0:
        reasons.append('INCOMPLETE_ENTROPY')
    if status != 'VALID_OBSERVED':
        reasons.append('PROCESS_' + status)
    else:
        require(not window.get('corrupt_reasons'), 'CONTRADICTORY_PROCESS_STATUS')
        totals, identities, interval_ids = [], set(), set()
        poll_ids = window['poll_ids']
        require(isinstance(poll_ids, list) and len(set(poll_ids)) == len(poll_ids)
                and all(isinstance(p, str) and p for p in poll_ids), 'POLL_IDS')
        for support in window['identity_interval_support']:
            pid, created = support['pid'], support['create_time']
            require(nonnegative_int(pid) and pid > 0 and pid not in configuration['excluded_pids']
                    and finite(created) and created >= 0, 'SUPPORT_IDENTITY')
            identity = (pid, created)
            require(identity not in identities, 'DUPLICATE_SUPPORT_IDENTITY')
            identities.add(identity)
            total, last_end = 0, None
            intervals = support['intervals']
            require(bool(intervals), 'EMPTY_SUPPORT')
            for interval in intervals:
                a, b, ingested = interval['start'], interval['end'], interval['ingested_at']
                require(all(finite(x) for x in (a, b, ingested)) and 0 < b - a <= 2.5
                        and b <= ingested and start < ingested <= end
                        and (last_end is None or a >= last_end), 'INTERVAL_TIMING')
                require(interval['pid'] == pid and interval['create_time'] == created
                        and interval['poll_id'] in poll_ids, 'INTERVAL_PROVENANCE')
                key = (pid, created, interval['poll_id'])
                require(key not in interval_ids, 'DUPLICATE_INTERVAL')
                interval_ids.add(key)
                require(type(interval['crosses_window_start']) is bool
                        and interval['crosses_window_start'] == (a < start), 'BOUNDARY_FLAG')
                require(nonnegative_int(interval['write_bytes_delta']), 'INTERVAL_DELTA')
                total += interval['write_bytes_delta']
                last_end = b
            require(nonnegative_int(support['observed_bytes']) and total == support['observed_bytes'],
                    'SUPPORT_SUM')
            totals.append(total)
        require(bool(totals) and max(totals) == values[FEATURE_NAMES[-1]], 'OBSERVED_MAXIMUM')
    return {'window_id': window['window_id'], 'policy_id': POLICY_ID,
            'status': 'ABSTAIN' if reasons else 'INPUT_APPLICABLE', 'reasons': reasons,
            'coverage_status': coverage, 'total_machine_coverage': 'UNKNOWN',
            'training_release': False, 'response_enabled': False}
