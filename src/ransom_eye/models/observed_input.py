"""Diagnostic-only bridge from the collector's verified observed sidecar.

Uses the existing producer to verify adjacent process samples, then the unchanged
offline applicability policy. No API accepts a precomputed observed window or
loads a model. In-process collector provenance is not external authentication.
"""
import hashlib
import json
from pathlib import Path
import time

from ransom_eye.dataset import observed_applicability as policy
from ransom_eye.features.window_builder import FEATURE_NAMES
from ransom_eye.monitoring.observed_process import ObservedSidecar, finite, json_safe

SCHEMA = 'ransomeye-observed-input-diagnostic/1'


def snapshot(value):
    return json.loads(json.dumps(json_safe(value), allow_nan=False))


def fingerprint(value):
    return hashlib.sha256(json.dumps(json_safe(value), sort_keys=True, separators=(',', ':'),
                                    allow_nan=False).encode()).hexdigest()


class ObservedInputSidecar(ObservedSidecar):
    """Same sidecar bytes/measurements, with synchronous per-window diagnostics.

    The sink receives detached strict-record and diagnostic snapshots. Sink or
    structural failures propagate to the collector's existing FAILED lifecycle.
    Measurement abstention remains a normal diagnostic result, not an exception.
    """
    def __init__(self, path, *, diagnostic_sink, clock=None, **configuration):
        if not callable(diagnostic_sink):
            raise ValueError('OBSERVED_DIAGNOSTIC_SINK_REQUIRED')
        self._sink = diagnostic_sink
        self._clock = clock or time.monotonic
        self._failed = False
        self._window_ids = set()
        super().__init__(path, **configuration)
        policy.validate_configuration(self.configuration)
        self._configuration_snapshot = snapshot(self.configuration)
        self._configuration_hash = fingerprint(self.configuration)
        self._policy_hash = hashlib.sha256(Path(policy.__file__).read_bytes()).hexdigest()
        self._adapter_hash = hashlib.sha256(Path(__file__).read_bytes()).hexdigest()

    def _check_source(self):
        if self._failed or self._closed:
            raise ValueError('OBSERVED_DIAGNOSTIC_STREAM_CLOSED_OR_FAILED')
        if fingerprint(self.configuration) != self._configuration_hash:
            raise ValueError('OBSERVED_CONFIGURATION_CHANGED')

    def add_poll(self, poll, reference, ingested_at, diagnostics):
        try:
            self._check_source()
            return super().add_poll(poll, reference, ingested_at, diagnostics)
        except Exception:
            self._failed = True
            raise

    def add_window(self, strict_record, snapshot_at):
        try:
            self._check_source()
            now = self._clock()
            if not finite(snapshot_at) or not finite(now) or not 0 <= now - snapshot_at <= self.stale:
                raise ValueError('STALE_OR_FUTURE_OBSERVED_SNAPSHOT')
            wid = strict_record.get('window_id')
            if not isinstance(wid, str) or not wid or wid in self._window_ids:
                raise ValueError('DUPLICATE_OR_MISSING_OBSERVED_WINDOW')
            # This is the sole source of observed windows: the original adjacent-
            # poll verifier, never a caller-supplied assessment or feature vector.
            observed = super().add_window(strict_record, snapshot_at)
            assessment = policy.assess_window(observed, self.configuration)
            result = {
                'schema': SCHEMA, 'diagnostic_only': True,
                'inference_enabled': False, 'training_release': False, 'response_authorized': False,
                'window_id': wid, 'session_id': self.configuration['session_id'],
                'run_id': self.configuration['run_id'], 'feature_order': list(FEATURE_NAMES),
                'features': observed['features'],
                'input_vector': ([observed['features'][name] for name in FEATURE_NAMES]
                                 if assessment['status'] == 'INPUT_APPLICABLE' else None),
                'assessment': assessment, 'policy': policy.policy_metadata(),
                'configuration': self._configuration_snapshot,
                'window_start_monotonic': observed['window_start_monotonic'],
                'window_end_monotonic': snapshot_at,
                'observed_metric_status': observed['observed_metric_status'],
                'source': {
                    'verification': 'IN_PROCESS_ADJACENT_POLL_VALIDATION',
                    'sidecar_path': str(self.path.resolve()),
                    'configuration_sha256': self._configuration_hash,
                    'strict_record_sha256': fingerprint(strict_record),
                    'observed_window_sha256': fingerprint(observed),
                    'sidecar_prefix_records': self._records,
                    'sidecar_prefix_sha256': self._digest.hexdigest(),
                    'applicability_implementation_sha256': self._policy_hash,
                    'adapter_implementation_sha256': self._adapter_hash,
                },
            }
            self._window_ids.add(wid)
            self._sink(snapshot(strict_record), snapshot(result))
            return observed
        except Exception:
            self._failed = True
            raise

    def finish(self, outcome):
        if self._failed and outcome != 'FAILED':
            raise ValueError('FAILED_OBSERVED_STREAM_CANNOT_COMPLETE')
        return super().finish(outcome)
