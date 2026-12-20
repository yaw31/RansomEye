r"""Threshold evidence for the state bands (D-056): the D-038 ensemble on comparison set 3 at 0.3, 0.5, 0.7 and 0.8.

    python tools/evaluation_extra/threshold_bands.py <prepared comparison folder> <output folder>

The thresholds were chosen on the Phase 3 validation partition (D-007), before this set existed; the set shares no
window, run or group with the D-038 training data (checked first). It was used to compare and keep the D-038 model
(PROJECT_STATUS), so it is not a never-used sealed test. Positives are emulator windows (D-001), not live ransomware.
Neighbouring windows of a run overlap, so window rates describe this set only; run-level figures are given too.
Time to detection is from a run's first accepted window to its first window at or above the threshold.
"""
from collections import defaultdict
from datetime import datetime
import json
from pathlib import Path
import statistics
import sys

import numpy as np

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / 'src'))
sys.path.insert(0, str(ROOT / 'tools' / 'comparison_set'))
from score_comparison3 import MODELS, TRAINING  # noqa: E402
from ransom_eye.features.window_builder import FEATURE_NAMES  # noqa: E402
from ransom_eye.models.inference import ModelBundle  # noqa: E402
from ransom_eye.models.phase3 import _matrix, _read_csv, _records  # noqa: E402
from ransom_eye.models.retrain import disjoint  # noqa: E402

# 0.3 / 0.5 / 0.7 are the Suspicious thresholds of high / standard / low sensitivity (D-027); 0.8 is Malicious.
THRESHOLDS = ((0.3, 'Suspicious at high sensitivity'), (0.5, 'Suspicious at standard sensitivity'),
              (0.7, 'Suspicious at low sensitivity'), (0.8, 'Malicious (every sensitivity)'))
BANDS = ((0.0, 0.3), (0.3, 0.5), (0.5, 0.7), (0.7, 0.8), (0.8, 1.01))


def when(text):
    return datetime.fromisoformat(text.replace('Z', '+00:00'))


def main(prepared, output):
    records = _records(_read_csv(Path(prepared) / 'accepted.csv')[1])
    disjoint(_records(_read_csv(TRAINING)[1]), records)  # raises if anything is shared with the training data
    x, y = _matrix(records, FEATURE_NAMES), np.asarray([r['label'] for r in records], dtype=int)
    bundle = ModelBundle.load(MODELS['d038 (active)'])
    p = bundle.weights['rf'] * bundle.rf.predict_proba(x)[:, 1] + bundle.weights['xgboost'] * bundle.xgboost.predict_proba(x)[:, 1]
    runs = defaultdict(list)
    for record, score in zip(records, p):
        runs[record['run_id']].append((when(record['timestamp']), float(score), record['label'], record['workflow']))
    for windows in runs.values():
        windows.sort()
    attack_runs = {k: v for k, v in runs.items() if v[0][2] == 1}
    benign_runs = {k: v for k, v in runs.items() if v[0][2] == 0}
    result = {'model_manifest_sha256': bundle.manifest_sha256, 'windows': len(records),
              'emulator_windows': int(y.sum()), 'benign_windows': int((y == 0).sum()),
              'emulator_runs': len(attack_runs), 'benign_runs': len(benign_runs), 'thresholds': [], 'bands': []}
    for threshold, meaning in THRESHOLDS:
        flagged = p >= threshold
        tp, fp = int((flagged & (y == 1)).sum()), int((flagged & (y == 0)).sum())
        delays = []
        for windows in attack_runs.values():
            first = next((t for t, s, _, _ in windows if s >= threshold), None)
            if first is not None:
                delays.append((first - windows[0][0]).total_seconds())
        result['thresholds'].append({
            'threshold': threshold, 'meaning': meaning, 'flagged_windows': int(flagged.sum()),
            'window_recall': tp / int((y == 1).sum()), 'window_false_positive_rate': fp / int((y == 0).sum()),
            'window_precision': tp / (tp + fp) if tp + fp else None,
            'emulator_runs_detected': len(delays),
            'benign_runs_with_a_false_alert': sum(any(s >= threshold for _, s, _, _ in w) for w in benign_runs.values()),
            'detection_seconds_median': statistics.median(delays) if delays else None,
            'detection_seconds_max': max(delays) if delays else None})
    for low, high in BANDS:
        members = (p >= low) & (p < high)
        count = int(members.sum())
        result['bands'].append({'from': low, 'to': min(high, 1.0), 'windows': count,
                                'emulator_windows': int((members & (y == 1)).sum()),
                                'emulator_share': float(y[members].mean()) if count else None})
    out = Path(output)
    out.mkdir(parents=True, exist_ok=True)
    (out / 'threshold_bands.json').write_text(json.dumps(result, indent=2), encoding='utf-8')
    print(f"{result['windows']} windows ({result['emulator_windows']} emulator, {result['benign_windows']} benign), "
          f"{result['emulator_runs']} emulator runs, {result['benign_runs']} benign runs")
    for row in result['thresholds']:
        print(f"  >= {row['threshold']}: recall {row['window_recall']:.3f}, FPR {row['window_false_positive_rate']:.3f}, "
              f"precision {row['window_precision']:.3f}, runs detected {row['emulator_runs_detected']}/{result['emulator_runs']}, "
              f"benign runs alerted {row['benign_runs_with_a_false_alert']}/{result['benign_runs']}, "
              f"detection median {row['detection_seconds_median']} s, max {row['detection_seconds_max']} s")
    for band in result['bands']:
        share = '-' if band['emulator_share'] is None else f"{band['emulator_share']:.3f}"
        print(f"  {band['from']:.1f}-{band['to']:.1f}: {band['windows']} windows, {band['emulator_windows']} emulator, share {share}")


if __name__ == '__main__':
    main(*sys.argv[1:3])
