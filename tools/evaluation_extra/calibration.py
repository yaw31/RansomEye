r"""How far the deployed score can be read as a probability (D-049): calibration of the D-038 ensemble.

    python tools/evaluation_extra/calibration.py <prepared comparison folder> <output folder>

Uses the D-038-era comparison set (D-022), which shares no window, run or group with the D-038 training data (checked
first). Writes calibration.json (reliability bins, Brier score, expected calibration error, and what share of
windows in each state band were emulator windows) and reliability.svg, a reliability diagram for the report.
Windows are not independent (neighbouring windows of one run overlap), so the figures describe this set only.
"""
import json
from pathlib import Path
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

BINS = 10
BANDS = (('Benign or Unknown (below 0.5)', 0.0, 0.5), ('Suspicious (0.5 to below 0.8)', 0.5, 0.8), ('Malicious (0.8 and above)', 0.8, 1.01))


def calibration(y, p):
    edges = np.linspace(0, 1, BINS + 1)
    which = np.clip(np.digitize(p, edges[1:-1]), 0, BINS - 1)
    bins, ece = [], 0.0
    for index in range(BINS):
        members = which == index
        count = int(members.sum())
        if count:
            mean_score, share = float(p[members].mean()), float(y[members].mean())
            ece += count / len(y) * abs(mean_score - share)
            bins.append({'from': round(float(edges[index]), 1), 'to': round(float(edges[index + 1]), 1), 'windows': count,
                         'mean_score': mean_score, 'emulator_share': share})
    bands = [{'band': name, 'windows': int(((p >= low) & (p < high)).sum()),
              'emulator_share': float(y[(p >= low) & (p < high)].mean()) if ((p >= low) & (p < high)).any() else None}
             for name, low, high in BANDS]
    return {'brier_score': float(np.mean((p - y) ** 2)), 'brier_score_of_base_rate': float(np.mean((y.mean() - y) ** 2)),
            'expected_calibration_error': ece, 'bins': bins, 'state_bands': bands}


def svg(result):
    """A reliability diagram: mean score per bin against the share of emulator windows, with the ideal diagonal."""
    size, pad = 360, 48
    def x(v): return pad + v * (size - 2 * pad)
    def y(v): return size - pad - v * (size - 2 * pad)
    points = ' '.join(f"{x(b['mean_score']):.1f},{y(b['emulator_share']):.1f}" for b in result['bins'])
    dots = ''.join(f'<circle cx="{x(b["mean_score"]):.1f}" cy="{y(b["emulator_share"]):.1f}" r="{3 + min(6, b["windows"] / 300):.1f}" '
                   f'fill="#0E7490"><title>{b["from"]}–{b["to"]}: {b["windows"]} windows</title></circle>' for b in result['bins'])
    ticks = ''.join(f'<text x="{x(v):.1f}" y="{size - pad + 16}" text-anchor="middle">{v:.1f}</text>'
                    f'<text x="{pad - 8}" y="{y(v) + 4:.1f}" text-anchor="end">{v:.1f}</text>' for v in (0, 0.5, 0.8, 1.0))
    guides = ''.join(f'<line x1="{x(v):.1f}" y1="{y(0):.1f}" x2="{x(v):.1f}" y2="{y(1):.1f}" stroke="#B45309" stroke-dasharray="3 3"/>'
                     for v in (0.5, 0.8))
    return (f'<svg xmlns="http://www.w3.org/2000/svg" width="{size}" height="{size}" font-family="Segoe UI, sans-serif" '
            f'font-size="11" fill="#14202E"><rect width="100%" height="100%" fill="#FFFFFF"/>'
            f'<line x1="{x(0)}" y1="{y(0)}" x2="{x(1)}" y2="{y(0)}" stroke="#5B6B80"/>'
            f'<line x1="{x(0)}" y1="{y(0)}" x2="{x(0)}" y2="{y(1)}" stroke="#5B6B80"/>'
            f'<line x1="{x(0)}" y1="{y(0)}" x2="{x(1)}" y2="{y(1)}" stroke="#94A3B8" stroke-dasharray="4 4"/>{guides}'
            f'<polyline points="{points}" fill="none" stroke="#0E7490" stroke-width="2"/>{dots}{ticks}'
            f'<text x="{size / 2}" y="{size - 10}" text-anchor="middle">Mean ensemble score in the bin</text>'
            f'<text x="14" y="{size / 2}" text-anchor="middle" transform="rotate(-90 14 {size / 2})">Share of emulator windows</text>'
            f'<text x="{size / 2}" y="20" text-anchor="middle" font-weight="600">D-038 ensemble, comparison set (D-022)</text></svg>')


def main(prepared, output):
    records = _records(_read_csv(Path(prepared) / 'accepted.csv')[1])
    disjoint(_records(_read_csv(TRAINING)[1]), records)  # raises if anything is shared with the training data
    x, y = _matrix(records, FEATURE_NAMES), np.asarray([r['label'] for r in records], dtype=float)
    bundle = ModelBundle.load(MODELS['d038 (active)'])
    p = bundle.weights['rf'] * bundle.rf.predict_proba(x)[:, 1] + bundle.weights['xgboost'] * bundle.xgboost.predict_proba(x)[:, 1]
    result = {'model_manifest_sha256': bundle.manifest_sha256, 'windows': len(records), 'emulator_windows': int(y.sum()),
              'runs': len({r['run_id'] for r in records}), **calibration(y, p)}
    out = Path(output)
    out.mkdir(parents=True, exist_ok=True)
    (out / 'calibration.json').write_text(json.dumps(result, indent=2), encoding='utf-8')
    (out / 'reliability.svg').write_text(svg(result), encoding='utf-8')
    print(json.dumps({k: v for k, v in result.items() if k != 'bins'}, indent=1))
    for b in result['bins']:
        print(f"  {b['from']:.1f}-{b['to']:.1f}: {b['windows']:5d} windows, mean score {b['mean_score']:.3f}, emulator share {b['emulator_share']:.3f}")


if __name__ == '__main__':
    main(*sys.argv[1:3])
