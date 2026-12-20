r"""Inference efficiency of the Random Forest, XGBoost and the ensemble in a frozen model folder (objective 3).

    python tools/evaluation_extra/model_efficiency.py <split folder> <models folder> <out.json>

For each model it reports the single-window prediction time (median, p95, max), the model file's size, its load
time and its number of trees. The rows come from the **validation** partition: the sealed test is not read. The
Random Forest runs on one thread, as the monitor runs it. Model files are checked against the frozen manifest
first. Run it on an otherwise idle machine; the times describe that machine only.
"""
import json
from pathlib import Path
import platform
import sys
import time

import joblib

from ransom_eye.dataset.run_manifest import file_sha256, utc_now
from ransom_eye.models import phase3


def measure(split_dir, model_dir, *, variant='main', repeats=1000, warm_up=50):
    split_dir, model_dir = Path(split_dir), Path(model_dir)
    manifest = json.loads((model_dir / 'model_manifest.json').read_text(encoding='utf-8'))
    split_manifest = json.loads((split_dir / 'split_manifest.json').read_text(encoding='utf-8'))
    spec = manifest['variants'][variant]
    models, sizes, load_ms = {}, {}, {}
    for model in ('rf', 'xgboost'):
        path = model_dir / f'{variant}_{model}.joblib'
        if file_sha256(path) != manifest['model_files_sha256'][path.name]:
            raise ValueError(f'Model file changed after freezing: {path.name}')
        started = time.perf_counter()
        models[model] = joblib.load(path)
        load_ms[model] = (time.perf_counter() - started) * 1000
        sizes[model] = path.stat().st_size
    rows = phase3._matrix(phase3._load_partition(split_dir, 'validation', split_manifest), spec['features'])
    result = phase3.measure_efficiency(models['rf'], models['xgboost'], spec['ensemble_weights'], rows,
                                       repeats=repeats, warm_up=warm_up, sizes=sizes)
    result['per_model']['rf'].update(load_ms=load_ms['rf'], trees=len(models['rf'].estimators_))
    result['per_model']['xgboost'].update(load_ms=load_ms['xgboost'],
                                          trees=models['xgboost'].get_booster().num_boosted_rounds())
    result['per_model']['ensemble'].update(load_ms=load_ms['rf'] + load_ms['xgboost'],
                                           trees=sum(result['per_model'][m]['trees'] for m in ('rf', 'xgboost')))
    result.update(measured_at=utc_now(), variant=variant, rows_from='validation',
                  model_manifest_sha256=file_sha256(model_dir / 'model_manifest.json'),
                  machine=f'{platform.system()} {platform.release()}, {platform.machine()}, '
                          f'Python {platform.python_version()}')
    return result


def table(result):
    lines = ['| Model | Median ms | p95 ms | Max ms | File size (KiB) | Load ms | Trees |',
             '| --- | --- | --- | --- | --- | --- | --- |']
    for name, label in (('rf', 'Random Forest'), ('xgboost', 'XGBoost'), ('ensemble', 'Ensemble (both)')):
        row = result['per_model'][name]
        lines.append(f'| {label} | {row["single_window_ms_median"]:.2f} | {row["single_window_ms_p95"]:.2f} | '
                     f'{row["single_window_ms_max"]:.2f} | {row["file_bytes"] / 1024:,.0f} | {row["load_ms"]:.0f} | '
                     f'{row["trees"]} |')
    return '\n'.join(lines)


if __name__ == '__main__':
    measured = measure(sys.argv[1], sys.argv[2])
    out = Path(sys.argv[3])
    out.parent.mkdir(parents=True, exist_ok=True)
    with out.open('x', encoding='utf-8') as handle:
        json.dump(measured, handle, indent=2)
    print(table(measured))
