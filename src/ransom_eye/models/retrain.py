"""Retrain on a newer prepared dataset and compare with the active model (D-022).

    python -m ransom_eye.models.retrain --dataset <prepared> --comparison <prepared>
        --output <models root>/<version> --model-type ensemble|rf|xgboost --created-by <admin>
        [--active <model dir>]

Training follows Phase 3 (D-006): whole runs go to training or validation,
benign windows are downsampled in training only (class weights when that is
not possible), absent values stay NaN. The comparison set is a separately
collected prepared dataset that shares no window, run or group with the
training data; the new models and the active ensemble are scored on it at the
0.5 and 0.8 thresholds against the FPR <= 5% target. The output folder holds
model_manifest.json (loadable by ModelBundle for an ensemble), metadata.json
and status.json. Nothing is activated here: an administrator confirms that in
the desktop. Runs at low priority with two worker threads, so live detection
keeps its CPU.
"""
import argparse
from collections import Counter, defaultdict
import hashlib
import json
import os
from pathlib import Path
import random
import sys
import time

from ransom_eye.dataset.run_manifest import file_sha256, utc_now
from ransom_eye.features import protocol
from ransom_eye.features.window_builder import FEATURE_NAMES
from ransom_eye.models.experiment import balance_selection
from ransom_eye.models.phase3 import RF_SETTINGS, XGB_SETTINGS, _matrix, _metrics, _read_csv, _records

SCHEMA = 'ransomeye-retrained-models/1'
MODEL_TYPES = {'ensemble': ('rf', 'xgboost'), 'rf': ('rf',), 'xgboost': ('xgboost',)}
THRESHOLDS = (0.5, 0.8)       # the validated Suspicious and Malicious thresholds (D-007)
FPR_TARGET = 0.05
VALIDATION_FRACTION = 0.2
JOBS = 2                      # leave the remaining cores to the monitor


class Cancelled(RuntimeError):
    pass


def write_json(path, value):
    """Atomic replace so the desktop never reads a half-written status."""
    path = Path(path)
    temporary = path.with_name(path.name + '.tmp')
    temporary.write_text(json.dumps(value, indent=2, sort_keys=True, allow_nan=False), encoding='utf-8')
    for attempt in range(20):
        try:
            os.replace(temporary, path)
            return
        except PermissionError:
            if attempt == 19:
                raise
            time.sleep(0.05)


def load_prepared(folder):
    """A prepared dataset (dataset/prepare.py output), hash-checked."""
    folder = Path(folder)
    summary = json.loads((folder / 'summary.json').read_text(encoding='utf-8'))
    accepted = folder / 'accepted.csv'
    if summary.get('feature_names') != list(FEATURE_NAMES) or file_sha256(accepted) != summary.get('accepted_sha256'):
        raise ValueError(f'{folder}: not a prepared dataset, or accepted.csv changed since preparation')
    records = _records(_read_csv(accepted)[1])
    labels = {r['label'] for r in records}
    if labels != {0, 1}:  # D-083: which one it has, in words
        only = {0: 'benign', 1: 'ransomware-like'}.get(next(iter(labels)), 'no') if len(labels) == 1 else 'no'
        raise ValueError(f'{folder}: needs both labels, but it holds {only} windows only')
    return summary, records


def disjoint(training, comparison):
    """The comparison set must be new data: no shared window, run or group."""
    for key in ('window_id', 'run_id', 'group_id'):
        shared = {r[key] for r in training} & {r[key] for r in comparison}
        if shared:
            raise ValueError(f'The comparison set shares {len(shared)} {key.replace("_", " ")}(s) with the training data; '
                             'collect it separately and never train on it')


def split_runs(records, seed):
    """Validation: 20% of runs (at least one) per workflow, as Phase 3; runs never cross."""
    runs = defaultdict(set)
    for record in records:
        runs[record['workflow']].add(record['run_id'])
    validation = set()
    for workflow in sorted(runs):
        ordered = sorted(runs[workflow])
        random.Random(f'{seed}:{workflow}').shuffle(ordered)
        validation.update(ordered[:max(1, round(len(ordered) * VALIDATION_FRACTION))])
    train = [r for r in records if r['run_id'] not in validation]
    held = [r for r in records if r['run_id'] in validation]
    for name, part in (('training', train), ('validation', held)):
        if {r['label'] for r in part} != {0, 1}:
            raise ValueError(f'The {name} part needs both labels. Whole runs are split per workflow (20% of the runs '
                             'of each workflow, at least one, go to validation), and this dataset has too few runs for '
                             'that; add runs to the dataset')
    return train, held


def scores(models, weights, records):
    x = _matrix(records, FEATURE_NAMES)
    result = {name: model.predict_proba(x)[:, 1].tolist() for name, model in models.items()}
    if weights:
        result['ensemble'] = [weights['rf'] * a + weights['xgboost'] * b for a, b in zip(result['rf'], result['xgboost'])]
    return result


def measure(records, predicted):
    """Accuracy, precision, recall, F1 and FPR at both thresholds for every scored model."""
    report = {}
    for name, values in predicted.items():
        report[name] = {}
        for threshold in THRESHOLDS:
            metrics = _metrics(records, values, threshold)
            confusion = metrics['confusion']
            metrics['accuracy'] = (confusion['tp'] + confusion['tn']) / metrics['windows']
            metrics['meets_fpr_target'] = metrics['false_positive_rate'] is not None and metrics['false_positive_rate'] <= FPR_TARGET
            report[name][str(threshold)] = metrics
    return report


def run(dataset, comparison, output, *, model_type='ensemble', created_by, active=None, seed=42, clock=time.monotonic):
    if model_type not in MODEL_TYPES:
        raise ValueError('Model type must be ensemble, rf or xgboost')
    output = Path(output)
    output.mkdir(parents=True, exist_ok=False)
    started = clock()

    def status(phase, message, **extra):
        if (output / 'stop').exists():
            raise Cancelled('Cancelled by an administrator')
        write_json(output / 'status.json', {'phase': phase, 'message': message, 'updated_at': utc_now(),
                                            'elapsed_seconds': round(clock() - started, 1), **extra})
    try:
        status('LOADING', 'Checking the training dataset and the comparison set')
        train_summary, records = load_prepared(dataset)
        comparison_summary, held_out = load_prepared(comparison)
        disjoint(records, held_out)
        # Features measured differently cannot be compared.
        trained_on = protocol.of_configuration(train_summary.get('configuration'))
        compared_on = protocol.of_configuration(comparison_summary.get('configuration'))
        if trained_on != compared_on:
            raise ValueError(f'The training dataset was measured with collection protocol {trained_on} and the '
                             f'comparison set with {compared_on}; use a comparison set collected the same way')
        train, validation = split_runs(records, seed)
        identities = [{'window_id': r['window_id'], 'label': r['label'], 'group_id': r['group_id']} for r in train]
        try:
            chosen, sample_weights, balance = balance_selection(identities, 'benign_downsample', seed)
        except ValueError:
            chosen, sample_weights, balance = balance_selection(identities, 'class_weight', seed)
        by_id = {r['window_id']: r for r in train}
        chosen = [by_id[r['window_id']] for r in chosen]
        import joblib
        import numpy as np
        import sklearn
        import xgboost
        from sklearn.ensemble import RandomForestClassifier
        from xgboost import XGBClassifier
        x, y = _matrix(chosen, FEATURE_NAMES), np.asarray([r['label'] for r in chosen])
        fit = {'sample_weight': np.asarray(sample_weights)} if balance['method'] == 'class_weight' else {}
        models = {}
        for name in MODEL_TYPES[model_type]:
            status('TRAINING', f'Training {"Random Forest" if name == "rf" else "XGBoost"} on {len(chosen)} windows')
            if name == 'rf':
                models[name] = RandomForestClassifier(**RF_SETTINGS, random_state=seed, n_jobs=JOBS).fit(x, y, **fit)
            else:
                models[name] = XGBClassifier(**XGB_SETTINGS, random_state=seed, n_jobs=JOBS, objective='binary:logistic',
                                             eval_metric='logloss', tree_method='hist', device='cpu').fit(x, y, **fit)
        status('EVALUATING', 'Scoring validation and the comparison set')
        validation_scores = scores(models, None, validation)
        weights = None
        if model_type == 'ensemble':
            accuracy = {name: _metrics(validation, values)['balanced_accuracy'] for name, values in validation_scores.items()}
            weights = {name: value / sum(accuracy.values()) for name, value in accuracy.items()}
            validation_scores = scores(models, weights, validation)
        candidate = measure(held_out, scores(models, weights, held_out))
        active_metrics = active_identity = active_skipped = None
        if active:
            from ransom_eye.models.inference import ModelBundle
            bundle = ModelBundle.load(active)  # hash-checked before any pickle is loaded
            active_identity = {'path': str(Path(active).resolve()), 'manifest_sha256': bundle.manifest_sha256,
                               'version': bundle.version, 'collection_protocol': bundle.collection_protocol}
            if bundle.collection_protocol == compared_on:
                active_metrics = measure(held_out, scores({'rf': bundle.rf, 'xgboost': bundle.xgboost},
                                                          bundle.weights, held_out))
            else:
                active_skipped = (f'The active model expects collection protocol {bundle.collection_protocol}; '
                                  f'the comparison set uses {compared_on}, so it was not scored')
        status('SAVING', 'Writing the model files')
        files = {}
        for name, model in models.items():
            path = output / f'main_{name}.joblib'
            joblib.dump(model, path)
            files[path.name] = file_sha256(path)
        manifest = {'schema': SCHEMA, 'decision': 'D-022', 'created_at': utc_now(), 'seed': seed,
                    'collection_protocol': trained_on,
                    'feature_order': list(FEATURE_NAMES), 'rf_settings': RF_SETTINGS, 'xgboost_settings': XGB_SETTINGS,
                    'missing_values': 'NaN passed natively to RF and XGBoost (D-002)',
                    'variants': {'main': {'features': list(FEATURE_NAMES), 'members': list(models),
                                          'ensemble_weights': weights,
                                          'balance': {k: v for k, v in balance.items() if k != 'selected_window_ids'},
                                          'validation_metrics': measure(validation, validation_scores)}},
                    'model_files_sha256': files,
                    'versions': {'numpy': np.__version__, 'sklearn': sklearn.__version__,
                                 'xgboost': xgboost.__version__, 'joblib': joblib.__version__},
                    'implementation_sha256': hashlib.sha256(Path(__file__).read_bytes()).hexdigest()}
        write_json(output / 'model_manifest.json', manifest)
        best = 'ensemble' if weights else MODEL_TYPES[model_type][0]
        metadata = {
            'schema': 'ransomeye-model-version/1', 'version': output.name, 'created_at': manifest['created_at'],
            'created_by': created_by, 'model_type': model_type, 'activatable': model_type == 'ensemble',
            'collection_protocol': trained_on,
            'manifest_sha256': file_sha256(output / 'model_manifest.json'),
            'training_dataset': {'path': str(Path(dataset).resolve()), 'sha256': train_summary['accepted_sha256'],
                                 'windows': len(records), 'runs': len({r['run_id'] for r in records}),
                                 'labels': dict(Counter(str(r['label']) for r in records)),
                                 'train_windows': len(chosen), 'validation_windows': len(validation)},
            'comparison_dataset': {'path': str(Path(comparison).resolve()), 'sha256': comparison_summary['accepted_sha256'],
                                   'windows': len(held_out), 'runs': len({r['run_id'] for r in held_out}),
                                   'labels': dict(Counter(str(r['label']) for r in held_out))},
            'comparison': {'candidate': candidate, 'active': active_metrics, 'active_model': active_identity,
                           'active_skipped': active_skipped},
            'target': {'false_positive_rate_max': FPR_TARGET, 'thresholds': list(THRESHOLDS), 'model': best,
                       'candidate_meets': all(candidate[best][str(t)]['meets_fpr_target'] for t in THRESHOLDS),
                       'active_meets': (None if active_metrics is None else
                                        all(active_metrics['ensemble'][str(t)]['meets_fpr_target'] for t in THRESHOLDS))},
            'note': 'Emulated ransomware behaviour, not live ransomware (D-001). Thresholds stay 0.5 and 0.8 (D-007).'}
        write_json(output / 'metadata.json', metadata)
        status('DONE', 'Finished. Review the comparison, then activate it if you choose.')
        return metadata
    except Cancelled as exc:
        write_json(output / 'status.json', {'phase': 'CANCELLED', 'message': str(exc), 'updated_at': utc_now()})
        raise
    except Exception as exc:
        write_json(output / 'status.json', {'phase': 'FAILED', 'message': f'{type(exc).__name__}: {exc}'[:500],
                                            'updated_at': utc_now()})
        raise


def main(argv=None):
    parser = argparse.ArgumentParser(prog='python -m ransom_eye.models.retrain', description=__doc__,
                                     formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument('--dataset', type=Path, required=True)
    parser.add_argument('--comparison', type=Path, required=True)
    parser.add_argument('--output', type=Path, required=True)
    parser.add_argument('--model-type', choices=tuple(MODEL_TYPES), default='ensemble')
    parser.add_argument('--created-by', required=True)
    parser.add_argument('--active', type=Path)
    parser.add_argument('--seed', type=int, default=42)
    args = parser.parse_args(argv)
    try:
        metadata = run(args.dataset, args.comparison, args.output, model_type=args.model_type,
                       created_by=args.created_by, active=args.active, seed=args.seed)
    except Cancelled:
        return 3
    except Exception as exc:
        print(f'{type(exc).__name__}: {exc}', file=sys.stderr)
        return 1
    print(json.dumps(metadata['target'], indent=2))
    return 0


if __name__ == '__main__':
    raise SystemExit(main())
