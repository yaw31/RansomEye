"""Learning curve: does more training data, or more kinds of behaviour, improve the model? (user, 18 November 2026)

    python tools/evaluation_extra/learning_curve.py [--dataset <prepared>] [--comparison <prepared>]

Uses the Models page's own training (models/retrain.py): 20% of each workflow's runs for validation, the rest for
training, benign windows downsampled to 50:50 in training only (D-002), the validation-weighted ensemble, and scoring
on a separately collected comparison set at 0.5 and 0.8. Training runs are subsampled whole (25/50/75/100% per
workflow, at least one run each). A last variant keeps every training window with class weights. Nothing is saved
or activated; one JSON line per variant is printed. Defaults: the D-038 dataset and comparison set 3.
Results: docs/results/learning_curve_20261118.md.
"""
import argparse
from collections import Counter, defaultdict
import json
from pathlib import Path
import random
import sys
import time

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / 'src'))
import numpy as np  # noqa: E402

from ransom_eye.features.window_builder import FEATURE_NAMES  # noqa: E402
from ransom_eye.models.experiment import balance_selection  # noqa: E402
from ransom_eye.models.retrain import (JOBS, RF_SETTINGS, XGB_SETTINGS, _matrix, _metrics, load_prepared,  # noqa: E402
                                       measure, scores, split_runs)

SEED = 42
VARIANTS = (('25% of runs', 0.25, 'benign_downsample'), ('50% of runs', 0.5, 'benign_downsample'),
            ('75% of runs', 0.75, 'benign_downsample'), ('100% of runs', 1.0, 'benign_downsample'),
            ('100%, class weights', 1.0, 'class_weight'))


def subsample(train, fraction):
    """Whole runs, per workflow, at least one each: groups never split."""
    runs = defaultdict(set)
    for record in train:
        runs[record['workflow']].add(record['run_id'])
    keep = set()
    for workflow in sorted(runs):
        ordered = sorted(runs[workflow])
        random.Random(f'curve:{SEED}:{workflow}').shuffle(ordered)
        keep.update(ordered[:max(1, round(len(ordered) * fraction))])
    return [record for record in train if record['run_id'] in keep]


def fit(train, validation, method):
    from sklearn.ensemble import RandomForestClassifier
    from xgboost import XGBClassifier
    identities = [{'window_id': r['window_id'], 'label': r['label'], 'group_id': r['group_id']} for r in train]
    chosen, weights, _ = balance_selection(identities, method, SEED)
    by_id = {r['window_id']: r for r in train}
    chosen = [by_id[r['window_id']] for r in chosen]
    x, y = _matrix(chosen, FEATURE_NAMES), np.asarray([r['label'] for r in chosen])
    extra = {'sample_weight': np.asarray(weights)} if method == 'class_weight' else {}
    models = {'rf': RandomForestClassifier(**RF_SETTINGS, random_state=SEED, n_jobs=JOBS).fit(x, y, **extra),
              'xgboost': XGBClassifier(**XGB_SETTINGS, random_state=SEED, n_jobs=JOBS, objective='binary:logistic',
                                       eval_metric='logloss', tree_method='hist', device='cpu').fit(x, y, **extra)}
    accuracy = {name: _metrics(validation, values)['balanced_accuracy']
                for name, values in scores(models, None, validation).items()}
    return models, {name: value / sum(accuracy.values()) for name, value in accuracy.items()}, \
        Counter(str(r['label']) for r in chosen)


def recall_by_workflow(models, weights, held_out, threshold=0.8):
    values = scores(models, weights, held_out)['ensemble']
    hit, total = Counter(), Counter()
    for record, value in zip(held_out, values):
        if record['label'] == 1:
            total[record['workflow']] += 1
            hit[record['workflow']] += value >= threshold
    return {workflow: round(hit[workflow] / total[workflow], 3) for workflow in sorted(total)}


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument('--dataset', type=Path, default=ROOT / 'data' / 'd038_full_20261029' / 'd038_full_prepared')
    parser.add_argument('--comparison', type=Path,
                        default=ROOT / 'data' / 'comparison_20261030' / 'comparison3_prepared')
    args = parser.parse_args(argv)
    _, records = load_prepared(args.dataset)
    _, held_out = load_prepared(args.comparison)
    train_all, validation = split_runs(records, SEED)
    print(json.dumps({'training_part': Counter(str(r['label']) for r in train_all),
                      'validation': Counter(str(r['label']) for r in validation),
                      'comparison': Counter(str(r['label']) for r in held_out)}), flush=True)
    for name, fraction, method in VARIANTS:
        started = time.monotonic()
        models, weights, used = fit(subsample(train_all, fraction), validation, method)
        result = measure(held_out, scores(models, weights, held_out))['ensemble']
        row = {'variant': name, 'trained_windows': sum(used.values()), 'benign': used['0'], 'ransomware_like': used['1'],
               **{f'{key}@{t}': round(result[t][key], 4) for t in ('0.5', '0.8')
                  for key in ('false_positive_rate', 'recall', 'precision')},
               'seconds': round(time.monotonic() - started)}
        if fraction == 1.0:
            row['recall@0.8_by_profile'] = recall_by_workflow(models, weights, held_out)
        print(json.dumps(row), flush=True)


if __name__ == '__main__':
    main()
