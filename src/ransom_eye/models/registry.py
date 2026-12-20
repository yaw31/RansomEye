"""Model versions written by retraining (D-022): listing and the comparison table.

Versions live in <data>/application/models/<version>/ and are never deleted
here. Activation and rollback go through the desktop service, which records
the previously active model so it can be restored.
"""
import json
from pathlib import Path

from ransom_eye.dataset.run_manifest import file_sha256

NAMES = {'ensemble': 'ensemble', 'rf': 'Random Forest', 'xgboost': 'XGBoost'}


def _read(path):
    try:
        return json.loads(Path(path).read_text(encoding='utf-8'))
    except (OSError, ValueError):
        return None


def versions(root):
    """Every version folder, newest first, with its job phase and metadata (None until done)."""
    root = Path(root)
    if not root.is_dir():
        return []
    found = []
    for folder in root.iterdir():
        if folder.is_dir():
            status = _read(folder / 'status.json') or {}
            manifest = _read(folder / 'model_manifest.json') or {}
            main = (manifest.get('variants') or {}).get('main') or {}
            found.append({'version': folder.name, 'path': str(folder), 'phase': status.get('phase', 'UNKNOWN'),
                          'message': status.get('message'), 'metadata': _read(folder / 'metadata.json'),
                          'balance': main.get('balance')})
    return sorted(found, key=lambda v: v['version'], reverse=True)


def _mix(labels):
    labels = labels or {}
    return f"{labels.get('0', 0):,} benign, {labels.get('1', 0):,} ransomware-like"


def data_line(metadata, balance=None):
    """D-078 (user, 18 November): what a version was trained and compared on, with each class counted.

    The dataset and the comparison set keep every window they were collected with, so their two classes differ in
    size. Only the training runs are balanced (D-002): benign windows are downsampled to as many as the
    ransomware-like ones, or weighted when that is not possible. Validation and the comparison set are never
    rebalanced."""
    data, compared = metadata['training_dataset'], metadata['comparison_dataset']
    text = f"Dataset {data['windows']:,} windows ({_mix(data.get('labels'))})"
    after = (balance or {}).get('after')
    if after and (balance or {}).get('method') == 'benign_downsample':
        text += f"; trained on a 50:50 sample: {_mix(after)}"
    elif after:
        text += f"; trained on {_mix(after)}, weighted to count equally"
    elif data.get('train_windows'):
        text += f"; trained on {data['train_windows']:,} of them"
    return text + f". Compared on {compared['windows']:,} windows ({_mix(compared.get('labels'))}), kept as collected."


def activatable(entry):
    """Only a finished, unchanged ensemble may become the live model (D-022)."""
    metadata = entry.get('metadata') or {}
    if entry.get('phase') != 'DONE' or not metadata.get('activatable'):
        return False, 'Only a finished ensemble version can be activated'
    try:
        if file_sha256(Path(entry['path']) / 'model_manifest.json') != metadata.get('manifest_sha256'):
            return False, 'The model manifest changed after training'
    except OSError:
        return False, 'The model files are missing'
    return True, None


def headline(entry):
    """One line for the versions list."""
    metadata = entry.get('metadata')
    if not metadata:
        return f"{entry['version']} · {entry['phase']} · {entry.get('message') or ''}"
    best, target = metadata['target']['model'], metadata['target']
    candidate = metadata['comparison']['candidate'][best]
    fpr = '/'.join(f"{candidate[str(t)]['false_positive_rate']:.3f}" for t in target['thresholds'])
    text = (f"{entry['version']} · {NAMES[metadata['model_type']]} · {metadata['training_dataset']['windows']} windows in its "
            f"dataset · FPR at 0.5/0.8: {fpr} · target {'met' if target['candidate_meets'] else 'not met'}")
    active = metadata['comparison']['active']
    if active:
        fpr = '/'.join(f"{active['ensemble'][str(t)]['false_positive_rate']:.3f}" for t in target['thresholds'])
        text += f" (active model {fpr})"
    return text + ('' if metadata['activatable'] else ' · not activatable')


def comparison_table(metadata, balance=None):
    """The new models next to the active ensemble on the same comparison set."""
    target, data = metadata['target'], metadata['comparison_dataset']
    lines = [f"Version {metadata['version']} · {NAMES[metadata['model_type']]} · created {metadata['created_at']} by {metadata['created_by']}",
             data_line(metadata, balance),
             f"The dataset has {metadata['training_dataset']['runs']} runs; the comparison set has {data['runs']} runs, "
             f"never used for training. Features measured with collection protocol "
             f"{metadata.get('collection_protocol', '0.8.0')}.",
             f"Target: false-positive rate at most {target['false_positive_rate_max']:.0%} at thresholds "
             + ' and '.join(str(t) for t in target['thresholds']) + ' — new model: '
             + ('met' if target['candidate_meets'] else 'not met')
             + ('' if target['active_meets'] is None else '; active model: ' + ('met' if target['active_meets'] else 'not met')),
             '', f"{'Model':<24}{'Threshold':>10}{'Accuracy':>10}{'Precision':>11}{'Recall':>8}{'F1':>8}{'FPR':>8}"]
    groups = [('New', metadata['comparison']['candidate'])]
    if metadata['comparison']['active']:
        groups.append(('Active', metadata['comparison']['active']))
    for who, models in groups:
        for model, by_threshold in models.items():
            for threshold in target['thresholds']:
                m = by_threshold[str(threshold)]
                lines.append(f"{who + ' ' + NAMES[model]:<24}{threshold:>10}{m['accuracy']:>10.3f}{m['precision']:>11.3f}"
                             f"{m['recall']:>8.3f}{m['f1']:>8.3f}{m['false_positive_rate']:>8.3f}")
    if metadata['comparison'].get('active_skipped'):
        lines += ['', metadata['comparison']['active_skipped']]
    lines += ['', metadata['note']]
    return '\n'.join(lines)
