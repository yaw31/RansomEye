"""Investigation Report metrics that ransom_eye.evaluation.metrics does not report (objectives evaluation, D-047).

    python tools/evaluation_extra/objective_metrics.py <runs folder> <output json> [--corpus 600]

From a Phase 5-style batch's saved runs only (nothing live), it adds what the report's evaluation list asks for:
- operational-state frequencies (Benign, Suspicious, Malicious, Unknown) for emulator, benign and idle runs;
- YARA scan latency per window and YARA/hash matches (false positives on benign and idle runs);
- min/median/p95/max for time to detect, time to suspend, response-attempt latency (first Malicious window to the
  suspension) and model-and-fusion time;
- files affected as a number and as a share of the corpus;
- the report's provisional benchmarks per run: response attempt within 10 s of the first Malicious window, and
  fewer than 50 files affected;
- candidate attribution accuracy (suspensions of the activity's own process tree) and suspension outcomes.
Emulator results, not live-ransomware results (D-001).
"""
from collections import Counter
import json
from pathlib import Path
import statistics
import sys

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / 'src'))
from ransom_eye.evaluation.metrics import kept_suspension, read_responses, read_runs, read_windows  # noqa: E402

STATES = ('Benign', 'Suspicious', 'Malicious', 'Unknown')


def stats(values, digits=1):
    values = sorted(v for v in values if isinstance(v, (int, float)))
    if not values:
        return None
    return {'count': len(values), 'min': round(values[0], digits), 'median': round(statistics.median(values), digits),
            'p95': round(values[min(len(values) - 1, int(0.95 * len(values)))], digits), 'max': round(values[-1], digits)}


def per_run(folder):
    windows = read_windows(folder / 'data')
    actions = read_responses(folder / 'data')
    yara = [((w['evidence'].get('detectors') or {}).get('yara') or {}) for w in windows]
    static = [name for w in windows for name in ('hash', 'yara')
              if ((w['evidence'].get('detectors') or {}).get(name) or {}).get('findings')]
    return {'states': Counter(w['state'] for w in windows),
            'yara_ms': [y.get('elapsed_ms') for y in yara],
            'static_matches': Counter(static),
            'model_ms': [(w['evidence'].get('timing') or {}).get('model_and_fusion_ms') for w in windows],
            'attempts': Counter(a['status'] for a in actions if a['action'] == 'suspend')}


def main(root, output, corpus=600):
    root = Path(root)
    runs = read_runs(root)
    extra = {run['run_id']: per_run(root / run['run_id']) for run in runs}
    result = {'source': str(root), 'scope': 'Emulator results, not live-ransomware results (D-001)', 'corpus_files': corpus}

    states = {}
    for kind in ('emulator', 'benign', 'idle'):
        total = sum((extra[r['run_id']]['states'] for r in runs if r['kind'] == kind), Counter())
        n = sum(total.values())
        states[kind] = {'windows': n, **{s: {'windows': total[s], 'share': round(total[s] / n, 4) if n else None} for s in STATES}}
    result['state_frequency'] = states

    benign = [r for r in runs if r['kind'] in ('benign', 'idle')]
    result['static_evidence'] = {
        'yara_scan_ms_per_window': stats([v for r in runs for v in extra[r['run_id']]['yara_ms']]),
        'benign_and_idle_windows': sum(sum(extra[r['run_id']]['states'].values()) for r in benign),
        'benign_and_idle_windows_with_a_match': dict(sum((extra[r['run_id']]['static_matches'] for r in benign), Counter())),
        'emulator_windows_with_a_match': dict(sum((extra[r['run_id']]['static_matches'] for r in runs
                                                   if r['kind'] == 'emulator'), Counter()))}

    emulator = [r for r in runs if r['kind'] == 'emulator']
    rows, everything = [], {'detect': [], 'suspend': [], 'response': [], 'files': []}
    for profile in sorted({r['activity'] for r in emulator}):
        group = [r for r in emulator if r['activity'] == profile]
        detect, suspend, response, files, within10, under50 = [], [], [], [], 0, 0
        for run in group:
            kept = kept_suspension(run)
            detect.append(run['first_malicious_after_s'])
            files.append(run['files_lost'])
            under50 += run['files_lost'] < 50
            if kept:
                suspend.append(kept['after_s'])
                if run['first_malicious_after_s'] is not None:
                    gap = round(kept['after_s'] - run['first_malicious_after_s'], 1)
                    response.append(gap)
                    within10 += gap <= 10
        for key, values in (('detect', detect), ('suspend', suspend), ('response', response), ('files', files)):
            everything[key] += values
        rows.append({'profile': profile, 'runs': len(group),
                     'detected': sum(v is not None for v in detect), 'suspended': len(suspend),
                     'time_to_detect_s': stats(detect), 'time_to_suspend_s': stats(suspend),
                     'response_attempt_latency_s': stats(response), 'files_affected': stats(files, 0),
                     'files_affected_share_median': round(statistics.median(files) / corpus, 3) if files else None,
                     'benchmark_response_within_10s': f'{within10} of {len(group)}',
                     'benchmark_under_50_files': f'{under50} of {len(group)}'})
    suspensions = [s for r in emulator for s in r['suspensions']]
    attempts = sum((extra[r['run_id']]['attempts'] for r in emulator), Counter())
    result['emulator'] = {
        'runs': len(emulator), 'profiles': rows,
        'overall': {'time_to_detect_s': stats(everything['detect']), 'time_to_suspend_s': stats(everything['suspend']),
                    'response_attempt_latency_s': stats(everything['response']),
                    'files_affected': stats(everything['files'], 0),
                    'benchmark_response_within_10s': sum(1 for v in everything['response'] if v <= 10),
                    'benchmark_under_50_files': sum(1 for v in everything['files'] if v < 50)},
        'attribution': {'suspensions': len(suspensions),
                        'right_process': sum(not s['wrong_process'] for s in suspensions),
                        'accuracy': round(sum(not s['wrong_process'] for s in suspensions) / len(suspensions), 3)
                        if suspensions else None},
        'suspension_attempt_outcomes': dict(attempts),
        'detected_runs': sum(r['first_malicious_after_s'] is not None for r in emulator),
        'suspended_runs': sum(kept_suspension(r) is not None for r in emulator)}
    result['benign_suspensions'] = sum(len(r['suspensions']) for r in benign)
    result['model_and_fusion_ms_per_window'] = stats([v for r in runs for v in extra[r['run_id']]['model_ms']])
    Path(output).write_text(json.dumps(result, indent=2), encoding='utf-8')
    return result


if __name__ == '__main__':
    args = sys.argv[1:]
    corpus = int(args[args.index('--corpus') + 1]) if '--corpus' in args else 600
    data = main(args[0], args[1], corpus)
    print(json.dumps({k: data[k] for k in ('state_frequency', 'static_evidence', 'benign_suspensions',
                                           'model_and_fusion_ms_per_window')}, indent=1))
    print(json.dumps(data['emulator']['overall'], indent=1), json.dumps(data['emulator']['attribution']))
    for row in data['emulator']['profiles']:
        print(f"{row['profile']:<22} resp<=10s {row['benchmark_response_within_10s']:<7} <50 files {row['benchmark_under_50_files']:<7}"
              f" suspend med {(row['time_to_suspend_s'] or {}).get('median')} files med {(row['files_affected'] or {}).get('median')}")
