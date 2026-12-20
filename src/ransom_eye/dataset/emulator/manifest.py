"""Bridge between emulator run manifests and the collector's RunManifest format.

When the emulator finishes a run it writes its own manifest beside the sandbox
(<sandbox>.state/manifests/<run_id>.json; older sandboxes kept it inside, in
manifests/). This module converts that into the dataset-level
run record expected by the training pipeline, so emulator windows appear in
the same CSV as benign collector windows with matching columns.
"""
import json
from pathlib import Path

from ..run_manifest import RUN_COLUMNS
from .sandbox import find_run_file, manifest_dirs


def emulator_run_columns(emulator_manifest):
    """Return a dict matching RUN_COLUMNS for one emulator run."""
    run_id = emulator_manifest['run_id']
    profile = emulator_manifest.get('profile', 'unknown')
    return dict(zip(RUN_COLUMNS, (
        run_id,
        'emulator',
        1,
        f'emulator:{profile}:{run_id}',
        'ransomeye_emulator',
        profile,
    )))


def load_emulator_manifest(sandbox_root, run_id):
    """Load one emulator run manifest (state folder first, then the sandbox)."""
    manifest_path = find_run_file(Path(sandbox_root), f'{run_id}.json')
    if manifest_path is None:
        raise FileNotFoundError(f'MANIFEST_NOT_FOUND:{run_id}')
    return json.loads(manifest_path.read_text(encoding='utf-8'))


def list_emulator_runs(sandbox_root):
    """List all run IDs found in either manifests directory."""
    finished, journalled = set(), set()
    for manifests_dir in manifest_dirs(Path(sandbox_root)):
        if not manifests_dir.is_dir():
            continue
        finished |= {p.stem for p in manifests_dir.glob('*.json')}
        # A run stopped before its final manifest is known only by its journal.
        journalled |= {p.name[:-len('.journal.jsonl')] for p in manifests_dir.glob('*.journal.jsonl')}
    return sorted(finished | journalled)
