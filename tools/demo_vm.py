"""Before and after a demo run (docs/demo_script.md). In the VM, from C:\\RansomEyeLab\\fyp:

    python tools/demo_vm.py check     is the VM ready for a demo run?
    python tools/demo_vm.py reset     after it: stop the emulator, restore the sandbox, remove the demo folder
    python tools/demo_vm.py corpus    once, with monitoring stopped: grow the sandbox to the demo corpus (D-042)

Both use the default data folder and what setup saved (D-026). The sandbox is
the protected folder, or with the whole computer protected (D-030) the decoy
folder that is an emulator sandbox. `reset` refuses while the monitor runs, so
the restore is never monitored, and restores only an emulator sandbox. It
removes nothing but the demo workload's folder inside the sandbox. Neither
reads password hashes or sessions.
"""
import argparse
import json
import os
from pathlib import Path
import random
import shutil
import sqlite3
import stat
import sys

import psutil

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'src'))
from ransom_eye.application.lifecycle import probe  # noqa: E402
from ransom_eye.dataset.emulator.corpus import FILE_SPECS, _deterministic_content  # noqa: E402
from ransom_eye.dataset.emulator.crypto import MAGIC, is_transformed  # noqa: E402
from ransom_eye.dataset.emulator.decrypt import restore_run  # noqa: E402
from ransom_eye.dataset.emulator.recovery import backup_originals  # noqa: E402
from ransom_eye.dataset.emulator.sandbox import SandboxError, contained, iter_corpus_files, load_sandbox  # noqa: E402
from ransom_eye.desktop.first_run import default_data_dir, documents_folder, model_check  # noqa: E402

DEMO_FOLDER = 'demo_vault'  # the legitimate-encryption workload writes here, inside the sandbox
REPORTS = 'RansomEye demo reports'  # under Documents: outside the data folder (and one protected folder)
# D-042: with 124 files the demo attack could finish in 2.2 s, before the gate confirms a running writer
# (about 2-3 s). With this many it runs for about 10 s, so the pause is shown and most files are saved.
DEMO_CORPUS = 600
CORPUS_SEED = 4242  # the added files' content; existing files are never rewritten


def settings(data):
    db = sqlite3.connect(f'file:{Path(data) / "application" / "security.sqlite3"}?mode=ro', uri=True)
    try:
        return {key: json.loads(value) for key, value in db.execute(
            "SELECT key, value FROM settings WHERE key IN ('agent', 'monitor', 'protection', 'response')")}
    finally:
        db.close()


def emulators():
    """Emulator runs still alive, such as one the response left paused."""
    found = []
    for process in psutil.process_iter(['cmdline']):
        command = process.info['cmdline'] or []
        if any('ransom_eye.dataset.emulator' in part for part in command) and 'run' in command:
            found.append(process)
    return found


def hidden(path):
    return path.is_file() and bool(os.stat(path).st_file_attributes & stat.FILE_ATTRIBUTE_HIDDEN)


def is_sandbox(folder):
    try:
        load_sandbox(folder)
        return True
    except (SandboxError, OSError, ValueError):
        return False


def protected(values):
    """(whole computer?, sandbox, decoy paths) from the saved settings."""
    monitor, setup = values.get('monitor') or {}, values.get('protection') or {}
    if monitor.get('scope') == 'computer':
        folders = [Path(folder) for folder in setup.get('decoy_folders', [])]
        sandbox = next((folder for folder in folders if is_sandbox(folder)), Path('.'))
        return True, sandbox, [Path(path) for path in setup.get('decoys', [])]
    watch = Path(monitor.get('watch_path') or '.')
    return False, watch, [watch / name for name in setup.get('decoys', [])]


def check(data, reports, out=print):
    values = settings(data)
    computer, watch, decoys = protected(values)
    setup, response = values.get('protection') or {}, values.get('response') or {}
    live = probe(values.get('agent')) == 'LIVE'
    failures = []

    def item(ok, text):
        out(('ok    ' if ok else 'FIX   ') + text)
        if not ok:
            failures.append(text)
    item(bool(setup) and (computer or watch.is_dir()),
         'protection set up (D-026) on ' + ('the whole computer (D-030)' if computer else str(watch)))
    item(is_sandbox(watch), ('a decoy folder' if computer else 'the protected folder')
         + f' is an emulator sandbox, so the demo attack can run there ({watch})')
    for path in decoys:
        item(path.is_file() and (hidden(path) or not live),
             f'decoy {path if computer else path.name}: ' + ('hidden' if hidden(path) else 'not hidden; the next monitor start hides it'
                                                             if path.is_file() else 'missing; run setup again'))
    incidents = Path(data) / 'application' / 'incidents.sqlite3'
    if incidents.is_file():  # the monitor adds these when it opens the database; without them reads can stall it
        db = sqlite3.connect(f'file:{incidents}?mode=ro', uri=True)
        try:
            indexes = {row[0] for row in db.execute("SELECT name FROM sqlite_master WHERE type='index'")}
        finally:
            db.close()
        item({'incidents_state', 'incidents_time_state'} <= indexes,
             'incident database indexes in place (start and stop monitoring once to add them)')
    model = response.get('model_dir')
    item(bool(model) and model_check(model) == 'AVAILABLE', f'detection model {model}')
    item(response.get('automatic_response') is True, 'automatic pausing is on')
    left = emulators()
    item(not left, f'no emulator process left ({len(left)} found; run reset)')
    item(not (watch / DEMO_FOLDER).exists(), f'no {DEMO_FOLDER} folder left in the sandbox (run reset)')
    if is_sandbox(watch):
        try:
            count = sum(1 for _ in iter_corpus_files(watch))
        except (SandboxError, OSError):
            count = 0
        item(count >= DEMO_CORPUS, f'demo corpus: {count} files (at least {DEMO_CORPUS}; run corpus with monitoring stopped)')
    Path(reports).mkdir(parents=True, exist_ok=True)
    item(Path(reports).is_dir(), f'report folder {reports}')
    out(f'info  monitor {"running (started at startup)" if live else "stopped"}; the demo starts from either')
    out('READY' if not failures else f'NOT READY ({len(failures)} to fix)')
    return not failures


def reset(data, out=print):
    values = settings(data)
    if probe(values.get('agent')) == 'LIVE':
        out('The monitor is running: stop monitoring in the desktop first, so the restore is not monitored.')
        return False
    for process in emulators():
        try:
            process.kill()
            out(f'stopped emulator process {process.pid}')
        except psutil.NoSuchProcess:
            pass  # the venv launcher exits with its child
    computer, watch, decoys = protected(values)
    ok = True
    if not is_sandbox(watch):
        out(f'{watch} is not an emulator sandbox: nothing restored')
    else:
        try:
            restored, skipped, errors = restore_run(watch)
            out(f'restored {restored}, skipped {skipped}, errors {len(errors)} (the latest emulator run)')
            ok = not errors
        except FileNotFoundError:
            out('no emulator run to restore')
    demo = watch / DEMO_FOLDER
    if demo.is_dir() and demo.resolve().parent == watch.resolve():
        shutil.rmtree(demo)
        out(f'removed {demo}')
    if ok and is_sandbox(watch):
        # Recovery copies now, so the demo run writes none while monitored (D-038).
        copied, kept, _ = backup_originals(watch)
        out(f'recovery copies: {copied} new, {kept} kept')
    for path in decoys:
        out(f'decoy {path if computer else path.name}: ' + ('hidden' if hidden(path) else 'not hidden; the next monitor start hides it'
                                                           if path.is_file() else 'missing; run setup again'))
    return ok


def corpus(data, count=DEMO_CORPUS, out=print):
    """Add synthetic files until the sandbox holds `count` (D-042), with their recovery copies.

    Refused while the monitor runs, while an emulator is left, or while any file is still transformed;
    only new paths are written, so the decoys and the existing corpus stay as they are.
    """
    values = settings(data)
    if probe(values.get('agent')) == 'LIVE':
        out('The monitor is running: stop monitoring in the desktop first, so the new files are not monitored.')
        return False
    if emulators():
        out('An emulator is still running: run reset first.')
        return False
    _, watch, _ = protected(values)
    if not is_sandbox(watch):
        out(f'{watch} is not an emulator sandbox: nothing added')
        return False
    files = list(iter_corpus_files(watch))
    for path in files:
        with path.open('rb') as stream:
            if is_transformed(stream.read(len(MAGIC))):
                out(f'{path.name} is still transformed: run reset first')
                return False
    root, _ = load_sandbox(watch)
    added, index = 0, 0
    sizes = random.Random(CORPUS_SEED)
    while len(files) + added < count:
        template, (lo, hi) = FILE_SPECS[index % len(FILE_SPECS)]
        size = sizes.randint(lo, hi)
        target = root / ('demo_' + template.format(i=index))
        if not target.exists():
            contained(root, target)
            target.parent.mkdir(parents=True, exist_ok=True)
            with target.open('xb') as stream:
                stream.write(_deterministic_content(CORPUS_SEED, index, size))
            added += 1
        index += 1
    copied, kept, _ = backup_originals(watch)
    out(f'demo corpus: {len(files)} files before, {added} added, {len(files) + added} now; '
        f'recovery copies: {copied} new, {kept} kept')
    return True


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument('step', choices=('check', 'reset', 'corpus'))
    parser.add_argument('--data', type=Path, default=None, help='The data folder (default: %%LOCALAPPDATA%%\\RansomEye)')
    args = parser.parse_args(argv)
    data = args.data or default_data_dir()
    ok = (check(data, documents_folder() / REPORTS) if args.step == 'check' else reset(data) if args.step == 'reset'
          else corpus(data))
    return 0 if ok else 1


if __name__ == '__main__':
    sys.exit(main())
