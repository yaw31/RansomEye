"""Visible, harmless compression job for the existing pause/resume workflow.

Only generated inputs are read. Outputs are ordinary, lossless gzip archives.
Optional injected lab clues are explicit demo controls, not natural benign
evidence. This program never requests suspension or changes detector policy.
"""
import argparse
import gzip
import json
import os
from pathlib import Path
import subprocess
import sys
import time
import tkinter as tk
from tkinter import messagebox, ttk
import uuid

from . import benign_helper, clues_v3 as clues, core, v3

SCHEMA = 'ransomeye-benign-resume-demo/1'
MANIFEST = 'benign-demo.json'
COUNT = 24
SIZE_KIB = 2048
MAX_WRITES = 600
INTERVAL_MS = 100
DEFAULT_MODE = 'known_file'
MODES = {'Manual pause after lab alert (lab hash)': 'known_file',
         'Automatic pause candidate (lab note)': 'note',
         'Ordinary compression only (no clue)': 'none'}


def archive_name(index):
    return f'archives/generated_{index:04d}.gz'


def _packed(data):
    return gzip.compress(data, compresslevel=1, mtime=0)


def prepare(root):
    core.require_vm()
    result = core.prepare(root, count=COUNT, size_kib=SIZE_KIB, seed=1101)
    root, state, inventory = core.load(root)
    with core.operation(state):
        core.checked(root, 'archives').mkdir()
        core.checked(state, 'benign-archives').mkdir()
        entries = []
        for index, entry in enumerate(inventory['files']):
            data = _packed(core.checked(state / 'originals', entry['path']).read_bytes())
            name = archive_name(index)
            # Empty placeholders reserve the closed output inventory. Every
            # later write is either these bytes or a prefix left by interruption.
            core._write_new(core.checked(root, name), b'')
            core._write_new(core.checked(state, f'benign-archives/{index:04d}.bin'), data)
            entries.append(dict(path=name, sha256=core.digest(data), bytes=len(data)))
        value = dict(schema=SCHEMA, sandbox_id=inventory['id'], archives=entries,
                     implementation_sha256=core.digest(Path(__file__).read_bytes()))
        raw = core._json_bytes(value)
        core._write_new(core.checked(state, MANIFEST), raw)
        marker = json.loads(core.checked(root, core.MARKER).read_bytes())
        marker['benign_demo_sha256'] = core.digest(raw)
        core._save(root, core.MARKER, marker)
        # D-070: the compiled helper for the trust list, built now while monitoring is stopped. Optional: the
        # Python writer still works if Windows refuses the build.
        try:
            helper = dict(helper=str(benign_helper.build(root, state, COUNT)))
        except (core.Refused, OSError, subprocess.SubprocessError) as exc:
            helper = dict(helper=None, helper_error=str(exc))
    return dict(result, purpose='Harmless compression and visible pause/resume demonstration', **helper)


def load(root, *, current_code=False):
    root, state, inventory = core.load(root)
    try:
        raw = core.checked(state, MANIFEST).read_bytes()
        value = json.loads(raw)
        marker = json.loads(core.checked(root, core.MARKER).read_bytes())
        if (value['schema'] != SCHEMA or value['sandbox_id'] != inventory['id']
                or marker.get('benign_demo_sha256') != core.digest(raw)
                or len(value['archives']) != len(inventory['files'])
                or any(e['path'] != archive_name(i) for i, e in enumerate(value['archives']))):
            raise core.Refused('The benign demo inventory failed verification.')
        if current_code and value['implementation_sha256'] != core.digest(Path(__file__).read_bytes()):
            raise core.Refused('Demo code changed. Restore remains available; prepare a new folder.')
    except (OSError, KeyError, TypeError, ValueError) as exc:
        raise core.Refused('A complete prepared benign demo and its recovery folder are required.') from exc
    return root, state, inventory, value


def _outputs(root, state, inventory, value):
    outputs = []
    for index, (source, entry) in enumerate(zip(inventory['files'], value['archives'])):
        original = core.checked(state / 'originals', source['path']).read_bytes()
        if core.digest(original) != source['sha256']:
            raise core.Refused('A recovery original failed verification.')
        # Preserved gzip bytes keep recovery independent of later code or
        # compression-library changes.
        data = core.checked(state, f'benign-archives/{index:04d}.bin').read_bytes()
        if len(data) != entry['bytes'] or core.digest(data) != entry['sha256']:
            raise core.Refused('The expected archive failed verification.')
        target = core.checked(root, entry['path'])
        if target.exists() and (not target.is_file() or not data.startswith(target.read_bytes())):
            raise core.Refused('An archive was changed by another writer; preserve it for review.')
        outputs.append((target, data))
    return outputs


def workload(root, mode=DEFAULT_MODE):
    """One bounded archive update per next(); the GUI and writer share a PID."""
    core.require_vm()
    if mode not in MODES.values():
        raise core.Refused('Choose a supported laboratory clue mode.')
    root, state, inventory, value = load(root, current_code=True)
    with core.operation(state):
        core._originals(root, state, inventory, clean=True)
        outputs = _outputs(root, state, inventory, value)
        run_id = str(uuid.uuid4())
        record = dict(schema=SCHEMA, run_id=run_id, pid=os.getpid(), mode=mode,
                      started_at_utc=core.utc_now(), archives_written=0, write_bytes=0,
                      detection_result='not_evaluated', outcome='running')
        record_name = f'runs/benign-{run_id}.json'
        core._save(state, record_name, record)
        with core.checked(state, f'runs/benign-{run_id}.jsonl').open('xb') as stream:
            def journal(event):
                stream.write((json.dumps(dict(event, at_utc=core.utc_now())) + '\n').encode())
                stream.flush()
                os.fsync(stream.fileno())
            options = {k: k == mode for k in clues.SWITCHES}
            try:
                session = clues.Session(root, state, inventory, options, run_id, journal)
                session.prepare()
                for index in range(MAX_WRITES):
                    if index == 24 and mode != 'none':
                        session.perform(mode, index)
                    slot = index % len(outputs)
                    target, expected = outputs[slot]
                    entry = inventory['files'][slot]
                    original = core.checked(root, entry['path']).read_bytes()
                    if core.digest(original) != entry['sha256']:
                        raise core.Refused('A generated input changed during the run.')
                    data = _packed(original)
                    if data != expected:
                        raise core.Refused('Compression output changed; prepare a new scenario after Restore.')
                    core._plain(target)
                    if target.exists() and not data.startswith(target.read_bytes()):
                        raise core.Refused('An archive changed during the run.')
                    journal(dict(kind='archive', phase='before_write', path=str(target)))
                    # Same process as the visible counter; no encryption and no
                    # input-file replacement, deletion, or external file access.
                    with target.open('wb') as destination:
                        destination.write(data)
                        destination.flush()
                        os.fsync(destination.fileno())
                    record['archives_written'] += 1
                    record['write_bytes'] += len(data)
                    journal(dict(kind='archive', phase='completed', path=str(target), bytes=len(data)))
                    yield dict(record)
                record['outcome'] = 'complete'
            except (GeneratorExit, KeyboardInterrupt):
                record['outcome'] = 'stopped'
                raise
            except Exception as exc:
                record.update(outcome='error', error=str(exc))
                raise
            finally:
                record['finished_at_utc'] = core.utc_now()
                core._save(state, record_name, record)


def helper_workload(root, mode=DEFAULT_MODE):
    """D-070: the compiled helper writes the archives in its own process; this process adds the chosen clue once the
    helper has rewritten every archive (its 24th update, where the Python writer adds it) and watches the helper. One
    tick per next(). Stop (close) ends the helper, even a paused one.

    The clue waits for the helper's own writes, not for a number of ticks: in the VM (11 November) the helper took
    about 7 s to start, so a note after 2.4 s came before any writing and the pause gate never saw both together."""
    core.require_vm()
    if mode not in MODES.values():
        raise core.Refused('Choose a supported laboratory clue mode.')
    root, state, inventory, value = load(root, current_code=True)
    with core.operation(state):
        core._originals(root, state, inventory, clean=True)
        slots = [target for target, _ in _outputs(root, state, inventory, value)]
        if not benign_helper.exe_path(state).is_file():
            raise core.Refused('This folder has no compiled helper. Restore, then prepare a new folder.')
        run_id = str(uuid.uuid4())
        record = dict(schema=SCHEMA, run_id=run_id, writer='compiled helper', pid=None, mode=mode,
                      started_at_utc=core.utc_now(), ticks=0, detection_result='not_evaluated', outcome='running')
        record_name = f'runs/benign-{run_id}.json'
        core._save(state, record_name, record)
        with core.checked(state, f'runs/benign-{run_id}.jsonl').open('xb') as stream:
            def journal(event):
                stream.write((json.dumps(dict(event, at_utc=core.utc_now())) + '\n').encode())
                stream.flush()
                os.fsync(stream.fileno())
            options = {k: k == mode for k in clues.SWITCHES}
            process = None
            try:
                session = clues.Session(root, state, inventory, options, run_id, journal)
                session.prepare()
                launched = time.time_ns()
                process = benign_helper.launch(state)
                record['pid'] = process.pid
                journal(dict(kind='helper', phase='started', pid=process.pid))
                core._save(state, record_name, record)
                while True:
                    record['ticks'] += 1
                    if (mode != 'none' and 'clue_at_tick' not in record
                            and all(slot.stat().st_mtime_ns >= launched for slot in slots)):
                        session.perform(mode, record['ticks'])
                        record['clue_at_tick'] = record['ticks']
                        core._save(state, record_name, record)
                    code = process.poll()
                    if code is not None:
                        journal(dict(kind='helper', phase='exit', returncode=code))
                        record.update(outcome='complete' if code == 0 else 'error', returncode=code)
                        return
                    yield dict(record)
            except (GeneratorExit, KeyboardInterrupt):
                record['outcome'] = 'stopped'
                raise
            except Exception as exc:
                record.update(outcome='error', error=str(exc))
                raise
            finally:
                if process is not None and process.poll() is None:
                    benign_helper.stop_owned(state)
                    journal(dict(kind='helper', phase='ended by Stop'))
                record['finished_at_utc'] = core.utc_now()
                core._save(state, record_name, record)


def restore(root):
    core.require_vm()
    root, state, inventory, value = load(root)  # No current-code requirement.
    with core.operation(state):
        benign_helper.stop_owned(state)  # D-070: a helper left running (or paused) is ended first
        outputs = _outputs(root, state, inventory, value)
        # Reset only the reserved generated archives. This is retryable after
        # an interrupted write and leaves unrelated, later-added files alone.
        for target, _ in outputs:
            if target.exists():
                core._overwrite(target, b'')
    result = v3.restore(root)  # Includes owned note/hash cleanup, never changes v3 code.
    return dict(result, archives_reset=len(outputs))


class App:
    def __init__(self, window, root):
        self.window, self.worker, self.callback = window, None, None
        self.ticks = 0
        self.root = tk.StringVar(value=str(root))
        self.mode = tk.StringVar(value=next(label for label, mode in MODES.items() if mode == DEFAULT_MODE))
        self.counter = tk.StringVar(value='0')
        self.progress = tk.StringVar(value='No archive updates yet.')
        self.status = tk.StringVar(value='Stop monitoring, then Prepare a new folder.')
        window.title(f'Benign compression demo — PID {os.getpid()}')
        window.geometry('780x570')
        window.minsize(720, 520)
        frame = ttk.Frame(window, padding=20)
        frame.pack(fill='both', expand=True)
        ttk.Label(frame, text='Benign compression demo', font=('Segoe UI', 22, 'bold')).pack(anchor='w')
        ttk.Label(frame, text=f'Program PID: {os.getpid()}  •  Counter and file writer are the same process').pack(anchor='w', pady=8)
        ttk.Label(frame, textvariable=self.counter, font=('Consolas', 46, 'bold')).pack(anchor='w')
        ttk.Label(frame, text='This counter freezes during an OS pause and continues after Resume.').pack(anchor='w')
        ttk.Label(frame, textvariable=self.progress).pack(anchor='w', pady=8)
        self.path_entry = ttk.Entry(frame, textvariable=self.root)
        self.path_entry.pack(fill='x', pady=(10, 5))
        self.mode_box = ttk.Combobox(frame, textvariable=self.mode, values=list(MODES), state='readonly')
        self.mode_box.pack(fill='x', pady=5)
        # D-070: python.exe can never be trusted (D-017), so the trust list needs the compiled helper as the writer.
        self.use_helper = tk.BooleanVar(value=False)
        self.helper_box = ttk.Checkbutton(frame, variable=self.use_helper,
                                          text='Writer: the compiled helper (BenignArchiver.exe), which the trust list can trust')
        self.helper_box.pack(anchor='w', pady=5)
        bar = ttk.Frame(frame)
        bar.pack(fill='x', pady=10)
        self.buttons = {}
        for title, action in [('Prepare', self.prepare), ('Start activity', self.start),
                              ('Stop activity', self.stop), ('Restore', self.restore)]:
            button = ttk.Button(bar, text=title, command=action)
            button.pack(side='left', padx=(0, 6))
            self.buttons[title] = button
        ttk.Label(frame, textvariable=self.status, wraplength=710).pack(anchor='w', pady=8)
        ttk.Label(frame, text='Generated files only. Gzip compression preserves the inputs.\n'
                  'Default mode raises a lab alert; choose Pause program… in RansomEye and confirm this PID.\n'
                  'Trust list: tick the compiled helper, add its BenignArchiver.exe on the Trust list, use the lab note.\n'
                  'Resume in RansomEye → Response → Resume selected program, then confirm.\n'
                  'A frozen window alone does not prove RansomEye paused it; check its PID and response record.',
                  wraplength=710).pack(anchor='w', pady=8)
        window.protocol('WM_DELETE_WINDOW', self.close)
        self.set_running(False)
        self.pulse()

    def set_running(self, running):
        self.path_entry.configure(state='disabled' if running else 'normal')
        self.mode_box.configure(state='disabled' if running else 'readonly')
        self.helper_box.configure(state='disabled' if running else 'normal')
        for name, button in self.buttons.items():
            button.configure(state=('normal' if running else 'disabled') if name == 'Stop activity'
                             else ('disabled' if running else 'normal'))

    def prepare(self):
        try:
            result = prepare(self.root.get())
            helper = (f"Helper for the trust list: {result['helper']}" if result.get('helper')
                      else f"The helper was not built: {result.get('helper_error')}")
            self.status.set(f"Prepared {result['files']} generated inputs. Start RansomEye monitoring, then Start activity. "
                            + helper)
        except (core.Refused, OSError) as exc:
            self.status.set(str(exc))

    def start(self):
        if self.worker is not None:
            return
        job = helper_workload if self.use_helper.get() else workload
        try:
            self.worker = job(self.root.get(), MODES[self.mode.get()])
            first = next(self.worker)
        except (core.Refused, OSError, StopIteration) as exc:
            self.worker = None
            self.status.set(f'Could not start: {exc}' if str(exc) else 'The helper ended at once; see its folder.')
            return
        self.set_running(True)
        self.show(first)
        self.status.set('The compiled helper writes the archives in its own window; match its PID in RansomEye.'
                        if first.get('writer') else
                        'Writing generated gzip archives. Review alerts in RansomEye; match the PID above.')

    def show(self, value):
        if value.get('writer'):
            self.progress.set(f"Helper PID {value['pid']} is writing (its own window shows its counter)"
                              + ('; lab clue added' if 'clue_at_tick' in value else ''))
        else:
            self.progress.set(f"Archive updates: {value['archives_written']} / {MAX_WRITES}   "
                              f"Bytes written: {value['write_bytes']:,}")

    def pulse(self):
        self.ticks += 1
        self.counter.set(f'{self.ticks:,}')
        if self.worker is not None:
            try:
                self.show(next(self.worker))
            except StopIteration:
                self.worker = None
                self.set_running(False)
                self.status.set('Archive activity finished (or the helper window was closed). Stop monitoring before Restore.')
            except Exception as exc:
                self.worker = None
                self.set_running(False)
                self.status.set(f'Activity stopped: {exc}')
        # Work is bounded by iterations, not elapsed wall time. Minutes spent
        # suspended do not exhaust the workload or close the demo window.
        self.callback = self.window.after(INTERVAL_MS, self.pulse)

    def stop(self):
        if self.worker is not None:
            self.worker.close()
            self.worker = None
        self.set_running(False)
        self.status.set('Activity stopped; counter still running. Stop monitoring before Restore.')

    def restore(self):
        if not messagebox.askokcancel('Restore demo files', 'Stop RansomEye monitoring first. Restore this demo?', parent=self.window):
            return
        try:
            result = restore(self.root.get())
            self.status.set(f"Restore: {result['verified']} inputs verified, {result['errors']} errors; archives reset and lab clues removed.")
        except (core.Refused, OSError) as exc:
            self.status.set(str(exc))

    def close(self):
        self.stop()
        if self.callback is not None:
            self.window.after_cancel(self.callback)
        self.window.destroy()


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('command', nargs='?', choices=('gui', 'prepare', 'restore'), default='gui')
    parser.add_argument('--root', type=Path, default=core.SANDBOX_PARENT / 'benign-resume-demo')
    args = parser.parse_args(argv)
    try:
        core.require_vm()
        if args.command == 'gui':
            window = tk.Tk()
            App(window, args.root)
            window.mainloop()
        else:
            result = prepare(args.root) if args.command == 'prepare' else restore(args.root)
            print(json.dumps(result, indent=2))
        return 0
    except (core.Refused, OSError) as exc:
        print(f'Refused: {exc}', file=sys.stderr)
        return 1


if __name__ == '__main__':
    sys.exit(main())
