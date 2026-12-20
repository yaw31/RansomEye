"""Demo controller: saved scenarios, an owned worker, and explicit report export."""
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import tkinter as tk
from tkinter import filedialog, messagebox, ttk

import psutil

from . import core, v2, v3
from .family_profiles import FAMILIES
from .gui import stop_worker


class App:
    def __init__(self, window):
        self.window = window
        self.worker = self.worker_created = self.capture = None
        self.action = self.export_path = self.poll_id = None
        self.close_when_done = False
        self.controls = []
        self.labels = {f"{item['family']} — inspired": key for key, item in FAMILIES.items()}
        self.family = tk.StringVar(value=next(label for label, key in self.labels.items() if key == 'gentlemen-inspired'))
        self.root = tk.StringVar(value=str(core.SANDBOX_PARENT / 'family-v3-gentlemen'))
        self.auto_root = self.root.get()
        self.corpus = tk.StringVar(value='mixed')
        self.count = tk.StringVar(value='48')
        self.seed = tk.StringVar(value='3401')
        self.seconds = tk.StringVar(value='30')
        self.note = tk.BooleanVar(value=True)
        self.clue_vars = {'note': self.note, **{k: tk.BooleanVar(value=False) for k in v3.clues.SWITCHES if k != 'note'}}
        self.state = tk.StringVar(value='Choose a family and prepare a NEW sandbox with monitoring stopped.')
        self.detail = tk.StringVar()
        window.title('RansomEye • Five-family simulator ' + v3.VERSION)
        window.geometry('980x820')
        window.minsize(860, 760)
        frame = ttk.Frame(window, padding=20)
        frame.pack(fill='both', expand=True)
        frame.columnconfigure(1, weight=1)
        frame.rowconfigure(13, weight=1)
        ttk.Label(frame, text='Family behaviour simulator · ' + v3.VERSION, font=('Segoe UI', 21, 'bold')).grid(
            row=0, column=0, columnspan=3, sticky='w', pady=(0, 6))
        ttk.Label(frame, text='Five documented file behaviours · Generated Windows VM files only · Verified recovery',
                  wraplength=800).grid(row=1, column=0, columnspan=3, sticky='w', pady=(0, 12))
        ttk.Label(frame, text='Family inspiration').grid(row=2, column=0, sticky='w')
        self.family_combo = ttk.Combobox(frame, textvariable=self.family, values=list(self.labels), state='readonly')
        self.family_combo.grid(row=2, column=1, columnspan=2, sticky='ew', padx=(14, 0))
        self.family_combo.bind('<<ComboboxSelected>>', self.family_changed)
        self.controls.append((self.family_combo, 'readonly'))
        self.detail_label = ttk.Label(frame, textvariable=self.detail, wraplength=800, justify='left')
        self.detail_label.grid(row=3, column=0, columnspan=3, sticky='ew', pady=(10, 12))
        self._field(frame, 4, 'New sandbox folder', self.root)
        ttk.Label(frame, text='File sizes').grid(row=5, column=0, sticky='w', pady=4)
        combo = ttk.Combobox(frame, textvariable=self.corpus, values=list(v2.CORPORA), state='readonly')
        combo.grid(row=5, column=1, columnspan=2, sticky='ew', padx=(14, 0), pady=4)
        self.controls.append((combo, 'readonly'))
        self._field(frame, 6, 'Generated files (1–1000)', self.count)
        self._field(frame, 7, 'Seed', self.seed)
        self._field(frame, 8, 'Run limit (1–300 seconds)', self.seconds)
        clue_frame = ttk.LabelFrame(frame, text='Optional laboratory clues', padding=6)
        clue_frame.grid(row=9, column=0, columnspan=3, sticky='ew', pady=(7, 8))
        for index, (key, label) in enumerate(v3.clues.LABELS.items()):
            check = ttk.Checkbutton(clue_frame, text=label, variable=self.clue_vars[key])
            check.grid(row=index // 2, column=index % 2, sticky='w', padx=(0, 22))
            self.controls.append((check, 'normal'))
        ttk.Label(frame, text='Mixed sizes: 16, 64, 256 and 2048 KiB. Total is limited to 256 MiB.\n'
                  'Clues are lab controls. Check detection and pausing in RansomEye. Decoy uses d026.',
                  wraplength=800).grid(row=10, column=0, columnspan=3, sticky='w', pady=(0, 10))
        buttons = ttk.Frame(frame)
        buttons.grid(row=11, column=0, columnspan=3, sticky='w')
        for text, action in [('Preview', 'preview'), ('Prepare', 'prepare'), ('Run saved', 'run'),
                             ('Restore', 'restore'), ('Save JSON', 'json'), ('Save CSV', 'csv')]:
            button = ttk.Button(buttons, text=text, command=lambda a=action: self.start(a))
            button.pack(side='left', padx=(0, 6))
            self.controls.append((button, 'normal'))
        self.stop_button = ttk.Button(buttons, text='Stop', command=self.stop, state='disabled')
        self.stop_button.pack(side='left')
        ttk.Label(frame, textvariable=self.state, wraplength=800).grid(
            row=12, column=0, columnspan=3, sticky='w', pady=10)
        self.output = tk.Text(frame, height=8, wrap='word', state='disabled', font=('Consolas', 10))
        self.output.grid(row=13, column=0, columnspan=3, sticky='nsew')
        footer = ttk.Label(frame, text='Prepare → start RansomEye monitoring → Run saved.\n'
                           'Afterwards: stop monitoring → Stop the worker → save reports → Restore.\n'
                           'Family names describe selected file effects; these are not live ransomware samples.',
                           wraplength=800)
        footer.grid(row=14, column=0, columnspan=3, sticky='w', pady=(10, 0))
        window.bind('<Configure>', self.resize)
        window.protocol('WM_DELETE_WINDOW', self.close)
        self.family_changed()
        self.poll_id = window.after(250, self.poll)

    def resize(self, event):
        if event.widget == self.window:
            self.detail_label.configure(wraplength=max(400, event.width - 50))

    def _field(self, frame, row, text, variable):
        ttk.Label(frame, text=text).grid(row=row, column=0, sticky='w', pady=4)
        field = ttk.Entry(frame, textvariable=variable)
        field.grid(row=row, column=1, columnspan=2, sticky='ew', padx=(14, 0), pady=4)
        self.controls.append((field, 'normal'))

    def family_changed(self, event=None):
        profile = self.labels[self.family.get()]
        info = FAMILIES[profile]
        self.detail.set(f"{info['summary']}\nWhy this scenario: {info['reason']}\n"
                        f"Approximation: {info['approximation']}")
        if self.root.get() == self.auto_root:
            self.auto_root = str(core.SANDBOX_PARENT / ('family-v3-' + profile.removesuffix('-inspired')))
            self.root.set(self.auto_root)

    def options(self):
        return dict(profile=self.labels[self.family.get()], corpus=self.corpus.get(),
                    count=int(self.count.get()), seed=int(self.seed.get()),
                    seconds=float(self.seconds.get()), **{k: var.get() for k, var in self.clue_vars.items()})

    def show_plan(self, value):
        self.family.set(next(label for label, key in self.labels.items() if key == value['profile']))
        self.corpus.set(value['corpus'])
        self.count.set(str(value['count']))
        self.seed.set(str(value['run_seed']))
        self.seconds.set(str(value['seconds']))
        for key, variable in self.clue_vars.items():
            variable.set(value[key])
        # Loading an existing plan must never change its selected root.
        self.auto_root = ''
        self.family_changed()

    def log(self, text):
        self.output.configure(state='normal')
        self.output.insert('end', text.rstrip() + '\n')
        self.output.see('end')
        self.output.configure(state='disabled')

    def start(self, action):
        if self.worker is not None:
            return
        self.export_path = None
        try:
            root = self.root.get().strip().strip('"')
            self.root.set(root)
            if action in ('preview', 'prepare'):
                options = self.options()
                value = v3.plan(**options)
                if action == 'preview':
                    self.log(json.dumps(value, indent=2))
                    self.state.set(f"Preview: {value['behaviour_reference']['family']}, {value['count']} files, "
                                   f"{value['total_bytes'] / 1024**2:.2f} MiB. No files created.")
                    return
                args = ['prepare', root, '--profile', options['profile'], '--corpus', options['corpus'],
                        '--count', str(options['count']), '--seed', str(options['seed']),
                        '--seconds', str(options['seconds'])]
                args.extend('--' + k.replace('_', '-') for k in v3.clues.SWITCHES if options[k])
            elif action == 'run':
                value = v3.load_plan(root, current_code=True)[3]
                self.show_plan(value)
                selected = ', '.join(k.replace('_', ' ') for k in v3.clues.SWITCHES if value[k]) or 'none'
                self.log(f"Running saved scenario: {value['behaviour_reference']['family']}; clues: {selected}.")
                args = ['run', root]
            elif action == 'restore':
                if not messagebox.askokcancel('Restore generated files',
                                             'Stop RansomEye monitoring first. Restore this sandbox now?', parent=self.window):
                    return
                args = ['restore', root]
            else:
                destination = filedialog.asksaveasfilename(parent=self.window, title='Save simulator report',
                    initialfile=f'ransomeye-v3-report.{action}', defaultextension='.' + action,
                    filetypes=[(action.upper() + ' report', '*.' + action)])
                if not destination:
                    return
                target = Path(destination).resolve()
                sandbox, state = core.paths(root)
                if any(target.is_relative_to(p.resolve()) for p in (sandbox, state)):
                    raise core.Refused('Save the report outside the sandbox and its recovery folder.')
                self.export_path = target
                args = ['report', root, '--format', action]
            env = os.environ.copy()
            env['PYTHONPATH'] = str(Path(__file__).resolve().parents[2])
            # A file avoids a full stdout pipe blocking large reports or preventing Stop.
            self.capture = tempfile.TemporaryFile()
            self.worker = subprocess.Popen([sys.executable, '-B', '-m', 'ransom_eye.test_emulator.v3', *args],
                env=env, stdout=self.capture, stderr=subprocess.STDOUT,
                creationflags=getattr(subprocess, 'CREATE_NO_WINDOW', 0))
            self.worker_created = psutil.Process(self.worker.pid).create_time()
        except (core.Refused, OSError, ValueError, psutil.Error) as exc:
            self.log(f'Refused: {exc}')
            self.state.set('Could not start. See the message below.')
            if self.worker is not None and self.worker.poll() is None:
                self.worker.terminate()
                self.worker.wait(timeout=5)
            self.worker = None
            if self.capture is not None:
                self.capture.close()
                self.capture = None
            return
        self.action = action
        for widget, _ in self.controls:
            widget.configure(state='disabled')
        self.stop_button.configure(state='normal' if action == 'run' else 'disabled')
        self.state.set(f'{action.capitalize()} in progress. Worker PID {self.worker.pid}.')

    def poll(self):
        if self.worker is not None and self.worker.poll() is not None:
            code = self.worker.returncode
            self.capture.seek(0)
            output = self.capture.read().decode('utf-8', errors='replace')
            self.capture.close()
            self.capture = self.worker = None
            self.log(output if len(output) < 18000 else output[:18000] + '\n[Display shortened; saved report is complete.]')
            self.state.set('Operation finished.' if code == 0 else 'Worker stopped or refused; review the output.')
            if code == 0 and self.export_path is not None:
                try:
                    self.export_path.write_text(output, encoding='utf-8', newline='')
                    self.state.set(f'Report saved: {self.export_path}')
                except OSError as exc:
                    self.state.set(f'Report could not be saved: {exc}')
            for widget, state in self.controls:
                widget.configure(state=state)
            self.stop_button.configure(state='disabled')
            if self.close_when_done:
                self.destroy()
                return
        elif self.worker is not None and self.action == 'run':
            try:
                parent = psutil.Process(self.worker.pid)
                if any(p.status() == psutil.STATUS_STOPPED for p in [parent, *parent.children(recursive=True)]):
                    self.state.set('Worker paused. Check RansomEye, then stop monitoring → Stop → report → Restore.')
            except psutil.Error:
                pass
        self.poll_id = self.window.after(400, self.poll)

    def stop(self):
        if self.worker is not None:
            try:
                stop_worker(self.worker, self.worker_created)
                self.log('Stopped the owned worker. This alone does not establish RansomEye detection.')
            except (core.Refused, psutil.Error) as exc:
                self.close_when_done = False
                self.log(str(exc))

    def destroy(self):
        if self.poll_id is not None:
            self.window.after_cancel(self.poll_id)
            self.poll_id = None
        self.window.destroy()

    def close(self):
        if self.worker is None:
            self.destroy()
        elif self.action != 'run':
            messagebox.showinfo('Operation in progress', 'Wait for this operation to finish.', parent=self.window)
        elif messagebox.askokcancel('Stop the run?', 'Stop this emulator worker and close the window?', parent=self.window):
            self.close_when_done = True
            self.stop()


def launch():
    window = tk.Tk()
    App(window)
    window.mainloop()
