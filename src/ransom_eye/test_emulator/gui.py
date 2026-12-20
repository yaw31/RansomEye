"""Small controller; encryption runs in its own process so the window stays usable."""
import os
from pathlib import Path
import subprocess
import sys
import tkinter as tk
from tkinter import messagebox, ttk

import psutil

from . import core


def stop_worker(worker, created):
    """Stop only this controller's worker and interpreter-launcher descendants.

    Windows venv python.exe may be a launcher with a real interpreter child.
    Terminating a suspended process also releases its OS recovery lock.
    """
    if worker.poll() is not None:
        return
    process = psutil.Process(worker.pid)
    if process.create_time() != created:
        raise core.Refused('Worker identity changed; no process was stopped.')
    children = process.children(recursive=True)
    for child in reversed(children):
        try:
            child.terminate()
        except psutil.NoSuchProcess:
            pass
    try:
        process.terminate()
    except psutil.NoSuchProcess:
        pass
    _, alive = psutil.wait_procs(children + [process], timeout=3)
    if alive:
        raise core.Refused('The worker has not exited. Keep monitoring stopped before recovery.')


class App:
    def __init__(self, window):
        self.window = window
        self.worker = None
        self.worker_created = None
        self.action = None
        self.close_when_done = False
        window.title('RansomEye • System-test emulator')
        window.geometry('780x700')
        window.minsize(680, 620)
        self.root = tk.StringVar(value=str(core.DEFAULT_ROOT))
        self.profile = tk.StringVar(value='direct')
        self.count = tk.StringVar(value='240')
        self.size_kib = tk.StringVar(value='64')
        self.seconds = tk.StringVar(value='30')
        self.seed = tk.StringVar(value='2701')
        self.note = tk.BooleanVar(value=True)
        self.state = tk.StringVar(value='Prepare a new sandbox to start.')
        frame = ttk.Frame(window, padding=22)
        frame.pack(fill='both', expand=True)
        frame.columnconfigure(1, weight=1)
        frame.rowconfigure(12, weight=1)
        ttk.Label(frame, text='System-test emulator', font=('Segoe UI', 20, 'bold')).grid(
            row=0, column=0, columnspan=3, sticky='w', pady=(0, 8))
        ttk.Label(frame, text='New workloads for testing RansomEye in the Windows VM.\n'
                  'Only this tool’s generated files are modified. Recovery copies stay beside the sandbox.',
                  wraplength=700).grid(row=1, column=0, columnspan=3, sticky='w', pady=(0, 18))
        self.controls = []
        self._field(frame, 2, 'Sandbox folder', self.root)
        self._field(frame, 3, 'Generated files (1–1000)', self.count)
        self._field(frame, 4, 'Size per file (16–4096 KiB)', self.size_kib)
        self._field(frame, 5, 'Run limit (1–300 seconds)', self.seconds)
        self._field(frame, 6, 'Run seed', self.seed)
        ttk.Label(frame, text='Behaviour').grid(row=7, column=0, sticky='w', pady=5)
        combo = ttk.Combobox(frame, textvariable=self.profile, values=list(core.PROFILES), state='readonly')
        combo.grid(row=7, column=1, columnspan=2, sticky='ew', padx=(15, 0), pady=5)
        self.controls.append((combo, 'readonly'))
        self.description = ttk.Label(frame, text=core.PROFILES['direct'], wraplength=690)
        self.description.grid(row=8, column=0, columnspan=3, sticky='w', pady=5)
        combo.bind('<<ComboboxSelected>>', lambda event: self.description.configure(text=core.PROFILES[self.profile.get()]))
        check = ttk.Checkbutton(frame, text='Write a labelled test note (for response corroboration)', variable=self.note)
        check.grid(row=9, column=0, columnspan=3, sticky='w', pady=(8, 12))
        self.controls.append((check, 'normal'))
        buttons = ttk.Frame(frame)
        buttons.grid(row=10, column=0, columnspan=3, sticky='ew')
        for text, command in [('Prepare', 'prepare'), ('Run', 'run'), ('Restore', 'restore'), ('Status', 'status')]:
            button = ttk.Button(buttons, text=text, command=lambda c=command: self.start(c))
            button.pack(side='left', padx=(0, 8))
            self.controls.append((button, 'normal'))
        self.stop_button = ttk.Button(buttons, text='Stop', command=self.stop, state='disabled')
        self.stop_button.pack(side='left')
        ttk.Label(frame, textvariable=self.state, wraplength=700).grid(
            row=11, column=0, columnspan=3, sticky='w', pady=12)
        self.output = tk.Text(frame, height=9, wrap='word', state='disabled', font=('Consolas', 10))
        self.output.grid(row=12, column=0, columnspan=3, sticky='nsew')
        ttk.Label(frame, text='Prepare before monitoring. Watch only the sandbox for a controlled test.\n'
                  'After the run: stop monitoring → Stop the worker → Restore. Keep the .state folder and keys.',
                  wraplength=700).grid(row=13, column=0, columnspan=3, sticky='w', pady=(12, 0))
        window.protocol('WM_DELETE_WINDOW', self.close)
        window.after(250, self.poll)

    def _field(self, frame, row, label, variable):
        ttk.Label(frame, text=label).grid(row=row, column=0, sticky='w', pady=5)
        entry = ttk.Entry(frame, textvariable=variable)
        entry.grid(row=row, column=1, columnspan=2, sticky='ew', padx=(15, 0), pady=5)
        self.controls.append((entry, 'normal'))

    def log(self, text):
        self.output.configure(state='normal')
        self.output.insert('end', text.rstrip() + '\n')
        self.output.see('end')
        self.output.configure(state='disabled')

    def start(self, action):
        if self.worker is not None:
            return
        args = [action, self.root.get().strip()]
        if action == 'prepare':
            args += ['--count', self.count.get(), '--size-kib', self.size_kib.get()]
        elif action == 'run':
            args += ['--profile', self.profile.get(), '--seconds', self.seconds.get(), '--seed', self.seed.get()]
            if self.note.get():
                args.append('--note')
        elif action == 'restore':
            if not messagebox.askokcancel('Restore generated files',
                                         'Stop RansomEye monitoring first. Restore the generated files now?', parent=self.window):
                return
        env = os.environ.copy()
        env['PYTHONPATH'] = str(Path(__file__).resolve().parents[2])
        try:
            self.worker = subprocess.Popen([sys.executable, '-B', '-m', 'ransom_eye.test_emulator', *args],
                                           env=env, stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                                           text=True, encoding='utf-8', errors='replace',
                                           creationflags=getattr(subprocess, 'CREATE_NO_WINDOW', 0))
            self.worker_created = psutil.Process(self.worker.pid).create_time()
        except (OSError, psutil.Error) as exc:
            self.log(str(exc))
            if self.worker is not None and self.worker.poll() is None:
                self.worker.terminate()
            self.worker = None
            return
        self.action = action
        for widget, _ in self.controls:
            widget.configure(state='disabled')
        self.stop_button.configure(state='normal' if action == 'run' else 'disabled')
        self.state.set(f'{action.capitalize()} in progress. Worker PID {self.worker.pid}.')
        self.log(f'{action.capitalize()}: {self.root.get()}')

    def poll(self):
        if self.worker is not None and self.worker.poll() is not None:
            output, _ = self.worker.communicate()
            code = self.worker.returncode
            self.log(output)
            self.state.set(f'{self.action.capitalize()} finished.' if code == 0 else
                           'Worker stopped or refused. See output; use Restore after stopping monitoring.')
            self.worker = None
            for widget, enabled in self.controls:
                widget.configure(state=enabled)
            self.stop_button.configure(state='disabled')
            if self.close_when_done:
                self.window.destroy()
                return
        elif self.worker is not None and self.action == 'run':
            try:
                parent = psutil.Process(self.worker.pid)
                if any(p.status() == psutil.STATUS_STOPPED for p in [parent, *parent.children(recursive=True)]):
                    self.state.set('Worker paused. Review RansomEye, then stop monitoring and use Stop → Restore.')
            except psutil.Error:
                pass
        self.window.after(500, self.poll)

    def stop(self):
        if self.worker is None:
            return
        try:
            stop_worker(self.worker, self.worker_created)
            self.log('Stopped the owned worker. Restore remains available after it exits.')
        except (core.Refused, psutil.Error) as exc:
            self.close_when_done = False
            self.log(str(exc))

    def close(self):
        if self.worker is not None:
            if self.action != 'run':
                messagebox.showinfo('Operation in progress', 'Wait for this operation to finish.', parent=self.window)
                return
            if not messagebox.askokcancel('Stop this run?', 'Stop the emulator worker and close? Restore is available next time.',
                                         parent=self.window):
                return
            self.close_when_done = True
            self.stop()
        else:
            self.window.destroy()


def launch():
    window = tk.Tk()
    App(window)
    window.mainloop()
