"""RansomEye Test Lab (D-079): one window for the safe ransomware-like simulator and the benign program.

Pick a test, then press the one highlighted button. Before each step the window says what to do in RansomEye:
Prepare files (monitoring off) -> Start test (monitoring on) -> watch RansomEye -> Restore files (monitoring off).

It reuses v3 and benign_demo unchanged, so their saved fingerprints stay valid, with the test guide's settings (48
mixed files, or 200 for the tests that pause on Malicious checks alone, D-102; 30 s). Prepare, Start and Restore run them as child processes, as the v3 window does: the program
RansomEye sees, and may pause or end, is that child, never this window. The lab reads only the process list, to show
whether RansomEye is monitoring and whether the test program is paused; it never reads or changes RansomEye's data.
Folders are made under C:\\RansomEyeSandbox only (D-003). The older windows stay for runs with other settings:
tools/test_emulator_v3.py and tools/benign_resume_demo.py.
"""
import argparse
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import threading
import time
import tkinter as tk
from tkinter import filedialog, messagebox, ttk

import psutil

from . import benign_demo, core
from .family_profiles import FAMILIES
from .gui import stop_worker

SETTINGS = dict(corpus='mixed', count=48, seed=3401, seconds=30)  # docs/test_guide.md, sections 5 to 7
# D-102 (user, 7 December): the simulator changes 48 files in about 4 s, and a pause on Malicious checks alone comes 3
# checks after the first alert, so it came after every file was changed. With 200 files (about 116 MiB) it comes part-way.
MALICIOUS_ONLY_COUNT = 200
# D-094 (user, 1 December): a test program stays open this long after its work, idle, so it can still be paused,
# resumed or ended in RansomEye; it used to end seconds after a resume, so a resume could not be shown.
HOLD_SECONDS = 600
DEFAULT_FAMILY = 'gentlemen-inspired'
BENIGN_FOLDER = 'lab-benign'
MONITOR_MODULE = 'ransom_eye.application.managed'  # how the desktop starts the monitor
STEPS = ('Prepare files', 'Start test', 'Watch RansomEye', 'Restore files')
NEEDS = dict(new='off', ready='on', running='on', used='off')  # what RansomEye's monitoring should be at each step

SCENARIOS = (
    dict(key='auto', kind='ransomware', clue='note', title='Automatic pause (ransom note)',
         expect='Malicious within a few seconds, then RansomEye pauses the simulator by itself: a red pop-up '
                '"RansomEye paused python.exe". Resume it or end it there, or on Response.'),
    dict(key='decoy', kind='ransomware', clue='decoy', title='Automatic pause (decoy file changed)',
         expect='Clue "Decoy changed" (Project_plan.docx); the simulator is paused within a few seconds.'),
    # D-097 (user, 7 December): a Malicious check pauses on its own once it holds for 3 checks in a row, so these
    # three are paused by the simulator's behaviour, not by their clue; the keys (and folders) stay as they were.
    dict(key='manual', kind='ransomware', clue='known_file', title='Known ransomware file (lab hash)',
         count=MALICIOUS_ONLY_COUNT,
         expect='Clue "Known ransomware file", Malicious. The file match alone never pauses; the simulator is paused '
                'once its Malicious checks hold for 3 in a row ("Watching" until then). To pause by hand, use '
                '"Normal program + lab file match".'),
    dict(key='detect', kind='ransomware', clue=None, title='Automatic pause (Malicious, no clue)',
         count=MALICIOUS_ONLY_COUNT,
         expect='Malicious; Action taken "Watching", then RansomEye pauses the simulator by itself after 3 checks '
                'in a row, part-way through its 200 files. LockBit 2.0 changes only 4 KiB of each file and may stay '
                'Suspicious: "Recorded only".'),
    dict(key='pattern', kind='ransomware', clue='yara_marker', title='Ransomware pattern (lab YARA marker)',
         count=MALICIOUS_ONLY_COUNT,
         expect='Clue "Ransomware pattern", Malicious. The pattern alone never pauses; the simulator is paused once '
                'its Malicious checks hold for 3 in a row.'),
    dict(key='backup', kind='ransomware', clue='backup_deletion', title='Backup deletion',
         expect='Clue "Backup deletion"; reported, not paused. Windows Defender may end the simulator first.'),
    dict(key='normal', kind='benign', mode='none', helper=False, title='Normal program, no clue',
         expect='Few or no alerts and no pause: it only compresses the test files.'),
    dict(key='benign-manual', kind='benign', mode='known_file', helper=False, title='Normal program + lab file match',
         expect='An alert, not paused. Press Pause program... on the pop-up and confirm the PID shown here; then '
                'resume it.'),
    dict(key='benign-auto', kind='benign', mode='note', helper=False, title='Normal program + lab ransom note',
         expect='RansomEye pauses it: a wrong pause. Resume it on the pop-up or on Response, and it carries on; '
                'after the resume RansomEye shows no more pop-ups for it.'),
    dict(key='trusted', kind='benign', mode='note', helper=True, title='Trusted program (Trust list)',
         expect='Before Start, add the helper shown below on the Trust list. The alert appears, but the helper is not '
                'paused: "None: trusted".'),
)
BY_KEY = {scenario['key']: scenario for scenario in SCENARIOS}
GUIDE = dict(
    new='Step 1 of 4. In RansomEye, stop monitoring. Then press Prepare files: it makes the test files in {folder}.',
    ready='Step 2 of 4. In RansomEye, start monitoring and wait about 10 seconds for its first check. Then press '
          'Start test.',
    running='Step 3 of 4. Watch RansomEye now: what you should see is described above. Stop test ends the test '
            'program early.',
    used='Step 4 of 4. Look at the alert in RansomEye first. Then stop monitoring and press Restore files: the test '
         'files are put back as they were.')
COLOURS = dict(idle=('#EEF1F5', '#1F2937'), running=('#DCEBFF', '#0B3D91'), paused=('#FDE2E1', '#9B1C1C'),
               done=('#E3F4E8', '#1E6B34'), problem=('#FFF4D6', '#7A4B00'))


def folder_base(scenario, family):
    """Benign tests share one folder (their clue is chosen at Start); each simulator test has its own plan."""
    if scenario['kind'] == 'benign':
        return BENIGN_FOLDER
    return f"lab-{family.removesuffix('-inspired')}-{scenario['key']}"


def free_folder(base):
    """The first lab folder name whose sandbox and recovery folder do not exist yet."""
    for number in range(1, 100):
        name = base if number == 1 else f'{base}-{number}'
        root = core.SANDBOX_PARENT / name
        if not root.exists() and not root.with_name(name + '.state').exists():
            return root
    raise core.Refused(f'No free folder name for {base}. Remove old lab folders under {core.SANDBOX_PARENT}.')


def file_count(scenario):
    """How many test files a simulator test prepares (D-102: 200 where only Malicious checks pause it)."""
    return scenario.get('count', SETTINGS['count'])


def files_changed(folder):
    """How many files the simulator had finished changing in its newest run, from its own run journal in the
    sandbox's recovery folder (D-102), or None when it cannot be read. The window reads it only while the program
    is paused, so it adds no reads while the program writes."""
    root = Path(folder)
    state = root.with_name(root.name + '.state')
    try:
        run_id = json.loads((state / 'latest.json').read_text(encoding='utf-8'))['run_id']
        with (state / 'runs' / f'{run_id}.jsonl').open('rb') as journal:
            return sum(1 for line in journal if b'"phase": "completed"' in line)
    except (OSError, ValueError, KeyError, TypeError):
        return None


def prepare_command(scenario, family, root):
    if scenario['kind'] == 'benign':
        return ['-m', 'ransom_eye.test_emulator.benign_demo', 'prepare', '--root', str(root)]
    command = ['-m', 'ransom_eye.test_emulator.v3', 'prepare', str(root), '--profile', family,
               '--corpus', SETTINGS['corpus'], '--count', str(file_count(scenario)), '--seed', str(SETTINGS['seed']),
               '--seconds', str(SETTINGS['seconds'])]
    if scenario['clue']:
        command.append('--' + scenario['clue'].replace('_', '-'))
    return command


def start_command(scenario, root, stop_file):
    if scenario['kind'] == 'benign':
        return (['-m', 'ransom_eye.test_emulator.lab', 'benign-run', str(root), '--mode', scenario['mode'],
                 '--stop-file', str(stop_file), '--hold', str(HOLD_SECONDS)] + (['--helper'] if scenario['helper'] else []))
    return ['-m', 'ransom_eye.test_emulator.v3', 'run', str(root), '--hold', str(HOLD_SECONDS)]


def restore_command(scenario, root):
    if scenario['kind'] == 'benign':
        return ['-m', 'ransom_eye.test_emulator.benign_demo', 'restore', '--root', str(root)]
    return ['-m', 'ransom_eye.test_emulator.v3', 'restore', str(root)]


def _suspend_count(thread_id):
    """A Windows thread's suspend count, read without changing it (0 when it cannot be read)."""
    import ctypes
    from ctypes import wintypes
    kernel32 = ctypes.WinDLL('kernel32', use_last_error=True)
    ntdll = ctypes.WinDLL('ntdll')
    kernel32.OpenThread.restype = wintypes.HANDLE
    kernel32.OpenThread.argtypes = (wintypes.DWORD, wintypes.BOOL, wintypes.DWORD)
    kernel32.CloseHandle.argtypes = (wintypes.HANDLE,)
    ntdll.NtQueryInformationThread.argtypes = (wintypes.HANDLE, ctypes.c_ulong, ctypes.c_void_p, ctypes.c_ulong,
                                               ctypes.POINTER(ctypes.c_ulong))
    handle = kernel32.OpenThread(0x0040, False, thread_id)  # THREAD_QUERY_INFORMATION
    if not handle:
        return 0
    try:
        count = ctypes.c_ulong()
        status = ntdll.NtQueryInformationThread(handle, 35, ctypes.byref(count), ctypes.sizeof(count), None)
        return count.value if status == 0 else 0  # 35: ThreadSuspendCount
    finally:
        kernel32.CloseHandle(handle)


def is_paused(process):
    """Whether a test program is paused (D-097 VM run, 7 December).

    psutil's status() reads "running" as soon as Windows adds a short-lived, unsuspended thread to a suspended
    process: in the VM all four of the simulator's own threads stayed suspended while two new ones ran, and the
    lab said "Resumed" about a pause that held. On Windows a suspended thread decides it."""
    if process.status() == psutil.STATUS_STOPPED:
        return True
    threads = getattr(process, 'threads', None)  # absent on the window tests' stand-ins
    if os.name != 'nt' or threads is None:
        return False
    return any(_suspend_count(thread.id) > 0 for thread in threads())


def monitoring_state(processes=None):
    """'on', 'off' or 'unknown' from the process list alone: is a RansomEye monitor running?

    Only Python processes' command lines are read. One that Windows will not show (another account's, or an
    administrator's) makes the answer 'unknown' rather than a wrong 'off'."""
    unknown = False
    for process in psutil.process_iter(['name']) if processes is None else processes:
        if not (process.info.get('name') or '').lower().startswith('python'):
            continue
        try:
            if MONITOR_MODULE in process.cmdline():
                return 'on'
        except psutil.AccessDenied:
            unknown = True
        except psutil.Error:
            continue
    return 'unknown' if unknown else 'off'


def process_tree(pid, created):
    """The worker and its descendants, or [] once it has ended or its PID was reused."""
    try:
        worker = psutil.Process(pid)
        if worker.create_time() != created:
            return []
        return [worker, *worker.children(recursive=True)]
    except psutil.Error:
        return []


def memory_path():
    """The lab's own notes (which folder each test uses, and its step). AppData is outside RansomEye's monitoring."""
    return Path(os.environ.get('LOCALAPPDATA') or Path.home()) / 'RansomEyeTestLab' / 'lab.json'


def load_memory(path):
    try:
        value = json.loads(Path(path).read_text(encoding='utf-8'))
        return value if isinstance(value, dict) else {}
    except (OSError, ValueError):
        return {}


def save_memory(path, memory):
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    temporary = path.with_suffix('.tmp')
    temporary.write_text(json.dumps(memory, indent=2), encoding='utf-8')
    temporary.replace(path)


def benign_run(root, mode, *, helper=False, stop_file=None, interval=None, out=None, hold=0):
    """The benign program as the lab's test child: the same bounded job as the benign window, one update per tick.

    Prints one JSON line per update; ends early when the lab creates the stop file (so the helper, if any, is ended
    by the job itself). D-094: with `hold`, it then stays open, idle, until the stop file or that many seconds."""
    out = out or sys.stdout
    interval = benign_demo.INTERVAL_MS / 1000 if interval is None else interval
    stopped = lambda: stop_file is not None and Path(stop_file).exists()  # noqa: E731
    job = (benign_demo.helper_workload if helper else benign_demo.workload)(root, mode)
    try:
        for record in job:
            line = dict(pid=record.get('pid'), writer=record.get('writer', 'python'),
                        updates=record.get('archives_written', record.get('ticks')))
            print(json.dumps(line), file=out, flush=True)
            if stopped():
                print(json.dumps(dict(stopped=True)), file=out, flush=True)
                return 0
            time.sleep(interval)
    finally:
        job.close()
    if hold:
        print(json.dumps(dict(holding=hold)), file=out, flush=True)
        until = time.monotonic() + hold
        while time.monotonic() < until and not stopped():
            time.sleep(min(0.5, max(0, until - time.monotonic())))
    return 0


def _last_json(text):
    for line in reversed(text.strip().splitlines()):
        try:
            value = json.loads(line)
        except ValueError:
            continue
        if isinstance(value, dict):
            return value
    return {}


def _parse(text):
    """A finished command's JSON result (prepare and restore print one indented object), or {}."""
    start = text.find('{')
    try:
        value = json.loads(text[start:]) if start >= 0 else {}
        return value if isinstance(value, dict) else {}
    except ValueError:
        return {}


def _refusal(text):
    lines = [line.strip() for line in text.strip().splitlines() if line.strip()]
    refused = [line for line in lines if line.startswith('Refused:')]
    return (refused[-1] if refused else lines[-1] if lines else 'No output.').removeprefix('Refused:').strip()


class App:
    def __init__(self, window, *, memory_file=None, monitor=monitoring_state, watch_monitoring=True):
        self.window = window
        self.memory_file = Path(memory_file) if memory_file else memory_path()
        self.memory = load_memory(self.memory_file)
        self.monitor = monitor
        self.monitoring = 'unknown'
        self.worker = self.worker_created = self.capture = self.action = None
        self.export_path = self.stop_file = self.poll_id = self.pending_folder = self.stop_id = None
        self.exists = {}
        self.started_at = 0.0
        self.paused_seen = self.stopping = self.close_when_done = self.closed = False
        self.paused_files = None
        self.family_labels = {f"{item['family']} (inspired)": key for key, item in FAMILIES.items()}
        self.scenario = tk.StringVar(value='auto')
        self.family = tk.StringVar(value=next(label for label, key in self.family_labels.items() if key == DEFAULT_FAMILY))
        self.status = tk.StringVar()
        window.title('RansomEye Test Lab')
        window.geometry('920x780')
        window.minsize(840, 700)
        style = ttk.Style(window)
        style.configure('Primary.TButton', font=('Segoe UI', 12, 'bold'), padding=(26, 10))
        style.configure('Title.TLabel', font=('Segoe UI', 20, 'bold'))
        style.configure('Guide.TLabel', font=('Segoe UI', 11, 'bold'))
        style.configure('Section.TLabelframe.Label', font=('Segoe UI', 11, 'bold'))
        frame = ttk.Frame(window, padding=(20, 16))
        frame.pack(fill='both', expand=True)
        frame.columnconfigure(0, weight=1)
        top = ttk.Frame(frame)
        top.grid(row=0, column=0, sticky='ew')
        top.columnconfigure(0, weight=1)
        ttk.Label(top, text='RansomEye Test Lab', style='Title.TLabel').grid(row=0, column=0, sticky='w')
        self.monitor_label = tk.Label(top, font=('Segoe UI', 10, 'bold'), padx=10, pady=4)
        self.monitor_label.grid(row=0, column=1, sticky='e')
        ttk.Label(top, text=f'Safe, recoverable tests in {core.SANDBOX_PARENT} inside this VM. Nothing here is real '
                  'ransomware.').grid(row=1, column=0, columnspan=2, sticky='w', pady=(2, 10))
        # 1. Choose a test
        choose = ttk.LabelFrame(frame, text='1. Choose a test', padding=(12, 8), style='Section.TLabelframe')
        choose.grid(row=1, column=0, sticky='ew')
        choose.columnconfigure((0, 1), weight=1, uniform='half')
        self.radios = []
        for column, (kind, heading) in enumerate((('ransomware', 'Ransomware-like (safe simulator)'),
                                                   ('benign', 'Normal program (benign)'))):
            box = ttk.Frame(choose)
            box.grid(row=0, column=column, sticky='nw')
            ttk.Label(box, text=heading, font=('Segoe UI', 10, 'bold')).pack(anchor='w', pady=(0, 2))
            for scenario in SCENARIOS:
                if scenario['kind'] == kind:
                    radio = ttk.Radiobutton(box, text=scenario['title'], value=scenario['key'], variable=self.scenario,
                                            command=self.changed)
                    radio.pack(anchor='w', pady=1)
                    self.radios.append(radio)
        row = ttk.Frame(choose)
        row.grid(row=1, column=0, columnspan=2, sticky='ew', pady=(8, 0))
        ttk.Label(row, text='Behaviour:').pack(side='left')
        self.family_box = ttk.Combobox(row, textvariable=self.family, values=list(self.family_labels), state='readonly',
                                       width=28)
        self.family_box.pack(side='left', padx=(8, 10))
        self.family_box.bind('<<ComboboxSelected>>', lambda _: self.changed())
        self.family_text = ttk.Label(row, wraplength=480, justify='left')
        self.family_text.pack(side='left', fill='x', expand=True)
        self.expect = ttk.Label(choose, wraplength=820, justify='left')
        self.expect.grid(row=2, column=0, columnspan=2, sticky='ew', pady=(8, 0))
        # 2. Run it
        run = ttk.LabelFrame(frame, text='2. Run it', padding=(12, 8), style='Section.TLabelframe')
        run.grid(row=2, column=0, sticky='ew', pady=(12, 0))
        run.columnconfigure(0, weight=1)
        steps = ttk.Frame(run)
        steps.grid(row=0, column=0, sticky='w')
        self.step_labels = []
        for index, name in enumerate(STEPS):
            if index:
                ttk.Label(steps, text='  →  ').pack(side='left')
            label = tk.Label(steps, font=('Segoe UI', 10), padx=8, pady=3)
            label.pack(side='left')
            self.step_labels.append(label)
        self.guide = ttk.Label(run, style='Guide.TLabel', wraplength=820, justify='left')
        self.guide.grid(row=1, column=0, sticky='ew', pady=(10, 8))
        self.primary_button = ttk.Button(run, style='Primary.TButton', command=self.primary)
        self.primary_button.grid(row=2, column=0, sticky='w')
        self.banner = tk.Label(run, textvariable=self.status, font=('Segoe UI', 11), anchor='w', justify='left',
                               wraplength=820, padx=10, pady=8)
        self.banner.grid(row=3, column=0, sticky='ew', pady=(10, 4))
        self.folder_text = ttk.Label(run, wraplength=820, justify='left')
        self.folder_text.grid(row=4, column=0, sticky='ew')
        helper = ttk.Frame(run)
        helper.grid(row=5, column=0, sticky='ew', pady=(4, 0))
        self.helper_text = ttk.Label(helper, wraplength=680, justify='left')
        self.helper_text.pack(side='left', fill='x', expand=True)
        self.copy_button = ttk.Button(helper, text='Copy path', command=self.copy_helper)
        links = ttk.Frame(run)
        links.grid(row=6, column=0, sticky='w', pady=(8, 0))
        self.restore_button = ttk.Button(links, text='Restore files now', command=self.restore)
        self.restore_button.pack(side='left', padx=(0, 6))
        self.report_button = ttk.Button(links, text='Save report...', command=self.save_report)
        self.report_button.pack(side='left', padx=(0, 6))
        self.details_button = ttk.Button(links, text='Show details ▾', command=self.toggle_details)
        self.details_button.pack(side='left')
        frame.rowconfigure(3, weight=1)
        self.output = tk.Text(frame, height=8, wrap='word', state='disabled', font=('Consolas', 9))
        ttk.Label(frame, text='Older windows with every setting: tools\\test_emulator_v3.py and '
                  'tools\\benign_resume_demo.py.', foreground='#6B7280').grid(row=4, column=0, sticky='w', pady=(8, 0))
        window.protocol('WM_DELETE_WINDOW', self.close)
        if watch_monitoring:
            threading.Thread(target=self._watch_monitoring, daemon=True).start()
        else:
            self.check_monitoring()
        self.set_status('No test running.')
        self.refresh()
        self.poll_id = window.after(400, self.poll)

    # What is selected, and where it stands
    def current(self):
        return BY_KEY[self.scenario.get()]

    def family_key(self):
        return self.family_labels[self.family.get()]

    def base(self):
        return folder_base(self.current(), self.family_key())

    def record(self):
        """The remembered folder of the selected test, while that folder still exists.

        Whether it exists is looked up once and again only after a step finishes, so the window does not touch the
        sandbox while RansomEye watches it."""
        record = self.memory.get(self.base())
        if not record:
            return None
        if record['folder'] not in self.exists:
            self.exists[record['folder']] = Path(record['folder']).exists()
        if not self.exists[record['folder']]:
            return None
        if (record.get('phase') == 'ready' and self.current()['kind'] == 'ransomware'
                and record.get('count', SETTINGS['count']) != file_count(self.current())):
            return None  # D-102: prepared with another number of files; Prepare makes a new folder
        return record

    def phase(self):
        if self.worker is not None:
            return 'running' if self.action == 'start' else 'busy'
        record = self.record()
        return record['phase'] if record else 'new'

    def remember(self, **changes):
        base = self.base()
        if changes.get('forget'):
            self.memory.pop(base, None)
        else:
            self.memory[base] = dict(self.memory.get(base) or {}, **changes)
        try:
            save_memory(self.memory_file, self.memory)
        except OSError as exc:
            self.log(f'The lab could not save its notes: {exc}')

    # Monitoring, from the process list (never from RansomEye's data)
    def check_monitoring(self):
        try:
            self.monitoring = self.monitor()
        except Exception:  # the indicator is guidance only
            self.monitoring = 'unknown'

    def _watch_monitoring(self):
        while not self.closed:
            self.check_monitoring()
            time.sleep(2)

    def show_monitoring(self, need):
        words = dict(on='ON', off='OFF', unknown='cannot tell')[self.monitoring]
        if self.monitoring == 'unknown':
            text, colours = f'RansomEye monitoring: {words} (see RansomEye)', COLOURS['problem']
        elif need in (None, self.monitoring):
            text, colours = f'RansomEye monitoring: {words} ✓', COLOURS['done']
        else:
            text = f"RansomEye monitoring: {words}. Turn it {need.upper()} for this step"
            colours = COLOURS['problem']
        self.monitor_label.configure(text=text, background=colours[0], foreground=colours[1])

    # The window
    def changed(self):
        """Another test or family: its own folder and step; the last test's message no longer applies."""
        self.set_status('No test running.')
        self.refresh()

    def refresh(self):
        scenario, phase, record = self.current(), self.phase(), self.record()
        busy = self.worker is not None
        for radio in self.radios:
            radio.state(['disabled'] if busy else ['!disabled'])
        ransomware = scenario['kind'] == 'ransomware'
        self.family_box.configure(state='readonly' if ransomware and not busy else 'disabled')
        self.family_text.configure(text=FAMILIES[self.family_key()]['summary'] if ransomware else
                                   'Normal program: it compresses copies of the test files and never encrypts.')
        self.expect.configure(text='What you should see in RansomEye: ' + scenario['expect'])
        step = dict(new=0, ready=1, running=2, used=3).get(phase)
        if phase == 'busy':
            step = 0 if self.action == 'prepare' else 3 if self.action == 'restore' else None
        for index, label in enumerate(self.step_labels):
            done = step is not None and index < step
            mark = '✓ ' if done else f'{index + 1}  '
            colours = COLOURS['running'] if index == step else COLOURS['done'] if done else COLOURS['idle']
            label.configure(text=mark + STEPS[index], background=colours[0], foreground=colours[1],
                            font=('Segoe UI', 10, 'bold' if index == step else 'normal'))
        folder = Path(record['folder']) if record else core.SANDBOX_PARENT / self.base()
        if phase == 'busy':
            self.guide.configure(text={'prepare': 'Preparing the test files...', 'restore': 'Restoring the test files...',
                                       'report': 'Saving the report...'}.get(self.action, 'Working...'))
        else:
            self.guide.configure(text=GUIDE[phase].format(folder=folder, expect=scenario['expect']))
        button = dict(new='Prepare files', ready='Start test', running='Stop test', used='Restore files')
        self.primary_button.configure(text=button.get(phase, 'Please wait...'))
        self.primary_button.state(['disabled'] if phase == 'busy' else ['!disabled'])
        self.show_monitoring(NEEDS.get(phase))
        self.folder_text.configure(text=f'Test folder: {folder}' if record else
                                   f'Test folder: none yet. Prepare files makes one under {core.SANDBOX_PARENT}.')
        helper = scenario['kind'] == 'benign' and scenario['helper']
        if helper and record and record.get('helper'):
            self.helper_text.configure(text=f"Add this file on RansomEye's Trust list before Start: {record['helper']}")
            self.copy_button.pack(side='left', padx=(8, 0))
        else:
            self.helper_text.configure(text=(f"The helper could not be built: {record.get('helper_error')}"
                                             if helper and record and record.get('helper_error') else ''))
            self.copy_button.pack_forget()
        idle = not busy
        self.restore_button.state(['!disabled'] if idle and record else ['disabled'])
        self.report_button.state(['!disabled'] if idle and record and ransomware else ['disabled'])

    def set_status(self, text, kind='idle'):
        self.status.set(text)
        self.banner.configure(background=COLOURS[kind][0], foreground=COLOURS[kind][1])

    def log(self, text):
        self.output.configure(state='normal')
        self.output.insert('end', text.rstrip() + '\n')
        self.output.see('end')
        self.output.configure(state='disabled')

    def toggle_details(self):
        if self.output.winfo_manager():
            self.output.grid_forget()
            self.details_button.configure(text='Show details ▾')
        else:
            self.output.grid(row=3, column=0, sticky='nsew', pady=(10, 0))
            self.details_button.configure(text='Hide details ▴')

    def copy_helper(self):
        record = self.record()
        if record and record.get('helper'):
            self.window.clipboard_clear()
            self.window.clipboard_append(record['helper'])
            self.set_status('Helper path copied. In RansomEye: Trust list, paste it, give a reason, Add file version.')

    # Actions
    def primary(self):
        phase = self.phase()
        if phase == 'new':
            self.prepare()
        elif phase == 'ready':
            self.start()
        elif phase == 'running':
            self.stop()
        elif phase == 'used':
            self.restore()

    def confirm_monitoring(self, need, doing):
        if self.monitoring in (need, 'unknown'):
            return True
        if need == 'off':
            message = (f'RansomEye is monitoring. {doing} now makes it alert on the lab itself.\n\n'
                       f'Stop monitoring in RansomEye first. {doing} anyway?')
        else:
            message = f'RansomEye is not monitoring, so it will not see this test.\n\n{doing} anyway?'
        return messagebox.askokcancel('RansomEye Test Lab', message, parent=self.window)

    def prepare(self):
        if self.worker is not None or not self.confirm_monitoring('off', 'Preparing files'):
            return
        try:
            root = free_folder(self.base())
        except core.Refused as exc:
            self.set_status(str(exc), 'problem')
            return
        self.pending_folder = root
        self.launch('prepare', prepare_command(self.current(), self.family_key(), root))

    def start(self):
        record = self.record()
        if self.worker is not None or record is None or not self.confirm_monitoring('on', 'Starting the test'):
            return
        self.stop_file = Path(tempfile.gettempdir()) / f'ransomeye-lab-stop-{os.getpid()}-{time.time_ns()}'
        self.paused_seen = self.stopping = False
        self.paused_files = None
        # Files change from the first second: whatever happens next, this folder needs Restore.
        self.remember(phase='used')
        if self.launch('start', start_command(self.current(), record['folder'], self.stop_file)):
            self.started_at = time.monotonic()
            self.set_status('Starting the test program...', 'running')
        else:
            self.remember(phase='ready')

    def stop(self):
        if self.worker is None or self.action != 'start':
            return
        self.stopping = True
        if self.current()['kind'] == 'benign' and self.stop_file is not None:
            # The job ends itself (and its helper); a paused one cannot, so it is ended after a moment.
            try:
                self.stop_file.write_bytes(b'stop')
            except OSError:
                pass
            self.stop_id = self.window.after(1500, self._stop_hard)
        else:
            self._stop_hard()

    def _stop_hard(self):
        self.stop_id = None
        if self.worker is None or self.worker.poll() is not None:
            return
        try:
            stop_worker(self.worker, self.worker_created)
        except (core.Refused, psutil.Error) as exc:
            self.log(str(exc))

    def restore(self):
        record = self.record()
        if self.worker is not None or record is None or not self.confirm_monitoring('off', 'Restoring files'):
            return
        if not messagebox.askokcancel('Restore files', 'Put the test files back as they were?', parent=self.window):
            return
        self.launch('restore', restore_command(self.current(), record['folder']))

    def save_report(self):
        record = self.record()
        if self.worker is not None or record is None or self.current()['kind'] != 'ransomware':
            return
        destination = filedialog.asksaveasfilename(parent=self.window, title='Save simulator report',
                                                   initialfile='ransomeye-test-lab-report.json', defaultextension='.json',
                                                   filetypes=[('JSON report', '*.json'), ('CSV report', '*.csv')])
        if not destination:
            return
        target = Path(destination).resolve()
        sandbox = Path(record['folder']).resolve()
        if any(target.is_relative_to(p) for p in (sandbox, sandbox.with_name(sandbox.name + '.state'))):
            self.set_status('Save the report outside the test folder and its recovery folder.', 'problem')
            return
        self.export_path = target
        form = 'csv' if target.suffix.lower() == '.csv' else 'json'
        self.launch('report', ['-m', 'ransom_eye.test_emulator.v3', 'report', record['folder'], '--format', form])

    def launch(self, action, command):
        env = os.environ.copy()
        env['PYTHONPATH'] = str(Path(__file__).resolve().parents[2])
        try:
            # A file, not a pipe: a full pipe would block the child (and Stop) during a long run.
            self.capture = tempfile.TemporaryFile()
            self.worker = subprocess.Popen([sys.executable, '-B', *command], env=env, stdout=self.capture,
                                           stderr=subprocess.STDOUT,
                                           creationflags=getattr(subprocess, 'CREATE_NO_WINDOW', 0))
            self.worker_created = psutil.Process(self.worker.pid).create_time()
        except (OSError, psutil.Error) as exc:
            self.set_status(f'Could not start: {exc}', 'problem')
            if self.worker is not None and self.worker.poll() is None:
                self.worker.terminate()
            self.worker = None
            if self.capture is not None:
                self.capture.close()
                self.capture = None
            self.refresh()
            return False
        self.action = action
        self.log(f'> {" ".join(command[2:])}')
        if action != 'start':
            self.set_status({'prepare': 'Preparing the test files...', 'restore': 'Restoring the test files...',
                             'report': 'Saving the report...'}[action], 'running')
        self.refresh()
        return True

    def output_text(self):
        self.capture.seek(0)
        return self.capture.read().decode('utf-8', errors='replace')

    def poll(self):
        if self.worker is not None:
            code = self.worker.poll()
            if code is not None:
                text = self.output_text()
                self.capture.close()
                self.capture, action, self.worker = None, self.action, None
                self.action = None
                self.log(text if len(text) < 18000 else text[:18000] + '\n[Shortened.]')
                self.finished(action, code, text)
                if self.close_when_done:
                    self.destroy()
                    return
            elif self.action == 'start':
                self.show_running()
        self.refresh()
        self.poll_id = self.window.after(400, self.poll)

    def show_running(self):
        tree = process_tree(self.worker.pid, self.worker_created)
        if not tree:
            return
        writer = tree[-1]  # the venv launcher's interpreter, or the compiled helper: the program RansomEye names
        try:
            name, pid = writer.name(), writer.pid
            paused = any(is_paused(process) for process in tree)
        except psutil.Error:
            return
        seconds = int(time.monotonic() - self.started_at)
        if paused:
            self.paused_seen = True
            # D-102: how far it got before the pause, read once per pause from the simulator's own run journal.
            record = self.record() or {}
            if self.paused_files is None and self.current()['kind'] == 'ransomware' and record.get('folder'):
                self.paused_files = files_changed(record['folder'])
            done = (f' It had changed {self.paused_files} of {record.get("count", SETTINGS["count"])} files.'
                    if self.paused_files is not None else '')
            self.set_status(f'PAUSED by RansomEye: {name} (PID {pid}) is suspended and changes nothing now.{done}\n'
                            'In RansomEye: Resume program... or End program... on the pop-up, or on Response.',
                            'paused')
            return
        self.paused_files = None  # read again at the next pause
        progress = ''
        last = _last_json(self.output_text()[-4000:])
        if last.get('holding') is not None:  # D-094: the work is done; it waits, idle, for RansomEye
            again = 'Resumed' if self.paused_seen else 'Finished its work'
            self.set_status(f'{again}: {name} (PID {pid}) stays open, changing nothing, so you can pause, resume or '
                            'end it in RansomEye. Stop test ends it.', 'running')
            return
        if self.current()['kind'] == 'benign' and last.get('updates') is not None:
            progress = f" · {last['updates']} {'ticks' if last.get('writer') != 'python' else 'archive updates'}"
        again = 'Running again after a resume' if self.paused_seen else 'Running'
        self.set_status(f'{again}: {name} (PID {pid}) · {seconds} s{progress}. Watch RansomEye.', 'running')

    def finished(self, action, code, text):
        self.exists.clear()  # a step may have made a folder
        result = _parse(text) if code == 0 else {}
        if action == 'prepare':
            if code == 0:
                self.remember(folder=str(self.pending_folder), phase='ready', helper=result.get('helper'),
                              helper_error=result.get('helper_error'), count=file_count(self.current()))
                self.set_status(f"Ready: {result.get('files', 'the')} test files prepared. Next, start monitoring in "
                                'RansomEye.', 'done')
            else:
                self.set_status(f'Prepare refused: {_refusal(text)}', 'problem')
        elif action == 'start':
            if 'prepare a new' in text.lower():
                # The folder cannot run again (used up, or the simulator changed): Restore it, then a new one is made.
                self.remember(phase='used', retire=True)
            if self.stopping:
                self.set_status('Stopped. Restore files when you are ready (stop monitoring first).', 'done')
            elif self.paused_seen and code != 0:
                self.set_status('Ended while paused: RansomEye\'s End program closed it (or Windows did). Files it '
                                'changed stay changed until you restore them.', 'paused')
            elif code == 0:
                self.set_status('Finished: the test ran to its end. Check RansomEye, then restore the files.', 'done')
            else:
                self.set_status(f'The test program stopped: {_refusal(text)}', 'problem')
        elif action == 'restore':
            if code == 0:
                record = self.record() or {}
                if record.get('retire'):
                    self.remember(forget=True)
                else:
                    self.remember(phase='ready')
                self.set_status(f"Restored: {result.get('verified', '?')} files checked, {result.get('errors', '?')} "
                                'errors. You can start the test again.', 'done' if not result.get('errors') else 'problem')
            else:
                self.set_status(f'Restore refused: {_refusal(text)}', 'problem')
        elif action == 'report':
            if code == 0 and self.export_path is not None:
                try:
                    self.export_path.write_text(text, encoding='utf-8', newline='')
                    self.set_status(f'Report saved: {self.export_path}', 'done')
                except OSError as exc:
                    self.set_status(f'The report could not be saved: {exc}', 'problem')
            else:
                self.set_status(f'Report refused: {_refusal(text)}', 'problem')
        if self.stop_file is not None and action == 'start':
            try:
                self.stop_file.unlink(missing_ok=True)
            except OSError:
                pass
            self.stop_file = None

    def destroy(self):
        self.closed = True
        for name in ('poll_id', 'stop_id'):
            if getattr(self, name) is not None:
                self.window.after_cancel(getattr(self, name))
                setattr(self, name, None)
        self.window.destroy()

    def close(self):
        if self.worker is None:
            self.destroy()
        elif self.action != 'start':
            messagebox.showinfo('RansomEye Test Lab', 'Wait for this step to finish.', parent=self.window)
        elif messagebox.askokcancel('Stop the test?', 'Stop the test program and close the lab?', parent=self.window):
            self.close_when_done = True
            self.stop()


def main(argv=None):
    parser = argparse.ArgumentParser(description='RansomEye Test Lab (Windows VM only).')
    sub = parser.add_subparsers(dest='command')
    sub.add_parser('gui', help='Open the lab window (default)')
    run = sub.add_parser('benign-run', help="The benign program as the lab's test child")
    run.add_argument('root')
    run.add_argument('--mode', choices=sorted(set(benign_demo.MODES.values())), default='none')
    run.add_argument('--helper', action='store_true')
    run.add_argument('--stop-file')
    run.add_argument('--hold', type=float, default=0)
    args = parser.parse_args(argv)
    try:
        core.require_vm()
        if args.command in (None, 'gui'):
            window = tk.Tk()
            App(window)
            window.mainloop()
            return 0
        return benign_run(args.root, args.mode, helper=args.helper, stop_file=args.stop_file,
                          hold=max(0.0, min(args.hold, 3600.0)))
    except (core.Refused, OSError) as exc:
        print(f'Refused: {exc}', file=sys.stderr)
        return 1
    except KeyboardInterrupt:
        return 130


if __name__ == '__main__':
    sys.exit(main())
