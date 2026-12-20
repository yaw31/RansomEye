"""D-070: a compiled writer for the benign demo, so the trust list can be shown.

The trust list never trusts a script host such as python.exe (D-017), so the Python demo cannot show a trusted
program. This module compiles a small Windows program, BenignArchiver.exe, with the .NET Framework compiler that
ships with Windows (no download), in the demo folder's recovery area. The program shows its PID and a counter and
copies the folder's prepared gzip archives into their reserved slots, one per tick, at most 600 times. It reads only
<root>.state\\benign-archives\\NNNN.bin and writes only <root>\\archives\\generated_NNNN.gz, so the demo's Restore
works unchanged. It never encrypts, deletes, renames or reads anything else, and it uses no network.
"""
import json
from pathlib import Path
import subprocess

import psutil

from . import core
from .clues_v3 import CSC

FOLDER = 'helper'
SOURCE_NAME, EXE_NAME, PLAN_NAME, RECORD_NAME = 'BenignArchiver.cs', 'BenignArchiver.exe', 'plan.txt', 'helper.json'
MAGIC = 'RANSOMEYE-BENIGN-HELPER/1'
RECORD_SCHEMA = 'ransomeye-benign-helper/1'
LAUNCH_ARGS = ()  # tests pass a short, minimised run; the demo uses the program's own limits
NO_WINDOW = getattr(subprocess, 'CREATE_NO_WINDOW', 0)

# C# 5, for the .NET Framework 4 compiler in C:\Windows\Microsoft.NET.
SOURCE = r'''// RansomEye benign demo helper (D-070). Copies a prepared test sandbox's gzip archives into their reserved
// slots, one per tick, a bounded number of times, and shows its PID and a counter. It reads only
// <root>.state\benign-archives\NNNN.bin and writes only <root>\archives\generated_NNNN.gz.
using System;
using System.Diagnostics;
using System.Drawing;
using System.IO;
using System.Windows.Forms;

class BenignArchiver : Form
{
    const string Magic = "RANSOMEYE-BENIGN-HELPER/1";
    readonly string[] sources;
    readonly string[] targets;
    readonly int limit;
    readonly bool exitWhenDone;
    int updates;
    int ticks;
    readonly Label counter = new Label();
    readonly Label progress = new Label();
    readonly Timer timer = new Timer();

    BenignArchiver(string[] s, string[] t, int max, int interval, bool exitDone, bool minimized)
    {
        sources = s;
        targets = t;
        limit = max;
        exitWhenDone = exitDone;
        int pid = Process.GetCurrentProcess().Id;
        Text = "Benign archive helper - PID " + pid;
        ClientSize = new Size(640, 300);
        Font = new Font("Segoe UI", 10f);
        Label title = new Label { Text = "Compiled benign helper (can be trusted)", Font = new Font("Segoe UI", 16f, FontStyle.Bold),
                                  AutoSize = true, Location = new Point(20, 16) };
        Label pidLabel = new Label { Text = "Program PID: " + pid + "  -  this window and the file writer are one process",
                                     AutoSize = true, Location = new Point(20, 58) };
        counter.Font = new Font("Consolas", 40f, FontStyle.Bold);
        counter.AutoSize = true;
        counter.Location = new Point(20, 86);
        counter.Text = "0";
        progress.AutoSize = true;
        progress.Location = new Point(20, 172);
        progress.Text = "No archive updates yet.";
        Label note = new Label { Text = "Copies prepared gzip archives inside its test sandbox only. The counter freezes while the program is paused.",
                                 AutoSize = true, MaximumSize = new Size(600, 0), Location = new Point(20, 204) };
        Controls.AddRange(new Control[] { title, pidLabel, counter, progress, note });
        if (minimized)
        {
            WindowState = FormWindowState.Minimized;
            ShowInTaskbar = false;
        }
        timer.Interval = interval;
        timer.Tick += OnTick;
        timer.Start();
    }

    void OnTick(object sender, EventArgs e)
    {
        ticks++;
        counter.Text = ticks.ToString("N0");
        if (updates >= limit)
            return;
        int i = updates % sources.Length;
        byte[] data = File.ReadAllBytes(sources[i]);
        using (FileStream stream = new FileStream(targets[i], FileMode.Create, FileAccess.Write, FileShare.Read))
        {
            stream.Write(data, 0, data.Length);
            stream.Flush(true);
        }
        updates++;
        progress.Text = "Archive updates: " + updates + " / " + limit + (updates == limit ? "  (finished; the counter keeps running)" : "");
        if (updates == limit && exitWhenDone)
        {
            timer.Stop();
            Close();
        }
    }

    static int Fail(string message)
    {
        Console.Error.WriteLine("Refused: " + message);
        return 2;
    }

    static bool Linked(string path)
    {
        return (File.GetAttributes(path) & FileAttributes.ReparsePoint) != 0;
    }

    [STAThread]
    static int Main(string[] args)
    {
        if (args.Length < 1)
            return Fail("usage: BenignArchiver.exe <plan> [--max N] [--interval MS] [--exit-when-done] [--minimized]");
        int max = 600;
        int interval = 100;
        bool exitDone = false;
        bool minimized = false;
        for (int a = 1; a < args.Length; a++)
        {
            if (args[a] == "--max" && a + 1 < args.Length) max = int.Parse(args[++a]);
            else if (args[a] == "--interval" && a + 1 < args.Length) interval = int.Parse(args[++a]);
            else if (args[a] == "--exit-when-done") exitDone = true;
            else if (args[a] == "--minimized") minimized = true;
            else return Fail("unknown option " + args[a]);
        }
        if (max < 1 || max > 600 || interval < 10 || interval > 10000)
            return Fail("the update limit or interval is out of range");
        string[] lines = File.ReadAllLines(args[0]);
        if (lines.Length < 3 || lines[0] != Magic || !Path.IsPathRooted(lines[1]))
            return Fail("not a helper plan");
        string root = Path.GetFullPath(lines[1]).TrimEnd('\\');
        string archives = root + "\\archives";
        string kept = root + ".state\\benign-archives";
        if (!Directory.Exists(root) || !File.Exists(root + "\\.ransomeye-system-test.json") || !Directory.Exists(archives)
            || !Directory.Exists(kept) || Linked(root) || Linked(archives) || Linked(kept))
            return Fail("the folder is not a prepared test sandbox");
        int count;
        if (!int.TryParse(lines[2], out count) || count < 1 || count > 1000)
            return Fail("the archive count is out of range");
        string[] sources = new string[count];
        string[] targets = new string[count];
        for (int i = 0; i < count; i++)
        {
            sources[i] = kept + "\\" + i.ToString("D4") + ".bin";
            targets[i] = archives + "\\generated_" + i.ToString("D4") + ".gz";
            if (!File.Exists(sources[i]) || !File.Exists(targets[i]) || Linked(sources[i]) || Linked(targets[i]))
                return Fail("archive slot " + i + " is missing or a link");
        }
        Application.EnableVisualStyles();
        Application.Run(new BenignArchiver(sources, targets, max, interval, exitDone, minimized));
        return 0;
    }
}
'''.encode('utf-8')


def _record_path(state):
    return core.checked(state, f'{FOLDER}/{RECORD_NAME}')


def exe_path(state):
    return core.checked(state, f'{FOLDER}/{EXE_NAME}')


def build(root, state, count):
    """Compile the helper and write its plan in the recovery area; returns the program's path. Before any run."""
    core.require_vm()
    folder = core.checked(state, FOLDER)
    folder.mkdir()
    source, exe, plan = (core.checked(folder, name) for name in (SOURCE_NAME, EXE_NAME, PLAN_NAME))
    core._write_new(source, SOURCE)
    core._write_new(plan, f'{MAGIC}\n{Path(root)}\n{int(count)}\n'.encode('utf-8'))
    # No shell or PATH search: the framework's own compiler, by its full path.
    result = subprocess.run([str(CSC), '/nologo', '/target:winexe', '/optimize+', '/r:System.Windows.Forms.dll',
                             '/r:System.Drawing.dll', '/out:' + str(exe), str(source)], cwd=str(folder),
                            capture_output=True, timeout=120, creationflags=NO_WINDOW)
    if result.returncode or not exe.is_file():
        message = (result.stdout + result.stderr).decode(errors='replace')[-800:]
        raise core.Refused('The helper could not be compiled: ' + (message or 'no program was written'))
    core._save(state, f'{FOLDER}/{RECORD_NAME}',
               dict(schema=RECORD_SCHEMA, sha256=core.digest(exe.read_bytes()), pid=None, created=None))
    return exe


def launch(state):
    """Start the helper this folder built, after checking it is unchanged; records its PID and start time."""
    core.require_vm()
    record = json.loads(_record_path(state).read_bytes())
    exe = exe_path(state)
    if record.get('schema') != RECORD_SCHEMA or core.digest(exe.read_bytes()) != record['sha256']:
        raise core.Refused('The helper changed since it was built. Restore, then prepare a new folder.')
    process = subprocess.Popen([str(exe), str(core.checked(state, f'{FOLDER}/{PLAN_NAME}')), *LAUNCH_ARGS],
                               cwd=str(exe.parent))
    try:
        created = psutil.Process(process.pid).create_time()
    except psutil.Error:
        created = None  # it has already ended (a refusal); the caller sees its exit code
    core._save(state, f'{FOLDER}/{RECORD_NAME}', dict(record, pid=process.pid, created=created))
    return process


def stop_owned(state):
    """End the helper this folder started, if it still runs as the same program (PID, start time and path).

    Works on a paused helper too. Returns True when one was ended."""
    path = _record_path(state)
    if not path.exists():
        return False
    record = json.loads(path.read_bytes())
    if not record.get('pid'):
        return False
    ended = False
    try:
        process = psutil.Process(record['pid'])
        if (record.get('created') is not None and abs(process.create_time() - record['created']) < 1
                and Path(process.exe()).resolve() == exe_path(state).resolve()):
            process.kill()
            process.wait(10)
            ended = True
    except psutil.Error:
        pass
    core._save(state, f'{FOLDER}/{RECORD_NAME}', dict(record, pid=None, created=None))
    return ended
