"""Isolated, bounded desktop runtime probe. No account store or monitor is opened."""
import argparse
from datetime import datetime,timezone
import importlib
import json
import os
from pathlib import Path
import subprocess
import sys
import time

SCHEMA='ransomeye-desktop-runtime/1'
TIMEOUT_SECONDS=20


def readiness(checks):
    if any(c['required'] and c['status']!='PASS' for c in checks):return 'NOT_READY'
    return 'READY_WITH_LIMITATIONS' if any(c['status']=='UNAVAILABLE' for c in checks) else 'READY'


def describe(exc):
    return type(exc).__name__+': '+''.join(c if c.isprintable() else ' ' for c in str(exc))[:1000]


def _sqlite():
    import sqlite3
    db=sqlite3.connect(':memory:')
    try:
        assert db.execute("SELECT json_extract(?, '$.value')",('{"value":17}',)).fetchone()[0]==17
        return 'SQLite '+sqlite3.sqlite_version+'; in-memory JSON query passed'
    finally:db.close()


def _tk():
    import tkinter as tk
    from tkinter import ttk
    root=None
    try:
        root=tk.Tk();root.withdraw()
        style=ttk.Style(root);style.theme_use('clam')
        notebook=ttk.Notebook(root);frame=ttk.Frame(notebook);notebook.add(frame,text='Probe')
        tree=ttk.Treeview(frame);tree.insert('','end',text='Probe')
        ttk.Sizegrip(frame);ttk.Combobox(frame,values=('Probe',));tk.Text(frame)
        root.update_idletasks()
        return 'Tcl '+str(root.tk.call('info','patchlevel'))+' / Tk '+str(root.tk.call('package','provide','Tk'))+'; withdrawn widgets initialized'
    finally:
        if root is not None:root.destroy()


def _imports(names):
    for name in names:importlib.import_module(name)
    return 'Imports available: '+', '.join(names)


def probe(*,no_tray=False):
    started=time.monotonic();checks=[]
    def check(name,required,callback):
        try:detail=callback();status='PASS'
        except Exception as exc:detail=describe(exc);status='FAIL' if required else 'UNAVAILABLE'
        checks.append({'name':name,'required':required,'status':status,'detail':detail})
    def platform():
        if sys.platform!='win32':raise RuntimeError('This desktop deployment targets Windows')
        return 'Windows; Python '+sys.version.split()[0]
    check('platform',True,platform)
    check('sqlite',True,_sqlite)
    check('core_imports',True,lambda:_imports(('bcrypt','psutil','watchdog.observers','ransom_eye.desktop.ui')))
    check('tk_widgets',True,_tk)
    if no_tray:checks.append({'name':'tray_imports','required':False,'status':'SKIPPED','detail':'Tray disabled by --no-tray'})
    else:check('tray_imports',False,lambda:_imports(('PIL.Image','PIL.ImageDraw','pystray')))
    status=readiness(checks)
    return {'schema':SCHEMA,'status':status,'checked_at':datetime.now(timezone.utc).isoformat(),
            'python_executable':sys.executable,'duration_seconds':round(time.monotonic()-started,3),'checks':checks,
            'scope':'Point-in-time desktop runtime only; not detector, dataset or deployment readiness.',
            'not_checked':['Account/data-directory access','Collector permissions and coverage','Trained models and data gates',
                           'Native YARA','Ollama/model availability','Tray notification delivery','OS isolation and recovery'],
            'monitor_started':False,'model_started':False,'training_release':False}


def failed(detail):
    return {'schema':SCHEMA,'status':'NOT_READY','checks':[
        {'name':'probe_process','required':True,'status':'FAIL','detail':detail}],
        'scope':'Desktop runtime probe did not complete; no successful readiness claim.',
        'monitor_started':False,'model_started':False,'training_release':False}


def check_runtime(*,no_tray=False):
    command=[sys.executable,'-B','-m','ransom_eye.desktop.runtime_check','--probe']
    if no_tray:command.append('--no-tray')
    env={**os.environ,'PYTHONPATH':str(Path(__file__).resolve().parents[2])}
    try:
        result=subprocess.run(command,capture_output=True,text=True,encoding='utf-8',errors='replace',
                              timeout=TIMEOUT_SECONDS,env=env,
                              creationflags=getattr(subprocess,'CREATE_NO_WINDOW',0) if os.name=='nt' else 0)
    except (OSError,subprocess.TimeoutExpired) as exc:return failed(describe(exc))
    if result.returncode!=0:return failed('Probe process failed: '+result.stderr.strip()[:1000])
    try:
        if len(result.stdout)>65536:raise ValueError('Oversized probe result')
        report=json.loads(result.stdout)
        expected=('platform','sqlite','core_imports','tk_widgets','tray_imports')
        if (report['schema']!=SCHEMA or tuple(c['name'] for c in report['checks'])!=expected
                or any(c['required'] is not (i<4) or c['status'] not in (
                    ('PASS','FAIL') if i<4 else ('SKIPPED',) if no_tray else ('PASS','UNAVAILABLE'))
                    for i,c in enumerate(report['checks']))
                or report['status']!=readiness(report['checks'])
                or any(report[key] is not False for key in ('monitor_started','model_started','training_release'))):
            raise ValueError('Invalid probe result')
        return report
    except (ValueError,KeyError,TypeError):return failed('Probe process returned an invalid result')


def main(argv=None):
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--probe',action='store_true',required=True)
    parser.add_argument('--no-tray',action='store_true')
    args=parser.parse_args(argv)
    print(json.dumps(probe(no_tray=args.no_tray),indent=2,ensure_ascii=True))
    return 0  # The parent interprets the structured result, including NOT_READY.


if __name__=='__main__':raise SystemExit(main())
