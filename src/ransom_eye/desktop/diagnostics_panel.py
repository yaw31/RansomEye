"""Administrator-only monitor history; refreshes only on an explicit request."""
from datetime import datetime, timezone
import json
import tkinter as tk
from tkinter import ttk

from .widgets import Card, field


def timestamp(value):
    """Local time, as on every other page (D-059; it was UTC)."""
    return datetime.fromtimestamp(value, timezone.utc).astimezone().strftime('%Y-%m-%d %H:%M:%S')


class DiagnosticsPanel:
    def __init__(self, desktop):
        self.desktop = desktop
        self.offset = 0
        frame = desktop.tab('Monitor history')
        frame.columnconfigure(0, weight=1)
        frame.rowconfigure(2, weight=1, minsize=85)
        frame.rowconfigure(3, weight=2, minsize=100)
        bar = ttk.Frame(frame); bar.grid(row=0, column=0, sticky='ew')
        desktop.button(bar, 'Refresh history', self.refresh)
        # D-057: plain labels. A launch is one start of the monitoring process; the list pages 25 at a time.
        self.newer = desktop.button(bar, 'Show newer', lambda: self.page(-25))
        self.older = desktop.button(bar, 'Show older', lambda: self.page(25))
        # D-029: status tiles; plain labels, no Tk variables (panels are rebuilt often).
        tiles = ttk.Frame(frame); tiles.grid(row=1, column=0, sticky='ew', pady=(4, 8))
        self.tiles = {}
        for index, (key, title) in enumerate((('current', 'Monitor status now'), ('launches', 'Launches shown'),
                                              ('log', 'Log of the selected launch'))):
            tiles.columnconfigure(index, weight=1, uniform='tiles')
            card = Card(tiles, desktop.theme, padding=12)
            card.grid(row=0, column=index, sticky='ew', padx=(0 if index == 0 else 6, 0 if index == 2 else 6))
            ttk.Label(card.body, text=title, style='Small.Surface.TLabel').pack(anchor='w')
            self.tiles[key] = ttk.Label(card.body, text='—', style='Heading.Surface.TLabel')
            self.tiles[key].pack(anchor='w')
        table = ttk.Frame(frame, style='Surface.TFrame', padding=8); table.grid(row=2, column=0, sticky='nsew')
        table.columnconfigure(0, weight=1); table.rowconfigure(0, weight=1)
        self.tree = ttk.Treeview(table, columns=('seen','status','current'), show='headings', height=4)
        # D-059: local times, and "Which launch" says whether a row is the launch running now or an earlier one.
        for name, title, width in [('seen','Started (local)',210),('status','Status when last checked',250),
                                   ('current','Which launch',140)]:
            self.tree.heading(name, text=title); self.tree.column(name, width=width, minwidth=80)
        self.tree.grid(row=0, column=0, sticky='nsew')
        scroll = ttk.Scrollbar(table, orient='vertical', command=self.tree.yview)
        scroll.grid(row=0, column=1, sticky='ns'); self.tree.configure(yscrollcommand=scroll.set)
        self.tree.bind('<<TreeviewSelect>>', lambda _: desktop.run(self.select))
        detail = ttk.Frame(frame); detail.grid(row=3, column=0, sticky='nsew', pady=8)
        detail.columnconfigure(0, weight=1); detail.rowconfigure(0, weight=1)
        holder, self.output = field(detail, desktop.theme, tk.Text, outer='background', expand=True, scroll=True,
                                    wrap='word', state='disabled', height=8)
        holder.grid(row=0, column=0, sticky='nsew')
        note = ttk.Label(frame, text='Each row is one start (launch) of the monitoring process, newest first. Pick one to see its status, '
                         'health and the end of its log. History is kept when monitoring starts again; Refresh history updates '
                         'the list. Recorded evidence is never changed.',
                         style='Small.TLabel', wraplength=740)
        note.grid(row=4, column=0, sticky='ew')
        note.bind('<Configure>', lambda event: note.configure(wraplength=max(100,event.width-8)))
        self.loaded = None
        self.refresh()

    def write(self, text):
        self.output.configure(state='normal'); self.output.delete('1.0','end')
        self.output.insert('1.0',text); self.output.configure(state='disabled')

    def refresh(self):
        # Permission checks happen before changing displayed content or reading logs.
        rows = self.desktop.service.monitor_history(self.desktop.token, limit=26, offset=self.offset)
        selected = self.tree.selection()
        self.loaded = None
        self.tree.delete(*self.tree.get_children())
        self.newer.configure(state='normal' if self.offset else 'disabled')
        self.older.configure(state='normal' if len(rows)>25 else 'disabled')
        for row in rows[:25]:
            self.tree.insert('', 'end', iid=row['id'], values=(timestamp(row['first_seen_at']),row['status'],
                                                             'The current one' if row['current'] else 'An earlier one'))
        current = next((row['status'] for row in rows if row['current']), None)
        self.tiles['current'].configure(text=current or 'No current launch')
        self.tiles['launches'].configure(text=str(len(rows[:25])))
        if rows:
            key = selected[0] if selected and self.tree.exists(selected[0]) else rows[0]['id']
            self.tree.selection_set(key); self.select()
        else:
            self.write('No launches to show yet. Each start of monitoring appears here.')

    def page(self, change):
        self.offset = max(0,self.offset+change); self.refresh()

    def select(self):
        selected = self.tree.selection()
        if not selected or selected[0] == self.loaded:
            return
        entry = self.desktop.service.monitor_diagnostics(self.desktop.token, selected[0])
        observation, log = entry['observation'], entry['log']
        text = (f"{observation['status']}: {observation['summary']}\n"
                f"Checked (local): {timestamp(entry['observed_at'])}\n{entry['guidance']}\n\n"
                'Registration and health details:\n' + json.dumps({'registration':entry['registration'],
                    'health':observation['health']}, indent=2) + '\n\n'
                f"Log: {log['status']}" + (' (last 32 KiB; earlier text omitted)' if log.get('truncated') else '') +
                f"\n{log['note']}\n\n{log['text']}")
        self.write(text); self.loaded = selected[0]
        self.tiles['log'].configure(text=log['status'])
