"""Incident review (D-029; redesigned D-052): a list of alerts on the left, one alert's review on the right.

The review status tracks people's work only. It never changes detection, alerts, pausing or the evidence, and a
draft note survives ordinary polling.
"""
from datetime import datetime
import tkinter as tk
from tkinter import ttk

from .widgets import Card, field

# D-052: plain filter names, and what each status means to the person reviewing.
FILTERS = {'Needs review': 'needs', 'Acknowledged': 'ACKNOWLEDGED', 'Closed': 'CLOSED', 'All alerts': 'all'}
CHOICES = (('OPEN', 'Open'), ('ACKNOWLEDGED', 'Acknowledged'), ('CLOSED', 'Closed'))
MEANINGS = 'Open: still needs looking at · Acknowledged: someone is investigating · Closed: the review is finished'
# incident_review.TRANSITIONS, as the choices offered: an open alert is acknowledged before it is closed.
ALLOWED = {'OPEN': {'OPEN', 'ACKNOWLEDGED'}, 'ACKNOWLEDGED': {'OPEN', 'ACKNOWLEDGED', 'CLOSED'}, 'CLOSED': {'OPEN', 'CLOSED'}}
HISTORY_PAGES = 20  # 50 notes a page: the 1,000 a report may hold (incident_report.MAX_NOTES)
EMPTY = 'No alert selected. Pick one from the list, or press Review on an incident in Incidents.'
LIST_LIMIT = 200


class ReviewPanel:
    def __init__(self, desktop):
        self.desktop = desktop
        self.window_id = self.revision = self.current = None
        theme = desktop.theme
        self.frame = frame = desktop.tab('Incident review')
        frame.columnconfigure(0, weight=1)
        frame.rowconfigure(1, weight=1)
        intro = ttk.Label(frame, text='Record what you found about an alert: pick it from the list, choose its status '
                          'and write a short note.', wraplength=740)
        intro.grid(row=0, column=0, sticky='ew', pady=(0, 6))
        intro.bind('<Configure>', lambda e: intro.configure(wraplength=max(100, e.width - 8)))
        split = ttk.Panedwindow(frame, orient='horizontal')
        split.grid(row=1, column=0, sticky='nsew')

        # Left: the alerts to review.
        left = Card(split, theme, padding=12, fill=True)
        left.configure(width=300)
        split.add(left, weight=1)
        body = left.body
        body.columnconfigure(0, weight=1)
        body.rowconfigure(1, weight=1)
        bar = ttk.Frame(body, style='Surface.TFrame')
        bar.grid(row=0, column=0, columnspan=2, sticky='ew', pady=(0, 6))
        ttk.Label(bar, text='Show', style='Muted.Surface.TLabel').pack(side='left', padx=(0, 6))
        self.filter = ttk.Combobox(bar, values=tuple(FILTERS), state='readonly', width=14)
        self.filter.set('Needs review')
        self.filter.pack(side='left')
        self.filter.bind('<<ComboboxSelected>>', lambda _: desktop.run(self.refresh_queue))
        self.count = tk.StringVar(value='')
        ttk.Label(bar, textvariable=self.count, style='Muted.Surface.TLabel').pack(side='left', padx=(8, 0))
        self.tree = ttk.Treeview(body, columns=('time', 'state', 'review'), show='headings', height=8,
                                 selectmode='browse')
        for key, title, width in (('time', 'Time', 132), ('state', 'State', 96), ('review', 'Review', 96)):
            self.tree.heading(key, text=title, anchor='w')
            self.tree.column(key, width=width, minwidth=70, anchor='w', stretch=key == 'review')
        self.tree.grid(row=1, column=0, sticky='nsew')
        scroll = ttk.Scrollbar(body, orient='vertical', command=self.tree.yview)
        scroll.grid(row=1, column=1, sticky='ns')
        self.tree.configure(yscrollcommand=scroll.set)
        self.tree.bind('<<TreeviewSelect>>', lambda _: desktop.run(self.picked))

        # Right: the selected alert's review.
        right = Card(split, theme, padding=16, fill=True)
        split.add(right, weight=2)
        form = right.body
        form.columnconfigure(0, weight=1)
        form.rowconfigure(5, weight=1, minsize=54)  # the boxes' 4 px border is inside the row
        form.rowconfigure(8, weight=3, minsize=92)
        self.summary = tk.StringVar(value=EMPTY)
        summary = ttk.Label(form, textvariable=self.summary, style='Surface.TLabel', justify='left', wraplength=420)
        summary.grid(row=0, column=0, sticky='ew')
        summary.bind('<Configure>', lambda e: summary.configure(wraplength=max(100, e.width - 8)))
        ttk.Label(form, text='Review status', style='Muted.Surface.TLabel').grid(row=1, column=0, sticky='w', pady=(10, 2))
        choices = ttk.Frame(form, style='Surface.TFrame')
        choices.grid(row=2, column=0, sticky='w')
        self.status = tk.StringVar(value='OPEN')
        self.choices = {}
        for value, label in CHOICES:
            button = ttk.Radiobutton(choices, text=label, value=value, variable=self.status, style='Surface.TRadiobutton')
            button.pack(side='left', padx=(0, 16))
            self.choices[value] = button
        self.hint = tk.StringVar(value=MEANINGS)
        hint = ttk.Label(form, textvariable=self.hint, style='Small.Surface.TLabel', justify='left', wraplength=420)
        hint.grid(row=3, column=0, sticky='ew')
        hint.bind('<Configure>', lambda e: hint.configure(wraplength=max(100, e.width - 8)))
        ttk.Label(form, text='Note (required, up to 2,000 characters)', style='Muted.Surface.TLabel').grid(
            row=4, column=0, sticky='w', pady=(10, 2))
        box, self.note = field(form, theme, tk.Text, expand=True, scroll=True, height=3, wrap='word')
        box.grid(row=5, column=0, sticky='nsew')
        actions = ttk.Frame(form, style='Surface.TFrame')
        actions.grid(row=6, column=0, sticky='w')
        self.save_button = desktop.button(actions, 'Save review', self.save, style='Accent.TButton')
        self.show_button = desktop.button(actions, 'Show in Incidents', self.show_in_incidents)
        ttk.Label(form, text='Review history (newest first)', style='Muted.Surface.TLabel').grid(
            row=7, column=0, sticky='w', pady=(8, 2))
        box, self.history = field(form, theme, tk.Text, expand=True, scroll=True, height=5, wrap='word', state='disabled')
        box.grid(row=8, column=0, sticky='nsew')
        footer = ttk.Label(form, text='Closing a review does not mean benign, contained or resolved.',
                           style='Small.Surface.TLabel')
        footer.grid(row=9, column=0, sticky='w', pady=(4, 0))
        self.set_empty()

    # The list
    def refresh_queue(self):
        """Fill the list from the newest alerts; keeps the selection when the alert is still listed."""
        from .ui import STATE_MARKS, local_stamp
        items = self.desktop.service.review_queue(self.desktop.token, show=FILTERS[self.filter.get()], limit=LIST_LIMIT)
        self.tree.delete(*self.tree.get_children())
        for item in items:
            self.tree.insert('', 'end', iid=item['window_id'], values=(
                local_stamp(item['timestamp']), STATE_MARKS.get(item['operational_state'], item['operational_state']),
                review_words(item['review_status'], item['reviewed'])))
        self.count.set(f"{len(items)} alert{'s' if len(items) != 1 else ''}")
        if self.window_id and self.tree.exists(self.window_id):
            self.tree.selection_set(self.window_id)
            self.tree.see(self.window_id)

    def picked(self):
        selected = self.tree.selection()
        if not selected or selected[0] == self.window_id:
            return
        if self.note.get('1.0', 'end-1c').strip() and not self.desktop.ask_confirmation(
                'Unsaved note', 'Your note for the current alert is not saved. Discard it and open the other alert?',
                action='Discard note'):
            if self.window_id and self.tree.exists(self.window_id):
                self.tree.selection_set(self.window_id)
            return
        self.load(selected[0])

    # One alert
    def load_selected(self):
        """Review the alert selected in Incidents (its Review button)."""
        selected = self.desktop.tree.selection()
        if not selected:
            raise ValueError('Select an incident in Incidents first')
        self.load(selected[0])
        self.desktop.show_page('Incident review')

    def load(self, window_id):
        value = self.desktop.service.incident_review(self.desktop.token, window_id)
        self.window_id, self.revision, self.current = window_id, value['revision'], value['status']
        self.status.set(value['status'])
        self.summary.set(summary_text(value))
        self.note.delete('1.0', 'end')
        self.offer_choices(value['status'])
        self.render_history(self.all_events(value))
        for widget in (self.save_button, self.show_button):
            widget.configure(state='normal')
        if self.tree.exists(window_id):
            self.tree.selection_set(window_id)
            self.tree.see(window_id)

    def reload(self):
        if not self.window_id:
            raise ValueError('Pick an alert first')
        self.load(self.window_id)

    def set_empty(self):
        self.window_id = self.revision = self.current = None
        self.summary.set(EMPTY)
        self.render_history([])
        for widget in (self.save_button, self.show_button, *self.choices.values()):
            widget.configure(state='disabled')

    def offer_choices(self, current):
        for value, button in self.choices.items():
            button.configure(state='normal' if value in ALLOWED[current] else 'disabled')
        self.hint.set(MEANINGS + ('. Closed becomes available once the alert is acknowledged.' if current == 'OPEN' else '.'))

    def save(self):
        if not self.window_id:
            raise ValueError('Pick an alert first')
        try:
            self.desktop.service.save_incident_review(self.desktop.token, self.window_id, expected_revision=self.revision,
                                                      status=self.status.get(), note=self.note.get('1.0', 'end-1c'))
        except ValueError as exc:
            if 'changed' not in str(exc):
                raise
            # Someone saved first: show their review, keep this person's note and choice to check and save again.
            draft, choice = self.note.get('1.0', 'end-1c'), self.status.get()
            self.reload()
            self.note.insert('1.0', draft)
            if choice in ALLOWED[self.current]:
                self.status.set(choice)
            raise ValueError('This review was changed by someone else before you saved. Their review is shown below; '
                             'your note is kept, so check it and save again.') from exc
        self.reload()
        self.refresh_queue()
        self.desktop.refresh_incidents()
        self.desktop.notice.set('Review saved. Detection evidence, alerts and pausing are unchanged.')

    def show_in_incidents(self):
        if not self.window_id:
            raise ValueError('Pick an alert first')
        self.desktop.open_incident(self.window_id)

    # History (D-057: every note, newest first; the service still serves 50 a page)
    def all_events(self, value):
        events, before, pages = list(value['events']), value['next_before'], 1
        while before is not None and pages < HISTORY_PAGES:
            page = self.desktop.service.incident_review(self.desktop.token, self.window_id, before=before)
            events.extend(page['events'])
            before, pages = page['next_before'], pages + 1
        return events

    def history_page(self, before=None):
        """Reload the whole history; never touches the draft or the revision being edited."""
        if not self.window_id:
            raise ValueError('Pick an alert first')
        value = self.desktop.service.incident_review(self.desktop.token, self.window_id, before=before)
        self.render_history(self.all_events(value))

    def render_history(self, events):
        self.history.configure(state='normal')
        self.history.delete('1.0', 'end')
        self.history.insert('end', '\n\n'.join(history_text(event) for event in events)
                            or ('No review notes yet.' if self.window_id else ''))
        self.history.configure(state='disabled')


def review_words(status, reviewed):
    from .ui import REVIEW_WORDS
    return REVIEW_WORDS.get(status, status) if reviewed else 'Not reviewed'


def summary_text(value):
    """The selected alert in plain words: what happened, the clues, what RansomEye did and the review so far."""
    from .ui import EVIDENCE_NAMES, local_stamp
    item = value['incident']
    clues = ', '.join(EVIDENCE_NAMES.get(name, name) for name in item['evidence_sources']) or 'None'
    program = (item['candidate'] or {}).get('name') or 'not identified'
    saved = value['revision']
    return '\n'.join([
        f"{item['operational_state']} alert · {local_stamp(item['timestamp'])}" + (' (test data)' if item['fixture'] else ''),
        f'Program: {program}',
        f'Clues found: {clues}',
        f"Action taken: {item['response_text']}",
        f"Review: {review_words(value['status'], saved > 0)}" + (f' · {saved} note{"s" if saved != 1 else ""} so far' if saved else '')])


def history_text(event):
    when = datetime.fromtimestamp(event['updated_at']).astimezone().strftime('%Y-%m-%d %H:%M')
    from .ui import REVIEW_WORDS
    change = (f"{REVIEW_WORDS.get(event['previous_status'], event['previous_status'])} → "
              f"{REVIEW_WORDS.get(event['status'], event['status'])}")
    return f"{when} · {event['actor']} · {change}\n{event['note']}"
