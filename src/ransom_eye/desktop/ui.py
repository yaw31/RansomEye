"""Local Tk desktop. All privileged operations go through DesktopService."""
import json
import ntpath
import queue
import threading
import time
import tkinter as tk
from tkinter import ttk, filedialog

from .account_screens import AccountScreens
from .history_worker import UNREADABLE
from .security import AuthenticationError
from .words import (AUDIT_ACTIONS, AUDIT_OUTCOMES, EVIDENCE_NAMES, MEASUREMENT_WORDS, READINGS_SENTENCES,  # D-055
                    READINGS_WORDS, RESPONSE_WORDS, REVIEW_WORDS, audit_detail, candidate_words, code_words,
                    missing_words, outcome_sentence, outcome_words, pause_words, unreadable_text)
from .service import (EXPORT_FOLDER_TITLE, readings_status, REQUEST_WORDS, STATES, DesktopService, candidate_trusted,
                      heaviest_writer, model_line, model_word, next_step, paused_process, protection_chosen, response_text)
from .theme import Theme
from . import timeline  # D-101
from .widgets import Badge, Banner, BrandMark, Card, Meter, SidebarButton, Sparkline, StateBadge, Toggle, Tooltip
from .widgets import field as rounded_field, pick_date
from ransom_eye.models.availability import summary as model_summary
from ransom_eye.detection import standards
from ransom_eye.detection.indicators import summary as indicator_summary


def affected_text(affected):
    """'12 files, including a.docx, b.txt' from a count and a few names (UR5)."""
    count=(affected or {}).get('count')
    if not count:return 'None recorded'
    names=', '.join((affected or {}).get('names') or [])
    return f"{count} file{'s' if count!=1 else ''}"+(f', including {names}' if names else '')


EXPORT_FORMATS={'PDF':'pdf','DOCX':'docx','CSV':'csv','HTML':None}  # D-019; D-055: one file, PDF first
NOTIFY_LEVELS={'Malicious alerts only':'Malicious','Malicious and Suspicious alerts':'Suspicious'}  # D-020
SUMMARY_CHOICES={'Off':'off','Weekly (Monday to Sunday)':'weekly','Monthly (calendar month)':'monthly'}  # D-028
MODEL_TYPES={'Ensemble (Random Forest + XGBoost)':'ensemble','Random Forest only':'rf','XGBoost only':'xgboost'}  # D-022
MODEL_NAMES={value:key for key,value in MODEL_TYPES.items()}
SENSITIVITY_LABELS={'Low: fewer Suspicious alerts':'low','Standard (recommended)':'standard',
                    'High: more Suspicious alerts, more false alarms':'high'}  # D-027
SENSITIVITY_NOTE=('Sensitivity changes only when activity is reported as Suspicious. Malicious alerts and automatic pausing '
                  'are the same at every level. It needs the detection model and applies at the next start.')
# D-036: (service keyword, label, hint, file types) for each indicator list on Protection.
INDICATOR_FILES=(('hashes','Known-bad hashes','A .txt file with one SHA-256 per line, or a JSON list like '
                  'config/phase5_static/hashes.json.',(('Hash lists','*.txt *.json'),('All files','*.*'))),
                 ('yara','YARA rules','A .yar file of at most 64 KiB, without include statements.',
                  (('YARA rules','*.yar *.yara'),('All files','*.*'))),
                 ('ransom_note_names','Ransom-note names','A .txt file with one exact file name per line, such as '
                  'HOW_TO_DECRYPT.txt.',(('Text files','*.txt'),('All files','*.*'))))
TRUST_FILE_TYPES=(('Programs','*.exe *.dll *.com *.scr'),('All files','*.*'))  # Trust list Browse… (D-017)


# D-029: sidebar pages as (key, label, icon, description). The key is the page's tab in a notebook
# whose tab strip is hidden; the sidebar shows the label.
PAGES=(('Overview','Overview','overview','Protection status and the latest activity.'),
       # D-101 (user, 7 December): Incidents, Response and Review "all seem to deal with the same alerts". Incidents is
       # the story of each alert (with its timeline and review notes), Response is what to act on now, and the review
       # page opens from an incident instead of the sidebar.
       ('Incidents','Incidents','incidents','Every alert: what happened, what was done about it, and its review.'),
       ('Help','Assistant','assistant','Questions and reports from the local databases. It explains and reports only.'),
       ('Monitoring','Protection','protection','What is protected, detection settings and startup.'),
       ('Response','Response','response','Act now: programs paused, resume requests, and the automatic pausing switch.'),
       ('Notifications','Notifications','notifications','Sound, email, Telegram and periodic summaries.'),
       ('Models','Models','models','Retraining, comparison, activation and rollback.'),
       ('Users','Users','users','Local accounts and their roles.'),
       ('Trust review','Trust list','trust','Exact program versions that are never paused automatically.'),
       ('Audit','Audit','audit','The latest audit records.'),
       ('Monitor history','Diagnostics','diagnostics','Each start of monitoring, its health and its log, for troubleshooting.'),
       ('Incident review','Review notes','review','The status and private notes of each alert; open it from an incident.'),
       ('Account','Account','account','Your password, and where your own alerts go.'))
MONITOR_PAGES=('Overview','Incidents','Help')


def local_time(stamp):
    """A recorded UTC time as local time; the date only when it is not today."""
    from datetime import datetime
    try:moment=datetime.fromisoformat(stamp.replace('Z','+00:00')).astimezone()
    except (AttributeError,ValueError):return 'Unavailable'
    return moment.strftime('%H:%M:%S' if moment.date()==datetime.now().date() else '%d %b %H:%M')


STATE_MARKS={'Benign':'✓ Benign','Suspicious':'! Suspicious','Malicious':'✕ Malicious','Unknown':'? Unknown'}  # never colour alone
# The six features as meters in the incident drawer: (name, label, scale maximum, unit). Missing reads "not measured".
FEATURE_METERS=(('mean_sampled_entropy','Mean sampled entropy (0–8)',8.0,''),('modification_rate','Modification rate',25.0,'/s'),
                ('rename_rate','Rename rate',25.0,'/s'),('extension_change_rate','Extension change rate',25.0,'/s'),
                ('unique_files_affected','Unique files affected',150,''),
                ('max_process_write_io_increase','Largest process write increase',16*1024*1024,' B'))


def local_stamp(stamp):
    """A recorded UTC time as local date and time."""
    from datetime import datetime
    try:return datetime.fromisoformat(stamp.replace('Z','+00:00')).astimezone().strftime('%Y-%m-%d %H:%M:%S')
    except (AttributeError,ValueError):return str(stamp)


# D-032: plain words. The monitor's own message stays in the status line's tooltip, and the
# technical values in the incident drawer and its technical evidence.
MONITOR_WORDS={'RUNNING':'Monitoring','STARTING':'Starting monitoring…','STOP_REQUESTED':'Stopping monitoring…',
               'FINISHING':'Stopping monitoring…','NOT_STARTED':'Monitoring stopped','STOPPED':'Monitoring stopped',
               'COMPLETED':'Monitoring stopped','EXITED_UNEXPECTEDLY':'Monitoring stopped unexpectedly',
               'FAILED':'Monitoring failed','UNRESPONSIVE':'Monitoring may have stalled'}
INCIDENT_LEGEND=('Action taken: what RansomEye did to the program; "None: …" says why it paused nothing (the details say more). Clues found: signs besides the model score, such as a '
                 'changed decoy file or a ransom note. Readings: All readings; Nothing to sample (no changed file content '
                 'for entropy that second, which is normal); Some unreadable (entropy from only some files); Not scored (a '
                 'reading failed, so the model gave no score). Review: how far an administrator has reviewed an alert.')
THREAT_HOLD_SECONDS=300  # the Overview keeps saying "Threat detected" this long after a Malicious window
# D-099: what a resume means, in every confirmation that resumes a program.
RESUME_NOTE=('It can continue changing files. Until it exits, its checks raise no pop-ups and RansomEye pauses it '
             'again only on a clue (a changed decoy, a ransom note or backup deletion). To allow a program every time, '
             'add it on the Trust list.')
INCIDENT_COLUMNS=('time','state','sources','response','measurement','review')
# UI review item 5: the state is the tree column (a disc and the word), so only that cell is coloured; Time and
# Response come next, so a narrow table keeps them in view. The values keep INCIDENT_COLUMNS order.
INCIDENT_SHOWN=('time','response','sources','measurement','review')
DRAWER_WIDTH=330  # the incident detail's fixed width; the table takes the rest (all six columns at 1280 px, with the
# 156 px Action taken column of D-081)
EPISODES_SHOWN=3  # what fits beside the quick actions at 1280×800 with two lines each (D-032 VM check)


def monitor_words(status):
    return MONITOR_WORDS.get(status.get('status'),'Monitoring needs attention')


def last_check_text(latest,running):
    """The status bar's last-check chip; while monitoring is stopped it says so first (UI review item 4)."""
    if latest is None:return 'No checks yet'
    return ('Last check ' if running else 'Stopped · last check ')+f"{local_time(latest['timestamp'])} · {model_word(latest)}"


def readings_sentence(evidence):
    """The detail panel's readings line for an administrator: the case in a sentence, and what was missing."""
    status=readings_status(evidence);text=READINGS_SENTENCES[status]
    unreadable=(evidence.get('source_window') or {}).get('entropy_unavailable_events')
    named=unreadable_text(evidence.get('unreadable_files'))  # D-057: windows recorded since then name the files
    if status=='SOME_UNREADABLE' and named:
        text+=f' Could not be read: {named}.'
    elif status=='SOME_UNREADABLE' and type(unreadable) is int and unreadable>0:
        text+=f" Unreadable this second: {unreadable} file{'s' if unreadable!=1 else ''}."
    if status in ('NOT_SCORED','SOME_MISSING'):
        text+=' Details: '+' '.join((evidence.get('measurement') or {}).get('reasons') or ['none recorded.'])
    return text


def table_values(item):
    """An Incidents row in plain words (D-032): the same facts as the drawer."""
    sources=', '.join(EVIDENCE_NAMES.get(name,name) for name in item['evidence_sources']) or 'None'
    if item['fixture']:sources+=' (test data)'
    # D-059: a check after the pause says the program was already paused then; "Still paused" read as the state now.
    # D-068 (user, 11 November): an alert that paused nothing says why ("Not paused: low score"), not "No action".
    # D-081 (user, 19 November): it follows the pause afterwards ("Paused, then ended"; "Admin paused" for a pause by hand).
    response=(outcome_words(item.get('outcome'))
              or ('Already paused' if item.get('paused') and item['response']!='SUSPENDED'
                  else item.get('response_reason') or RESPONSE_WORDS.get(item['response'],item['response'].replace('_',' ').capitalize())))
    # Only alerts are reviewed (D-052): other windows leave the cell empty rather than asking for work.
    review=(REVIEW_WORDS.get(item['review_status'],item['review_status']) if item.get('reviewed',True)
            else 'Not reviewed' if item['operational_state'] in ('Suspicious','Malicious') else '')
    return (local_stamp(item['timestamp']),STATE_MARKS.get(item['operational_state'],item['operational_state']),sources,response,
            READINGS_WORDS[item['readings']] if item.get('readings') in READINGS_WORDS else
            MEASUREMENT_WORDS.get(item['measurement'],item['measurement'].replace('_',' ').capitalize()),review)


def response_values(row):
    """A Response-page row in plain words (D-032)."""
    action={('suspend','SUSPENDED'):'Paused',('suspend','DENIED'):'Pause refused by Windows',('suspend','FAILED'):'Pause failed',
            ('resume','RESUMED'):'Resumed',('resume','FAILED'):'Resume failed',
            ('terminate','TERMINATED'):'Ended',('terminate','DENIED'):'End refused by Windows',
            ('terminate','FAILED'):'End failed'}.get(  # D-077
                (row['action'],row['status']),f"{row['action'] or 'Unknown'} {row['status'] or ''}".strip().capitalize())
    by=row['actor'] or ('RansomEye: the activity continued' if row['trigger']=='ACTIVITY_CONTINUED' else 'RansomEye (automatic)')
    now='Still paused' if row['still_suspended'] else 'Ended: no longer running' if row.get('ended') else ''
    return (local_stamp(row['recorded_at']),action,row['program'] or 'Unknown program',row['pid'] if row['pid'] is not None else '—',by,now)


def response_key(row):
    """One Response row's identity across refreshes (D-079)."""
    return (row['request_id'],row['action'],row['status'])


def response_signature(rows):
    """What the Response list shows; a change means the list must be filled again (D-079)."""
    return tuple(response_key(row)+(row['still_suspended'],bool(row.get('ended'))) for row in rows)


def end_question(program,pid):
    """End program…'s confirmation (D-077), on Response and on the alert (D-079)."""
    return (f"End {program or 'this program'} (PID {pid})? It is closed at once and cannot be resumed; anything it had "
            'not saved is lost. Files it already changed stay changed. End it only when you are sure it is ransomware.')


def end_words(program,pid,result):
    words={'TERMINATED':'ended','DENIED':'Windows refused to end it','FAILED':'could not be ended'}
    return f"{program or 'Program'} (PID {pid}) {words.get(result['status'],result['status'])}: {result['reason']}"


def job_text(phase,message):
    """A training job's phase and message without the exception's class name (D-083): "FAILED: The training part needs
    both labels; …" rather than "FAILED ValueError: …". The status file keeps the class name."""
    import re
    message=re.sub(r'^[A-Za-z]*(Error|Exception): ','',str(message or '')).strip()
    return f'{phase}: {message}' if message else str(phase)


# D-041: the Find dialog's quick ranges, in local time.
QUICK_RANGES = ('Last hour', 'Today', 'Last 24 hours', 'Last 7 days')


def quick_range(name, now=None):
    """(From, To) as local aware datetimes, both included to the minute."""
    from datetime import datetime, timedelta
    now = (now or datetime.now().astimezone()).replace(second=0, microsecond=0)
    midnight = now.replace(hour=0, minute=0)
    start = {'Last hour': now - timedelta(hours=1), 'Today': midnight, 'Last 24 hours': now - timedelta(hours=24),
             'Last 7 days': midnight - timedelta(days=6)}[name]
    return start, now


def find_range(filters):
    """The saved From and To instants as local datetimes for the dialog (To is stored one minute later, exclusive)."""
    from datetime import datetime, timedelta
    start = filters.get('start_time'); end = filters.get('end_time')
    return (datetime.fromisoformat(start).astimezone() if start else None,
            datetime.fromisoformat(end).astimezone() - timedelta(minutes=1) if end else None)


def search_words(filters):
    """D-064: the search that limits the Incidents list, in words; '' when there is none."""
    parts = []
    if filters.get('state'):
        parts.append(f"state {filters['state']}")
    if filters.get('window_id'):
        parts.append('one check')
    start, end = find_range(filters)
    if start and end:
        parts.append(f'{start:%d %b %H:%M} to {end:%d %b %H:%M}')
    elif start or end:
        parts.append(f'from {start:%d %b %H:%M}' if start else f'until {end:%d %b %H:%M}')
    if filters.get('start_date') or filters.get('end_date'):
        parts.append('dates set')
    return ', '.join(parts)


def set_find_range(fields, start, end):
    for key, value in (('from', start), ('to', end)):
        fields[key + '_date'].delete(0, 'end'); fields[key + '_date'].insert(0, value.strftime('%Y-%m-%d'))
        fields[key + '_hour'].set(value.strftime('%H')); fields[key + '_minute'].set(value.strftime('%M'))


def find_filters(fields):
    """The dialog's fields as history filters: exact instants with this computer's UTC offset; To exclusive."""
    from datetime import date, datetime, time, timedelta
    def moment(key, label):
        text = fields[key + '_date'].get().strip()
        if not text:
            return None
        try:
            day = date.fromisoformat(text)
            hour, minute = int(fields[key + '_hour'].get()), int(fields[key + '_minute'].get())
            return datetime.combine(day, time(hour, minute)).astimezone()
        except ValueError:
            raise ValueError(f'{label}: choose a date (YYYY-MM-DD) and a time from 00:00 to 23:59') from None
    start, end = moment('from', 'From'), moment('to', 'To')
    if start and end and end < start:
        raise ValueError('To must not be earlier than From')
    return {'start_time': start.isoformat() if start else None,
            'end_time': (end + timedelta(minutes=1)).isoformat() if end else None,
            'window_id': fields['window_id'].get().strip() or None}


def request_stamp(seconds):
    """A request's local time; the date only when it is not today (D-041)."""
    from datetime import datetime
    moment=datetime.fromtimestamp(seconds)
    return moment.strftime('%H:%M' if moment.date()==datetime.now().date() else '%d %b %H:%M')


def request_text(request):
    """A resume request in the incident drawer (D-041)."""
    text=(f"{request['requested_by']} asked at {request_stamp(request['requested_at'])} to resume "
          f"{request['program']} (PID {request['pid']}). {REQUEST_WORDS[request['status']]}")
    if request['status'] in ('RESUMED','DECLINED') and request.get('decided_by'):
        text+=f" by {request['decided_by']} at {request_stamp(request['decided_at'])}"
    return text+'.'


def request_values(request):
    """A Response-page resume request in plain words (D-041)."""
    return (request_stamp(request['requested_at']),request['requested_by'],request['program'],request['pid'],
            REQUEST_WORDS[request['status']]+(f" ({request['decided_by']})" if request.get('decided_by') else ''))


def failure_text(role):
    """The notice after an unexpected fault, worded for the reader (D-032 amendment); signed out, the standard wording."""
    return ('Operation failed. Check the local files and the agent log.' if role=='admin'
            else 'Operation failed. An administrator should check the local files and agent log.')


def history_failure_text(role):
    """The notice when the history worker cannot read the incident database, worded for the reader (D-032 amendment)."""
    return (UNREADABLE+' Try again with Back to newest, or inspect the local database.' if role=='admin'
            else UNREADABLE+' Try again with Back to newest, or ask an administrator to inspect the local database.')


def alert_title(item):
    """The pop-up's headline by outcome (D-032). D-077 (user, 18 November): a pause leads, whatever the state. A pause
    on a Suspicious check (D-051) used to read "Suspicious file activity", and the user did not see it was paused."""
    paused=item.get('paused')
    if paused:return f"RansomEye paused {paused.get('name') or 'a program'}"
    if item['operational_state']=='Malicious':return 'Possible ransomware activity'
    return 'Suspicious file activity' if item['operational_state']=='Suspicious' else 'File activity alert'


def what_happened(item,others=(),main=None):
    """One sentence: which program changed how many files, and whether a decoy was touched.

    `main` is the program named in most of the episode's Malicious windows (D-046 amendment): during a backlog the
    item's own window can name a bystander. Without either, the heaviest writer among the new alerts (D-034).
    """
    named=item.get('candidate') or heaviest_writer(others)
    program=(item.get('paused') or {}).get('name') or main or (named or {}).get('name') or 'A program'
    affected=item.get('affected_files') or {}
    files=affected_text(affected) if affected.get('count') else 'files'
    return f"{program} changed {files}."+(' It touched a hidden decoy file.' if 'decoy' in item['evidence_sources'] else '')


def quiet_label(until):
    """The header's quiet-mode button while it is on (D-027); it takes no extra room on the page."""
    return 'Quiet until turned off' if until is None else 'Quiet until '+time.strftime('%H:%M',time.localtime(until))


def should_alert(incident,quiet,role='admin'):
    """Malicious always pops up; Suspicious unless quiet. D-098 (user, 7 December): a standard user's Suspicious
    pop-ups are only for a pause; the others are for administrators (they stay on Incidents). D-099 (user, 7 December):
    nor for a program an administrator resumed, unless it is paused again: every check kept popping up after a resume."""
    if incident.get('resumed_by_admin') and not incident.get('paused'):return False
    state=incident['operational_state']
    if state=='Malicious':return True
    return state=='Suspicious' and not quiet and (role=='admin' or bool(incident.get('paused')))


DASHBOARD_SECONDS=10  # the Overview's counts read every window of the last day, so they refresh less often (D-029)
NOTICE_SECONDS=30  # an informational notice clears itself; errors and warnings stay until closed


def initial_geometry(screen_width,screen_height):
    """1280×800 where it fits, centred, leaving room for the taskbar and title bar (the D-029 VM check's 1920×955 screen)."""
    width=min(1280,max(1024,screen_width-32));height=min(800,max(680,screen_height-120))
    return f'{width}x{height}+{max(0,(screen_width-width)//2)}+{max(0,(screen_height-height-80)//2)}'


def window_icon(root):
    """The tray's eye-in-shield mark as every window's icon, instead of Tk's feather (D-032).

    It is made in Tcl by name, with no Python image object, so collecting a closed
    desktop on another thread never has to delete a Tk image.
    """
    import base64
    import io
    from .tray import draw_icon
    buffer=io.BytesIO();draw_icon('accent').save(buffer,format='PNG')  # the accent colour, as on the tray while protected
    root.tk.call('image','create','photo',WINDOW_ICON,'-data',base64.b64encode(buffer.getvalue()).decode('ascii'))
    root.tk.call('wm','iconphoto',root._w,'-default',WINDOW_ICON)


WINDOW_ICON='ransomeye_window_icon'


def dashboard_worker(data,clock,token,outbox):
    """One Overview read in its own thread, with its own SQLite connections."""
    service=None
    try:
        service=DesktopService(data,clock=clock)
        outbox.put(('result',service.dashboard(token)))
    except AuthenticationError:outbox.put(('auth',None))
    except Exception:outbox.put(('error',None))
    finally:
        if service is not None:service.close()


class Desktop(AccountScreens):  # D-049: the start screen's account flows live in account_screens.py
    def __init__(self,root,service):
        self.root=root;self.service=service;self.token=None;self.timer=None;self.popup=None
        self.cursor=None;self.offset=0;self.context=None
        self.held_back=0;self.quiet_was=False  # D-027: Suspicious alerts held back while quiet
        self.summary_popup=None  # D-028
        self.history_worker=None;self.history_timer=None;self.history_pending=None
        self.tray=None;self.tray_timer=None;self.closed=False;self.root_destroyed=False;self.pulse_timer=None
        self.overview_read=None;self.overview_timer=None;self.overview_read_at=None  # D-029: one Overview read at a time
        self.tray_status=tk.StringVar(value='Closing exits the desktop; a running monitor continues.')
        root.title('RansomEye — local security monitor');root.minsize(1024,680)
        root.geometry(initial_geometry(root.winfo_screenwidth(),root.winfo_screenheight()))
        root.protocol('WM_DELETE_WINDOW',self.window_close)
        root.bind('<Destroy>',self.on_root_destroy,add='+')
        self.theme=Theme(root,'dark');self.theme.apply()  # D-029; each user's choice applies at sign-in
        try:window_icon(root)
        except (ImportError,OSError,tk.TclError):pass  # the feather stays; nothing else depends on the icon
        self.sidebar_collapsed=False;self.current_page=None;self.pages={};self.banner=None;self.latest=None
        self.frame=ttk.Frame(root,padding=18);self.frame.pack(fill='both',expand=True)
        self.show_login()

    def cancel_timer(self,name):
        timer=getattr(self,name)
        if timer is not None:
            self.root.after_cancel(timer)
            setattr(self,name,None)

    def stop_background_work(self):
        self.close_history_worker()
        self.cancel_timer('timer');self.cancel_timer('tray_timer');self.cancel_timer('pulse_timer')
        self.cancel_overview()
        if self.tray:self.tray.stop()
        if getattr(self,'help_panel',None):self.help_panel.close();self.help_panel=None
        # Panels reference this desktop and own Tcl variables. Break those cycles
        # on the UI thread, before a background thread can collect a closed UI.
        self.review_panel=None;self.diagnostics_panel=None
        self.nav={};self.footer_buttons={}  # sidebar buttons hold commands bound to this desktop (D-029)

    def on_root_destroy(self,event):
        if event.widget is self.root:
            self.root_destroyed=True
            self.stop_background_work()

    def clear(self):
        self.cancel_history(quiet=True)
        if getattr(self,'history_dialog',None):self.history_dialog.destroy();self.history_dialog=None
        for window in self.__dict__.pop('small_windows',{}).values():  # D-057: the decoy list is private
            if window.winfo_exists():window.destroy()
        self.review_panel=None
        self.diagnostics_panel=None
        if getattr(self,'help_panel',None):self.help_panel.close();self.help_panel=None
        if self.timer:self.root.after_cancel(self.timer);self.timer=None
        self.cancel_timer('pulse_timer');self.cancel_overview()
        self.root.unbind_all('<MouseWheel>')  # a scrolling page may have bound it
        if getattr(self,'models_timer',None):self.root.after_cancel(self.models_timer);self.models_timer=None
        if self.popup:self.popup.destroy();self.popup=None
        self.close_summary()
        for child in self.frame.winfo_children():child.destroy()
        self.cursor=None;self.offset=0;self.latest=None;self.hero_title=None
        self.last_threat=None;self.protection_facts=None;self.monitor_running=False;self.uptime=None  # D-032
        self.user_rows=[];self.trust_rows=[];self.incident_rows=None
        self.history_filters={};self.history_result=None;self.history_before=None
        self.history_back=[];self.history_live=True
        self.history_paused=False
        self.held_newer=0  # D-041: windows that arrived while the page was held
        self.seen_requests=None  # D-041: resume requests already announced to this administrator

    def run(self,callback):
        try:return callback()
        except AuthenticationError as exc:
            self.token=None;self.context=None;self.show_login();self.say(str(exc),'error')
        except (ValueError,PermissionError,OSError) as exc:
            self.say(str(exc),'error')
        except Exception:
            self.say(failure_text(self.role()),'error')

    def role(self):
        """The signed-in account's role, or None when nobody is signed in."""
        return (self.context or {}).get('role')

    def say(self,text,kind='info'):
        """Set the notice; its banner shows errors in red and warnings in amber (D-029)."""
        if self.banner is not None:self.banner.kind=kind
        self.notice.set(text)

    @staticmethod
    def surface(parent):
        """'Surface.' inside a card, '' on the page background (D-029 styles)."""
        try:return 'Surface.' if str(parent.cget('style')).startswith('Surface') else ''
        except tk.TclError:return ''

    @staticmethod
    def entry(parent,label,*,secret=False,value=''):
        surface=Desktop.surface(parent)
        line=ttk.Frame(parent,style=surface+'TFrame');line.pack(fill='x',pady=4)
        ttk.Label(line,text=label,width=24,style=surface+'TLabel').pack(side='left')
        field=ttk.Entry(line,show='•' if secret else '')
        field.insert(0,str(value));field.pack(side='left',fill='x',expand=True)
        return field

    @staticmethod
    def field(parent,label,*,secret=False,value='',hint=None):
        """A label above its entry, for forms in cards (D-029)."""
        surface=Desktop.surface(parent)
        ttk.Label(parent,text=label,style='Muted.'+surface+'TLabel').pack(anchor='w',pady=(8,2))
        entry=ttk.Entry(parent,show='•' if secret else '');entry.insert(0,str(value));entry.pack(fill='x')
        if hint:ttk.Label(parent,text=hint,style='Small.'+surface+'TLabel',wraplength=420,justify='left').pack(anchor='w',pady=(2,0))
        return entry

    def button(self,parent,label,callback,*,style='TButton'):
        button=ttk.Button(parent,text=label,style=style,command=lambda:self.run(callback));button.pack(side='left',padx=4,pady=6)
        return button

    def card(self,parent,title=None,description=None,*,fill=False,**pack):
        """A Card packed into parent; returns its body (D-029)."""
        card=Card(parent,self.theme,padding=20,fill=fill);card.pack(**({'fill':'x','pady':(0,12)}|pack))
        if title:ttk.Label(card.body,text=title,style='Heading.Surface.TLabel').pack(anchor='w')
        if description:
            note=ttk.Label(card.body,text=description,style='Muted.Surface.TLabel',justify='left',wraplength=640)
            note.pack(anchor='w',fill='x',pady=(2,8))
            note.bind('<Configure>',lambda event:note.configure(wraplength=max(200,event.width-8)))
        return card.body

    def toggle_row(self,parent,variable,title,description=None,*,command=None):
        """A switch with its title and an optional one-line description; returns the Toggle."""
        row=ttk.Frame(parent,style='Surface.TFrame');row.pack(fill='x',pady=6)
        toggle=Toggle(row,self.theme,variable,command=(lambda:self.run(command)) if command else None)
        toggle.pack(side='left',padx=(0,12),anchor='n')
        text=ttk.Frame(row,style='Surface.TFrame');text.pack(side='left',fill='x',expand=True)
        ttk.Label(text,text=title,style='Surface.TLabel').pack(anchor='w')
        if description:
            note=ttk.Label(text,text=description,style='Small.Surface.TLabel',justify='left',wraplength=420)
            note.pack(anchor='w',fill='x')
            note.bind('<Configure>',lambda event:note.configure(wraplength=max(160,event.width-8)))
        return toggle

    def show_setup(self):
        """Set up protection (D-026): every default visible and changeable; Skip keeps the manual path."""
        self.clear();self.frame.configure(padding=(32,24));theme=self.theme
        defaults=self.service.protection_defaults(self.token);self.setup_model_dir=None
        head=ttk.Frame(self.frame);head.pack(fill='x')
        BrandMark(head,theme,size=40,outer='background').pack(side='left',padx=(0,14))
        titles=ttk.Frame(head);titles.pack(side='left')
        ttk.Label(titles,text='Set up protection',style='Title.TLabel').pack(anchor='w')
        ttk.Label(titles,text='Step 3 of 3. Check each default, change it if needed, then start protection.',style='Muted.TLabel').pack(anchor='w')
        self.notice=tk.StringVar();self.banner=Banner(self.frame,theme,self.notice);self.banner.pack(fill='x',pady=(12,0))
        actions=ttk.Frame(self.frame);actions.pack(side='bottom',fill='x',pady=(8,0))
        self.button(actions,'Start protection',self.start_protection,style='Accent.TButton').pack_configure(padx=(0,8))
        self.button(actions,'Skip',self.show_home)
        ttk.Label(actions,text='Skip keeps the manual path: Protection, Response and Notifications in the sidebar.',
                  style='Small.TLabel').pack(side='left',padx=12)
        columns=ttk.Frame(self.frame);columns.pack(fill='both',expand=True,pady=(12,0))
        columns.columnconfigure(0,weight=1,uniform='setup');columns.columnconfigure(1,weight=1,uniform='setup')
        left=ttk.Frame(columns);left.grid(row=0,column=0,sticky='nsew',padx=(0,8))
        right=ttk.Frame(columns);right.grid(row=0,column=1,sticky='nsew',padx=(8,0))
        folder=self.card(left,'What to protect')
        self.setup_scope=self.scope_choice(folder,defaults['scope'],defaults['drives'])
        self.setup_watch=self.field(folder,'Folder',value=defaults['watch_path'])
        row=ttk.Frame(folder,style='Surface.TFrame');row.pack(fill='x');self.button(row,'Browse…',lambda:self.choose_folder(self.setup_watch)).pack_configure(padx=0)
        note=ttk.Label(folder,text=f"RansomEye keeps its records in {defaults['data_dir']}; that folder is never watched.",
                       style='Small.Surface.TLabel',wraplength=420,justify='left')
        note.pack(anchor='w',fill='x');note.bind('<Configure>',lambda event:note.configure(wraplength=max(200,event.width-8)))
        protect=self.card(left,'Protection')
        self.setup_decoys=tk.BooleanVar(value=defaults['decoys'])
        self.toggle_row(protect,self.setup_decoys,'Hidden decoy files','Four in the top level of each decoy folder, or of the '
                        'one protected folder. A change to one is strong evidence of ransomware.')
        self.setup_auto=tk.BooleanVar(value=defaults['automatic_response'])
        # D-064: the same name as on Response; "suspicious programs" wrongly suggested Suspicious alone pauses.
        self.setup_auto_box=self.toggle_row(protect,self.setup_auto,'Allow automatic pausing',
                                            'Only when the model and a clue (a changed decoy, a ransom note or backup '
                                            'deletion) agree. You can change this later on Response.')
        self.setup_autostart=tk.BooleanVar(value=defaults['autostart'])
        # D-066 (user, 10 November): the name the Protection page uses, with when it happens.
        self.toggle_row(protect,self.setup_autostart,'Start monitoring at startup','When Windows starts and you sign in, '
                        'with these settings. You can change this later on Protection.')
        places=self.card(right,'Decoy folders','With the whole computer protected, the decoys go in these folders.')
        holder,self.setup_decoy_list=rounded_field(places,self.theme,tk.Listbox,scroll=True,height=4,font=self.theme.fonts['mono'])
        holder.pack(fill='x')
        for path in defaults['decoy_folders']:self.setup_decoy_list.insert('end',path)
        row=self.actions(places)
        self.button(row,'Add folder…',self.add_decoy_folder).pack_configure(padx=(0,4))
        self.button(row,'Remove',lambda:[self.setup_decoy_list.delete(i) for i in reversed(self.setup_decoy_list.curselection())])
        model=self.card(right,'Detection model')
        self.setup_model=tk.StringVar()
        text=ttk.Label(model,textvariable=self.setup_model,style='Surface.TLabel',wraplength=420,justify='left')
        text.pack(anchor='w',fill='x');text.bind('<Configure>',lambda event:text.configure(wraplength=max(200,event.width-8)))
        row=ttk.Frame(model,style='Surface.TFrame');row.pack(fill='x');self.button(row,'Choose model folder…',self.choose_setup_model).pack_configure(padx=0)
        self.setup_sensitivity=self.sensitivity_choice(model,defaults['sensitivity'])
        self.card(right,'Static indicators','The bundled public YARA rules and malware hashes, with the default ransom-note and '
                  'recovery-command rules. They add evidence only and never pause a program on their own. Setup replaces '
                  'any saved detection configuration.')
        self.show_setup_model(defaults)

    def show_setup_model(self,value):
        name='The bundled Phase 3 ensemble' if value['bundled'] else 'The chosen model'
        if value['model']=='AVAILABLE':
            self.setup_model.set(f"Detection model: {name} in {value['model_dir']}; its files match their frozen hashes.")
            self.setup_auto_box.state(['!disabled'])
        elif value['model']=='MISSING':
            self.setup_model.set(f"{name} is missing from {value['model_dir']}. Choose a model folder, or continue without machine learning: "
                                 'monitoring, decoys and static rules still run, but automatic pausing needs a model.')
            self.setup_auto.set(False);self.setup_auto_box.state(['disabled'])
        else:
            self.setup_model.set(f"{name} in {value['model_dir']} does not match its frozen hashes, so setup refuses it. Choose another model folder.")
            self.setup_auto.set(False);self.setup_auto_box.state(['disabled'])

    def choose_setup_model(self):
        path=filedialog.askdirectory(parent=self.root,mustexist=True)
        if not path:return
        value=self.service.protection_defaults(self.token,model_dir=path)
        if value['model']!='AVAILABLE':raise ValueError(f'{path} holds no model whose files match their frozen hashes')
        self.setup_model_dir=path;self.show_setup_model(value)

    def scope_choice(self,parent,value,drives,*,command=None):
        """The whole computer or one folder (D-030); returns the variable. command runs when the choice changes."""
        variable=tk.StringVar(value=value)
        ttk.Radiobutton(parent,text='The whole computer',value='computer',variable=variable,command=command,
                        style='Surface.TRadiobutton').pack(anchor='w',pady=(4,0))
        note=ttk.Label(parent,text=f"Every fixed drive ({', '.join(drives) or 'none found'}). Windows, the program folders, "
                       "ProgramData and each account's AppData are left out.",
                       style='Small.Surface.TLabel',wraplength=420,justify='left')
        note.pack(anchor='w',fill='x',padx=(22,0));note.bind('<Configure>',lambda event:note.configure(wraplength=max(160,event.width-30)))
        ttk.Radiobutton(parent,text='One folder and its subfolders',value='folder',variable=variable,command=command,
                        style='Surface.TRadiobutton').pack(anchor='w',pady=(6,0))
        return variable

    def add_decoy_folder(self):
        path=filedialog.askdirectory(parent=self.root,mustexist=True)
        if path and path not in self.setup_decoy_list.get(0,'end'):self.setup_decoy_list.insert('end',path)

    def start_protection(self):
        scope=self.setup_scope.get()
        value=self.service.setup_protection(self.token,scope=scope,
            watch_path=self.setup_watch.get().strip() if scope=='folder' else None,
            decoy_folders=list(self.setup_decoy_list.get(0,'end')),decoys=self.setup_decoys.get(),
            automatic_response=self.setup_auto.get(),autostart=self.setup_autostart.get(),model_dir=self.setup_model_dir,
            sensitivity=SENSITIVITY_LABELS[self.setup_sensitivity.get()])
        self.show_home()
        where='the whole computer' if value['scope']=='computer' else value['watch_path']
        self.notice.set(f"Protection started for {where}."+(f" {len(value['decoys'])} hidden decoy files are in place." if value['decoys'] else '')
                        +('' if value['model_dir'] else ' No detection model: machine learning and automatic pausing are off.'))

    def show_protection(self,status):
        """The administrator's home status (D-026): not set up, or set up but not running."""
        if not protection_chosen(self.service.settings(self.token)):text,label,action='Protection is not set up.','Set up now',self.show_setup
        elif not status['running']:text,label,action='Protection is off.','Start',self.start_monitoring
        else:text,label,action='','',None
        self.protection.set(text);self.protection_button.configure(text=label,command=lambda:self.run(action))
        self.place_protection_button()

    def place_protection_button(self):
        """The warning icon while protection is off, and the button except on the Overview, whose hero offers
        the same action (UI review item 3)."""
        if self.protection.get():self.protection_icon.pack(side='left',padx=(0,6),before=self.protection_label)
        else:self.protection_icon.pack_forget()
        if self.protection.get() and self.current_page!='Overview':self.protection_button.pack(side='left',padx=4)
        else:self.protection_button.pack_forget()

    def show_home(self,page=None):
        """The app shell (D-029): sidebar, status bar, page header, notice banner and the pages."""
        self.clear();self.apply_user_theme()
        theme=self.theme;self.frame.configure(padding=0)
        self.sidebar=tk.Frame(self.frame,background=theme['sidebar'],width=64 if self.sidebar_collapsed else 220)
        self.sidebar.pack(side='left',fill='y');self.sidebar.pack_propagate(False)
        tk.Frame(self.frame,width=1,background=theme['border']).pack(side='left',fill='y')
        main=ttk.Frame(self.frame);main.pack(side='left',fill='both',expand=True)
        self.status_bar(main)
        header=ttk.Frame(main,padding=(24,14,24,0));header.pack(fill='x')
        self.page_title=tk.StringVar();self.page_description=tk.StringVar()
        ttk.Label(header,textvariable=self.page_title,style='Title.TLabel').pack(anchor='w')
        ttk.Label(header,textvariable=self.page_description,style='Muted.TLabel').pack(anchor='w')
        self.notice=tk.StringVar();self.banner=Banner(main,theme,self.notice,expire_info_ms=NOTICE_SECONDS*1000)
        self.banner.pack(fill='x',padx=24,pady=(8,0))
        ttk.Label(main,textvariable=self.tray_status,style='Small.TLabel').pack(side='bottom',anchor='w',padx=24,pady=(0,8))
        self.tabs=ttk.Notebook(main,style='Pages.TNotebook');self.tabs.pack(fill='both',expand=True,padx=24,pady=8)
        self.tabs.bind('<<NotebookTabChanged>>',lambda _:self.page_changed(),add='+')
        self.pages={};self.nav={}
        self.overview_tab()
        self.incidents_tab()
        self.account_tab()
        from ransom_eye.chatbot.panel import HelpPanel
        self.help_panel=HelpPanel(self)
        if self.context['role']=='admin':
            self.settings_tab()
            self.response_tab()
            self.notifications_tab()
            self.models_tab()
            from .diagnostics_panel import DiagnosticsPanel
            self.diagnostics_panel=DiagnosticsPanel(self)
            from .review_panel import ReviewPanel
            self.review_panel=ReviewPanel(self)
            self.users_tab();self.trust_tab();self.audit_tab()
        self.build_sidebar()
        self.show_page(page if page in self.pages else 'Overview')
        self.run(self.offer_summary)
        self.poll()

    def apply_user_theme(self):
        mode=self.service.ui_theme(self.token)
        if mode!=self.theme.mode:self.theme=Theme(self.root,mode);self.theme.apply()

    def toggle_theme(self):
        self.service.set_ui_theme(self.token,'light' if self.theme.mode=='dark' else 'dark')
        self.show_home(self.current_page)

    def status_bar(self,parent):
        """One line on every page (D-029, D-032): the monitor in plain words, then chips for automatic
        pausing and the last check with its model. The monitor's own message is the line's tooltip."""
        theme=self.theme
        bar=tk.Frame(parent,background=theme['surface']);bar.pack(fill='x')
        tk.Frame(parent,height=1,background=theme['border']).pack(fill='x')
        top=tk.Frame(bar,background=theme['surface']);top.pack(fill='x',padx=20,pady=10)
        self.status_icon=tk.Label(top,text=theme.icon('shield'),font=theme.fonts['icon'],background=theme['surface'],
                                  foreground=theme['muted'])
        self.status_icon.pack(side='left',padx=(0,8))
        self.status=tk.StringVar(value='Checking monitor…');self.status_detail=tk.StringVar()
        status=ttk.Label(top,textvariable=self.status,style='Surface.TLabel',font=theme.fonts['body_bold'])
        status.pack(side='left',padx=(0,14));Tooltip(status,theme,self.status_detail)
        self.pausing=tk.StringVar(value=self.describe_pausing())
        self.last_window=tk.StringVar(value='No checks yet')
        for variable in (self.pausing,self.last_window) if self.context['role']=='admin' else (self.last_window,):
            ttk.Label(top,textvariable=variable,style='Chip.TLabel').pack(side='left',padx=(0,6))
        self.quiet_chip=tk.Label(top,font=theme.fonts['label'],background=theme['surface'],foreground=theme['accent'])
        self.paused_chip=None
        if self.context['role']=='admin':
            # D-077: while RansomEye holds a program paused, the header says so on every page; a click opens Response.
            self.paused_chip=tk.Label(top,font=theme.fonts['label'],background=theme['surface'],
                                      foreground=theme['Malicious'],cursor='hand2')
            self.paused_chip.bind('<Button-1>',lambda _:self.run(lambda:self.show_page('Response')))
        self.protection_button=None
        if self.context['role']=='admin':
            box=tk.Frame(top,background=theme['surface']);box.pack(side='right')
            self.protection=tk.StringVar()
            # UI review item 2: amber marks the warning icon only; the words stay in the text colour.
            self.protection_icon=tk.Label(box,text=theme.icon('Suspicious'),font=theme.fonts['icon_small'],
                                          background=theme['surface'],foreground=theme['Suspicious'])
            self.protection_label=ttk.Label(box,textvariable=self.protection,style='Surface.TLabel')
            self.protection_label.pack(side='left')
            self.protection_button=ttk.Button(box,text='Start',style='Accent.TButton')
            # The bar keeps the button's height while the button is hidden, so pages never shift.
            tk.Frame(top,width=1,height=self.protection_button.winfo_reqheight(),background=theme['surface']).pack(side='right')

    def describe_pausing(self):
        if self.context['role']!='admin':return ''  # the chip is shown to administrators only
        value=self.service.response_settings(self.token)
        return 'Automatic pausing '+('on' if value['model_dir'] and value['automatic_response'] else 'off')

    def build_sidebar(self):
        """Brand, the Monitor and Admin sections, and the footer (D-029)."""
        theme,bar=self.theme,self.sidebar;collapsed=self.sidebar_collapsed
        top=tk.Frame(bar,background=theme['sidebar']);top.pack(fill='x',pady=(14,8))
        BrandMark(top,theme,size=30).pack(side='left',padx=(17,8) if collapsed else (14,8))
        if not collapsed:ttk.Label(top,text='RansomEye',style='Wordmark.Sidebar.TLabel').pack(side='left')
        toggle=tk.Label(bar if collapsed else top,text=theme.icon('menu'),font=theme.fonts['icon_small'],cursor='hand2',
                        background=theme['sidebar'],foreground=theme['muted'],takefocus=1)
        toggle.pack(**({'pady':(0,6)} if collapsed else {'side':'right','padx':12}))
        for sequence in ('<Button-1>','<Return>','<space>'):toggle.bind(sequence,lambda _:self.toggle_sidebar())
        Tooltip(toggle,theme,'Expand the sidebar' if collapsed else 'Collapse the sidebar')
        pages={key:(label,icon) for key,label,icon,_ in PAGES}
        def section(title,keys):
            if not collapsed:ttk.Label(bar,text=title,style='Section.Sidebar.TLabel').pack(anchor='w',padx=18,pady=(10,4))
            for key in keys:
                if key in self.pages:
                    label,icon=pages[key]
                    button=SidebarButton(bar,theme,icon,label,lambda key=key:self.navigate(key),compact=collapsed)
                    button.pack(fill='x',padx=6);self.nav[key]=button
        section('MONITOR',MONITOR_PAGES)
        if self.context['role']=='admin':
            # D-101: the review page opens from an incident (Review notes…) and from the Overview, not the sidebar.
            section('ADMIN',[key for key,*_ in PAGES if key not in MONITOR_PAGES and key not in ('Account','Incident review')])
        footer=tk.Frame(bar,background=theme['sidebar']);footer.pack(side='bottom',fill='x',pady=(4,10))
        tk.Frame(bar,height=1,background=theme['border']).pack(side='bottom',fill='x',padx=12)
        account=SidebarButton(footer,theme,'account',f"{self.context['username']} · {self.context['role']}",
                              lambda:self.navigate('Account'),compact=collapsed)
        account.pack(fill='x',padx=6,pady=(6,2));self.nav['Account']=account
        muted=self.service.muted(self.token)
        self.mute_label=tk.StringVar(value='Unmute alert sounds' if muted else 'Mute alert sounds')
        self.quiet_label=tk.StringVar(value='Quiet mode')
        self.quiet_menu=tk.Menu(bar,tearoff=False)
        for label,on,hours in (('Quiet for 1 hour',True,1),('Quiet for 4 hours',True,4),('Quiet until I turn it off',True,None),
                               ('Turn quiet mode off',False,None)):
            self.quiet_menu.add_command(label=label,command=lambda on=on,hours=hours:self.run(lambda:self.set_quiet(on,hours)))
        icons=tk.Frame(footer,background=theme['sidebar']);icons.pack(fill='x',padx=6)
        self.footer_buttons={}
        for name,icon,tip,command in (
                ('theme','theme_light' if theme.mode=='dark' else 'theme_dark',
                 'Switch to the light theme' if theme.mode=='dark' else 'Switch to the dark theme',self.toggle_theme),
                ('mute','mute' if muted else 'sound',self.mute_label,self.toggle_mute),
                ('quiet','quiet',self.quiet_label,self.post_quiet_menu),
                ('sign_out','sign_out','Sign out',self.logout),
                ('exit','exit','Exit desktop (a running monitor continues)',self.exit_desktop)):  # D-092 asks first
            button=SidebarButton(icons,theme,icon,tip if isinstance(tip,str) else '',lambda command=command:self.run(command),
                                 variable=None if isinstance(tip,str) else tip,compact=True)
            button.pack(side='top' if collapsed else 'left',fill='x' if collapsed else None);self.footer_buttons[name]=button

    def toggle_sidebar(self):
        self.sidebar_collapsed=not self.sidebar_collapsed
        self.show_home(self.current_page)

    def post_quiet_menu(self):
        button=self.footer_buttons['quiet']
        self.quiet_menu.tk_popup(button.winfo_rootx()+button.winfo_width(),button.winfo_rooty())

    def show_page(self,key):
        self.tabs.select(self.pages[key]);self.page_changed()

    def navigate(self,key):
        """A page chosen in the sidebar; a notice about the last page does not follow."""
        self.notice.set('');self.show_page(key)

    def page_changed(self):
        try:key=self.tabs.tab(self.tabs.select(),'text')
        except tk.TclError:return
        self.current_page=key
        label,description=next((label,description) for page,label,_,description in PAGES if page==key)
        self.page_title.set(label);self.page_description.set(description)
        for name,button in self.nav.items():button.set_selected(name==key)
        if getattr(self,'protection_button',None) is not None:self.place_protection_button()
        if key=='Response' and getattr(self,'response_tree',None) is not None and self.response_tree.winfo_exists():
            self.run(self.refresh_responses)  # a pause since the page was built shows at once (Phase 6 dry run)
            self.run(self.refresh_response_settings)  # D-077: a model activated on Models since then
        if key=='Models' and getattr(self,'versions_box',None) is not None and self.versions_box.winfo_exists():
            self.run(self.refresh_models)  # D-077: the model in use as saved now
        if key=='Notifications' and getattr(self,'people_tree',None) is not None and self.people_tree.winfo_exists():
            self.run(self.refresh_alert_people)  # an account disabled on Users shows at once (D-033 VM check)
        if key=='Incident review' and self.review_panel is not None:
            self.run(self.review_panel.refresh_queue)  # D-052: the alerts waiting for review, as they are now

    def overview_tab(self):
        """Overview (D-029, D-032): a plain status hero, four tiles, live activity, alert episodes and quick actions."""
        frame=self.tab('Overview');theme=self.theme;admin=self.context['role']=='admin'
        frame.columnconfigure(0,weight=2,uniform='overview');frame.columnconfigure(1,weight=1,uniform='overview')
        frame.rowconfigure(2,weight=1)
        hero=Card(frame,theme,padding=20);hero.grid(row=0,column=0,columnspan=2,sticky='ew')
        self.hero_mark=BrandMark(hero.body,theme,size=60,outer='surface');self.hero_mark.pack(side='left',padx=(0,18))
        text=ttk.Frame(hero.body,style='Surface.TFrame');text.pack(side='left',fill='x',expand=True)
        self.hero_title=tk.StringVar(value='Checking protection…')
        ttk.Label(text,textvariable=self.hero_title,style='Surface.TLabel',font=theme.fonts['hero']).pack(anchor='w')
        self.hero_detail=tk.StringVar()
        detail=ttk.Label(text,textvariable=self.hero_detail,style='Muted.Surface.TLabel',wraplength=520,justify='left')
        detail.pack(anchor='w',fill='x',pady=(2,0));detail.bind('<Configure>',lambda event:detail.configure(wraplength=max(200,event.width-8)))
        side=ttk.Frame(hero.body,style='Surface.TFrame');side.pack(side='right')
        self.hero_badge=Badge(side,theme,'Checking','Unknown',icon='Unknown');self.hero_badge.pack(anchor='e')
        self.hero_malicious=tk.StringVar(value='')
        ttk.Label(side,textvariable=self.hero_malicious,style='Small.Surface.TLabel').pack(anchor='e',pady=(6,0))
        # UI review item 3: one action that follows the state; update_hero sets hero_action's text and command.
        self.hero_action=ttk.Button(side,style='Accent.TButton')
        self.hero_stop=ttk.Button(side,text='Stop monitoring',command=lambda:self.run(self.stop_monitoring))
        kpis=ttk.Frame(frame);kpis.grid(row=1,column=0,columnspan=2,sticky='ew',pady=(12,0))
        self.kpi={}
        for index,(key,title) in enumerate((('protection','Protection'),('alerts','Alerts today'),
                                            ('paused','Programs paused today'),('decoys','Hidden decoys'))):
            kpis.columnconfigure(index,weight=1,uniform='kpi')
            card=Card(kpis,theme,padding=16);card.grid(row=0,column=index,sticky='nsew',padx=(0 if index==0 else 6,0 if index==3 else 6))
            ttk.Label(card.body,text=title,style='Small.Surface.TLabel').pack(anchor='w')
            value=tk.StringVar(value='…');caption=tk.StringVar(value='')
            ttk.Label(card.body,textvariable=value,style='Surface.TLabel',font=theme.fonts['display']).pack(anchor='w')
            # D-059: the caption wraps inside its tile instead of being cut off at the tile's edge.
            line=ttk.Label(card.body,textvariable=caption,style='Small.Surface.TLabel');line.pack(anchor='w',fill='x')
            line.bind('<Configure>',lambda event,label=line:label.configure(wraplength=max(event.width-2,60)))
            self.kpi[key]=(value,caption)
            if key=='decoys' and admin:  # D-057: where the decoys are, for administrators only
                for widget in (card,card.body,*card.body.winfo_children()):
                    widget.bind('<Button-1>',lambda _event:self.run(self.show_decoys),add='+')
                    widget.configure(cursor='hand2')
        charts=Card(frame,theme,padding=16,fill=True);charts.grid(row=2,column=0,sticky='nsew',pady=(12,0),padx=(0,6))
        head=ttk.Frame(charts.body,style='Surface.TFrame');head.pack(fill='x')
        ttk.Label(head,text='Live activity',style='Heading.Surface.TLabel').pack(side='left')
        ttk.Label(head,text='latest 60 checks · a gap means not measured',style='Small.Surface.TLabel').pack(side='right')
        self.charts={}
        for key,title,minimum,maximum,thresholds in (
                ('rates','File activity (changes per second)',0,25,()),
                ('ensemble','Model score (warning from 0.5, threat from 0.8)',0,1,((0.5,'Suspicious'),(0.8,'Malicious')))):
            row=ttk.Frame(charts.body,style='Surface.TFrame');row.pack(fill='x',pady=(12,2))
            ttk.Label(row,text=title,style='Small.Surface.TLabel').pack(side='left')
            if key=='rates':  # the legend sits beside the chart it describes (D-095: for every role)
                # UI review item 2: amber means Suspicious, so renames are a dashed muted line.
                for label,token,dash in (('renamed','muted',(3,3)),('modified','accent','')):
                    ttk.Label(row,text=label,style='Small.Surface.TLabel').pack(side='right',padx=(4,0))
                    key_line=tk.Canvas(row,width=16,height=10,background=theme['surface'],highlightthickness=0)
                    key_line.create_line(0,5,16,5,fill=theme[token],width=2,dash=dash);key_line.pack(side='right',padx=(10,0))
            chart=Sparkline(charts.body,theme,height=64,minimum=minimum,maximum=maximum,thresholds=thresholds)
            chart.pack(fill='x');self.charts[key]=chart
        right=Card(frame,theme,padding=16,fill=True);right.grid(row=2,column=1,sticky='nsew',pady=(12,0),padx=(6,0))
        ttk.Label(right.body,text='Recent alerts',style='Heading.Surface.TLabel').pack(anchor='w')
        ttk.Label(right.body,text='Grouped as one episode while alerts follow each other.',style='Small.Surface.TLabel').pack(anchor='w')
        # The quick actions are packed first, so a long alert list can never push them out (D-032 VM check).
        actions=ttk.Frame(right.body,style='Surface.TFrame');actions.pack(side='bottom',fill='x')
        self.recent_box=ttk.Frame(right.body,style='Surface.TFrame');self.recent_box.pack(fill='both',expand=True,pady=(6,0))
        self.recent_box.pack_propagate(False)  # its rows never resize it; it shows the ones that fit
        self.recent_box.bind('<Configure>',lambda _:self.fit_episodes(),add='+')
        self.recent_key=None
        ttk.Label(actions,text='Quick actions',style='Small.Surface.TLabel').pack(anchor='w',pady=(8,0))
        grid=ttk.Frame(actions,style='Surface.TFrame');grid.pack(fill='x',pady=(4,0))
        grid.columnconfigure(0,weight=1,uniform='quick');grid.columnconfigure(1,weight=1,uniform='quick')
        # D-057: two different places; the Assistant is one click away in the sidebar.
        second=(('Review alerts',lambda:self.show_page('Incident review')) if admin else ('Incidents',lambda:self.show_page('Incidents')))
        for index,(label,command) in enumerate((('Weekly report',self.weekly_report),second)):
            ttk.Button(grid,text=label,command=lambda command=command:self.run(command)).grid(
                row=index//2,column=index%2,sticky='ew',padx=(0 if index%2==0 else 3,3 if index%2==0 else 0),pady=3)

    def refresh_overview(self):
        """Start a read of the dashboard figures while the Overview is shown (D-029).

        The counts read every window of the last day, which takes seconds on a busy
        machine, so the read runs in its own thread: one at a time, at most every
        DASHBOARD_SECONDS. The page keeps its last figures meanwhile.
        """
        if self.overview_read is not None:return
        if self.overview_read_at is not None and time.monotonic()-self.overview_read_at<DASHBOARD_SECONDS:return
        self.overview_read_at=time.monotonic();outbox=queue.Queue(maxsize=1)
        self.overview_read=(self.token,outbox)
        threading.Thread(target=dashboard_worker,args=(self.service.data,self.service.security.clock,self.token,outbox),
                         name='RansomEye-overview',daemon=True).start()
        self.overview_timer=self.root.after(100,self.check_overview)

    def check_overview(self):
        self.overview_timer=None
        if self.overview_read is None or self.closed:return
        token,outbox=self.overview_read
        try:kind,data=outbox.get_nowait()
        except queue.Empty:
            self.overview_timer=self.root.after(100,self.check_overview);return
        self.overview_read=None
        if token!=self.token:return
        if self.current_page!='Overview' or not getattr(self,'recent_box',None) or not self.recent_box.winfo_exists():
            self.overview_read_at=None  # read again as soon as the Overview is shown
            return
        def deliver():
            self.service.security.authorize(self.token,'incidents.read')  # expiry and revocation, checked on the UI side too
            if kind=='auth':raise AuthenticationError('Session expired; sign in again')
            if kind=='error':raise ValueError('Overview figures could not be read; they are read again shortly.')
            self.render_overview(data)
        self.run(deliver)

    def cancel_overview(self):
        """A read in flight finishes in its thread; its result is never shown."""
        self.cancel_timer('overview_timer');self.overview_read=None;self.overview_read_at=None

    def render_overview(self,data):
        today=data['today'];facts=self.protection_facts=data.get('protection')
        self.uptime=data['uptime_s'];self.render_protection()
        if facts:
            self.kpi['decoys'][0].set(str(facts['decoys']) if facts['decoys'] else 'None')
            self.kpi['decoys'][1].set((f"in {facts['decoy_folders']} folder{'s' if facts['decoy_folders']!=1 else ''}"
                                       +(' · click to see them' if self.context['role']=='admin' else ''))
                                      if facts['decoys'] else 'none planted for this protection')
        self.kpi['alerts'][0].set(str(today['episodes']))
        # D-059: the big number counts alerts (episodes); this line counts the checks behind them.
        checks=lambda count,word:f"{count} {word} check{'s' if count!=1 else ''}"  # noqa: E731
        self.kpi['alerts'][1].set(f"from {checks(today['Malicious'],'threat')} · {checks(today['Suspicious'],'warning')}")
        self.kpi['paused'][0].set(str(today['suspensions']))
        self.kpi['paused'][1].set('by automatic pausing')
        windows=data['windows']  # D-095: every role gets the chart's readings
        feature=lambda name:[w['features'][name] for w in windows]  # noqa: E731
        self.charts['rates'].set_series([(feature('modification_rate'),'accent'),(feature('rename_rate'),'muted',(3,3))],
                                        empty='No checks yet')
        self.charts['ensemble'].set([w['ensemble'] for w in windows],empty='No model scores recorded (no model loaded)')
        malicious=[row for row in data['recent'] if row['operational_state']=='Malicious']
        if malicious:self.note_threat(malicious[0])
        self.hero_malicious.set('Last threat '+local_time(malicious[0]['timestamp']) if malicious else 'No threats recorded')
        self.render_episodes(data.get('episodes') or [])

    def render_episodes(self,episodes):
        """Recent alerts as episodes (D-032): program, files, decoy and pause; a click opens the incident."""
        episodes=episodes[:EPISODES_SHOWN]
        key=tuple((episode['window_id'],episode['windows']) for episode in episodes)
        if key==self.recent_key:return
        self.recent_key=key
        for child in self.recent_box.winfo_children():child.destroy()
        self.episode_rows=[]
        if not episodes:
            ttk.Label(self.recent_box,text='No threats or warnings recorded.',style='Muted.Surface.TLabel').pack(anchor='w')
        for episode in episodes:
            line=ttk.Frame(self.recent_box,style='Surface.TFrame',cursor='hand2');line.pack(fill='x',pady=(6,0))
            self.episode_rows.append(line)
            threat=episode['state']=='Malicious'
            badge=Badge(line,self.theme,'Threat' if threat else 'Warning',episode['state'],icon=episode['state'],small=True)
            badge.pack(side='left',anchor='n',pady=(2,0))
            text=ttk.Frame(line,style='Surface.TFrame',cursor='hand2');text.pack(side='left',fill='x',expand=True,padx=(10,0))
            files=episode['files']
            title=ttk.Label(text,text=(episode['program'] or 'Unknown program')+
                            (f" · at least {files} file{'s' if files!=1 else ''}" if files else ''),style='Surface.TLabel',
                            font=self.theme.fonts['body_bold'],cursor='hand2')
            title.pack(anchor='w')
            detail=ttk.Label(text,text=' · '.join([local_time(episode['last']),pause_words(episode['paused'],episode.get('reason')),
                                                   *(['decoy changed'] if episode['decoy'] else [])]),  # D-059: as on Incidents
                             style='Small.Surface.TLabel',cursor='hand2',wraplength=240,justify='left')
            detail.pack(anchor='w',fill='x')
            detail.bind('<Configure>',lambda event,label=detail:label.configure(wraplength=max(120,event.width-4)))
            for widget in (line,badge,text,title,detail):
                widget.bind('<Button-1>',lambda _,window=episode['window_id']:self.run(lambda:self.open_incident(window)))
        self.root.after_idle(self.fit_episodes)

    def fit_episodes(self):
        """Show only the alert rows that fit whole above the quick actions; the first always shows.

        The D-032 VM check found a row cut in half in a shorter window.
        """
        box=getattr(self,'recent_box',None)
        rows=[row for row in getattr(self,'episode_rows',[]) if row.winfo_exists()]
        if box is None or not box.winfo_exists() or not rows:return
        room,used,shown=box.winfo_height(),0,[]
        for row in rows:
            needed=row.winfo_reqheight()+6  # its top padding
            if shown and used+needed>room:break
            shown.append(row);used+=needed
        if [row for row in rows if row.winfo_manager()]==shown:return  # unchanged: no re-layout
        for row in rows:row.pack_forget()
        for row in shown:row.pack(fill='x',pady=(6,0))

    def render_protection(self):
        """The Protection tile, from the last dashboard read and the last poll."""
        facts=self.protection_facts
        if not facts or not getattr(self,'kpi',None):return
        self.kpi['protection'][0].set('Not set up' if facts['scope'] is None else 'On' if self.monitor_running else 'Off')
        if not facts['scope']:caption='choose what to protect'
        elif self.monitor_running:caption=self.scope_text(facts,capital=True)
        else:caption='Not watched: '+self.scope_text(facts)  # UI review item 4: "Off" beside the scope read as protected
        self.kpi['protection'][1].set(caption)

    @staticmethod
    def scope_text(facts,*,capital=False):
        """'the whole computer', the folder (administrators) or 'one folder'."""
        if facts['scope']=='computer':text='the whole computer'
        else:text=f"the folder {facts['folder']}" if facts.get('folder') else 'one folder'
        return text[0].upper()+text[1:] if capital else text

    def note_threat(self,row):
        """Remember the newest Malicious window seen, for the hero (D-032)."""
        if self.last_threat is None or row['timestamp']>self.last_threat['timestamp']:self.last_threat=row

    def active_threat(self):
        """The newest Malicious window if it is under THREAT_HOLD_SECONDS old, else None."""
        from datetime import datetime
        if self.last_threat is None:return None
        try:moment=datetime.fromisoformat(self.last_threat['timestamp'].replace('Z','+00:00')).timestamp()
        except (AttributeError,ValueError):return None
        return self.last_threat if time.time()-moment<THREAT_HOLD_SECONDS else None

    def weekly_report(self):
        """D-057: the last 7 days' summary in its own window, with Export (it used to open the Assistant)."""
        report=self.service.period_report(self.token,7)
        dialog=self.small_window('Weekly report')
        box=dialog.box
        ttk.Label(box,text='Weekly report: the last 7 days',style='Heading.Surface.TLabel').pack(anchor='w')
        ttk.Label(box,text='Counted from the local databases, not the model.',style='Muted.Surface.TLabel').pack(anchor='w',pady=(2,8))
        holder,text=rounded_field(box,self.theme,tk.Text,scroll=True,height=14,wrap='word')
        holder.pack(fill='both',expand=True)
        text.insert('1.0',report['text']+'\n\n'+'\n'.join(f'{section} · {item}: {value}' for section,item,value in report['summary']
                                                       if section!='Query'))  # the first paragraph already names the period
        text.configure(state='disabled')
        row=ttk.Frame(box,style='Surface.TFrame');row.pack(fill='x',pady=(12,0))
        ttk.Label(row,text='Format',style='Muted.Surface.TLabel').pack(side='left',padx=(0,8))
        choice=ttk.Combobox(row,values=tuple(EXPORT_FORMATS),state='readonly',width=10);choice.set('PDF');choice.pack(side='left')
        def export():
            destination=filedialog.askdirectory(parent=dialog,title=EXPORT_FOLDER_TITLE,mustexist=True)
            if not destination:return
            result=self.service.export_report(self.token,report['query'],destination,fmt=EXPORT_FORMATS[choice.get()],
                                              verification=False)
            self.notice.set('Report saved: '+result['file']+'.');dialog.destroy()
        self.button(row,'Export…',export,style='Accent.TButton').pack_configure(padx=(12,4))
        self.button(row,'Close',dialog.destroy)

    def show_decoys(self):
        """D-057: the decoy files behind the Hidden decoys tile (administrators), with their state now."""
        rows=self.service.decoy_status(self.token)
        dialog=self.small_window('Hidden decoys')
        box=dialog.box
        ttk.Label(box,text='Hidden decoys',style='Heading.Surface.TLabel').pack(anchor='w')
        ttk.Label(box,text='Files RansomEye planted for this protection. Nobody should change them: reading one does no harm, '
                  'but changing, renaming or deleting one is a strong ransomware clue. Each monitoring start hides them again.',
                  style='Muted.Surface.TLabel',wraplength=600,justify='left').pack(anchor='w',pady=(2,8))
        if rows:
            tree=ttk.Treeview(box,columns=('path','state'),show='headings',height=min(12,len(rows)))
            for key,title,width in (('path','File',470),('state','State',130)):
                tree.heading(key,text=title,anchor='w');tree.column(key,width=width,anchor='w',stretch=key=='path')
            for row in rows:tree.insert('','end',values=(row['path'],row['state']))
            tree.pack(fill='both',expand=True)
        else:
            ttk.Label(box,text='No decoys were planted for this protection. The guided setup (Protection) can plant them.',
                      style='Surface.TLabel').pack(anchor='w')
        row=ttk.Frame(box,style='Surface.TFrame');row.pack(fill='x',pady=(12,0))
        self.button(row,'Close',dialog.destroy)

    def small_window(self,title):
        """A themed window over the desktop with a card body in `.box`; one of each title at a time (D-057)."""
        windows=self.__dict__.setdefault('small_windows',{})
        if windows.get(title) is not None and windows[title].winfo_exists():windows[title].destroy()
        dialog=windows[title]=tk.Toplevel(self.root);dialog.title(title);dialog.transient(self.root)
        self.theme.style_window(dialog)
        card=Card(dialog,self.theme,padding=20);card.configure(width=660);card.pack(fill='both',expand=True,padx=16,pady=16)
        dialog.box=card.body
        return dialog

    def update_hero(self,status):
        """The Overview hero, the Protection tile and the status icon, from data the poll already has (D-032).

        "Threat detected" holds for THREAT_HOLD_SECONDS after a Malicious window, so it does not
        flip back at the next benign check; Review opens that window.
        """
        theme,latest=self.theme,self.latest
        state=latest['operational_state'] if latest else None
        running=self.monitor_running=bool(status.get('running'));threat=self.active_threat() if running else None
        admin=self.context['role']=='admin';facts=self.protection_facts;action=None
        if not running:
            title,token,pill='Monitoring stopped','muted','Off'
            if facts and facts['scope'] is None:
                title,detail='Protection is not set up',('Set up protection to start monitoring.' if admin else
                                                        'Ask an administrator to set up protection.')
                if admin:action=('Set up protection',self.show_setup)
            else:
                # UI review item 4: the poll has no stop time, so the hero names the last check.
                detail=(f"Last check {local_time(latest['timestamp'])}. " if latest else '')+(
                    'Start monitoring to protect this computer.' if admin else 'Ask an administrator to start monitoring.')
                if admin:action=('Start monitoring',self.start_monitoring)
        elif threat:
            title,token,pill='Threat detected','Malicious','Threat'
            detail=f"{alert_title(threat)} at {local_time(threat['timestamp'])}. {threat['response_text']}."
            action=('Review incident',lambda:self.open_incident(self.last_threat['window_id']))
        elif status.get('status')=='RUNNING':
            title,token,pill='Protected','Benign','All clear'
            uptime=self.uptime
            detail=' · '.join(['Watching '+(self.scope_text(facts) if facts and facts['scope'] else 'the chosen folders'),
                               'last check '+local_time(latest['timestamp']) if latest else 'no checks yet',
                               *([f"running {int(uptime//3600)} h {int(uptime%3600//60)} min"] if uptime is not None else [])])
        else:
            title,token,pill=monitor_words(status),'Suspicious','Check'
            detail=status.get('summary',status['status'])
        self.status_icon.configure(foreground=theme[token])
        if self.tray and hasattr(self.tray,'set_state'):self.tray.set_state(state if running else None)
        self.render_protection()
        if getattr(self,'hero_title',None) is None:return
        self.hero_title.set(title);self.hero_mark.set_token({'Benign':'accent','muted':'muted'}.get(token,token))
        self.hero_detail.set(detail)
        self.hero_badge.set(pill,'Unknown' if token=='muted' else token,icon=None if token=='muted' else token)
        if action:
            label,command=action
            self.hero_action.configure(text=label,command=lambda:self.run(command));self.hero_action.pack(anchor='e',pady=(8,0))
        else:self.hero_action.pack_forget()
        if admin and running and not threat:self.hero_stop.pack(anchor='e',pady=(8,0))  # secondary while protected
        else:self.hero_stop.pack_forget()
        if running and self.pulse_timer is None and not self.closed:self.pulse()
        elif not running:self.cancel_timer('pulse_timer')

    def pulse(self,small=False):
        """A slow shield pulse while monitoring: one redraw a second, nothing else."""
        self.pulse_timer=None
        if self.closed or self.root_destroyed or getattr(self,'hero_title',None) is None:return
        self.hero_mark.draw(0.92 if small else 1.0)
        self.pulse_timer=self.root.after(1000,lambda:self.pulse(not small))

    def offer_summary(self):
        """D-028: say once to each user that the latest periodic summary is ready."""
        pending=self.service.pending_summary(self.token)
        if not pending:return
        self.close_summary()
        popup=self.summary_popup=tk.Toplevel(self.root);popup.title('RansomEye summary');popup.transient(self.root)
        self.theme.style_window(popup)  # D-032
        tk.Frame(popup,height=4,background=self.theme['accent']).pack(fill='x')
        BrandMark(popup,self.theme,size=36,outer='background').pack(anchor='w',padx=20,pady=(16,4))
        ttk.Label(popup,text=f"The {pending['kind']} summary ({pending['label']}) is ready. "
                  'Its counts come from the local databases; it is not a new diagnosis.',wraplength=420,
                  justify='left').pack(anchor='w',padx=20)
        row=ttk.Frame(popup);row.pack(anchor='w',padx=16,pady=(8,16))
        self.button(row,'Show summary',lambda:self.show_summary(pending['period']),style='Accent.TButton')
        self.button(row,'Later',lambda:self.dismiss_summary(pending['period']))

    def show_summary(self,period):
        report=self.service.summary_report(self.token,period)
        self.close_summary()
        self.tabs.select(next(tab for tab in self.tabs.tabs() if self.tabs.tab(tab,'text')=='Help'))
        self.help_panel.show_report(report)

    def dismiss_summary(self,period):
        self.service.dismiss_summary(self.token,period);self.close_summary()
        self.notice.set('The summary stays available: ask the Help tab, for example "Summarise detections from the last 7 days".')

    def close_summary(self):
        if self.summary_popup:self.summary_popup.destroy();self.summary_popup=None

    def tab(self,title):
        frame=ttk.Frame(self.tabs,padding=(0,4));self.tabs.add(frame,text=title);self.pages[title]=frame;return frame

    def incidents_tab(self):
        """Incidents (D-029): a toolbar, the styled table and a detail drawer in a split view."""
        frame=self.tab('Incidents');theme=self.theme;admin=self.context['role']=='admin'
        frame.columnconfigure(0,weight=1);frame.rowconfigure(1,weight=1)
        controls=ttk.Frame(frame);controls.grid(row=0,column=0,sticky='ew',pady=(0,6))
        bar=ttk.Frame(controls);bar.pack(fill='x')
        ttk.Label(bar,text='State',style='Muted.TLabel').pack(side='left',padx=(0,6))
        self.state=ttk.Combobox(bar,values=('All',*STATES),state='readonly',width=12);self.state.set('All');self.state.pack(side='left')
        self.state.bind('<<ComboboxSelected>>',lambda _:self.run(self.reset_incidents))
        # D-064 (user, 9 November): searching on the left, paging on the right with arrows that say which way, and
        # Stop search only while a search runs; each button is greyed out when it would do nothing.
        self.button(bar,'Search by time…',self.find_incidents)
        self.clear_search_button=self.button(bar,'Clear search',self.clear_search)
        self.stop_button=self.button(bar,'Stop search',self.cancel_history);self.stop_button.pack_forget()
        self.newest_button=self.button(bar,'Back to newest',self.reset_incidents)  # D-041: the newest windows, live
        self.newest_button.pack_configure(side='right')
        self.older_button=self.button(bar,'Older ›',lambda:self.page(100));self.older_button.pack_configure(side='right')
        self.newer_button=self.button(bar,'‹ Newer',lambda:self.page(-100));self.newer_button.pack_configure(side='right')
        self.history_status=tk.StringVar()
        history_label=ttk.Label(controls,textvariable=self.history_status,style='Small.TLabel',wraplength=740)
        history_label.pack(fill='x')
        history_label.bind('<Configure>',lambda e:history_label.configure(wraplength=max(100,e.width-8)))
        # D-041: a held page says so, with how many windows arrived since and a way back to the newest.
        self.hold_bar=ttk.Frame(controls,style='Surface.TFrame',padding=(10,4))
        self.hold_text=tk.StringVar()
        ttk.Label(self.hold_bar,textvariable=self.hold_text,style='Surface.TLabel').pack(side='left')
        self.button(self.hold_bar,'Back to newest',self.reset_incidents,style='Accent.TButton').pack_configure(side='right',pady=0)
        split=ttk.Panedwindow(frame,orient='horizontal');split.grid(row=1,column=0,sticky='nsew')
        # UI review item 5: the drawer keeps its width and the table takes the rest (the panes ask for these sizes).
        table_card=Card(split,theme,padding=12,fill=True);table_card.configure(width=320);split.add(table_card,weight=1)
        table=table_card.body;table.rowconfigure(0,weight=1);table.columnconfigure(0,weight=1)
        shown=INCIDENT_SHOWN if admin else tuple(c for c in INCIDENT_SHOWN if c!='sources')  # D-098: clues are for admins
        self.tree=ttk.Treeview(table,columns=INCIDENT_COLUMNS,displaycolumns=shown,show='tree headings',height=6)
        for key,title,width in [('state','State',86),('time','Time (local)',124),('response','Action taken',156),
                                ('sources','Clues found',64),('measurement','Readings',114),('review','Review',88)]:
            column='#0' if key=='state' else key
            self.tree.heading(column,text=title,anchor='w',command=lambda key=key:self.run(lambda:self.sort_incidents(key)))
            self.tree.column(column,width=width,minwidth=width if key in ('state','time','response') else 60,anchor='w',
                             stretch=key not in ('state','time','response'))
        self.tree.tag_configure('odd',background=theme['zebra'])
        self.tree.grid(row=0,column=0,sticky='nsew');self.tree.bind('<<TreeviewSelect>>',lambda _:self.run(self.show_detail))
        vertical=ttk.Scrollbar(table,orient='vertical',command=self.tree.yview);vertical.grid(row=0,column=1,sticky='ns')
        horizontal=ttk.Scrollbar(table,orient='horizontal',command=self.tree.xview);horizontal.grid(row=1,column=0,sticky='ew')
        self.tree.configure(yscrollcommand=vertical.set,xscrollcommand=horizontal.set)
        drawer_card=Card(split,theme,padding=16,fill=True);drawer_card.configure(width=DRAWER_WIDTH);split.add(drawer_card,weight=0)
        drawer=drawer_card.body;drawer.columnconfigure(0,weight=1);drawer.rowconfigure(1,weight=1)
        ttk.Label(drawer,text='Incident detail',style='Heading.Surface.TLabel').grid(row=0,column=0,sticky='w',pady=(0,6))
        detail_frame=ttk.Frame(drawer,style='Surface.TFrame');detail_frame.grid(row=1,column=0,sticky='nsew')
        detail_frame.rowconfigure(0,weight=1);detail_frame.columnconfigure(0,weight=1)
        self.detail=tk.Text(detail_frame,height=8,wrap='word',state='disabled',highlightthickness=0,borderwidth=0,
                            padx=2,pady=2,cursor='arrow')
        self.detail.grid(row=0,column=0,sticky='nsew')
        detail_scroll=ttk.Scrollbar(detail_frame,orient='vertical',command=self.detail.yview);detail_scroll.grid(row=0,column=1,sticky='ns')
        self.detail.configure(yscrollcommand=detail_scroll.set)
        for tag,options in (('section',{'font':theme.fonts['label'],'foreground':theme['muted'],'spacing1':12,'spacing3':4}),
                            ('muted',{'foreground':theme['muted']}),('mono',{'font':theme.fonts['mono']}),
                            ('lead',{'font':theme.fonts['body_bold']}),('Malicious',{'foreground':theme['Malicious']}),
                            ('Suspicious',{'foreground':theme['Suspicious']})):
            self.detail.tag_configure(tag,**options)
        self.detail_widgets=[];self.detail_key=None
        # UI review item 6: one action row; the export options are in the Export… dialog, and the resume request
        # stands apart on the right.
        row=ttk.Frame(drawer,style='Surface.TFrame');row.grid(row=2,column=0,sticky='ew',pady=(8,0))
        # D-055: every role exports; a standard user's report holds what Incidents shows that user.
        self.button(row,'Export…',self.export_dialog,style='Accent.TButton').configure(width=0)  # natural widths: one row
        self.export_format=tk.StringVar(value='PDF');self.export_notes=tk.BooleanVar(value=False)
        if admin:
            self.button(row,'Review',lambda:self.review_panel.load_selected()).configure(width=0)  # D-101: opens Review notes
        # D-064 (user, 9 November): the Assistant is asked about an incident from here, not by a tick box there.
        self.button(row,'Ask the Assistant',self.ask_about_selected).configure(width=0)
        # The program action has its own row on the right, so the drawer's buttons fit its width.
        program=ttk.Frame(drawer,style='Surface.TFrame');program.grid(row=3,column=0,sticky='ew')
        # D-041: a standard user asks for a paused program to be resumed. An administrator has no button here
        # (user, 29 October): requests and paused programs are on Response.
        self.resume_button=None
        if not admin:
            self.resume_button=self.button(program,'Request resumption',self.resume)
            self.resume_button.configure(width=0,state='disabled');self.resume_button.pack_configure(side='right')
        # D-080 (user, 19 November): no Pause program… here. An administrator pauses from the alert pop-up (D-046);
        # resuming and ending are on Response and on the paused pop-up (D-077, D-079).
        explanation=ttk.Label(frame,text=INCIDENT_LEGEND,style='Small.TLabel',wraplength=740)
        explanation.grid(row=2,column=0,sticky='ew',pady=(6,0))
        explanation.bind('<Configure>',lambda event:explanation.configure(wraplength=max(100,event.width-8)))
        self.set_detail('Select an incident to inspect its permitted evidence.')

    def export_dialog(self):
        """Export… (UI review item 6; D-055): the format and, for administrators, private notes; then the folder.
        Only the chosen file is saved; it is verified in memory first."""
        self.service.security.authorize(self.token,'reports.export')
        admin=self.context['role']=='admin'
        count=len(self.tree.selection())
        if not count:raise ValueError('Select at least one incident to export')
        def options(body):
            row=ttk.Frame(body,style='Surface.TFrame');row.pack(anchor='w',pady=(0,16))
            ttk.Label(row,text='Format',style='Muted.Surface.TLabel').pack(side='left',padx=(0,8))
            ttk.Combobox(row,textvariable=self.export_format,values=tuple(EXPORT_FORMATS),state='readonly',width=10).pack(
                side='left',padx=(0,16))
            if admin:
                ttk.Checkbutton(row,text='Include private notes',variable=self.export_notes,style='Surface.TCheckbutton').pack(side='left')
        what=('Each alert is written in plain words, followed by its technical details, which include local file names'
              if admin else 'The report lists what Incidents shows you, in plain words; it has no technical details')
        if self.ask_confirmation('Export incidents',f"{count} selected incident{'s' if count!=1 else ''}. {what}. A saved "
                                 'file is outside desktop role protection.',action='Choose folder…',extra=options):
            self.export_selected()

    def export_selected(self):
        self.service.security.authorize(self.token,'reports.export')
        selected=list(self.tree.selection())
        if not selected:raise ValueError('Select at least one incident to export')
        destination=filedialog.askdirectory(parent=self.root,title=EXPORT_FOLDER_TITLE,mustexist=True)
        if not destination:return
        admin=self.context['role']=='admin'
        result=self.service.export_incidents(self.token,selected,destination,
            include_notes=self.export_notes.get() if admin else False,fmt=EXPORT_FORMATS[self.export_format.get()],
            verification=False)
        self.notice.set('Report saved: '+result['file']+'.')

    def find_incidents(self):
        self.service.context(self.token)
        if getattr(self,'history_dialog',None):self.history_dialog.lift();return
        dialog=tk.Toplevel(self.root);self.history_dialog=dialog
        dialog.title('Search by time');dialog.transient(self.root);self.theme.style_window(dialog)
        card=Card(dialog,self.theme,padding=20);card.configure(width=560);card.pack(fill='both',expand=True,padx=16,pady=16)
        box=card.body
        ttk.Label(box,text='Search by time',style='Heading.Surface.TLabel').pack(anchor='w')
        # D-041: local date and time with a calendar; From and To both included, to the minute.
        ttk.Label(box,text='Times are this computer\'s local time. From and To are both included; leave a date blank for '
                  'no limit. The State filter also applies.',style='Muted.Surface.TLabel',wraplength=520,
                  justify='left').pack(anchor='w',pady=(2,8))
        quick=ttk.Frame(box,style='Surface.TFrame');quick.pack(anchor='w')
        start,end=find_range(self.history_filters)
        fields={}
        def moment_row(key,label,value,default_time):
            ttk.Label(box,text=label,style='Muted.Surface.TLabel').pack(anchor='w',pady=(10,2))
            row=ttk.Frame(box,style='Surface.TFrame');row.pack(anchor='w')
            day=ttk.Entry(row,width=12);day.insert(0,value.strftime('%Y-%m-%d') if value else '');day.pack(side='left')
            def pick():
                from datetime import date
                try:current=date.fromisoformat(day.get().strip())
                except ValueError:current=date.today()
                chosen=pick_date(dialog,self.theme,day,current,latest=date.today())
                if chosen:day.delete(0,'end');day.insert(0,chosen.isoformat())
            ttk.Button(row,text='Pick date…',command=lambda:self.run(pick)).pack(side='left',padx=(6,16))
            spins=[]
            for part,count,shown in (('hour',24,value.strftime('%H') if value else default_time[0]),
                                     ('minute',60,value.strftime('%M') if value else default_time[1])):
                spin=ttk.Spinbox(row,values=[f'{n:02d}' for n in range(count)],width=4,wrap=True)
                spin.set(shown);spin.pack(side='left');spins.append(spin)
                if part=='hour':ttk.Label(row,text=':',style='Surface.TLabel').pack(side='left',padx=2)
            fields[key+'_date'],fields[key+'_hour'],fields[key+'_minute']=day,*spins
        moment_row('from','From: date (YYYY-MM-DD) and time',start,('00','00'))
        moment_row('to','To: date (YYYY-MM-DD) and time',end,('23','59'))
        more=ttk.Frame(box,style='Surface.TFrame')
        shown=tk.BooleanVar(value=bool(self.history_filters.get('window_id')))
        toggle=ttk.Checkbutton(box,text='Advanced: one exact window ID',variable=shown,style='Surface.TCheckbutton',
                               command=lambda:more.pack(fill='x',after=toggle) if shown.get() else more.pack_forget())
        toggle.pack(anchor='w',pady=(12,0))
        fields['window_id']=self.field(more,'Exact window ID',value=self.history_filters.get('window_id') or '')
        if shown.get():more.pack(fill='x',after=toggle)
        def close():
            if self.history_pending and self.history_pending.get('on_success') is close:self.cancel_history()
            if self.history_dialog is dialog:dialog.destroy();self.history_dialog=None
        def apply():
            filters=find_filters(fields)
            filters['state']=None if self.state.get()=='All' else self.state.get()
            self.load_history(filters,None,None,[],True,on_success=close)
        def preset(name):
            set_find_range(fields,*quick_range(name));apply()
        for name in QUICK_RANGES:
            ttk.Button(quick,text=name,command=lambda name=name:self.run(lambda:preset(name))).pack(side='left',padx=(0,6))
        def clear():
            for key,field in fields.items():
                if key.endswith('_date') or key=='window_id':field.delete(0,'end')
            for key,value in (('from_hour','00'),('from_minute','00'),('to_hour','23'),('to_minute','59')):fields[key].set(value)
        row=self.actions(box)
        self.button(row,'Apply',apply,style='Accent.TButton').pack_configure(padx=(0,4))
        self.button(row,'Clear fields',clear);self.button(row,'Cancel',close)
        self.history_fields=fields
        dialog.protocol('WM_DELETE_WINDOW',close)

    def reset_incidents(self):
        """Latest (and a State change): the newest windows, live. The selection and a one-window view are
        dropped, or the next refresh would hold the page again (D-041); date filters and the state stay."""
        if self.tree.selection():self.tree.selection_remove(*self.tree.selection())
        filters={**self.history_filters,'window_id':None,'state':None if self.state.get()=='All' else self.state.get()}
        self.load_history(filters,None,None,[],True)

    def ask_about_selected(self):
        """D-064: send the selected incident to the Assistant, which then answers from its recorded facts."""
        selected=self.tree.selection()
        if not selected:raise ValueError('Select an incident first')
        item=next((row for row in self.incident_rows if row['window_id']==selected[0]),None)
        text=(f"the {item['operational_state']} check at {local_stamp(item['timestamp'])}" if item
              else 'the selected check')
        self.help_panel.attach_incident(selected[0],text)
        self.show_page('Help')

    def clear_search(self):
        """D-064: drop the time search, the one-window view and the State filter; the newest windows, live."""
        if self.tree.selection():self.tree.selection_remove(*self.tree.selection())
        self.state.set('All')
        self.load_history({key:None for key in self.history_filters},None,None,[],True)

    def history_buttons(self):
        """D-064: Clear search only with a search; Back to newest only when the list is not the live newest."""
        if not getattr(self,'clear_search_button',None) or not self.clear_search_button.winfo_exists():return
        searching=self.history_pending is not None
        if searching and not self.stop_button.winfo_manager():
            self.stop_button.pack(side='left',padx=4,pady=6,after=self.clear_search_button)
        elif not searching and self.stop_button.winfo_manager():self.stop_button.pack_forget()
        active=any(value is not None for value in self.history_filters.values())
        self.clear_search_button.configure(state='normal' if active else 'disabled')
        held=not self.history_live or self.history_paused or bool(self.history_filters.get('window_id'))
        self.newest_button.configure(state='normal' if held or searching else 'disabled')

    def show_hold(self):
        """The held-page bar (D-041): why the list is not following new windows, and how many arrived since."""
        if not getattr(self,'hold_bar',None) or not self.hold_bar.winfo_exists():return
        result=self.history_result
        one=bool(self.history_filters.get('window_id'))
        if result is None or (self.history_live and not one):
            if self.hold_bar.winfo_manager():self.hold_bar.pack_forget()
            return
        newer=max(0,((self.latest or {}).get('row_id') or 0)-result['snapshot'])
        why=('Showing one window: the alert you opened' if one else 'Paused on your selection' if self.tree.selection()
             else 'Showing older windows')
        self.hold_text.set(why+(f" · {newer} newer window{'s' if newer!=1 else ''}" if newer else ''))
        if not self.hold_bar.winfo_manager():self.hold_bar.pack(fill='x',pady=(4,0))

    def page(self,delta):
        if not self.history_result:return
        if delta>0:
            before=self.history_result['next_before']
            if before is None:return
            back=[*self.history_back,self.history_before]
        else:
            if not self.history_back:return
            before=self.history_back[-1];back=self.history_back[:-1]
        self.load_history(self.history_filters,self.history_result['snapshot'],before,back,False)

    def refresh_incidents(self):
        if self.history_pending or self.history_paused:return
        # A selected window would leave the live page of 100 within about 100 s (Phase 6 dry run), taking the
        # selection that Export and the Assistant use; the page is held instead, and Latest shows new arrivals.
        if self.history_live and self.history_result and self.tree.selection():self.history_live=False
        snapshot=None if self.history_live else self.history_result['snapshot']
        self.load_history(self.history_filters,snapshot,self.history_before,self.history_back,self.history_live)

    def load_history(self,filters,snapshot,before,back,live,*,on_success=None):
        options=self.service.validate_incident_query(self.token,**filters,snapshot=snapshot,before=before)
        if self.history_worker is not None and self.history_worker.thread is not None and not self.history_worker.thread.is_alive():
            self.history_worker.close();self.history_worker=None
        if self.history_worker is None:
            from .history_worker import HistoryWorker
            self.history_worker=HistoryWorker(self.service.data,self.service.security.clock)
        identity=self.history_worker.submit(self.token,options)
        self.history_pending=dict(identity=identity,token=self.token,filters=dict(filters),before=before,
                                  back=list(back),live=live,on_success=on_success)
        self.history_paused=False
        self.history_status.set('Searching… The list stays as it is until the results arrive; alerts continue.')
        self.history_buttons()
        if self.history_timer is None:self.history_timer=self.root.after(50,self.check_history)

    def check_history(self):
        self.cancel_timer('history_timer')
        pending=self.history_pending
        if not pending or self.closed:return
        message=self.history_worker.take()
        if message is None and not self.history_worker.thread.is_alive():
            message=(pending['identity'],'error','The history reader stopped. Press Back to newest to try again.')
        if message is None or message[0]!=pending['identity']:
            self.history_timer=self.root.after(50,self.check_history);return
        self.history_pending=None;self.history_buttons()
        if pending['token']!=self.token:return
        def deliver():
            # Expiry, revocation and role changes must be checked on the UI side too.
            self.service.security.authorize(self.token,'incidents.read')
            _,kind,result=message
            if kind=='auth':raise AuthenticationError('Session expired; sign in again')
            if kind=='error':
                self.history_paused=True;self.history_buttons()
                self.history_status.set('The history could not be read; the list stays as it was. Press Back to newest to try again.')
                raise ValueError(history_failure_text(self.role()) if result==UNREADABLE else result)
            self.render_history(result,pending['filters'],pending['before'],pending['back'],pending['live'])
            if pending['on_success']:pending['on_success']()
        self.run(deliver)

    def cancel_history(self,*,quiet=False):
        if self.history_worker:self.history_worker.cancel()
        if self.history_timer:self.root.after_cancel(self.history_timer);self.history_timer=None
        self.history_pending=None;self.history_paused=True
        if not quiet and self.token:
            self.state.set(self.history_filters.get('state') or 'All')
            self.history_status.set('Search stopped; the list stays as it was. Back to newest shows the newest checks.')
            self.history_buttons()

    def close_history_worker(self):
        self.cancel_history(quiet=True)
        if self.history_worker:self.history_worker.close();self.history_worker=None

    def render_history(self,result,filters,before,back,live):
        self.state.set(filters.get('state') or 'All')
        # Commit navigation only after a successful read; invalid filters retain the view.
        self.history_filters=dict(filters);self.history_result=result;self.history_before=before
        self.history_back=list(back);self.history_live=live
        self.newer_button.configure(state='normal' if back else 'disabled')
        self.older_button.configure(state='normal' if result['next_before'] is not None else 'disabled')
        # D-064: what the list shows, in words: live or not, and the search that limits it.
        # Held on a selection or paged back alike: say only that it is not updating (VM, 9 Nov: "Older" was wrong when held).
        mode='Newest checks, updating as they arrive' if live else 'List not updating; Back to newest shows the newest checks'
        rows=result['items'];searched=search_words(filters)
        self.history_status.set(f"{mode} · {len(rows)} shown"+(f' · Search: {searched}' if searched else '')+
                                (' · Nothing matches this search' if not rows else ''))
        self.history_buttons()
        if rows!=self.incident_rows:
            self.incident_rows=rows
            self.render_rows(rows)
        self.show_hold()

    def render_rows(self,rows):
        """The table rows, in the chosen sort order; the selection and position are kept (D-029)."""
        selected=self.tree.selection();position=self.tree.yview()
        self.tree.delete(*self.tree.get_children())
        column,reverse=getattr(self,'incident_sort',(None,False))
        if column:rows=sorted(rows,key=lambda item:self.sort_key(item,column),reverse=reverse)
        for index,item in enumerate(rows):
            state=item['operational_state'];image=self.theme.state_image(state)
            self.tree.insert('', 'end',iid=item['window_id'],tags=('odd' if index%2 else 'even',state),values=table_values(item),
                             text=state if image else STATE_MARKS.get(state,state),image=image)
        retained=[key for key in selected if self.tree.exists(key)]
        if retained:
            self.tree.selection_set(*retained);self.tree.yview_moveto(position[0])
        else:self.set_detail('Select an incident to inspect its permitted evidence.')

    @staticmethod
    def sort_key(item,column):
        if column=='state':return ('Malicious','Suspicious','Unknown','Benign').index(item['operational_state']) \
            if item['operational_state'] in STATES else 9
        if column=='sources':return ', '.join(item['evidence_sources'])
        return str(item.get({'time':'timestamp','review':'review_status'}.get(column,column)) or '')

    def sort_incidents(self,column):
        """Sort the shown page by a column; a second click reverses it."""
        previous,reverse=getattr(self,'incident_sort',(None,False))
        self.incident_sort=(column,not reverse if previous==column else column=='time')
        for key in INCIDENT_COLUMNS:
            shown='#0' if key=='state' else key  # the state's heading is the tree column's (UI review item 5)
            title=self.tree.heading(shown,'text').rstrip(' ▲▼')
            self.tree.heading(shown,text=title+((' ▼' if self.incident_sort[1] else ' ▲') if key==column else ''))
        if self.incident_rows is not None:self.render_rows(self.incident_rows)

    def set_detail(self,text):
        self.detail_key=None
        if getattr(self,'resume_button',None) is not None:self.resume_button.configure(state='disabled')
        if not self.detail_widgets and self.detail.get('1.0','end-1c')==text:return
        self.clear_detail()
        self.detail.insert('1.0',text);self.detail.configure(state='disabled')

    def clear_detail(self):
        for widget in self.detail_widgets:widget.destroy()
        self.detail_widgets=[]
        self.detail.configure(state='normal');self.detail.delete('1.0','end')

    def show_detail(self):
        selected=self.tree.selection()
        if not selected:return
        value=self.service.incident(self.token,selected[0])
        request=self.service.resume_request_for(self.token,selected[0])
        # D-059: the next step changes once the paused program is resumed or has ended (a summary carries this).
        paused_now=value['paused_now'] if 'paused_now' in value else self.service.paused_now(self.token,selected[0])
        outcome=self.service.incident_pause_outcome(self.token,selected[0])  # D-081: resumed, ended or by hand since
        # D-101: an administrator's timeline lists the review notes; a standard user's the review status only.
        reviews=(self.service.incident_review(self.token,selected[0])['events']
                 if self.context['role']=='admin' else [])
        key=(selected[0],json.dumps([value,request,paused_now,outcome,reviews],sort_keys=True,default=str))
        if key==self.detail_key:return  # unchanged: keep the reading position
        review=next((row['review_status'] for row in self.incident_rows or [] if row['window_id']==selected[0]),'Unavailable')
        self.render_detail(value,review,request,paused_now,outcome,reviews)
        self.detail_key=key
        # D-041: only a program that is paused can be asked for; a waiting request is not sent twice.
        if self.resume_button is not None:
            waiting=request is not None and request['status']=='PENDING'
            self.resume_button.configure(state='normal' if value.get('paused_now') and not waiting else 'disabled')

    def render_detail(self,value,review,request=None,paused_now=True,outcome=None,reviews=()):
        """The drawer: state, summary and next step, measurements, model, evidence, files, response, review (D-029),
        and a resume request's state (D-041)."""
        theme,text=self.theme,self.detail;admin=self.context['role']=='admin'
        self.clear_detail()
        def put(content,*tags):text.insert('end',content,tags)
        def embed(widget):text.window_create('end',window=widget,pady=3);self.detail_widgets.append(widget);put('\n')
        def section(title):put(title.upper()+'\n','section')
        state=value['operational_state']
        embed(StateBadge(text,theme,state))
        put(f"Recorded {local_stamp(value['timestamp'])}\n",'muted')
        def story():
            """D-101: what happened to this alert since, in time order, for every role."""
            incident=dict(value,paused=paused_process(value)) if admin else value
            row=next((r for r in self.incident_rows or [] if r['window_id']==value.get('window_id')),None)
            status=REVIEW_WORDS.get(row['review_status'],row['review_status']) if row and row.get('reviewed') else None
            found=timeline.events(incident,request,outcome,reviews,status)
            if len(found)>1:
                start=timeline.moment(value['timestamp'])
                section('Timeline');put('\n'.join(timeline.lines(found,start.astimezone().date() if start else None))+'\n')
        if admin:
            response=value.get('response') or {}
            put(f"{state}. {readings_sentence(value)}\n",'lead')
            put(model_summary(value.get('model'))+'\n')
            section('Next step')
            put(next_step(state,response.get('status','NOT_ATTEMPTED'),candidate_trusted(value),paused_process(value) is not None,
                          'admin',paused_now=paused_now or paused_process(value) is None)+'\n')
            if request:section('Resume request');put(request_text(request)+'\n')  # D-041: near the top, it needs an answer
            story()
            section('Measurements')
            features=value.get('features') or {}
            for name,label,maximum,unit in FEATURE_METERS:
                meter=Meter(text,theme,label,maximum=maximum,width=DRAWER_WIDTH-60);embed(meter)
                measured=features.get(name)
                meter.set(measured,None if measured is None else f'{measured:.2f}{unit}' if isinstance(measured,float) else f'{measured}{unit}')
            section('Model probabilities')
            model=value.get('model') or {}
            for name,label in (('rf_probability','Random Forest'),('xgboost_probability','XGBoost'),('ensemble_probability','Ensemble')):
                probability=model.get(name)
                token='Malicious' if probability is not None and probability>=0.8 else 'Suspicious' if probability is not None and probability>=0.5 else 'accent'
                meter=Meter(text,theme,label,maximum=1.0,width=DRAWER_WIDTH-60,token=token);embed(meter)
                meter.set(probability,None if probability is None else f'{probability:.3f}')
            section('Clues found')
            found=[EVIDENCE_NAMES[name] for name in ('hash','decoy','ransom_note','recovery','yara')
                   if (value.get('detectors') or {}).get(name,{}).get('findings')]
            put((', '.join(found) or 'None')+'\n')
            section('Framework mapping');put('\n'.join(standards.lines(standards.mappings(value)))+'\n')  # D-049
            section('Affected files')
            affected=value.get('affected_files') or {}
            files=[entry.get('path','') for entry in affected.get('files') or []]
            put(('\n'.join(files[:8])+(f"\n+{len(files)-8} more" if len(files)>8 else '')) if files else 'None recorded','mono');put('\n')
            section('Action taken')
            put(response_text(value)+'\n')
            if outcome:put(outcome_sentence(outcome,local_stamp)+'\n')  # D-081
            for record in response.get('verification') or []:
                put(f"Verification: {record.get('status')} · PID {(record.get('identity') or {}).get('pid')}\n",'muted')
            section('Review')
            put(f'{review}\n')
            section('Technical evidence')
            put(json.dumps(value,indent=2,ensure_ascii=False),'mono')
        else:
            candidate_text=candidate_words(value['candidate'])  # D-059: in words, without the confidence code
            put(f"{state}: {value['meaning']}\n",'lead')
            put(f"{READINGS_SENTENCES.get(value.get('readings'),'')}\n{value['model_summary']}\n")
            section('Next step');put(value['next_step']+'\n')
            if request:section('Resume request');put(request_text(request)+'\n')  # D-041: near the top, where it is seen
            elif value.get('paused') and value.get('paused_now'):
                section('Resume request')
                put(f"{value['paused']['name']} is paused. If you need it running again, use Request resumption: "
                    'an administrator decides.\n','muted')
            elif value.get('paused'):
                section('Resume request');put(f"{value['paused']['name']} is no longer paused.\n",'muted')
            story()
            # D-098: clues, file names and the framework mapping are for administrators; the count of files stays.
            section('Program');put(candidate_text+'\n')
            section('Action taken');put((value.get('response_text') or value['response'])+'\n')
            if outcome:put(outcome_sentence(outcome,local_stamp)+'\n')  # D-081
            section('Affected files');put(affected_text(value.get('affected_files'))+'\n')
            section('Review');put(f"{review}\n"+('Test data: this alert came from a test, not from real activity.\n'
                                                if value['fixture'] else ''))
            put('\nClues, file names, measurements and model scores are shown to administrators.','muted')
        text.configure(state='disabled')

    def resume(self):
        selected=self.tree.selection()
        if not selected:raise ValueError('Select an incident first')
        self.send_resume_request(selected[0])
        self.detail_key=None;self.show_detail()  # the drawer shows the request at once

    def pause_window(self,window_id,parent=None):
        """Pause the program a Malicious incident names, after the administrator confirms (D-046)."""
        offer=self.service.pause_offer(self.token,window_id)
        if not offer.get('program'):raise ValueError(offer['reason'])
        program=f"{offer['program']} (PID {offer['pid']})"
        windows=offer.get('windows') or 1
        if not self.ask_confirmation('Pause program',f"Pause {program}? It was named in {windows} Malicious "
                                     f"window{'s' if windows!=1 else ''} of these alerts. It stops until you resume it "
                                     'on Response.',action='Pause',danger=True,parent=parent):return False
        result=self.service.pause_now(self.token,window_id)
        if result['status']=='SUSPENDED':
            self.say(f'Paused {program}. Resume it on Response when it is safe.')
        elif result['status']=='REFUSED':self.say(f"{program} was not paused: {result['text']}.",'warning')
        else:self.say(f"Pausing {program} failed: {result['text']}",'warning')
        return True

    def pause_from_alert(self,window_id):
        paused=self.from_alert(lambda:self.pause_window(window_id,parent=self.popup))
        if paused:self.dismiss_alert();self.alert_queue=[]  # the held alerts are in Incidents
        self.flush_alerts()

    def from_alert(self,action):
        """Run an alert button's action; alerts arriving meanwhile wait instead of closing its dialog (D-046)."""
        self.alert_busy=True
        try:return action()
        finally:self.alert_busy=False

    def flush_alerts(self):
        queued,self.alert_queue=getattr(self,'alert_queue',[]),[]
        if queued and self.token:self.alert(queued)

    def send_resume_request(self,window_id):
        """Record the request, then tell the administrators off the Tk thread (D-041)."""
        result=self.service.submit_resume_request(self.token,window_id)
        self.say(result['reason'])
        if not result['new']:return
        request_id=result['request']['id'];token=self.token;outbox=queue.SimpleQueue()
        deliver=self.service.request_notification(token,request_id)
        threading.Thread(target=lambda:outbox.put(deliver()),name='RansomEye-resume-request',daemon=True).start()
        def check():
            try:results=outbox.get_nowait()
            except queue.Empty:
                if not self.closed:self.root.after(200,check)
                return
            if self.token==token:self.run(lambda:self.service.finish_request_notification(token,request_id,results))
        self.root.after(200,check)

    def scroll_page(self,frame):
        """A vertically scrolling area for long settings pages (D-029); returns the inner frame."""
        canvas=tk.Canvas(frame,background=self.theme['background'],highlightthickness=0)
        bar=ttk.Scrollbar(frame,orient='vertical',command=canvas.yview)
        inner=ttk.Frame(canvas);window=canvas.create_window(0,0,window=inner,anchor='nw')
        canvas.configure(yscrollcommand=bar.set);canvas.pack(side='left',fill='both',expand=True)
        def fit(_event=None):
            canvas.configure(scrollregion=(0,0,canvas.winfo_width(),inner.winfo_reqheight()))
            if inner.winfo_reqheight()>canvas.winfo_height()+1:
                if not bar.winfo_ismapped():bar.pack(side='right',fill='y')
            elif bar.winfo_ismapped():bar.pack_forget();canvas.yview_moveto(0)
        inner.bind('<Configure>',fit)
        canvas.bind('<Configure>',lambda event:(canvas.itemconfigure(window,width=event.width),fit()))
        def wheel(event):
            if canvas.winfo_exists() and bar.winfo_ismapped():canvas.yview_scroll(-1 if event.delta>0 else 1,'units')
        canvas.bind('<Enter>',lambda _:canvas.bind_all('<MouseWheel>',wheel))
        canvas.bind('<Leave>',lambda _:canvas.unbind_all('<MouseWheel>'))
        return inner

    def grid_card(self,parent,row,column,title,description=None,*,columnspan=1,rowspan=1):
        """A Card placed in a two-column page grid; returns its body."""
        card=Card(parent,self.theme,padding=20)
        card.grid(row=row,column=column,columnspan=columnspan,rowspan=rowspan,sticky='new',
                  padx=(0 if column==0 else 6,0 if column+columnspan>=2 else 6),pady=(0,12))
        ttk.Label(card.body,text=title,style='Heading.Surface.TLabel').pack(anchor='w')
        if description:
            note=ttk.Label(card.body,text=description,style='Muted.Surface.TLabel',justify='left',wraplength=320)
            note.pack(anchor='w',fill='x',pady=(2,6))
            note.bind('<Configure>',lambda event:note.configure(wraplength=max(160,event.width-8)))
        return card.body

    @staticmethod
    def two_columns(page):
        page.columnconfigure(0,weight=1,uniform='page');page.columnconfigure(1,weight=1,uniform='page')

    @staticmethod
    def actions(parent,**grid):
        row=ttk.Frame(parent,style=Desktop.surface(parent)+'TFrame')
        if grid:row.grid(sticky='w',**grid)
        else:row.pack(fill='x',pady=(8,0))
        return row

    def account_tab(self):
        frame=self.tab('Account');page=self.scroll_page(frame);self.two_columns(page)
        body=self.grid_card(page,0,0,'Change your password','You sign in again afterwards.')
        current=self.field(body,'Current password',secret=True);new=self.field(body,'New password',secret=True)
        confirm=self.field(body,'Confirm new password',secret=True)
        owner=(self.context or {}).get('username','')
        self.password_checklist(body,new,lambda:owner);row=self.actions(body)  # D-049
        def change():
            old,value,repeated=current.get(),new.get(),confirm.get()
            for field in (current,new,confirm):field.delete(0,'end')
            if value!=repeated:raise ValueError('Passwords do not match')
            self.service.security.change_password(self.token,old,value);self.show_login();self.notice.set('Password updated. Sign in again.')
        self.button(row,'Change password',change,style='Accent.TButton').pack_configure(padx=0)
        self.alerts_card(self.grid_card(page,0,1,'My alerts','Where your own alerts go. The administrator sets up the '
                                        'accounts RansomEye sends from; you choose your address and Telegram chat.'))
        self.two_step_card(self.grid_card(page,1,0,'Two-step sign-in','A code from your phone as well as your password.'))

    # My alerts (D-033): the signed-in user's own email and Telegram alerts. Sends and the bot's
    # messages are handled in threads; only the service, on this thread, touches the account database.
    # D-066 (user, 10 November): each channel shows only the buttons its state needs, so a confirmed address
    # or a linked chat no longer shows Send code or Link Telegram.
    def alerts_card(self,body):
        value=self.service.my_alerts(self.token)
        self.alert_status=tk.StringVar(value=self.describe_my_alerts(value,self.role()))
        status=ttk.Label(body,textvariable=self.alert_status,style='Surface.TLabel',wraplength=420,justify='left')
        status.pack(anchor='w',fill='x',pady=(0,4))
        status.bind('<Configure>',lambda event:status.configure(wraplength=max(200,event.width-8)))
        ttk.Label(body,text='Email',style='Muted.Surface.TLabel').pack(anchor='w',pady=(10,0))
        self.email_area=ttk.Frame(body,style='Surface.TFrame');self.email_area.pack(fill='x')
        ttk.Label(body,text='Telegram',style='Muted.Surface.TLabel').pack(anchor='w',pady=(14,2))
        self.telegram_hint=tk.StringVar()
        hint=ttk.Label(body,textvariable=self.telegram_hint,style='Small.Surface.TLabel',wraplength=420,justify='left')
        hint.pack(anchor='w',fill='x');hint.bind('<Configure>',lambda event:hint.configure(wraplength=max(200,event.width-8)))
        self.telegram_area=ttk.Frame(body,style='Surface.TFrame');self.telegram_area.pack(fill='x')
        ttk.Label(body,text='Alert me for',style='Muted.Surface.TLabel').pack(anchor='w',pady=(14,2))
        self.alert_level=tk.StringVar(value=value['minimum_state'])
        for label,level in (('Threats only (Malicious)','Malicious'),('Threats and warnings (Malicious and Suspicious)','Suspicious')):
            ttk.Radiobutton(body,text=label,value=level,variable=self.alert_level,style='Surface.TRadiobutton',
                            command=lambda:self.run(self.save_alert_level)).pack(anchor='w',pady=2)
        self.telegram_link=None  # (token, credentials, offset, deadline) while a code waits
        self.email_changing=False;self.typed_email=''
        self.draw_my_alerts(value)

    def draw_my_alerts(self,value=None):
        """D-066: the status, then each channel's controls for its state. Email: an address to send a code to; the
        code once sent (Confirm, a new code, Cancel); or, when confirmed, Change address and Remove email. Telegram:
        Link Telegram; Cancel while its code waits; or, when linked, Unlink. A channel that is off shows why."""
        if not self.email_area.winfo_exists():return  # the Account page has been left
        value=value or self.service.my_alerts(self.token);role=self.role()
        self.alert_status.set(self.describe_my_alerts(value,role))
        for area in (self.email_area,self.telegram_area):
            for child in area.winfo_children():child.destroy()
        self.alert_email=self.alert_code=None
        off='turn it on in Notifications first.' if role=='admin' else 'ask an administrator to turn it on.'
        area,available=self.email_area,value['available']
        if value['pending_email']:
            self.alert_code=self.field(area,'Code from the email',hint=f"Sent to {value['pending_email']}. Alerts go to "
                                       'the address only after you type its code.')
            row=self.actions(area)
            self.button(row,'Confirm code',self.confirm_alert_code,style='Accent.TButton').pack_configure(padx=(0,4))
            self.button(row,'Send a new code',lambda:self.send_alert_code(value['pending_email']))
            self.button(row,'Cancel',lambda:self.cancel_alert_code('email'))
        elif value['email'] and not (self.email_changing and available['email']):
            row=self.actions(area)
            if available['email']:self.button(row,'Change address',self.change_alert_email).pack_configure(padx=(0,4))
            self.button(row,'Remove email',lambda:self.remove_my_alert('email')).pack_configure(padx=(0,4))
        elif available['email']:
            self.alert_email=self.field(area,'New address' if value['email'] else 'Address',value=self.typed_email,
                                        hint='RansomEye emails it a code to confirm it.')
            row=self.actions(area)
            self.button(row,'Send code',self.send_alert_code,style='Accent.TButton').pack_configure(padx=(0,4))
            if value['email']:self.button(row,'Cancel',self.keep_alert_email)
        else:
            ttk.Label(area,text='Email is off on this computer: '+off,style='Small.Surface.TLabel').pack(anchor='w',pady=(2,0))
        area=self.telegram_area
        if self.telegram_link is not None:
            self.button(self.actions(area),'Cancel',lambda:self.cancel_alert_code('telegram')).pack_configure(padx=0)
        elif value['telegram']:
            self.telegram_hint.set('Linked: your alerts go to your Telegram chat. To use another chat, unlink this one first.')
            self.button(self.actions(area),'Unlink',lambda:self.remove_my_alert('telegram')).pack_configure(padx=0)
        elif available['telegram']:
            self.telegram_hint.set('Link Telegram shows a code to send to the RansomEye bot from your phone.')
            self.button(self.actions(area),'Link Telegram',self.link_telegram,style='Accent.TButton').pack_configure(padx=0)
        else:
            self.telegram_hint.set('Telegram is off on this computer: '+off)

    def change_alert_email(self):
        self.email_changing=True;self.typed_email='';self.draw_my_alerts()

    def keep_alert_email(self):
        self.email_changing=False;self.draw_my_alerts()

    def cancel_alert_code(self,channel):
        if channel=='telegram':self.telegram_link=None
        else:self.email_changing=False
        self.service.cancel_alert_code(self.token,channel);self.draw_my_alerts()
        self.notice.set('Code cancelled.'+(' Alerts still go to the confirmed address.' if channel=='email' and
                                           self.service.my_alerts(self.token)['email'] else ''))

    @staticmethod
    def describe_my_alerts(value,role=None):
        available=value['available']
        # D-032 amendment: an administrator turns a channel on in Notifications; anyone else asks one.
        off='off (turn it on in Notifications)' if role=='admin' else 'off (ask an administrator to turn it on)'
        email=(f"Email: alerts go to {value['email']}" if value['email'] else
               f"Email: waiting for the code sent to {value['pending_email']}" if value['pending_email'] else
               'Email: not set' if available['email'] else 'Email: '+off)
        telegram=('Telegram: linked' if value['telegram'] else 'Telegram: waiting for your code' if value['telegram_pending'] else
                  'Telegram: not linked' if available['telegram'] else 'Telegram: '+off)
        level='Alerts for: '+('threats only' if value['minimum_state']=='Malicious' else 'threats and warnings')
        return '\n'.join((email,telegram,level))

    def refresh_my_alerts(self):
        self.alert_status.set(self.describe_my_alerts(self.service.my_alerts(self.token),self.role()))

    def send_alert_code(self,address=None):
        from ransom_eye.notify import dispatcher
        if address is None:self.typed_email=address=self.alert_email.get()
        job=self.service.begin_email_code(self.token,address)
        token,outbox=self.token,queue.SimpleQueue()
        env,address,code=job['env'],job['address'],job['code']
        threading.Thread(target=lambda:outbox.put(dispatcher.send_code(env,address,code)),name='RansomEye-alert-code',
                         daemon=True).start()
        self.notice.set(f'Sending a code to {address}…');self.draw_my_alerts()
        def check():
            try:ok,message=outbox.get_nowait()
            except queue.Empty:
                if not self.closed:self.root.after(200,check)
                return
            if self.token!=token:return
            self.run(lambda:self.service.finish_email_code(token,ok,message))
            if ok and self.service.my_alerts(token)['pending_email']!=address:return  # cancelled while it was sending
            self.say(f'Code sent to {address}. Type it in within 15 minutes.' if ok else 'The code could not be sent: '+message,
                     'info' if ok else 'error')
            self.run(self.draw_my_alerts)
        self.root.after(200,check)

    def confirm_alert_code(self):
        code=self.alert_code.get();self.alert_code.delete(0,'end')
        self.service.confirm_email(self.token,code)
        self.email_changing=False;self.typed_email=''
        self.draw_my_alerts();self.notice.set('Email confirmed. Your alerts now go to this address.')

    def link_telegram(self):
        job=self.service.begin_telegram_link(self.token)
        self.telegram_link=(self.token,job['env'],None,time.monotonic()+15*60)
        self.telegram_code=job['code']
        self.draw_my_alerts()
        self.telegram_hint.set(f"Send {job['code']} to your RansomEye bot in Telegram. Waiting for it…")
        self.poll_telegram()

    def poll_telegram(self):
        """Read the bot's waiting messages in a thread, every 3 s, until the code arrives or expires."""
        from ransom_eye.notify import dispatcher
        if self.telegram_link is None or self.closed:return
        link=self.telegram_link;token,env,offset,deadline=link
        if self.token!=token:self.telegram_link=None;return
        outbox=queue.SimpleQueue()
        threading.Thread(target=lambda:outbox.put(dispatcher.telegram_waiting(env,offset)),name='RansomEye-telegram-link',
                         daemon=True).start()
        def check():
            try:ok,detail,messages=outbox.get_nowait()
            except queue.Empty:
                if not self.closed:self.root.after(200,check)
                return
            if self.telegram_link is not link or self.token!=token:return  # D-066: cancelled, or a newer code
            if not ok:
                self.telegram_link=None;self.run(self.draw_my_alerts)
                self.telegram_hint.set('Telegram could not be reached: '+detail);return
            outcome=None
            def finish():
                nonlocal outcome
                outcome=self.service.finish_telegram_link(token,messages)
            self.run(finish)
            if outcome=='LINKED':
                self.telegram_link=None;self.run(self.draw_my_alerts)
                self.notice.set('Telegram linked. Your alerts now go to this Telegram chat.');return
            if outcome!='WAITING' or time.monotonic()>deadline:
                self.telegram_link=None;self.run(self.draw_my_alerts)
                self.telegram_hint.set('The code expired. Press Link Telegram for a new one.');return
            seen=max((update for update,_,_ in messages),default=None)  # read messages are not read again
            self.telegram_link=(token,env,offset if seen is None else seen+1,deadline)
            bot=f'@{detail}' if detail else 'your RansomEye bot'
            self.telegram_hint.set(f'Send {self.telegram_code} to {bot} in Telegram. Waiting for it…')
            self.root.after(3000,self.poll_telegram)
        self.root.after(200,check)

    def remove_my_alert(self,channel):
        self.service.remove_my_alert(self.token,channel)
        if channel=='telegram':self.telegram_link=None
        else:self.email_changing=False;self.typed_email=''
        self.draw_my_alerts();self.notice.set(('Email' if channel=='email' else 'Telegram')+' alerts removed.')

    def save_alert_level(self):
        self.service.set_my_alert_level(self.token,self.alert_level.get());self.refresh_my_alerts()

    def settings_tab(self):
        """Protection (D-029): the folder, the monitor, detection and startup (D-058).

        D-087 (user, 26 November): Save settings and Cancel floated between the cards, below the fold at 1280x800, and
        saved two cards without saying which. What to protect and Detection now share one card that ends with its own
        Save changes, greyed out until something differs from what is saved (as Response, D-064); D-088 dropped its
        Discard changes as redundant. Monitor and Startup act at once, and the indicators keep their own button."""
        frame=self.tab('Monitoring');settings=self.service.settings(self.token)
        page=self.scroll_page(frame);self.two_columns(page)
        folder=self.grid_card(page,0,0,'Protection settings','What to protect and how detection works. They are kept '
                              'when you press Save changes, and apply at the next monitor start.')
        self.section_label(folder,'What to protect',first=True)
        ttk.Label(folder,text='The data folder is never watched. Decoy folders are set in the guided setup.',
                  style='Small.Surface.TLabel').pack(anchor='w')
        drives=[str(root) for root in self.service.computer_scope().roots]
        self.watch_scope=self.scope_choice(folder,settings.get('scope','folder') if protection_chosen(settings) else 'computer',
                                           drives,command=self.protection_changed)
        self.watch=self.field(folder,'Monitored directory',value=settings['watch_path'])
        self.button(self.actions(folder),'Choose directory',self.choose_watch).pack_configure(padx=0)
        detection=folder
        self.section_label(detection,'Detection')
        # D-096: each check measures the last 5 seconds, the window the models were trained on; no longer a field.
        self.sensitivity=self.sensitivity_choice(detection,settings.get('sensitivity','standard'))
        version=(settings['detection_config'] or {}).get('version','None')
        # D-057: the configuration file is an expert tool (Set up protection writes it), so it is folded away.
        self.config_state=tk.StringVar(value=f'Saved configuration: {version}. The guided setup writes it; '
                                             'Detection indicators below replace its lists.')
        self.advanced_open=tk.BooleanVar(value=False)
        advanced=ttk.Frame(detection,style='Surface.TFrame')
        ttk.Checkbutton(detection,text='Show advanced: the detection configuration file',variable=self.advanced_open,
                        style='Surface.TCheckbutton',command=lambda:advanced.pack(fill='x',before=self.protection_rule)
                        if self.advanced_open.get() else advanced.pack_forget()).pack(anchor='w',pady=(10,0))
        self.config=self.field(advanced,'Load a detection configuration (JSON file)',
                               hint='A JSON file with the decoys, known-bad hashes, YARA rules, ransom-note names and '
                                    'recovery commands. Leave it blank to keep the saved one.')
        ttk.Label(advanced,textvariable=self.config_state,style='Small.Surface.TLabel',wraplength=420,
                  justify='left').pack(anchor='w',pady=(2,0))
        self.clear_config=tk.BooleanVar(value=False)
        self.toggle_row(advanced,self.clear_config,'Clear the saved detection configuration',command=self.protection_changed)
        self.protection_rule=ttk.Separator(folder);self.protection_rule.pack(fill='x',pady=(16,0))
        row=self.actions(folder)
        self.save_protection_button=self.button(row,'Save changes',self.save_settings,style='Accent.TButton')
        self.save_protection_button.pack_configure(padx=0)
        self.protection_state=tk.StringVar()
        state=ttk.Label(folder,textvariable=self.protection_state,style='Small.Surface.TLabel',wraplength=320,justify='left')
        state.pack(anchor='w',fill='x');state.bind('<Configure>',lambda event:state.configure(wraplength=max(160,event.width-8)))
        for entry in (self.watch,self.config):entry.bind('<KeyRelease>',lambda _:self.protection_changed(),add='+')
        self.sensitivity.bind('<<ComboboxSelected>>',lambda _:self.protection_changed(),add='+')
        # The right column stacks its two cards, so the tall left card leaves no gap between them.
        side=ttk.Frame(page);side.grid(row=0,column=1,sticky='new',padx=(6,0))
        monitor=self.stack_card(side,'Monitor','Closing this desktop does not stop the monitor. Alerts appear once someone signs in.')
        row=self.actions(monitor)
        self.button(row,'Start monitoring',self.start_monitoring,style='Accent.TButton').pack_configure(padx=(0,4))
        self.button(row,'Stop monitoring',self.stop_monitoring)
        # D-064 (user, 9 November): the guided setup sets several pages at once; each page changes one part later.
        self.button(self.actions(monitor),'Run guided setup again…',self.show_setup).pack_configure(padx=0)
        setup_note=ttk.Label(monitor,text='The guided setup sets everything at once: what to protect, the decoys, the model, '
                             'automatic pausing and startup. To change one of them later, use its own page: this page for '
                             'what to protect and startup, Response for the model and automatic pausing.',
                             style='Small.Surface.TLabel',wraplength=320,justify='left')
        setup_note.pack(anchor='w',fill='x')
        setup_note.bind('<Configure>',lambda event:setup_note.configure(wraplength=max(160,event.width-8)))
        ttk.Label(monitor,text='Quiet mode and alert sounds are in the sidebar footer.',
                  style='Small.Surface.TLabel').pack(anchor='w',pady=(6,0))
        signin=self.stack_card(side,'Startup','Start monitoring automatically when Windows starts and this account signs in, '
                              'with the saved settings (a Windows startup app).')  # D-058: was "Sign-in start"
        auto=self.service.autostart_settings(self.token);self.autostart=tk.BooleanVar(value=auto['enabled'])
        self.toggle_row(signin,self.autostart,'Start monitoring at startup',command=self.save_autostart)
        self.autostart_state=tk.StringVar(value=self.describe_autostart(auto))
        state=ttk.Label(signin,textvariable=self.autostart_state,style='Small.Surface.TLabel',wraplength=320,justify='left')
        state.pack(anchor='w',fill='x');state.bind('<Configure>',lambda event:state.configure(wraplength=max(160,event.width-8)))
        self.indicators_card(page,settings['detection_config'])
        self.protection_baseline=self.protection_values();self.protection_changed()

    def stack_card(self,parent,title,description=None):
        """A card stacked in one column of a page (D-087), as grid_card places one in the two-column grid."""
        card=Card(parent,self.theme,padding=20);card.pack(fill='x',pady=(0,12))
        ttk.Label(card.body,text=title,style='Heading.Surface.TLabel').pack(anchor='w')
        if description:
            note=ttk.Label(card.body,text=description,style='Muted.Surface.TLabel',justify='left',wraplength=320)
            note.pack(anchor='w',fill='x',pady=(2,6))
            note.bind('<Configure>',lambda event:note.configure(wraplength=max(160,event.width-8)))
        return card.body

    def section_label(self,parent,text,*,first=False):
        """A heading inside a card, for a card that holds two groups of settings (D-087)."""
        ttk.Label(parent,text=text,style='Surface.TLabel',font=self.theme.fonts['body_bold']).pack(
            anchor='w',pady=(2 if first else 18,2))

    def protection_values(self):
        """What Save changes would save on Protection, as shown now (D-087)."""
        return (self.watch_scope.get(),self.watch.get().strip(),self.sensitivity.get(),
                self.config.get().strip(),bool(self.clear_config.get()))

    def protection_changed(self):
        """D-087: Save changes only while something differs from what is saved."""
        button=getattr(self,'save_protection_button',None)
        if button is None or not button.winfo_exists():return
        changed=self.protection_values()!=getattr(self,'protection_baseline',None)
        button.state(['!disabled'] if changed else ['disabled'])
        self.protection_state.set('Unsaved changes. Once saved, they apply at the next monitor start.' if changed
                                  else 'No unsaved changes.')

    def card_columns(self,parent):
        """Two columns inside one card (D-088): (left, right) frames."""
        inner=ttk.Frame(parent,style='Surface.TFrame');inner.pack(fill='x')
        inner.columnconfigure(0,weight=1,uniform='inner');inner.columnconfigure(1,weight=1,uniform='inner')
        left=ttk.Frame(inner,style='Surface.TFrame');left.grid(row=0,column=0,sticky='new',padx=(0,16))
        right=ttk.Frame(inner,style='Surface.TFrame');right.grid(row=0,column=1,sticky='new',padx=(16,0))
        return left,right

    def indicators_card(self,page,config):
        """D-036: replace the hashes, YARA rules or ransom-note names from files; decoys are kept."""
        body=self.grid_card(page,4,0,'Detection indicators','Replace the known-bad hashes, YARA rules or ransom-note names '
                            'from files. Decoys and the other detection settings are kept. Changes apply at the next start.',
                            columnspan=2)
        self.indicator_state=tk.StringVar(value=self.describe_indicators(indicator_summary(config) if config else None))
        state=ttk.Label(body,textvariable=self.indicator_state,style='Surface.TLabel',wraplength=640,justify='left')
        state.pack(anchor='w',fill='x');state.bind('<Configure>',lambda event:state.configure(wraplength=max(200,event.width-8)))
        self.indicator_use=tk.StringVar()  # whether the running monitor uses them yet; the poll keeps it current
        self.indicator_use_label=ttk.Label(body,textvariable=self.indicator_use,style='Small.Surface.TLabel',wraplength=640,
                                           justify='left')
        self.indicator_use_label.pack(anchor='w',fill='x',pady=(2,0))
        self.refresh_indicator_use()
        self.indicator_files={kind:self.file_field(body,label,hint,types) for kind,label,hint,types in INDICATOR_FILES}
        self.button(self.actions(body),'Update indicators…',self.update_indicators).pack_configure(padx=0)

    def file_field(self,parent,label,hint,types):
        """A field() with a Browse button that picks one file."""
        surface=self.surface(parent)
        ttk.Label(parent,text=label,style='Muted.'+surface+'TLabel').pack(anchor='w',pady=(8,2))
        line=ttk.Frame(parent,style=surface+'TFrame');line.pack(fill='x')
        entry=ttk.Entry(line);entry.pack(side='left',fill='x',expand=True)

        def browse():
            path=filedialog.askopenfilename(parent=self.root,title=label,filetypes=types)
            if path:entry.delete(0,'end');entry.insert(0,path)
        self.button(line,'Browse…',browse).pack_configure(padx=(6,0),pady=0)
        note=ttk.Label(parent,text=hint,style='Small.'+surface+'TLabel',wraplength=640,justify='left')
        note.pack(anchor='w',fill='x',pady=(2,0))  # D-059: wraps to the card, so a narrow card shows the whole hint
        note.bind('<Configure>',lambda event:note.configure(wraplength=max(160,event.width-8)))
        return entry

    @staticmethod
    def describe_indicators(value):
        """What the saved configuration holds, from indicators.summary()."""
        if not value:return 'No detection configuration is saved. Set up protection first.'
        notes=f"{value['ransom_note_names']} ransom-note name{'s' if value['ransom_note_names']!=1 else ''}"
        return (f"Saved configuration {value['version']}: {value['hashes']} hash{'es' if value['hashes']!=1 else ''}, "
                f"{value['yara_rules']} YARA rule{'s' if value['yara_rules']!=1 else ''}"
                +(f" ({value['yara_version']})" if value['yara_version'] else '')+', '
                +notes+(' (built in)' if value['default_note_names'] else '')
                +f", {value['decoys']} decoy{'s' if value['decoys']!=1 else ''}.")

    @staticmethod
    def describe_indicator_use(value):
        """The card's line from service.detection_in_use()."""
        if value['state']=='older':
            return (f"Monitoring is still using {value['version'] or 'no detection configuration'}. "
                    'Stop and start monitoring to use the saved indicators.')
        return {'current':'Monitoring is using the saved indicators.',
                'stopped':'Monitoring is stopped. The saved indicators apply when it starts.'}.get(value['state'],'')

    def refresh_indicator_use(self):
        label=getattr(self,'indicator_use_label',None)
        if label is None or not label.winfo_exists():return
        value=self.service.detection_in_use(self.token)
        self.indicator_use.set(self.describe_indicator_use(value))
        label.configure(foreground=self.theme['Suspicious' if value['state']=='older' else 'muted'])

    @staticmethod
    def describe_indicator_changes(changes):
        """The confirmation text: each list before and after, and what is added and removed (D-036)."""
        def part(word,items):
            shown=', '.join(items[:5])+(f' and {len(items)-5} more' if len(items)>5 else '')
            return f'{len(items)} {word}'+(f' ({shown})' if items else '')
        lines=[]
        hashes=changes.get('hashes')
        lines.append(f"Hashes: {hashes['before']} → {hashes['after']}; {hashes['added']} added, {hashes['removed']} removed."
                     if hashes else 'Hashes: unchanged.')
        yara=changes.get('yara')
        if not yara:lines.append('YARA rules: unchanged.')
        elif yara['added'] or yara['removed']:
            lines.append(f"YARA rules: {yara['before']} → {yara['after']}; {part('added',yara['added'])}; "
                         f"{part('removed',yara['removed'])}.")
        else:lines.append(f"YARA rules: the same {yara['after']} rule names, with changed rule text.")
        notes=changes.get('ransom_note_names')
        if notes:
            lines.append(f"Ransom-note names: {notes['before']}{' built-in' if notes['was_default'] else ''} → {notes['after']}; "
                         f"{part('added',notes['added'])}; {part('removed',notes['removed'])}.")
        else:lines.append('Ransom-note names: unchanged.')
        lines.append(f"Kept: {changes['decoys']} decoy{'s' if changes['decoys']!=1 else ''}, the recovery-command rule "
                     'and the scan scope. The new indicators apply at the next monitor start.')
        return '\n\n'.join(lines)

    def update_indicators(self):
        files={kind:entry.get().strip() or None for kind,entry in self.indicator_files.items()}
        changes=self.service.indicator_changes(self.token,**files)
        self.notice.set('')  # an earlier refusal does not stay up behind this preview
        if not self.ask_confirmation('Update indicators',self.describe_indicator_changes(changes),action='Update'):return
        result=self.service.update_indicators(self.token,expected=changes,**files)
        for entry in self.indicator_files.values():entry.delete(0,'end')
        self.show_detection_config(self.service.settings(self.token)['detection_config'])
        self.notice.set(f"Indicators updated and saved as {result['version']}. Restart monitoring to use them.")

    def show_detection_config(self,config):
        self.config_state.set(f"Saved configuration: {(config or {}).get('version','None')}. Leave blank to keep it.")
        self.indicator_state.set(self.describe_indicators(indicator_summary(config) if config else None))
        self.refresh_indicator_use()

    @staticmethod
    def describe_autostart(value):
        if not value['enabled']:return 'Startup is off: monitoring starts only from this desktop.'
        return (f"Startup is on (enabled by {value['enabled_by']}). "+('The Windows startup entry is in place.' if value['registered']
                else 'The Windows startup entry is missing or points elsewhere; turn this off and on again.'))

    def save_autostart(self):
        try:value=self.service.set_autostart(self.token,self.autostart.get())
        except Exception:
            self.autostart.set(not self.autostart.get());raise
        self.autostart_state.set(self.describe_autostart(value))
        self.notice.set('Monitoring will start the next time Windows starts and this account signs in.' if value['enabled']
                        else 'Startup turned off.')

    def choose_watch(self):
        path=filedialog.askdirectory(parent=self.root)
        if path:self.watch.delete(0,'end');self.watch.insert(0,path);self.protection_changed()

    def start_monitoring(self):
        self.service.start_agent(self.token)
        self.notice.set('Monitor launch requested. Waiting for the first completed collection poll.')

    def stop_monitoring(self):
        self.service.stop_agent(self.token)
        self.notice.set('Stop requested. Wait for the monitor to finish saving its records.')

    def save_settings(self):
        value=self.service.save_settings(self.token,watch_path=self.watch.get(),scope=self.watch_scope.get(),
            sensitivity=SENSITIVITY_LABELS[self.sensitivity.get()],bcrypt_cost=self.service.settings(self.token)['bcrypt_cost'],
            config_path=self.config.get() or None,clear_config=self.clear_config.get())  # D-057: bcrypt cost is set on Users
        self.show_detection_config(value['detection_config'])
        # D-087: the configuration file and its clear switch act once; then the shown values are the saved ones.
        self.config.delete(0,'end');self.clear_config.set(False)
        self.protection_baseline=self.protection_values();self.protection_changed()
        self.notice.set('Settings saved. Restart monitoring to apply protection, history, sensitivity or detector changes.')

    @staticmethod
    def sensitivity_choice(parent,value):
        surface=Desktop.surface(parent)
        ttk.Label(parent,text='Sensitivity',style='Muted.'+surface+'TLabel').pack(anchor='w',pady=(10,2))
        choice=ttk.Combobox(parent,values=tuple(SENSITIVITY_LABELS),state='readonly',width=44)
        choice.set(next(label for label,level in SENSITIVITY_LABELS.items() if level==value));choice.pack(anchor='w')
        note=ttk.Label(parent,text=SENSITIVITY_NOTE,style='Small.'+surface+'TLabel',wraplength=420,justify='left')
        note.pack(anchor='w',fill='x',pady=(2,0));note.bind('<Configure>',lambda event:note.configure(wraplength=max(200,event.width-8)))
        return choice

    def set_quiet(self,on,hours):
        self.service.set_quiet(self.token,on,hours)
        self.context=self.service.context(self.token)
        self.notice.set(quiet_label(self.context['quiet_until'])+': Suspicious alerts are held back; Malicious alerts still appear.'
                        if on else 'Quiet mode off.')
        self.show_quiet()

    def show_quiet(self):
        """The quiet-mode button, and once it ends, how many Suspicious alerts it held back (D-027)."""
        quiet=self.context['quiet_mode']
        self.quiet_label.set(quiet_label(self.context['quiet_until']) if quiet else 'Quiet mode')
        if quiet:self.quiet_chip.configure(text=self.quiet_label.get());self.quiet_chip.pack(side='left')
        else:self.quiet_chip.pack_forget()
        if self.quiet_was and not quiet and self.held_back:
            self.notice.set(f"Quiet mode ended. It held back {self.held_back} Suspicious alert{'s' if self.held_back!=1 else ''}; "
                            'they are in the incident list.')
            self.held_back=0
        self.quiet_was=quiet

    def response_tab(self):
        """Response (D-029): gated automatic pausing and the paused programs. D-077: the model is chosen on Models, so
        this page never holds a copy of the model folder that an activation there leaves out of date."""
        frame=self.tab('Response');value=self.service.response_settings(self.token)
        page=self.scroll_page(frame);self.two_columns(page)
        # D-059: plain words; the rule itself is unchanged (response/live.py).
        pausing=self.grid_card(page,0,0,'Automatic pausing','RansomEye pauses a program by itself only when all of these hold: '
                               'the model rates the activity as ransomware-like; a clue in the same check confirms it (a '
                               'changed decoy, a ransom note or backup deletion); the same program did most of the writing in '
                               'the last two checks; and it is not part of Windows or RansomEye, nor on the trust list. After a '
                               'pause RansomEye keeps checking: if the activity goes on, it was the wrong program and is '
                               'resumed. Changes apply at the next monitor start.',columnspan=2)
        self.auto_response=tk.BooleanVar(value=value['automatic_response'])
        self.toggle_row(pausing,self.auto_response,'Allow automatic pausing',command=self.response_changed)
        self.response_state=tk.StringVar(value=self.describe_response(value))
        state=ttk.Label(pausing,textvariable=self.response_state,style='Small.Surface.TLabel',wraplength=320,justify='left')
        state.pack(anchor='w',fill='x');state.bind('<Configure>',lambda event:state.configure(wraplength=max(160,event.width-8)))
        # D-064: Save is greyed out until the switch differs from what is saved.
        self.save_response_button=self.button(self.actions(pausing),'Save changes',self.save_response,style='Accent.TButton')
        self.save_response_button.pack_configure(padx=0)
        ttk.Label(pausing,text='Saves this switch; it applies the next time monitoring starts. The detection model it uses '
                  'is chosen on the Models page.',style='Small.Surface.TLabel').pack(anchor='w')
        # The switch's own command calls response_changed: a Tcl variable trace would keep the closed desktop alive.
        self.response_changed()
        # D-079 (user, 18 November): the paused programs come first, as a pause is what needs an answer now.
        listing=self.grid_card(page,1,0,'Paused and resumed programs','Newest first. A program that is still paused is '
                               'selected for you: resume it, or end it once you are sure it is ransomware.',columnspan=2)
        # D-032: a table instead of a monospace list; times are local.
        box=ttk.Frame(listing,style='Surface.TFrame');box.pack(fill='x');box.columnconfigure(0,weight=1)
        self.response_tree=ttk.Treeview(box,columns=('time','action','program','pid','by','now'),show='headings',height=5,
                                        selectmode='browse')
        for key,title,width in (('time','Time (local)',150),('action','What happened',150),('program','Program',150),
                                ('pid','PID',70),('by','By',190),('now','Now',170)):
            self.response_tree.heading(key,text=title,anchor='w');self.response_tree.column(key,width=width,minwidth=60,anchor='w')
        self.response_tree.tag_configure('odd',background=self.theme['zebra'])
        self.response_tree.tag_configure('paused',font=self.theme.fonts['body_bold'])  # UI review item 2: not amber
        self.response_tree.grid(row=0,column=0,sticky='ew')
        scroll=ttk.Scrollbar(box,orient='vertical',command=self.response_tree.yview);scroll.grid(row=0,column=1,sticky='ns')
        self.response_tree.configure(yscrollcommand=scroll.set)
        row=self.actions(listing)
        self.resume_live_button=self.button(row,'Resume selected program',self.resume_live,style='Danger.TButton')
        self.resume_live_button.pack_configure(padx=(0,4))
        self.end_live_button=self.button(row,'End program…',self.end_live,style='Danger.TButton')  # D-077
        self.button(row,'Refresh',self.refresh_responses)
        self.response_tree.bind('<<TreeviewSelect>>',lambda _:self.response_buttons())
        # D-082 (user, 20 November): pausing by hand here as well as on the alert pop-up (D-080), so every program
        # action is on Response and closing the pop-up never loses the chance.
        offer=self.grid_card(page,2,0,'Not paused: programs in recent Malicious alerts','Programs named in Malicious '
                             'alerts in the last 24 hours that RansomEye did not pause and that are still running. Pause '
                             'one if you think it is ransomware; you can resume or end it above.',columnspan=2)
        box=ttk.Frame(offer,style='Surface.TFrame');box.pack(fill='x');box.columnconfigure(0,weight=1)
        self.candidate_tree=ttk.Treeview(box,columns=('time','program','pid','windows'),show='headings',height=3,
                                         selectmode='browse')
        for key,title,width in (('time','Last alert (local)',150),('program','Program',180),('pid','PID',70),
                                ('windows','Malicious checks',140)):
            self.candidate_tree.heading(key,text=title,anchor='w');self.candidate_tree.column(key,width=width,minwidth=60,anchor='w')
        self.candidate_tree.tag_configure('odd',background=self.theme['zebra'])
        self.candidate_tree.grid(row=0,column=0,sticky='ew')
        self.candidate_empty=tk.StringVar()
        ttk.Label(offer,textvariable=self.candidate_empty,style='Small.Surface.TLabel').pack(anchor='w')
        row=self.actions(offer)
        self.pause_candidate_button=self.button(row,'Pause program…',self.pause_candidate,style='Danger.TButton')
        self.pause_candidate_button.pack_configure(padx=(0,4))
        self.candidate_tree.bind('<<TreeviewSelect>>',lambda _:self.response_buttons())
        # D-041: standard users' requests, which need an answer; below the programs since D-079 and D-082. Resuming
        # runs the same checks.
        asked=self.grid_card(page,3,0,'Resume requests','Newest first. Review the incident before you resume a program: '
                             'it can continue changing files.',columnspan=2)
        box=ttk.Frame(asked,style='Surface.TFrame');box.pack(fill='x');box.columnconfigure(0,weight=1)
        self.request_tree=ttk.Treeview(box,columns=('time','by','program','pid','now'),show='headings',height=4,
                                       selectmode='browse')
        for key,title,width in (('time','Asked (local)',130),('by','Asked by',150),('program','Program',150),
                                ('pid','PID',70),('now','Now',260)):
            self.request_tree.heading(key,text=title,anchor='w');self.request_tree.column(key,width=width,minwidth=60,anchor='w')
        self.request_tree.tag_configure('odd',background=self.theme['zebra'])
        self.request_tree.tag_configure('waiting',font=self.theme.fonts['body_bold'])
        self.request_tree.grid(row=0,column=0,sticky='ew')
        scroll=ttk.Scrollbar(box,orient='vertical',command=self.request_tree.yview);scroll.grid(row=0,column=1,sticky='ns')
        self.request_tree.configure(yscrollcommand=scroll.set)
        row=self.actions(asked)
        self.request_buttons=[self.button(row,'Resume program…',lambda:self.decide_request(True),style='Danger.TButton'),
                              self.button(row,'Decline',lambda:self.decide_request(False)),
                              self.button(row,'Open incident',self.open_requested_incident)]
        self.request_buttons[0].pack_configure(padx=(0,4))
        self.request_tree.bind('<<TreeviewSelect>>',lambda _:self.response_buttons())
        self.refresh_responses()

    def response_buttons(self):
        """D-059: Resume and Decline only for a selected waiting request; Resume selected program only for a
        selected program that is still paused."""
        def enable(button,on):button.state(['!disabled'] if on else ['disabled'])
        selected=self.request_tree.selection()
        request=next((r for r in self.request_rows if selected and r['id']==selected[0]),None)
        waiting=request is not None and request['status']=='PENDING'
        for button,on in zip(self.request_buttons,(waiting,waiting,request is not None)):enable(button,on)
        selected=self.response_tree.selection()
        paused=bool(selected) and self.response_rows[int(selected[0])]['still_suspended']
        enable(self.resume_live_button,paused)
        enable(self.end_live_button,paused)
        if getattr(self,'pause_candidate_button',None) is not None:
            enable(self.pause_candidate_button,bool(self.candidate_tree.selection()))

    @staticmethod
    def describe_model(value):
        """The model monitoring uses, as saved (D-077: shown on Models, and named on Response)."""
        if not value.get('model_dir'):return 'No model folder: the model does not run, and nothing is paused automatically.'
        return (f"In use: {value['model_dir']} (fingerprint list {(value.get('model_manifest_sha256') or '')[:12]}…). "
                'It applies the next time monitoring starts.')

    @staticmethod
    def describe_response(value):
        if not value['model_dir']:return ('Saved: no model folder, so the model does not run and nothing is paused '
                                          'automatically. Choose one on the Models page.')
        state=(f"on (turned on by {value['enabled_by']})" if value['automatic_response']
               else 'off (RansomEye only records what it would have paused)')
        return (f"Saved: automatic pausing {state}. Model (chosen on Models): {value['model_dir']} "
                f"(fingerprint list {(value.get('model_manifest_sha256') or '')[:12]}…).")

    def refresh_response_settings(self):
        """D-077: the Response page's saved line as saved now, since Models may have changed the model meanwhile."""
        label=getattr(self,'response_state',None)
        if label is None or not getattr(self,'save_response_button',None) or not self.save_response_button.winfo_exists():
            return
        label.set(self.describe_response(self.service.response_settings(self.token)))
        self.response_changed()

    def choose_model_dir(self):
        path=filedialog.askdirectory(parent=self.root)
        if path:self.model_dir.delete(0,'end');self.model_dir.insert(0,path)
        self.model_dir_changed()

    def model_dir_changed(self):
        """D-077: Use this folder is active only when the typed folder differs from the one in use."""
        button=getattr(self,'save_model_button',None)
        if button is None or not button.winfo_exists():return
        saved=self.service.response_settings(self.token)['model_dir']
        button.configure(state='normal' if (self.model_dir.get().strip() or None)!=saved else 'disabled')

    def save_model_dir(self):
        """D-077: a model folder chosen by hand on Models (Activate and Roll back choose one from the versions)."""
        saved=self.service.response_settings(self.token)
        value=self.service.set_response_settings(self.token,model_dir=self.model_dir.get().strip() or None,
                                                 automatic_response=saved['automatic_response'])
        self.notice.set(('Model folder saved' if value['model_dir'] else 'Model folder cleared')
                        +'. Restart monitoring to apply it.')
        self.pausing.set(self.describe_pausing());self.refresh_models()

    def response_changed(self):
        """D-064: Save changes is active only when the switch differs from the saved settings."""
        button=getattr(self,'save_response_button',None)
        if button is None or not button.winfo_exists():return
        saved=self.service.response_settings(self.token)
        button.configure(state='normal' if bool(self.auto_response.get())!=bool(saved['automatic_response']) else 'disabled')

    def save_response(self):
        model_dir=self.service.response_settings(self.token)['model_dir']  # D-077: as saved; Models chooses it
        if self.auto_response.get() and model_dir and not self.service.response_settings(self.token)['automatic_response']:
            if not self.ask_confirmation('Enable automatic pausing','RansomEye will pause a program by itself when the response '
                                         'gate agrees. It is verified afterwards and can be resumed. Enable it?',action='Enable'):
                return
        value=self.service.set_response_settings(self.token,model_dir=model_dir,automatic_response=self.auto_response.get())
        self.response_state.set(self.describe_response(value))
        self.pausing.set(self.describe_pausing())
        self.notice.set('Response settings saved. Restart monitoring to apply them.')
        self.response_changed()

    def refresh_responses(self):
        """D-079 (user, 18 November): End program… looked missing because it stays greyed out until a paused row is
        selected, and the list did not change while the page was open. A refresh now keeps the selection, and a program
        paused since the last refresh (or, with nothing selected, the newest one still paused) is selected for you."""
        previous=getattr(self,'response_rows',None) or [];selected=self.response_tree.selection()
        kept=response_key(previous[int(selected[0])]) if selected and int(selected[0])<len(previous) else None
        self.response_rows=rows=self.service.live_responses(self.token);self.response_signature=response_signature(rows)
        self.response_tree.delete(*self.response_tree.get_children())
        for index,row in enumerate(self.response_rows):
            tags=('odd' if index%2 else 'even',)+(('paused',) if row['still_suspended'] else ())
            self.response_tree.insert('','end',iid=str(index),tags=tags,values=response_values(row))
        keys=[response_key(row) for row in rows];old={response_key(row) for row in previous}
        paused=[index for index,row in enumerate(rows) if row['still_suspended']]
        new=[index for index in paused if keys[index] not in old]
        choice=new[0] if new else keys.index(kept) if kept in keys else paused[0] if paused else None
        if choice is not None:self.response_tree.selection_set(str(choice));self.response_tree.see(str(choice))
        self.request_rows=self.service.resume_requests(self.token)
        kept=self.request_tree.selection()  # D-059: a refresh keeps the selected request, so its buttons stay usable
        self.request_tree.delete(*self.request_tree.get_children())
        for index,request in enumerate(self.request_rows):
            tags=('odd' if index%2 else 'even',)+(('waiting',) if request['status']=='PENDING' else ())
            self.request_tree.insert('','end',iid=request['id'],tags=tags,values=request_values(request))
        kept=[iid for iid in kept if self.request_tree.exists(iid)]
        if kept:self.request_tree.selection_set(kept)
        if getattr(self,'candidate_tree',None) is not None:self.refresh_pause_candidates()
        if getattr(self,'request_buttons',None):self.response_buttons()

    def refresh_pause_candidates(self):
        """D-082: programs that can still be paused by hand, newest alert first; the selection is kept, else the
        newest is selected (Pause program… still asks first)."""
        selected=self.candidate_tree.selection()
        kept=self.candidate_rows[int(selected[0])]['window_id'] if selected and int(selected[0])<len(
            getattr(self,'candidate_rows',[])) else None
        self.candidate_rows=self.service.pause_candidates(self.token)
        self.candidate_tree.delete(*self.candidate_tree.get_children())
        for index,row in enumerate(self.candidate_rows):
            self.candidate_tree.insert('','end',iid=str(index),tags=('odd' if index%2 else 'even',),
                                       values=(local_stamp(row['last_alert']),row['program'],row['pid'],row['windows']))
        windows=[row['window_id'] for row in self.candidate_rows]
        if self.candidate_rows:
            choice=str(windows.index(kept)) if kept in windows else '0'
            self.candidate_tree.selection_set(choice);self.candidate_tree.see(choice)
        self.candidate_empty.set('' if self.candidate_rows else 'None now: every program named in a Malicious alert '
                                 'in the last 24 hours is paused, ended, protected or no longer running.')
        if getattr(self,'request_buttons',None):self.response_buttons()

    def pause_candidate(self):
        """D-082: Pause program… on Response, with the alert pop-up's question and checks (D-046)."""
        selected=self.candidate_tree.selection()
        if not selected:raise ValueError('Select a program first')
        if self.pause_window(self.candidate_rows[int(selected[0])]['window_id']):self.refresh_responses()

    def selected_request(self):
        selected=self.request_tree.selection()
        if not selected:raise ValueError('Select a resume request first')
        return next(request for request in self.request_rows if request['id']==selected[0])

    def decide_request(self,approve):
        request=self.selected_request()
        if request['status']!='PENDING':raise ValueError(f"This request is already settled: {REQUEST_WORDS[request['status']]}")
        if approve and not self.ask_confirmation('Resume program',f"{request['requested_by']} asked to resume "
                f"{request['program']} (PID {request['pid']}). {RESUME_NOTE} Resume it?",
                action='Resume',danger=True):
            return
        result=self.service.decide_resume_request(self.token,request['id'],approve)
        self.refresh_responses()
        if approve:self.say(f"PID {request['pid']}: {result['result']['status']} — {result['result']['reason']}")
        else:self.say(f"Declined. {request['program']} stays paused; {request['requested_by']} sees the answer in the incident.")

    def open_requested_incident(self):
        self.open_incident(self.selected_request()['window_id'])

    def resume_live(self):
        selected=self.response_tree.selection()
        if not selected:raise ValueError('Select a paused program first')
        row=self.response_rows[int(selected[0])]
        if not row['still_suspended']:raise ValueError('Select a program that is still paused')
        # D-060: confirmed, as the alert's Resume program… and the resume requests are (found in the 8 Nov rehearsal).
        if not self.ask_confirmation('Resume program',f"Resume {row['program'] or 'this program'} (PID {row['pid']})? "
                                     +RESUME_NOTE,action='Resume',danger=True):
            return
        result=self.service.resume_live(self.token,row['request_id'])
        self.notice.set(f"PID {row['pid']}: {result['status']} — {result['reason']}");self.refresh_responses()

    def end_live(self):
        """D-077: an administrator ends a program RansomEye holds paused; unlike a pause, it cannot be undone."""
        selected=self.response_tree.selection()
        if not selected:raise ValueError('Select a paused program first')
        row=self.response_rows[int(selected[0])]
        if not row['still_suspended']:raise ValueError('Select a program that is still paused')
        if not self.ask_confirmation('End program',end_question(row['program'],row['pid']),action='End program',danger=True):
            return
        result=self.service.end_live(self.token,row['request_id'])
        self.notice.set(end_words(row['program'],row['pid'],result))
        self.refresh_responses()

    def users_tab(self):
        """Users (D-029): the account list and a form to create or update one; D-049 adds account requests and
        password and two-step resets. D-076: two-step sign-in is always required, so there is no switch for it."""
        frame=self.tab('Users');page=self.scroll_page(frame);self.two_columns(page)
        # D-064 (user, 9 November): an account is changed where it is picked; the other card only creates accounts.
        listing=self.grid_card(page,0,0,'Accounts','Pick an account to see and change its role and whether it is enabled, '
                               'or to reset its password or two-step sign-in.')
        holder,self.userlist=rounded_field(listing,self.theme,tk.Listbox,scroll=True,height=7);holder.pack(fill='x')
        self.userlist.configure(exportselection=False)  # typing elsewhere keeps the pick
        self.userlist.bind('<<ListboxSelect>>',lambda _:self.run(self.show_account),add='+')
        self.account_title=tk.StringVar(value='No account picked.')
        ttk.Label(listing,textvariable=self.account_title,style='Surface.TLabel').pack(anchor='w',pady=(10,2))
        ttk.Label(listing,text='Role',style='Muted.Surface.TLabel').pack(anchor='w',pady=(4,2))
        self.account_role=ttk.Combobox(listing,values=('standard','admin'),state='readonly',width=14)
        self.account_role.set('standard');self.account_role.pack(anchor='w')
        # D-063: say how access is removed, and why there is no delete.
        self.account_enabled=tk.BooleanVar(value=True);self.toggle_row(listing,self.account_enabled,'Enabled',
            'To remove someone, switch this off and press Save changes: the account can no longer sign in or get alerts. '
            'Accounts are not deleted, so the audit, reviews and resume requests keep who did what.')
        row=self.actions(listing)
        self.button(row,'Save changes',self.update_user,style='Accent.TButton').pack_configure(padx=(0,4))
        self.button(row,'Reset password…',self.reset_user_password)
        self.button(row,'Reset two-step sign-in…',self.reset_user_mfa)
        self.button(self.actions(listing),'Refresh list',self.refresh_users).pack_configure(padx=0)
        form=self.grid_card(page,0,1,'Create account','A new account needs a username, a password and a role.')
        self.user_name=self.field(form,'Username');self.user_password=self.field(form,'New account password',secret=True)
        self.user_checklist=self.password_checklist(form,self.user_password,self.user_name.get)
        ttk.Label(form,text='Role',style='Muted.Surface.TLabel').pack(anchor='w',pady=(8,2))
        self.user_role=ttk.Combobox(form,values=('standard','admin'),state='readonly',width=14);self.user_role.set('standard');self.user_role.pack(anchor='w')
        row=self.actions(form)
        self.button(row,'Create account',self.create_user,style='Accent.TButton').pack_configure(padx=(0,4))
        asked=self.grid_card(page,1,0,'Account requests','People who used Create an account on the sign-in screen. '
                             'An approved account is a standard user, who sets up two-step sign-in at first sign-in.')
        holder,self.request_list=rounded_field(asked,self.theme,tk.Listbox,scroll=True,height=4);holder.pack(fill='x')
        row=self.actions(asked)
        self.button(row,'Approve',lambda:self.decide_account(True),style='Accent.TButton').pack_configure(padx=(0,4))
        self.button(row,'Reject',lambda:self.decide_account(False))
        # D-057: moved here from Protection; it is about accounts, not about what is protected.
        hashing=self.grid_card(page,1,1,'Password hashing','How hard stored passwords are to crack: the bcrypt work factor '
                               'for every new or changed password (12 is the default; each step doubles the work).')
        self.cost=self.field(hashing,'bcrypt work factor (12–14)',value=self.service.settings(self.token)['bcrypt_cost'])
        self.button(self.actions(hashing),'Save',self.save_password_cost,style='Accent.TButton').pack_configure(padx=0)
        self.refresh_users()

    def save_password_cost(self):
        try:cost=int(self.cost.get())
        except ValueError:raise ValueError('Enter a whole number from 12 to 14') from None
        self.service.set_password_cost(self.token,cost)
        self.say(f'New and changed passwords now use bcrypt work factor {cost}.')

    def refresh_users(self):
        from datetime import datetime
        picked=self.userlist.curselection();picked=self.user_rows[picked[0]]['username'] if picked else None
        self.user_rows=self.service.security.users(self.token);self.userlist.delete(0,'end')
        for row in self.user_rows:
            self.userlist.insert('end',f"{row['username']} · {row['role']} · {'enabled' if row['enabled'] else 'disabled'}"
                                 f" · two-step {'on' if row['mfa'] else 'not set up'}")
        for index,row in enumerate(self.user_rows):  # D-064: the same account stays picked, with its new values
            if row['username']==picked:self.userlist.selection_set(index)
        if getattr(self,'account_title',None) is not None:self.show_account()
        if getattr(self,'request_list',None) is not None:
            self.account_request_rows=self.service.security.account_requests(self.token);self.request_list.delete(0,'end')
            for row in self.account_request_rows:
                self.request_list.insert('end',f"{row['username']} · asked {datetime.fromtimestamp(row['requested_at']).strftime('%d %b %H:%M')}")

    def selected_account(self):
        selected=self.userlist.curselection()
        if not selected:raise ValueError('Select an account first')
        return self.user_rows[selected[0]]

    def decide_account(self,approve):
        selected=self.request_list.curselection()
        if not selected:raise ValueError('Select an account request first')
        name=self.account_request_rows[selected[0]]['username']
        if not approve and not self.ask_confirmation('Reject request',f'Reject the account request from {name}?',action='Reject',danger=True):return
        self.service.security.decide_request(self.token,name,approve)
        self.say(f'{name} can now sign in.' if approve else f"{name}'s request was rejected.");self.refresh_users()

    def reset_user_password(self):
        row=self.selected_account()
        if not self.ask_confirmation('Reset password',f"Give {row['username']} a temporary password? Their sessions end at once, "
                                     'and they choose their own password at their next sign-in.',action='Reset',danger=True):return
        temporary=self.service.security.reset_password(self.token,row['username'])
        self.show_secret('Temporary password',f"Give this to {row['username']} in person. It is shown once; they must change "
                         'it at sign-in, and still need their two-step code.',temporary)

    def reset_user_mfa(self):
        row=self.selected_account()
        if not self.ask_confirmation('Reset two-step sign-in',f"Clear {row['username']}'s authenticator and recovery codes, "
                                     'for example after a lost phone? They set it up again at their next sign-in.',
                                     action='Reset',danger=True):return
        self.service.security.reset_mfa(self.token,row['username']);self.say(f"{row['username']} sets up two-step sign-in again.")
        self.refresh_users()

    def create_user(self):
        password=self.user_password.get();self.user_password.delete(0,'end')
        self.user_checklist()
        self.service.security.create_user(self.token,self.user_name.get(),password,self.user_role.get());self.refresh_users()

    def show_account(self):
        """D-064: the picked account's current role and state, ready to change."""
        selected=self.userlist.curselection()
        if not selected:
            self.account_title.set('No account picked.');return
        row=self.user_rows[selected[0]]
        self.account_title.set(f"{row['username']}: {row['role']}, {'enabled' if row['enabled'] else 'disabled'}, "
                               f"two-step {'on' if row['mfa'] else 'not set up'}")
        self.account_role.set(row['role']);self.account_enabled.set(bool(row['enabled']))

    def update_user(self):
        row,role,enabled=self.selected_account(),self.account_role.get(),self.account_enabled.get()
        if (not enabled and row['enabled']) or (row['role']=='admin' and role!='admin'):
            if not self.ask_confirmation('Change account',f"{'Disable' if not enabled else 'Demote'} {row['username']}? "
                                         'Their sessions end at once.',action='Change',danger=True):return
        self.service.update_user(self.token,row['username'],role,enabled);self.refresh_users()  # D-033: republishes recipients

    def notifications_tab(self):
        """Notifications (D-029): channels, what to send, and tests.

        D-088 (user, 26 November): Save notification settings and the three tests floated in a row between the cards,
        like Protection's (D-087). Channels and What to send are now one card, side by side, that ends with its own
        Save changes, greyed out until something changes; each test sits beside the channel it tests and works at
        once."""
        frame=self.tab('Notifications');value=self.service.notification_settings(self.token)
        page=self.scroll_page(frame);self.two_columns(page)
        card=self.grid_card(page,0,0,'Alert settings','How alerts reach people. The monitor sends them itself, so they '
                            'arrive when nobody is signed in. Save changes keeps the switches and choices; a running '
                            'monitor applies them at its next window.',columnspan=2)
        channels,content=self.card_columns(card)
        self.section_label(channels,'Channels',first=True)
        def channel(variable,title,test_label,test,description=None):
            toggle=self.toggle_row(channels,variable,title,description,command=self.notifications_changed)
            if test:  # the test goes beside its switch; it uses the saved setup and needs no Save
                ttk.Button(toggle.master,text=test_label,command=lambda:self.run(test)).pack(
                    side='right',anchor='n',before=toggle.master.winfo_children()[1])
        self.notify_sound=tk.BooleanVar(value=value['sound']);channel(self.notify_sound,'Play an alert sound','Test sound',self.test_sound)
        self.notify_email=tk.BooleanVar(value=value['channels']['email'])
        channel(self.notify_email,'Email','Send test',lambda:self.test_notification('email'))
        self.notify_telegram=tk.BooleanVar(value=value['channels']['telegram'])
        channel(self.notify_telegram,'Telegram','Send test',lambda:self.test_notification('telegram'))
        self.notify_details=tk.BooleanVar(value=value['include_details'])
        channel(self.notify_details,'Include details',None,None,'The paused program and the number of changed files. File '
                'names and folders are never sent.')
        self.section_label(content,'What to send',first=True)
        ttk.Label(content,text='Alert for',style='Muted.Surface.TLabel').pack(anchor='w',pady=(8,2))  # D-033, D-059 wording
        self.notify_minimum=tk.StringVar(value=next(k for k,v in NOTIFY_LEVELS.items() if v==value['minimum_state']))
        minimum=ttk.Combobox(content,textvariable=self.notify_minimum,values=tuple(NOTIFY_LEVELS),state='readonly',width=30)
        minimum.pack(anchor='w');minimum.bind('<<ComboboxSelected>>',lambda _:self.notifications_changed(),add='+')
        level=ttk.Label(content,text='Applies to the alert sound and to the main email address and Telegram chat in '
                        'notifications.env. People with their own alerts choose for themselves on their Account page.',
                        style='Small.Surface.TLabel',wraplength=320,justify='left')
        level.pack(anchor='w',fill='x',pady=(2,0));level.bind('<Configure>',lambda event:level.configure(wraplength=max(160,event.width-8)))
        ttk.Label(content,text='Periodic summary',style='Muted.Surface.TLabel').pack(anchor='w',pady=(8,2))
        self.notify_summary=tk.StringVar(value=next(k for k,v in SUMMARY_CHOICES.items() if v==value['summary']))
        summary=ttk.Combobox(content,textvariable=self.notify_summary,values=tuple(SUMMARY_CHOICES),state='readonly',width=30)
        summary.pack(anchor='w');summary.bind('<<ComboboxSelected>>',lambda _:self.notifications_changed(),add='+')
        self.notify_state=tk.StringVar(value=self.describe_notifications(value))
        state=ttk.Label(content,textvariable=self.notify_state,style='Small.Surface.TLabel',wraplength=320,justify='left')
        state.pack(anchor='w',fill='x',pady=(10,0));state.bind('<Configure>',lambda event:state.configure(wraplength=max(160,event.width-8)))
        where=ttk.Label(content,text='The sending accounts are set in this file, which RansomEye only reads; '
                        'config/notifications.env.example shows each entry:\n'+value['env_path'],
                        style='Small.Surface.TLabel',wraplength=320,justify='left')
        where.pack(anchor='w',fill='x',pady=(6,0));where.bind('<Configure>',lambda event:where.configure(wraplength=max(160,event.width-8)))
        ttk.Separator(card).pack(fill='x',pady=(16,0))
        row=self.actions(card)
        self.save_notifications_button=self.button(row,'Save changes',self.save_notifications,style='Accent.TButton')
        self.save_notifications_button.pack_configure(padx=0)
        self.notify_unsaved=tk.StringVar()
        ttk.Label(card,textvariable=self.notify_unsaved,style='Small.Surface.TLabel').pack(anchor='w')
        self.notify_baseline=self.notification_values();self.notifications_changed()
        # D-033: people who chose their own address or chat on their Account page.
        people=self.grid_card(page,1,0,'People with their own alerts','Each person adds their address or Telegram chat on '
                              'their Account page. The switches above turn a channel off for everyone; Remove stops one '
                              "person's alerts on both.",columnspan=2)
        self.people_tree=ttk.Treeview(people,columns=('account','email','telegram','level'),show='headings',height=4,
                                      selectmode='browse')
        for key,title,width in (('account','Account',160),('email','Email',220),('telegram','Telegram',110),('level','Alerts for',220)):
            self.people_tree.heading(key,text=title,anchor='w');self.people_tree.column(key,width=width,minwidth=80,anchor='w')
        self.people_tree.pack(fill='x',pady=(4,0))
        row=self.actions(people)
        self.button(row,'Remove selected',self.remove_alert_person,style='Danger.TButton').pack_configure(padx=(0,4))
        self.button(row,'Refresh',self.refresh_alert_people)
        self.refresh_alert_people()

    def refresh_alert_people(self):
        self.people_tree.delete(*self.people_tree.get_children())
        for person in self.service.alert_people(self.token):
            account=person['username']+('' if person['enabled'] else ' (disabled)')
            level='threats only' if person['minimum_state']=='Malicious' else 'threats and warnings'
            self.people_tree.insert('','end',iid=person['username'],values=(
                account,person['email'] or '—','linked' if person['telegram'] else '—',level))

    def remove_alert_person(self):
        selected=self.people_tree.selection()
        if not selected:raise ValueError('Select a person first')
        if not self.ask_confirmation('Remove alerts',f"Stop {selected[0]}'s own email and Telegram alerts? They can add "
                                     'them again on their Account page.',action='Remove',danger=True):return
        self.service.remove_alert_person(self.token,selected[0]);self.refresh_alert_people()
        self.notice.set(f"{selected[0]}'s own alerts were removed.")

    @staticmethod
    def describe_notifications(value):
        # D-059: one line per channel, in words; the example file names each entry exactly.
        parts=[]
        for name,label,owner in (('email','Email','main address'),('telegram','Telegram','main chat')):
            gaps=value['missing'][name]
            parts.append(f"{label}: {'on' if value['channels'][name] else 'off'}. "
                         +('Set up in notifications.env' if not gaps else 'Not set up: notifications.env needs the '+missing_words(gaps))
                         +('.' if value.get('owner',{}).get(name) else f'; no {owner} yet.'))  # D-033: optional
        parts.append('Sound: '+('muted' if value['muted'] else 'on' if value['sound'] else 'off')+'.')
        return '\n'.join(parts)

    def notification_values(self):
        """What Save changes would save on Notifications, as shown now (D-088)."""
        return (bool(self.notify_sound.get()),bool(self.notify_email.get()),bool(self.notify_telegram.get()),
                bool(self.notify_details.get()),self.notify_minimum.get(),self.notify_summary.get())

    def notifications_changed(self):
        """D-088: Save changes only while a switch or choice differs from what is saved."""
        button=getattr(self,'save_notifications_button',None)
        if button is None or not button.winfo_exists():return
        changed=self.notification_values()!=getattr(self,'notify_baseline',None)
        button.state(['!disabled'] if changed else ['disabled'])
        self.notify_unsaved.set('Unsaved changes. Once saved, a running monitor applies them at its next window.'
                                if changed else 'No unsaved changes.')

    def save_notifications(self):
        self.service.set_notification_settings(self.token,email=self.notify_email.get(),telegram=self.notify_telegram.get(),
            sound=self.notify_sound.get(),minimum_state=NOTIFY_LEVELS[self.notify_minimum.get()],
            include_details=self.notify_details.get(),summary=SUMMARY_CHOICES[self.notify_summary.get()])
        self.notify_state.set(self.describe_notifications(self.service.notification_settings(self.token)))
        self.notify_baseline=self.notification_values();self.notifications_changed()
        self.notice.set('Notification settings saved. A running monitor applies them at its next window.')

    def test_notification(self,channel):
        """The send runs in a thread; only the audit touches the account database, on the Tk thread."""
        from ransom_eye.notify.dispatcher import send_test
        env=self.service.begin_notification_test(self.token,channel)
        token=self.token;outbox=queue.SimpleQueue()
        threading.Thread(target=lambda:outbox.put(send_test(channel,env)),name='RansomEye-notify-test',daemon=True).start()
        self.notice.set(f'Sending a test {channel} message…')
        def check():
            try:ok,message=outbox.get_nowait()
            except queue.Empty:
                if not self.closed:self.root.after(200,check)
                return
            if self.token!=token:return
            self.run(lambda:self.service.finish_notification_test(token,channel,ok,message))
            self.notice.set(f'Test {channel} message '+('sent.' if ok else 'failed: '+message))
        self.root.after(200,check)

    def test_sound(self):
        from ransom_eye.notify.channels import SoundChannel
        SoundChannel().send('','');self.notice.set('Played the alert sound.')

    def toggle_mute(self):
        muted=not self.service.muted(self.token)
        self.service.set_muted(self.token,muted)
        self.mute_label.set('Unmute alert sounds' if muted else 'Mute alert sounds')
        if getattr(self,'footer_buttons',None):self.footer_buttons['mute'].set_icon('mute' if muted else 'sound')
        self.notice.set('Alert sounds muted for this computer.' if muted else 'Alert sounds on.')

    def models_tab(self):
        """Models (D-029): retraining, version cards with their comparison, activation and rollback; D-077: the model
        in use."""
        frame=self.tab('Models');page=self.scroll_page(frame);self.two_columns(page)
        train=self.grid_card(page,1,0,'Train a new version','Train on a newer prepared dataset and compare with the active model on a '
                             'comparison set never used for training. Training runs in a separate low-priority process; live detection '
                             'keeps the active model. Only an ensemble can be activated, after you confirm; the previous model is kept '
                             'for rollback. Restart monitoring to apply a change.',columnspan=2)
        # D-077 (user, 18 November): the model in use is chosen here, where versions are activated; Response only
        # names it. It used to be a field on Response that an activation here left showing the old folder.
        use=self.grid_card(page,0,0,'Model in use','The folder with the trained models that monitoring uses. Before use, '
                           "RansomEye checks every file in it against the folder's fingerprint list, so a changed file is "
                           'refused. Activate a version below, or choose a folder.',columnspan=2)
        self.model_in_use=tk.StringVar()
        ttk.Label(use,textvariable=self.model_in_use,style='Small.Surface.TLabel',wraplength=700,justify='left').pack(anchor='w',fill='x')
        self.model_dir=self.field(use,'Model folder');self.model_dir_shown=None
        row=self.actions(use)
        self.save_model_button=self.button(row,'Use this folder',self.save_model_dir,style='Accent.TButton')
        self.save_model_button.pack_configure(padx=(0,4))
        self.button(row,'Choose folder',self.choose_model_dir)
        self.model_dir.bind('<KeyRelease>',lambda _:self.model_dir_changed(),add='+')
        fields=ttk.Frame(train,style='Surface.TFrame');fields.pack(fill='x');self.two_columns(fields)
        left=ttk.Frame(fields,style='Surface.TFrame');left.grid(row=0,column=0,sticky='ew',padx=(0,8))
        right=ttk.Frame(fields,style='Surface.TFrame');right.grid(row=0,column=1,sticky='ew',padx=(8,0))
        self.train_dataset=self.field(left,'Training dataset folder')
        self.button(self.actions(left),'Choose training dataset',lambda:self.choose_folder(self.train_dataset)).pack_configure(padx=0)
        self.train_comparison=self.field(right,'Comparison set folder')
        self.button(self.actions(right),'Choose comparison set',lambda:self.choose_folder(self.train_comparison)).pack_configure(padx=0)
        ttk.Label(train,text='Model type',style='Muted.Surface.TLabel').pack(anchor='w',pady=(8,2))
        self.train_type=tk.StringVar(value=next(iter(MODEL_TYPES)))
        ttk.Combobox(train,textvariable=self.train_type,values=tuple(MODEL_TYPES),state='readonly',width=34).pack(anchor='w')
        row=self.actions(train)
        self.button(row,'Start training',self.start_training,style='Accent.TButton').pack_configure(padx=(0,4))
        self.button(row,'Cancel training',self.cancel_training);self.button(row,'Refresh',self.refresh_models)
        self.train_state=tk.StringVar()
        ttk.Label(train,textvariable=self.train_state,style='Small.Surface.TLabel',wraplength=700,justify='left').pack(anchor='w',fill='x')
        head=ttk.Frame(page);head.grid(row=2,column=0,columnspan=2,sticky='ew',pady=(4,6))
        ttk.Label(head,text='Versions',style='Heading.TLabel').pack(side='left')
        self.rollback_button=self.button(head,'Roll back to previous model',self.rollback_model)
        self.rollback_button.pack_configure(side='right')
        self.versions_box=ttk.Frame(page);self.versions_box.grid(row=3,column=0,columnspan=2,sticky='ew')
        comparison=self.grid_card(page,4,0,'Comparison','The selected version next to the active ensemble, on the same comparison set.',columnspan=2)
        holder,self.model_detail=rounded_field(comparison,self.theme,tk.Text,height=12,wrap='none',state='disabled',
                                       font=self.theme.fonts['mono'])
        holder.pack(fill='both',expand=True,pady=4)
        self.model_rows=[];self.models_timer=None;self.selected_version=None;self.active_model_dir=None
        self.refresh_models()

    def choose_folder(self,field):
        path=filedialog.askdirectory(parent=self.root,mustexist=True)
        if path:field.delete(0,'end');field.insert(0,path)

    def refresh_models(self):
        self.cancel_timer('models_timer')
        value=self.service.model_versions(self.token)
        self.model_rows=value['versions'];self.active_model_dir=value['active']['model_dir']
        for child in self.versions_box.winfo_children():child.destroy()
        if not self.model_rows:
            ttk.Label(self.versions_box,text='No trained versions yet. The active model is used until one is activated.',
                      style='Muted.TLabel').pack(anchor='w',pady=(0,12))
        for entry in self.model_rows:self.version_card(entry)
        self.show_model_in_use(value['active'])
        job=value['job'];active=value['active']['model_dir'] or 'none (choose a model folder above)'
        text=f"Active model: {active}."
        # D-059: rolling back needs an earlier model; the button says so instead of failing when pressed.
        history=value.get('history') or []
        self.rollback_button.state(['!disabled'] if history else ['disabled'])
        text+=(f" Previous model: {history[-1]['model_dir']}." if history else ' No earlier model to roll back to.')
        if job:text+=f" Last job {job['version']}: {job_text(job['phase'],job['message'])}."  # D-083
        self.train_state.set(text)
        if job and job['running'] and not self.closed:
            self.models_timer=self.root.after(2000,lambda:self.run(self.refresh_models))

    def show_model_in_use(self,active):
        """D-077: the model in use as saved now. The folder field follows it unless someone is typing another one."""
        field=getattr(self,'model_dir',None)
        if field is None or not field.winfo_exists():return
        saved=active.get('model_dir') or ''
        if field.get().strip()==(self.model_dir_shown or '').strip():
            field.delete(0,'end');field.insert(0,saved)
        self.model_dir_shown=saved
        self.model_in_use.set(self.describe_model(active))
        self.model_dir_changed()

    def version_card(self,entry):
        """One version: its metrics at both thresholds, the target, Active, and its actions."""
        theme,metadata=self.theme,entry['metadata']
        active=self.active_model_dir==entry['path']
        card=Card(self.versions_box,theme,padding=16,tint='accent' if active else None);card.pack(fill='x',pady=(0,10))
        head=ttk.Frame(card.body,style='Surface.TFrame');head.pack(fill='x')
        ttk.Label(head,text=entry['version'],style='Heading.Surface.TLabel').pack(side='left')
        if active:Badge(head,theme,'Active','accent',icon='Benign',small=True).pack(side='left',padx=8)
        if metadata:
            met=metadata['target']['candidate_meets']
            Badge(head,theme,'Target met' if met else 'Target not met','Benign' if met else 'Suspicious',
                  icon='Benign' if met else 'Suspicious',small=True).pack(side='left',padx=(0 if active else 8,0))
            best,target=metadata['target']['model'],metadata['target']
            candidate=metadata['comparison']['candidate'][best]
            figures=' · '.join(f"at {t}: FPR {candidate[str(t)]['false_positive_rate']:.3f}, recall {candidate[str(t)].get('recall',float('nan')):.3f}"
                              for t in target['thresholds'])
            # D-078: each class counted, and the 50:50 training sample, so unequal dataset counts are not misread.
            from ransom_eye.models.registry import data_line
            ttk.Label(card.body,text=f"{MODEL_NAMES.get(metadata['model_type'],metadata['model_type'])} · "
                      +data_line(metadata,entry.get('balance')),style='Muted.Surface.TLabel',wraplength=900,
                      justify='left').pack(anchor='w',pady=(4,0))
            ttk.Label(card.body,text=figures,style='Mono.Surface.TLabel').pack(anchor='w',pady=(2,0))
        else:
            ttk.Label(card.body,text=job_text(entry['phase'],entry.get('message')),style='Muted.Surface.TLabel',
                      wraplength=900,justify='left').pack(anchor='w',pady=(4,0))
        if not entry['activatable'] and entry['blocked']:
            ttk.Label(card.body,text=entry['blocked'],style='Small.Surface.TLabel').pack(anchor='w')
        row=self.actions(card.body)
        self.button(row,'Show comparison',lambda version=entry['version']:self.select_model(version,self.show_comparison)).pack_configure(padx=(0,4))
        activate=self.button(row,'Activate',lambda version=entry['version']:self.select_model(version,self.activate_model),style='Accent.TButton')
        if not entry['activatable'] or active:activate.state(['disabled'])
        # D-086 (user, 26 November): a version no longer needed can be deleted; never the model in use, one Roll back
        # can return to, or a job still running (the card says which).
        delete=self.button(row,'Delete version…',lambda version=entry['version']:self.select_model(version,self.delete_model),
                           style='Danger.TButton')
        if entry.get('delete_blocked'):
            delete.state(['disabled'])
            if not active:ttk.Label(card.body,text='Kept: '+entry['delete_blocked'][0].lower()+entry['delete_blocked'][1:]+'.',
                                    style='Small.Surface.TLabel').pack(anchor='w',before=row)

    def select_model(self,version,then=None):
        self.selected_version=version
        if then:then()

    def start_training(self):
        job=self.service.start_retraining(self.token,dataset=self.train_dataset.get(),comparison=self.train_comparison.get(),
                                          model_type=MODEL_TYPES[self.train_type.get()])
        self.notice.set(f"Training {job['version']} started in the background. Monitoring continues with the active model.")
        self.refresh_models()

    def cancel_training(self):
        self.service.cancel_retraining(self.token);self.notice.set('Training cancelled.');self.refresh_models()

    def selected_model(self):
        entry=next((entry for entry in self.model_rows if entry['version']==self.selected_version),None)
        if entry is None:raise ValueError('Select a model version first')
        return entry

    def show_comparison(self):
        entry=self.selected_model()
        from ransom_eye.models.registry import comparison_table
        text=comparison_table(entry['metadata'],entry.get('balance')) if entry['metadata'] else f"{entry['version']}: {job_text(entry['phase'],entry.get('message'))}"
        self.model_detail.configure(state='normal');self.model_detail.delete('1.0','end')
        self.model_detail.insert('1.0',text);self.model_detail.configure(state='disabled')

    def activate_model(self):
        entry=self.selected_model()
        if not entry['activatable']:raise ValueError(entry['blocked'])
        met=entry['metadata']['target']['candidate_meets']
        if not self.ask_confirmation('Activate model',f"Replace the active model with {entry['version']}? "
                                     +('It meets' if met else 'It does NOT meet')+' the false-positive target on the comparison set. '
                                     'The current model is kept for rollback. Restart monitoring to apply.',action='Activate',danger=not met):return
        self.service.activate_model(self.token,entry['version'])
        self.notice.set(f"Model {entry['version']} is active. Restart monitoring to apply it.");self.refresh_models()
        self.pausing.set(self.describe_pausing())

    def delete_model(self):
        """D-086: delete a trained version after the administrator confirms; it cannot be undone."""
        entry=self.selected_model()
        if entry.get('delete_blocked'):raise ValueError(entry['delete_blocked'])
        if not self.ask_confirmation('Delete model version',f"Delete {entry['version']}? Its model files, figures and "
                                     'log are removed for good; this cannot be undone. The datasets it was trained and '
                                     'compared on are not touched.',action='Delete',danger=True):return
        self.service.delete_model_version(self.token,entry['version'])
        self.notice.set(f"Version {entry['version']} deleted.");self.selected_version=None
        self.model_detail.configure(state='normal');self.model_detail.delete('1.0','end');self.model_detail.configure(state='disabled')
        self.refresh_models()

    def rollback_model(self):
        if not self.ask_confirmation('Roll back model','Return to the previously active model? Restart monitoring to apply.',
                                     action='Roll back',danger=True):return
        value=self.service.rollback_model(self.token)
        self.notice.set(f"Rolled back to {value['model_dir']}. Restart monitoring to apply it.");self.refresh_models()
        self.pausing.set(self.describe_pausing())

    def trust_tab(self):
        """Trust list (D-029): exact program versions that are never paused automatically."""
        frame=self.tab('Trust review');page=self.scroll_page(frame);self.two_columns(page)
        listing=self.grid_card(page,0,0,'Trusted versions','A trusted program is never paused automatically; detection and alerts are '
                               'unchanged. Script hosts such as python.exe cannot be trusted.')
        holder,self.trustlist=rounded_field(listing,self.theme,tk.Listbox,scroll=True,height=9,font=self.theme.fonts['mono'])
        holder.pack(fill='x')
        row=self.actions(listing)
        self.button(row,'Remove selected',self.remove_trust,style='Danger.TButton').pack_configure(padx=(0,4))
        self.button(row,'Refresh',self.refresh_trust)
        form=self.grid_card(page,0,1,'Add a file version','Its SHA-256 digest is recorded; another version is not trusted.')
        self.trust_path=self.file_field(form,'File path (maximum 128 MiB)','Choose the program file with Browse…, or paste '
                                        'its path (quotes from Copy as path are removed).',TRUST_FILE_TYPES)
        self.trust_reason=self.field(form,'Review reason')
        self.button(self.actions(form),'Add file version',self.add_trust,style='Accent.TButton').pack_configure(padx=0)
        self.refresh_trust()

    def refresh_trust(self):
        self.trust_rows=self.service.trusts(self.token);self.trustlist.delete(0,'end')
        for row in self.trust_rows:self.trustlist.insert('end',f"{row['path']} · {row['sha256'][:16]}… · {row['reason']}")
    def add_trust(self):
        added=self.service.add_trust(self.token,self.trust_path.get(),self.trust_reason.get());self.refresh_trust()
        # D-071 (user, 12 November): say it worked. Before, an earlier error stayed on the page after a successful add.
        self.trust_path.delete(0,'end');self.trust_reason.delete(0,'end')
        self.say(f"Trusted: {ntpath.basename(added['path'])} (SHA-256 {added['sha256'][:16]}…). It is never paused "
                 'automatically; its alerts are unchanged.')
    def remove_trust(self):
        selected=self.trustlist.curselection()
        if not selected:raise ValueError('Select a trust entry first')
        row=self.trust_rows[selected[0]]
        if not self.ask_confirmation('Remove trusted version',f"Stop trusting {row['path']}? It can then be paused automatically.",
                                     action='Remove',danger=True):return
        self.service.remove_trust(self.token,row['id']);self.refresh_trust()
        self.say(f"No longer trusted: {ntpath.basename(row['path'])}. It can be paused automatically again.")  # D-071

    # D-049: the period choices on the Audit page, as seconds back from now (None: any time; 'today': since midnight).
    AUDIT_PERIODS=(('Any time',None),('Last hour',3600),('Today','today'),('Last 24 hours',86400),('Last 7 days',7*86400))

    def audit_tab(self):
        """Audit (D-029): the latest records in a monospaced table; D-049 adds filters by person, action, outcome,
        period and words in the record."""
        frame=self.tab('Audit');frame.columnconfigure(0,weight=1);frame.rowconfigure(1,weight=1)
        choices=self.service.security.audit_choices(self.token)
        bar=ttk.Frame(frame);bar.grid(row=0,column=0,sticky='ew',pady=(0,6))
        self.audit_filters={}
        # D-059: actions and outcomes are listed in words; each word maps back to its stored code for the search.
        self.audit_codes={key:{code_words(code,words):code for code in choices[key]}
                          for key,words in (('action',AUDIT_ACTIONS),('outcome',AUDIT_OUTCOMES))}
        for key,label,values,width in (('actor','Person',choices['actor'],14),
                                       ('action','Action',sorted(self.audit_codes['action']),30),
                                       ('outcome','Outcome',sorted(self.audit_codes['outcome']),16),
                                       ('period','Period',[label for label,_ in self.AUDIT_PERIODS],13)):
            box=ttk.Frame(bar);box.pack(side='left',padx=(0,8))
            ttk.Label(box,text=label,style='Small.TLabel').pack(anchor='w')
            combo=ttk.Combobox(box,values=(['Any'] if key!='period' else [])+list(values),state='readonly',width=width)
            combo.set('Any time' if key=='period' else 'Any');combo.pack(anchor='w')
            combo.bind('<<ComboboxSelected>>',lambda _:self.run(self.refresh_audit))
            self.audit_filters[key]=combo
        box=ttk.Frame(bar);box.pack(side='left',padx=(0,8),fill='x',expand=True)
        ttk.Label(box,text='Words in the record',style='Small.TLabel').pack(anchor='w')
        self.audit_text=ttk.Entry(box);self.audit_text.pack(fill='x')
        self.audit_text.bind('<Return>',lambda _:self.run(self.refresh_audit))
        buttons=ttk.Frame(bar);buttons.pack(side='left',anchor='s')
        self.button(buttons,'Search',self.refresh_audit,style='Accent.TButton').pack_configure(padx=(0,4),pady=0)
        self.button(buttons,'Clear',self.clear_audit_filters).pack_configure(pady=0)
        card=Card(frame,self.theme,padding=12,fill=True);card.grid(row=1,column=0,sticky='nsew')
        body=card.body;body.rowconfigure(1,weight=1);body.columnconfigure(0,weight=1)
        self.audit_count=tk.StringVar();ttk.Label(body,textvariable=self.audit_count,style='Small.Surface.TLabel').grid(row=0,column=0,sticky='w',pady=(0,6))
        # D-072: each record's hash covers the one before it; the page says whether the whole record still matches.
        self.audit_chain_text=tk.StringVar()
        ttk.Label(body,textvariable=self.audit_chain_text,style='Small.Surface.TLabel').grid(row=0,column=0,columnspan=2,sticky='e',pady=(0,6))
        self.audit_tree=ttk.Treeview(body,columns=('time','actor','action','outcome','detail'),show='headings',style='Mono.Treeview')
        for key,title,width in (('time','Time (local)',150),('actor','Person',100),('action','Action',230),('outcome','Outcome',130),('detail','Detail',360)):
            self.audit_tree.heading(key,text=title);self.audit_tree.column(key,width=width,minwidth=60,stretch=key=='detail')
        self.audit_tree.tag_configure('odd',background=self.theme['zebra'])
        self.audit_tree.grid(row=1,column=0,sticky='nsew')
        scroll=ttk.Scrollbar(body,orient='vertical',command=self.audit_tree.yview);scroll.grid(row=1,column=1,sticky='ns')
        self.audit_tree.configure(yscrollcommand=scroll.set)
        self.refresh_audit()

    def audit_query(self):
        """The Audit page's filters as audit_rows arguments."""
        from datetime import datetime
        query={key:self.audit_codes.get(key,{}).get(combo.get(),combo.get()) for key,combo in self.audit_filters.items()
               if key!='period' and combo.get()!='Any'}
        period=dict(self.AUDIT_PERIODS)[self.audit_filters['period'].get()]
        if period=='today':query['since']=datetime.now().replace(hour=0,minute=0,second=0,microsecond=0).timestamp()
        elif period:query['since']=time.time()-period
        if self.audit_text.get().strip():query['text']=self.audit_text.get()
        query['limit']=500 if len(query)>0 else 100
        return query

    def clear_audit_filters(self):
        for key,combo in self.audit_filters.items():combo.set('Any time' if key=='period' else 'Any')
        self.audit_text.delete(0,'end');self.refresh_audit()

    def refresh_audit(self):
        from datetime import datetime
        query=self.audit_query() if getattr(self,'audit_filters',None) else {}
        rows=self.service.security.audit_rows(self.token,**query);self.audit_tree.delete(*self.audit_tree.get_children())
        for index,row in enumerate(rows):
            self.audit_tree.insert('','end',tags=('odd' if index%2 else 'even',),values=(
                datetime.fromtimestamp(row['occurred_at']).strftime('%Y-%m-%d %H:%M:%S'),row['actor'] or '—',
                code_words(row['action'],AUDIT_ACTIONS),code_words(row['outcome'],AUDIT_OUTCOMES),audit_detail(row['detail'])))
        limit=query.get('limit',100);filtered=len(query)>1
        text=f"{len(rows)} record{'s' if len(rows)!=1 else ''}"+(' matching the filters' if filtered else ', newest first')
        if len(rows)>=limit:text+=f'; only the newest {limit} are shown, so narrow the filters to see older ones'
        self.audit_count.set(text)
        chain=self.service.security.audit_chain(self.token)
        self.audit_chain_text.set(f"Record check: all {chain['records']:,} records match their hash chain" if chain['status']!='BROKEN'
                                  else f"Record check FAILED at record {chain['record_id']}: {chain['reason']}")

    def poll(self):
        # This method also serves explicit refreshes; retain only one timer.
        self.cancel_timer('timer')
        if self.closed or self.root_destroyed or not self.token:return
        def refresh():
            self.context=self.service.context(self.token)
            status=self.service.agent_status(self.token)
            rows=self.service.incidents(self.token,after=self.cursor)
            if rows:
                self.latest=max(rows,key=lambda r:r['row_id'])
                for row in rows:
                    if row['operational_state']=='Malicious':self.note_threat(row)
            self.status.set(monitor_words(status));self.last_window.set(last_check_text(self.latest,status.get('running')))
            self.status_detail.set(status.get('summary',status['status'])+' '+model_line(self.latest)+'.')
            if getattr(self,'protection_button',None) is not None:self.show_protection(status)
            self.update_hero(status)
            if self.current_page=='Overview':self.refresh_overview()
            if self.current_page=='Monitoring':self.refresh_indicator_use()  # D-036: a start or stop shows at once
            if self.cursor is None:self.cursor=max((r['row_id'] for r in rows),default=0)
            elif rows:
                alerts=[r for r in rows if should_alert(r,self.context['quiet_mode'],self.role())]
                if self.context['quiet_mode']:self.held_back+=sum(r['operational_state']=='Suspicious' for r in rows)
                self.cursor=max(r['row_id'] for r in rows)
                if alerts:self.alert(alerts)
            self.show_quiet()
            self.refresh_incidents()
            self.show_hold()
            if self.role()=='admin':self.announce_requests();self.show_paused()
        self.run(refresh)
        if self.token:self.timer=self.root.after(2000,self.poll)

    def show_paused(self):
        """D-077: the header's red "N paused" chip, shown while any program is still paused (by RansomEye or by hand)."""
        chip=getattr(self,'paused_chip',None)
        if chip is None or not chip.winfo_exists():return
        rows=self.service.live_responses(self.token)
        count=sum(1 for row in rows if row['still_suspended'])
        if count:
            chip.configure(text=f"{count} program{'s' if count!=1 else ''} paused · open Response")
            chip.pack(side='left',padx=(0,6))
        else:chip.pack_forget()
        # D-079: while Response is open, its list follows a pause, resume or end without Refresh.
        tree=getattr(self,'response_tree',None)
        if (self.current_page=='Response' and tree is not None and tree.winfo_exists()
                and response_signature(rows)!=getattr(self,'response_signature',None)):
            self.refresh_responses()

    def announce_requests(self):
        """A banner for each resume request this administrator has not seen yet (D-041); waiting ones at sign-in."""
        waiting=[r for r in self.service.resume_requests(self.token) if r['status']=='PENDING']
        new=[r for r in waiting if self.seen_requests is None or r['id'] not in self.seen_requests]
        self.seen_requests=(self.seen_requests or set())|{r['id'] for r in waiting}
        if not new:return
        if len(new)==1:
            text=(f"{new[0]['requested_by']} asked to resume {new[0]['program']} (PID {new[0]['pid']}). "
                  'Review it under Resume requests on Response.')
        else:text=f'{len(new)} resume requests are waiting under Resume requests on Response.'
        self.say(text,'warning')
        if self.current_page=='Response':self.refresh_responses()

    def alert(self,rows):
        """A focused alert: red for Malicious, amber for Suspicious; the alert text logic is unchanged (D-015, D-029)."""
        self.service.context(self.token)
        tree=getattr(self,'candidate_tree',None)
        if self.current_page=='Response' and tree is not None and tree.winfo_exists():
            self.run(self.refresh_pause_candidates)  # D-082: a new Malicious alert may name a program to pause
        if self.tray and self.root.state()=='withdrawn':
            if self.tray.notify():return
            self.root.deiconify()
        if getattr(self,'alert_busy',False):
            # D-046: an administrator is confirming a pause or resume from this pop-up; rebuilding it would close
            # the dialog. The alerts wait until the answer (they are in Incidents meanwhile).
            self.alert_queue=getattr(self,'alert_queue',[])+list(rows);return
        place=None
        if self.popup and self.popup.winfo_exists() and self.popup.state()!='withdrawn':
            place=(self.popup.winfo_x(),self.popup.winfo_y())  # a new batch replaces the pop-up where it was
        if self.popup:self.popup.destroy()
        theme=self.theme
        self.popup=popup=tk.Toplevel(self.root);popup.configure(background=theme['background'])
        theme.style_window(popup)  # D-032
        if self.root.state()=='withdrawn':popup.withdraw()
        item=max(rows,key=lambda r:(r.get('paused') is not None,r['operational_state']=='Malicious'))  # D-077: a pause first
        state=item['operational_state'];token=state if state in ('Malicious','Suspicious') else 'accent'
        popup.title(f'RansomEye alert — {state}');popup.minsize(520,0);popup.resizable(False,False)
        if popup.state()!='withdrawn':popup.attributes('-topmost',True);popup.lift()  # never behind other windows
        popup.protocol('WM_DELETE_WINDOW',self.dismiss_alert)
        # D-032: a title by outcome, then what happened, what RansomEye did and what to do; the
        # technical lines (the D-015 alert text) are one click away under "Show details".
        tk.Frame(popup,height=6,background=theme[token]).pack(fill='x')
        head=ttk.Frame(popup,padding=(20,16,20,0));head.pack(fill='x')
        BrandMark(head,theme,size=40,outer='background',token=token).pack(side='left',padx=(0,14),anchor='n')
        titles=ttk.Frame(head);titles.pack(side='left',fill='x',expand=True)
        ttk.Label(titles,text=alert_title(item),style='Title.TLabel').pack(anchor='w')
        ttk.Label(titles,text=f"{local_time(item['timestamp'])} · {len(rows)} new alert{'s' if len(rows)!=1 else ''}",
                  style='Muted.TLabel').pack(anchor='w')
        StateBadge(head,theme,state,outer='background').pack(side='right',anchor='n',pady=(4,0))
        body=Card(popup,theme,padding=16);body.configure(width=540)  # a canvas asks for 10 cm by default
        body.pack(fill='x',padx=20,pady=(14,0))
        body.body.columnconfigure(1,weight=1)
        main=self.service.episode_program(self.token,item['window_id']) if item.get('window_id') else None
        for row,(label,text) in enumerate((('What happened',what_happened(item,rows,main)),
                                           ('What we did',(item.get('response_text') or item['response'])+'.'),
                                           ('What to do',item.get('next_step') or next_step(item['operational_state'],item['response'],
                                                                                            role=self.role())))):
            ttk.Label(body.body,text=label.upper(),style='Small.Surface.TLabel',font=theme.fonts['label']).grid(
                row=row,column=0,sticky='nw',padx=(0,16),pady=(0 if row==0 else 10,0))
            ttk.Label(body.body,text=text,style='Surface.TLabel',wraplength=380,justify='left').grid(
                row=row,column=1,sticky='w',pady=(0 if row==0 else 10,0))
        admin=self.role()=='admin'
        candidate=item['candidate'];candidate_text=candidate_words(candidate,admin)  # D-059: standard users read it in words
        paused=item.get('paused')
        affected=item.get('affected_files') or {}
        more=(affected.get('count') or 0)-len(affected.get('names') or [])
        files=', '.join(affected.get('names') or [])+(f' +{more} more' if more>0 and affected.get('names') else '')
        if admin:
            details=(f"{state}: {item['meaning']}\nEvidence: {', '.join(item['evidence_sources']) or 'Unavailable'}\n"
                     f"Candidate: {candidate_text}\n"
                     +(f"Paused program: {paused['name']} (PID {paused['pid']})\n" if paused else '')
                     +f"Affected files: {files or affected_text(affected)}\nTest fixture: {item['fixture']}")
        else:  # D-059: the same facts in the words Incidents uses; D-098: no clues, file names or PIDs
            details=(f"{state}: {item['meaning']}\n"
                     f"Program: {candidate_text}\n"
                     +(f"Paused program: {paused['name']}\n" if paused else '')
                     +f"Files changed: {affected_text(affected)}"
                     +('\nTest data: this alert came from a test, not from real activity.' if item['fixture'] else ''))
        self.alert_details=ttk.Label(popup,text=details,style='Muted.TLabel',wraplength=500,justify='left')
        toggle=ttk.Button(popup,text='Show details ▾',style='Link.TButton')
        toggle.configure(command=lambda:self.toggle_alert_details(toggle))
        toggle.pack(anchor='w',padx=20,pady=(10,0))
        actions=ttk.Frame(popup,padding=(16,12));actions.pack(side='bottom',fill='x')
        self.button(actions,'Open incident',lambda:self.open_incident(item['window_id']),style='Accent.TButton')
        if paused:
            if self.context and self.context['role']=='admin':
                self.button(actions,'Resume program…',lambda:self.resume_from_alert(paused))
                self.button(actions,'End program…',lambda:self.end_from_alert(paused),style='Danger.TButton')  # D-079
            else:self.button(actions,'Request resumption',lambda:self.request_from_alert(item['window_id']))
        elif (state=='Malicious' and candidate and self.context and self.context['role']=='admin'
              and self.service.pause_offer(self.token,item['window_id']).get('program')):  # not one already paused (VM)
            self.button(actions,'Pause program…',lambda:self.pause_from_alert(item['window_id']))  # D-046
        ttk.Button(actions,text='Dismiss',command=self.dismiss_alert).pack(side='right',padx=4,pady=6)
        if place:popup.geometry(f'+{place[0]}+{place[1]}')

    def toggle_alert_details(self,toggle):
        """Show or hide the alert's technical lines (D-032)."""
        if self.alert_details.winfo_manager():
            self.alert_details.pack_forget();toggle.configure(text='Show details ▾')
        else:
            self.alert_details.pack(anchor='w',padx=20,pady=(4,0),after=toggle);toggle.configure(text='Hide details ▴')

    def open_incident(self,window_id):
        """Show an alert's window in Incidents; when newer windows pushed it off the page, find it by its ID."""
        self.dismiss_alert();self.root.deiconify();self.show_page('Incidents')
        def select():
            if self.tree.exists(window_id):self.tree.selection_set(window_id);self.tree.see(window_id)
        if self.tree.exists(window_id):select();return
        self.state.set('All')
        self.load_history({'state':None,'start_time':None,'end_time':None,'window_id':window_id},None,None,[],True,
                          on_success=select)
        self.say("Showing only the alert's window. Back to newest lists the newest windows again.")

    def resume_from_alert(self,paused):
        """The Response tab's resume, for the program this alert paused (administrators)."""
        match=next((row for row in self.service.live_responses(self.token)
                    if row['still_suspended'] and row['pid']==paused['pid']),None)
        if match is None:raise ValueError('No paused program matches this alert; see Response.')
        if not self.from_alert(lambda:self.ask_confirmation(
                'Resume program',f"Resume {paused['name']} (PID {paused['pid']})? {RESUME_NOTE}",
                action='Resume',danger=True,parent=self.popup)):
            self.flush_alerts();return
        result=self.service.resume_live(self.token,match['request_id'])
        self.dismiss_alert();self.say(f"PID {paused['pid']}: {result['status']} — {result['reason']}")
        self.flush_alerts()

    def end_from_alert(self,paused):
        """D-079: Response's End program…, for the program this alert paused (administrators); it asks first."""
        match=next((row for row in self.service.live_responses(self.token)
                    if row['still_suspended'] and row['pid']==paused['pid']),None)
        if match is None:raise ValueError('No paused program matches this alert; see Response.')
        if not self.from_alert(lambda:self.ask_confirmation('End program',end_question(paused['name'],paused['pid']),
                                                            action='End program',danger=True,parent=self.popup)):
            self.flush_alerts();return
        result=self.service.end_live(self.token,match['request_id'])
        self.dismiss_alert();self.say(end_words(paused['name'],paused['pid'],result))
        self.flush_alerts()

    def request_from_alert(self,window_id):
        self.send_resume_request(window_id)

    def ask_confirmation(self,title,message,*,action='Confirm',danger=False,parent=None,extra=None):
        """A themed yes/no dialog (D-029), centred on `parent` (default: the main window); tests replace this method."""
        from .widgets import confirm
        return confirm(self.root,self.theme,title,message,action=action,danger=danger,parent=parent,extra=extra)

    def dismiss_alert(self):
        if self.popup:self.popup.destroy();self.popup=None

    def logout(self):
        token=self.token;self.show_login()
        if token:self.service.security.logout(token)

    def attach_tray(self,tray):
        self.tray=tray
        self.tray_status.set('Starting tray… Keep this window open until the tray is ready.')
        try:tray.start()
        except Exception:
            self.tray_status.set('Tray unavailable. Use Exit desktop to close; a running monitor continues.')
            tray.stop()
            return
        self.tray_tick()

    def tray_tick(self):
        self.cancel_timer('tray_timer')
        if self.closed or self.root_destroyed:return
        for action in self.tray.drain():
            if action=='ready' and self.tray.available:
                self.tray_status.set('Close hides to the tray. Exit desktop ends alerts; a running monitor continues.')
            elif action=='failed':
                self.tray_status.set('Tray unavailable. Use Exit desktop to close; a running monitor continues.')
                if self.root.state()=='withdrawn':self.open_from_tray()
            elif action=='open':self.open_from_tray()
            elif action=='exit':
                self.close();return
        if self.open_requested():self.open_from_tray()  # D-093: the desktop shortcut, pressed while this one runs
        self.tray_timer=self.root.after(100,self.tray_tick)

    def open_requested(self):
        """D-093: whether the desktop shortcut asked this running desktop to come to the front."""
        area=getattr(self.service,'area',None)
        if area is None:return False
        from ransom_eye.response import desktop_process
        return desktop_process.take_open_request(area)

    def open_from_tray(self):
        if self.closed:return
        if self.token:self.run(lambda:self.service.context(self.token))
        self.root.deiconify();self.root.lift();self.root.focus_force()
        if self.tray:self.tray.clear_notification()

    def window_close(self):
        if self.tray is None:
            self.close();return
        if not self.tray.available:
            self.notice.set('Tray is not ready. Use Exit desktop to close this window.')
            return
        # Validate the session before hiding; signed-out desktops may also hide.
        if self.token:self.run(lambda:self.service.context(self.token))
        self.dismiss_alert();self.root.withdraw()

    def exit_desktop(self):
        """D-092 (user, 30 November): Exit desktop closed RansomEye at once, so it looked as if the whole system had
        been turned off. It now asks first and says what keeps running. An administrator can tick "Also stop
        monitoring", which is how the whole system is closed; the monitor then finishes saving its records and stops."""
        running=admin=False
        if self.token:
            admin=self.role()=='admin'
            try:running=bool(self.service.agent_status(self.token).get('running'))
            except (PermissionError,ValueError,OSError):running=False
        if not self.token:
            message=('Close the RansomEye desktop? If monitoring is running it keeps running in the background, but '
                     'pop-up alerts stop until you open RansomEye again.')
        elif running:
            message=('Close the RansomEye desktop? Monitoring keeps running in the background: it still detects '
                     'ransomware, pauses it when automatic pausing is on, and records every alert. Pop-up alerts and the '
                     'tray icon stop until you open RansomEye again.')
        else:
            message='Close the RansomEye desktop? Monitoring is not running, so nothing is being watched.'
        self.exit_stop=tk.BooleanVar(master=self.root,value=False)

        def stop_option(body):
            ttk.Checkbutton(body,text='Also stop monitoring',variable=self.exit_stop,
                            style='Surface.TCheckbutton').pack(anchor='w')
            ttk.Label(body,text='RansomEye then stops protecting this computer until monitoring is started again.',
                      style='Small.Surface.TLabel',wraplength=380,justify='left').pack(anchor='w',padx=(24,0),pady=(0,12))
        if not self.ask_confirmation('Exit RansomEye',message,action='Exit',
                                     extra=stop_option if running and admin else None):return
        if self.exit_stop.get():
            self.service.stop_agent(self.token)  # a refusal is shown and the desktop stays open
        self.close()

    def close(self):
        if self.closed:return
        self.closed=True
        self.stop_background_work()
        try:
            if self.token:self.service.security.logout(self.token)
        finally:
            self.token=None;self.service.close()
            if not self.root_destroyed:self.root.destroy()
