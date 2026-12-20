"""Answers about this computer's present state and its recorded incidents, without the language model (D-073).

The reviewed help says how RansomEye works; it cannot say what is true on this computer. Before D-073 a question
such as "Is any program paused right now?" went to the model with help text only, and it answered "No program is
paused right now" with nothing to base it on. Such questions are now matched by fixed rules, as report questions
are (reports.py), and answered in fixed sentences from what DesktopService returns for the asking user's role. The
model is not asked, so these answers also work where the model cannot run. Nothing here acts or changes a setting.
"""
from pathlib import Path
import re

from ransom_eye.desktop.service import local_display
from ransom_eye.desktop.words import EVIDENCE_NAMES, READINGS_SENTENCES, candidate_words
from ransom_eye.monitoring.scope import COMPUTER, FOLDER
from .knowledge import VERSION

# "How do I turn on automatic pausing?" asks how; "Is automatic pausing on?" asks what is true here.
HOW_TO = re.compile(r"\bhow\s+(?:do|does|can|could|should|would|to|did)\b|\bwhat\s+(?:does|do)\b.*\bmean|"
                    r"\bwhat\s+is\s+an?\b|\bexplain\b|\bwhat\s+happens\s+(?:when|if)\b", re.I)
NOW = re.compile(r"\b(?:right\s+now|currently|at\s+the\s+moment|at\s+present|on\s+(?:this|my)\s+(?:computer|pc|laptop|machine)|"
                 r"just\s+now)\b", re.I)
PAST = re.compile(r"\b(?:today|yesterday|recently|last\s+(?:night|week|month|hour|time)|this\s+(?:week|morning|month)|earlier)\b",
                  re.I)

STATUS_TOPICS = (
    ('monitoring', r"\b(?:is|are|am|was)\b.*\b(?:monitoring|protection|ransomeye|it)\b.*\b(?:on|off|running|active|working|"
                   r"enabled|stopped|started)\b|\b(?:monitoring|protection|system)\s+(?:status|state)\b|^\W*status\W*$|"
                   r"\b(?:is|am|are)\b.*\b(?:computer|pc|laptop|machine|i|we|files?)\b.*\bprotected\b|\bwhat\s+is\s+the\s+status\b"),
    ('scope', r"\b(?:which|what)\b.*\b(?:folders?|drives?|director(?:y|ies)|files?)\b.*\b(?:protected|watched|monitored|"
              r"covered)\b|\bwhat\s+(?:is|are)\s+(?:being\s+)?(?:protected|watched|monitored)\b|"
              r"\b(?:protected|watched|monitored)\s+(?:folders?|drives?)\b"),
    ('decoys', r"\b(?:how\s+many|where|are\s+there|any|which|status\s+of|are\s+the)\b.*\bdecoys?\b|"
               r"\bdecoys?\b.*\b(?:in\s+place|planted|there|missing|hidden|ok|fine)\b"),
    ('pausing', r"\bauto(?:matic)?[\s-]*(?:pausing|pause|response|suspension)\b.*\b(?:on|off|enabled|disabled|turned|active|"
                r"status|allowed)\b|\b(?:is|are)\b.*\bauto(?:matic)?[\s-]*(?:pausing|pause|response|suspension)\b"),
    ('model', r"\b(?:which|what)\b.*\bmodels?\b.*\b(?:active|loaded|used|use|running|current)\b|"
              r"\b(?:active|current|loaded)\s+(?:detection\s+|ml\s+)?model\b|"
              r"\bis\b.*\bmodel\b.*\b(?:loaded|active|running|working|on)\b"),
    ('sensitivity', r"\bsensitivity\b.*\b(?:set|level|now|current|is\s+it)\b|\b(?:which|current|what)\b.*\bsensitivity\b"),
    ('trust', r"\b(?:which|what|show|list|how\s+many|any|are|is)\b.*\b(?:on\s+the\s+trust\s*list|trust\s*list|"
              r"trusted\s+(?:programs?|applications?|apps?))\b"),
    ('accounts', r"\b(?:how\s+many|which|list|who\s+(?:are|is))\b.*\b(?:users?|accounts?|administrators?|admins?)\b"),
    ('whoami', r"\bwho\s+am\s+i\b|\b(?:what|which)\s+(?:is\s+)?my\s+(?:role|account|username)\b|\bam\s+i\s+an?\s+admin"),
    ('notifications', r"\b(?:is|are)\b.*\b(?:e-?mail|telegram|sound|notifications?|alerts?|quiet\s+mode)\b.*\b(?:on|off|enabled|"
                      r"disabled|muted|set\s+up|configured|linked|working|active)\b|"
                      r"\b(?:e-?mail|telegram|sound|notifications?)\b.*\b(?:enabled|disabled|turned\s+on|turned\s+off|"
                      r"configured|linked|muted)\b"),
    ('version', r"\b(?:what|which)\s+version\b|\bversion\s+of\s+(?:ransomeye|this|the\s+(?:app|program|software))\b"),
    ('last_check', r"\b(?:last|latest|most\s+recent)\s+(?:check|scan|window)\b|\bwhen\b.*\blast\b.*\b(?:check|scan)"),
    ('paused_now', r"\b(?:paused|suspended)\b.*\b(?:right\s+now|now|currently|at\s+the\s+moment|still)\b|"
                   r"\b(?:is|are)\s+(?:any|some|there|a)\b.*\b(?:programs?|process(?:es)?|apps?|anything)\b.*\b(?:paused|suspended)\b|"
                   r"\b(?:which|what)\s+(?:programs?|process(?:es)?|apps?)\s+(?:is|are)\s+(?:still\s+)?(?:paused|suspended)\b"),
)
# Without an incident attached these are about the newest alert; with one, about that incident.
INCIDENT_TOPICS = (
    ('why_paused', r"\bwhy\b.*\b(?:paused?|suspended?|stopped|blocked)\b"),
    # D-100 (user, 7 December): "why this incident trigger" missed every pattern and went to the model.
    ('why_flagged', r"\bwhy\b.*\b(?:flagged|alert(?:ed)?|detected|reported|malicious|suspicious|unknown|benign|marked|rated|"
                    r"raised|trigger(?:ed|s)?|happen(?:ed|s)?|fired|popped|pop\s+up)\b|"
                    r"\bwhat\s+(?:triggered|caused|set\s+off)\s+(?:this|the|it|that)\b|\bhow\s+come\b|"
                    r"\b(?:reason|reasons)\s+(?:for|why)\b"),
    ('what_to_do', r"\bwhat\s+(?:should|do|can|must|shall)\s+(?:i|we)\s+do\b|\bnext\s+steps?\b|\bwhat\s+now\b"),
    ('score', r"\b(?:model\s+)?score\b|\bprobabilit(?:y|ies)\b|\bhow\s+(?:sure|confident|certain)\b"),
    ('files', r"\b(?:which|what|how\s+many)\s+files?\b|\bfiles?\s+(?:were|was|are|got)\s+(?:affected|changed|encrypted|touched|"
              r"damaged|lost|hit)\b|\baffected\s+files?\b"),
    ('program', r"\b(?:which|what)\s+(?:program|process|app|application|software)\b|\bwho\s+(?:did|caused)\b|"
                r"\bwhat\s+caused\b"),
    ('was_paused', r"\b(?:was|is|did|has|were)\b.*\b(?:paused?|suspended?)\b"),
    ('when', r"\bwhen\b|\bwhat\s+(?:time|date|day)\b"),
)
ATTACHED_ONLY = (('summary', r"\b(?:summari[sz]e|tell\s+me\s+about|describe|what\s+happened|explain)\b|"
                             r"\bwhat\s+(?:is|was)\s+(?:this|it|that)\b"),)
LATEST = re.compile(r"\b(?:last|latest|most\s+recent|newest|recent)\s+(?:incident|alert|attack|threat|detection|episode|event|"
                    r"warning)s?\b|\bwhat\s+(?:just\s+)?happened\b|\bwhat\s+was\s+that\s+alert\b", re.I)
COMPILED = {name: re.compile(pattern, re.I) for name, pattern in (*STATUS_TOPICS, *INCIDENT_TOPICS, *ATTACHED_ONLY)}
THIS_ALERT = re.compile(r"\bth(?:is|at|e)\s+(?:incident|alert|detection|warning|pop-?up)\b", re.I)


def parse(question, attached=False):
    """The fact topics a question asks about, in a fixed order; [] when it is a help question."""
    text = ' '.join(question.split())
    if attached:
        topics = [name for name, _ in INCIDENT_TOPICS if COMPILED[name].search(text)]
        if 'why_paused' in topics:
            topics = [t for t in topics if t not in ('was_paused', 'why_flagged')]
        if not topics and re.search(r"\bwhy\b", text, re.I):
            topics = ['why_flagged']  # D-100: with an incident attached, any other "why" asks why it was flagged
        if not topics and COMPILED['summary'].search(text) and not HOW_TO.search(text.replace('explain', '')):
            topics = ['summary']
        return [f'incident:{t}' for t in topics[:3]]
    if HOW_TO.search(text) and not NOW.search(text):
        return []
    topics = [name for name, _ in STATUS_TOPICS if COMPILED[name].search(text)]
    if 'paused_now' in topics or not topics:
        asked = [name for name, _ in INCIDENT_TOPICS if name in ('why_paused', 'program') and COMPILED[name].search(text)]
        # Without an incident attached, "which files" must say what happened to them: "What files should I back up?" is not this.
        if re.search(r"\bfiles?\b.*\b(?:affected|changed|encrypted|touched|damaged|lost|hit|attacked)\b|\baffected\s+files?\b",
                     text, re.I):
            asked.append('files')
        pause_question = bool(re.search(r"\b(?:paused?|suspended?)\b", text, re.I))
        if pause_question and re.search(r"\b(?:no|not|never|nothing)\b|n't\b", text, re.I) and not LATEST.search(text):
            return topics[:4]  # "Why was no program paused?" asks for the reasons in general: a help question
        if (not pause_question and 'paused_now' not in topics and COMPILED['why_flagged'].search(text)
                and (LATEST.search(text) or THIS_ALERT.search(text))):
            return ['latest:why_flagged']  # D-100: "Why did this incident trigger?" with no incident attached
        if 'paused_now' not in topics and (LATEST.search(text) or asked and (pause_question or 'files' in asked)):
            # "Which program was paused?", "Why was python.exe paused?", "Which files were affected in the last attack?"
            kinds = asked or ['summary']
            which = 'paused' if pause_question and 'files' not in asked else 'latest'
            return [f'{which}:{t}' for t in kinds[:3]]
    return topics[:4]


def asks_about_this_computer(question):
    """A question about now or about a past time that no rule here or in reports.py answered."""
    return not HOW_TO.search(question) and bool(NOW.search(question) or PAST.search(question))


def _plural(number, word):
    return f'{number} {word}' if number == 1 else f'{number} {word}s'


def _status(desktop, token, role, topic, name):
    admin = role == 'admin'
    if topic == 'monitoring':
        state = desktop.agent_status(token)
        newest = desktop.incidents(token, limit=1)
        last = f" The last check was at {local_display(newest[0]['timestamp'])}." if newest else ' No check has been recorded yet.'
        if state['running'] and state['ready']:
            return 'Monitoring is running: RansomEye is protecting this computer now.' + last
        if state['running']:
            return f"Monitoring has been started but is not checking yet ({state['summary']})." + last
        action = ('Start it on the Protection page, or with Start monitoring on the Overview.' if admin
                  else 'Ask an administrator to start monitoring.')
        return f'Monitoring is not running, so this computer is not protected now. {action}' + last
    if topic == 'scope':
        facts = desktop.dashboard(token)['protection']
        if facts['scope'] is None:
            return 'Protection has not been set up yet, so nothing is chosen to protect.'
        if facts['scope'] == COMPUTER:
            text = ("RansomEye is set to protect the whole computer: every fixed drive except Windows, the program folders, "
                    "ProgramData and each account's AppData.")
        else:
            text = ('RansomEye is set to protect one folder and its subfolders'
                    + (f": {facts['folder']}." if admin and facts['folder'] else ', chosen by an administrator.'))
        return text + ' This is the saved setting; it protects only while monitoring is running.'
    if topic == 'decoys':
        facts = desktop.dashboard(token)['protection']
        if not facts['decoys']:
            return 'No hidden decoy files are planted for the current protection setting.'
        text = (f"{_plural(facts['decoys'], 'hidden decoy file')} "
                f"{'is' if facts['decoys'] == 1 else 'are'} planted in {_plural(facts['decoy_folders'], 'folder')}.")
        if admin:
            states = [row['state'] for row in desktop.decoy_status(token)]
            wrong = [state for state in states if state != 'In place, hidden']
            text += (' All of them are in place and hidden.' if states and not wrong else
                     f" {len(wrong)} of them need attention ({', '.join(sorted(set(wrong)))}); see the Protection page."
                     if wrong else '')
        return text
    if topic == 'pausing':
        if not admin:
            return 'Whether automatic pausing is on is shown to administrators only. Ask an administrator.'
        value = desktop.response_settings(token)
        if value['model_dir'] and value['automatic_response']:
            return (f"Automatic pausing is on (turned on by {value.get('enabled_by') or 'an administrator'}). "
                    'It applies while monitoring is running.')
        reason = '' if value['model_dir'] else ' No detection model folder is set, and automatic pausing needs one.'
        return 'Automatic pausing is off: RansomEye alerts but pauses no program by itself.' + reason
    if topic == 'model':
        newest = desktop.incidents(token, limit=1)
        used = bool(newest) and newest[0].get('policy') == 'validated'
        text = ('The latest check used the detection model (the Random Forest and XGBoost ensemble).' if used else
                'The latest check ran without a detection model.' if newest else 'No check has been recorded yet.')
        if admin:
            folder = desktop.response_settings(token)['model_dir']
            text += f" The model folder set on the Response page is {Path(folder).name}." if folder else \
                ' No model folder is set on the Response page.'
        return text
    if topic == 'sensitivity':
        if not admin:
            return 'The sensitivity is set by an administrator and is shown to administrators only.'
        level = desktop.settings(token).get('sensitivity', 'standard')
        return (f'Sensitivity is set to {level}. It changes only when activity is reported as Suspicious; Malicious alerts '
                'and automatic pausing are the same at every level.')
    if topic == 'trust':
        if not admin:
            return 'Only an administrator can see the trust list.'
        rows = desktop.trusts(token)
        if not rows:
            return 'The trust list is empty: no program is trusted.'
        names = ', '.join(Path(row['path']).name for row in rows[:10])
        return (f"The trust list has {_plural(len(rows), 'program version')}: {names}"
                + (f' and {len(rows) - 10} more' if len(rows) > 10 else '') + '. See the Trust list page for each reason.')
    if topic == 'accounts':
        if not admin:
            return f'Only an administrator can see the accounts. You are signed in as {name}, a standard user.'
        rows = desktop.security.users(token)
        admins = [row['username'] for row in rows if row['role'] == 'admin']
        standard = [row['username'] for row in rows if row['role'] != 'admin']
        disabled = sum(1 for row in rows if not row['enabled'])
        return (f"There {'is' if len(rows) == 1 else 'are'} {_plural(len(rows), 'account')}: "
                f"{_plural(len(admins), 'administrator')} ({', '.join(admins) or 'none'}) and "
                f"{_plural(len(standard), 'standard user')}" + (f" ({', '.join(standard)})" if standard else '')
                + (f'. {disabled} of them {"is" if disabled == 1 else "are"} disabled.' if disabled else '.'))
    if topic == 'whoami':
        return f"You are signed in as {name}, {'an administrator' if admin else 'a standard user'}."
    if topic == 'notifications':
        mine, context = desktop.my_alerts(token), desktop.context(token)
        parts = []
        if admin:
            value = desktop.notification_settings(token)
            channels = value.get('channels') or {}
            word = lambda on: 'on' if on else 'off'  # noqa: E731
            level = 'Malicious only' if value.get('minimum_state') == 'Malicious' else 'Malicious and Suspicious'
            parts.append(f"For this computer: alert sound {word(value.get('sound'))}, email {word(channels.get('email'))}, "
                         f"Telegram {word(channels.get('telegram'))}; alerts are sent for {level}; periodic summary "
                         f"{value.get('summary', 'off')}.")
        parts.append('Your own alerts: email ' + ('to ' + mine['email'] if mine['email'] else 'not set')
                     + ', Telegram ' + ('linked' if mine['telegram'] else 'not linked') + '.')
        parts.append('The alert sound is muted.' if desktop.muted(token) else 'The alert sound is not muted.')
        parts.append('Quiet mode is on: Suspicious alerts are held back.' if context['quiet_mode'] else 'Quiet mode is off.')
        return ' '.join(parts)
    if topic == 'version':
        return (f'RansomEye does not show a product version number. The reviewed help text in use is {VERSION}; '
                'an administrator can see the detection model in use on the Response page.')
    if topic == 'last_check':
        newest = desktop.incidents(token, limit=1)
        if not newest:
            return 'No check has been recorded yet.'
        return f"The last check was at {local_display(newest[0]['timestamp'])} and was rated {newest[0]['operational_state']}."
    if topic == 'paused_now':
        if admin:
            held = [row for row in desktop.live_responses(token) if row.get('still_suspended')]
            if not held:
                return 'No program is paused by RansomEye right now.'
            return ('Paused by RansomEye right now: ' + ', '.join(f"{row['program']} (PID {row['pid']})" for row in held[:10])
                    + '. Review the incident before resuming on the Response page.')
        held = [episode for episode in desktop.dashboard(token)['episodes']
                if episode['paused'] and desktop.paused_now(token, episode['window_id'])]
        if not held:
            return 'No program from the latest alerts is paused by RansomEye right now.'
        return ('Paused by RansomEye right now: ' + ', '.join(episode['program'] or 'a program' for episode in held)
                + '. Only an administrator can resume it; you can press Request resumption in the incident.')
    raise ValueError(topic)


def _summary(desktop, token, window_id):
    """The role's approved summary of one recorded check (the same projection the Incidents page shows)."""
    items = desktop.incident_page(token, window_id=window_id, limit=1)['items']
    if not items:
        raise ValueError('Incident not found')
    return items[0]


def incident_sentences(desktop, token, role, window_id, kinds):
    """Fixed sentences about one recorded check, from its approved summary; scores for administrators only."""
    admin = role == 'admin'
    item = _summary(desktop, token, window_id)
    state = item['operational_state']
    clues = [EVIDENCE_NAMES.get(name, name) for name in item['evidence_sources']]
    files = item['affected_files']
    paused = item.get('paused')
    lines = {
        'when': f"This check was recorded at {local_display(item['timestamp'])}.",
        'state': f"It was rated {state}. {item['meaning']}",
        'clues': ('The clues are shown to administrators.' if item.get('limited') else  # D-098
                  ('Clues found besides the model score: ' + ', '.join(clues) + '.') if clues else
                  'No clue was found besides the model score.'),
        # D-100: "all six readings were taken" says nothing about why; a gap in them does.
        'readings': '' if item.get('readings') == 'COMPLETE' else READINGS_SENTENCES.get(item.get('readings'), ''),
        'behaviour': item.get('behaviour', ''),
        'program': ('The program named is ' + candidate_words(item['candidate'], admin)
                    + ('.' if admin else '')) if item['candidate'] else
                   'No program is named: none wrote at least 32 KiB in this check.',
        'action': f"What RansomEye did: {item['response_text']}.",
        'files': ('The number of changed files was not recorded.' if files.get('count') is None else
                  f"{_plural(files['count'], 'file')} {'was' if files['count'] == 1 else 'were'} changed in this check"
                  + (f", including {', '.join(files['names'])}" if files.get('names') else '') + '.'),
        'next': item['next_step'],
    }
    if paused:
        still = desktop.paused_now(token, window_id)
        lines['action'] += (' It is still paused now.' if still else
                            ' It is no longer paused now (it was resumed or it has ended).')
    if 'score' in kinds or 'why_flagged' in kinds:
        if admin:
            record = desktop.incident(token, window_id)
            model, fusion = record.get('model') or {}, record.get('fusion') or {}
            high, low = fusion.get('high_threshold'), fusion.get('low_threshold')
            levels = (f" Malicious starts at {high:.2f} and Suspicious at {low:.2f}."
                      if all(type(v) in (int, float) for v in (high, low)) else '')  # D-100: what the score is against
            lines['score'] = ('The model gave no score for this check.' if model.get('status') != 'AVAILABLE' else
                              f"The ensemble score was {model['ensemble_probability']:.3f} (Random Forest "
                              f"{model['rf_probability']:.3f}, XGBoost {model['xgboost_probability']:.3f}).{levels}")
        else:
            lines['score'] = 'The model score is shown to administrators only.'
    wanted = {'when': ['when'], 'files': ['files'], 'program': ['program'], 'was_paused': ['action'],
              'why_paused': ['action', 'state', 'clues', 'program'], 'score': ['score'],
              # D-100: why = the state, what happened in the check, the clues, the score, and what RansomEye did.
              'why_flagged': ['state', 'behaviour', 'clues', 'readings'] + (['score'] if admin else []) + ['action'],
              'what_to_do': ['next'],
              'summary': ['when', 'state', 'behaviour', 'clues', 'program', 'action', 'files', 'next'],
              'brief': ['clues', 'program', 'action', 'files', 'next']}  # after a line that gave the time and the state
    order = []
    for kind in kinds:
        order += [key for key in wanted[kind] if key not in order]
    parts = [lines[key] for key in order if lines.get(key)]
    if 'why_paused' in kinds and paused:
        parts.append('RansomEye pauses a program when the model score and a clue in the same check agree, or when the '
                     'checks stay Malicious 3 times in a row while files are renamed or deleted; either way the '
                     'same program must be the main writer in consecutive checks.')
    # One or two facts read as a sentence; more are a list, one fact to a line, as a chat shows them (D-074).
    return ' '.join(parts) if len(parts) < 3 else '\n'.join('• ' + part for part in parts)


def answer(desktop, token, role, name, topics, window_id=None):
    """The reply text for parsed topics. Every value comes through DesktopService with the asker's own token."""
    parts = []
    incident_kinds = [t.split(':', 1) for t in topics if ':' in t]
    for topic in (t for t in topics if ':' not in t):
        parts.append(_status(desktop, token, role, topic, name))
    if incident_kinds:
        which = incident_kinds[0][0]
        kinds = [kind for _, kind in incident_kinds]
        if which == 'incident':
            parts.append(incident_sentences(desktop, token, role, window_id, kinds))
        else:
            episodes = desktop.dashboard(token)['episodes']
            if which == 'paused':
                episodes = [episode for episode in episodes if episode['paused']]
            if not episodes:
                parts.append('No program was paused in the latest alerts.' if which == 'paused' else
                             'No alert has been recorded on this computer.')
            else:
                episode = episodes[0]
                head = (f"The latest {'pause' if which == 'paused' else 'alert'} was at {local_display(episode['last'])}: "
                        f"{_plural(episode['windows'], 'alert check')}, rated {episode['state']}.")
                shown = [kind for kind in kinds if kind != 'when'] or ['summary']
                if which == 'paused':
                    # "Which program was paused?" is answered by what RansomEye did, which names the paused program;
                    # the program that wrote the most can be another one, or none.
                    shown = ['why_paused' if 'why_paused' in kinds else 'was_paused'] + [k for k in kinds if k == 'files']
                if shown == ['summary']:
                    shown = ['brief']
                body = incident_sentences(desktop, token, role, episode['window_id'], shown)
                body = body.replace('in this check', 'in its newest alert check').replace('It was rated', 'That check was rated')
                gap = '\n' if '\n' in body else ' '
                parts.append(f'{head}{gap}{body}{gap}Open it on the Incidents page for the full detail.')
    return '\n\n'.join(part for part in parts if part)
