"""Asynchronous help pane; SQLite connections stay in their owning thread."""
from collections import deque
import queue
import threading
import tkinter as tk
from tkinter import filedialog, ttk

from ransom_eye.desktop.security import AuthenticationError
from ransom_eye.desktop.service import EXPORT_FOLDER_TITLE, DesktopService
from ransom_eye.desktop.theme import blend
from ransom_eye.desktop.widgets import Bubble, Card
from .service import ChatService

REPORT_FORMATS={'PDF':'pdf','DOCX':'docx','CSV':'csv','HTML':None}  # D-055: only the chosen file is saved
# D-063: the status line in words, not the audit's status codes.
STATUS_WORDS={'MODEL_UNAVAILABLE':'No answer: the local model is not working',
              'INSUFFICIENT_CONTEXT':'The reviewed help does not cover this question',
              'INVALID_MODEL_OUTPUT':'The written answer was withheld',
              'GROUNDING_FALLBACK':'Reviewed help shown: the written answer did not pass the checks',
              'OUT_OF_SCOPE':'Outside what the Assistant may do',
              'REPORT':'Report from the local databases, not the model',
              # D-073: read from this computer's settings and records in fixed sentences; the model was not asked.
              'FACTS':"From this computer's records and settings, not the model",
              'INFO':'About the Assistant'}
# D-074: said once under the message box, as chat assistants do, in place of a paragraph above the conversation.
DISCLAIMER='The Assistant can make mistakes. Check important details in Sources and on the Incidents page.'
# D-074: one muted line under an answer says where it came from; the status code stays in the audit record.
CAPTIONS={'FACTS':"From this computer's records and settings, not the language model",
          'REPORT':'Counted from the local databases, not the language model',
          'GROUNDING_FALLBACK':'Reviewed help text, shown because the written answer did not pass the checks'}
NAME='RansomEye Assistant'


def query_worker(data,token,question,window_id,outbox,history=()):
    service=None
    try:
        service=DesktopService(data)
        result=ChatService(service).ask(token,question,window_id=window_id,history=history)
        outbox.put(('result',result))
    except AuthenticationError:outbox.put(('auth',None))
    except Exception:outbox.put(('error',None))
    finally:
        if service:service.close()


class HelpPanel:
    """The Assistant (D-029): a chat. It explains and reports from the local databases; it never acts.

    D-074 (user, 16 November): laid out as chat assistants are. An empty chat greets and offers a few questions;
    the user's messages are bubbles on the right and the Assistant's are plain text on the left, written out as they
    arrive; the sources of a written answer open from a "Sources" link under it instead of filling the conversation."""

    CHIPS=(('Is monitoring running?','Is monitoring running?',False),  # D-073: this computer's state and incidents
           ('Last incident','What was the last incident?',False),
           ('Summarise today','Summarise detections from today',False),
           ('Last 7 days','Summarise detections from the last 7 days',False),
           ('What does Suspicious mean?','What does Suspicious mean?',False),
           ('Why was this flagged?','Why was this incident flagged?',True))
    # Offered beside the name of an attached incident; each is answered from that incident's record (D-073).
    INCIDENT_CHIPS=(('Why was this flagged?','Why was this incident flagged?'),('What should I do?','What should I do now?'),
                    ('Which files?','Which files were affected?'))
    COLUMN=760   # the conversation and the message box are one centred column, at most this wide
    TYPE_MS=14   # an answer is written out in about a second; 0 shows it at once
    TYPE_STEPS=60

    def __init__(self,desktop):
        self.desktop=desktop;self.closed=False;self.timer=None;self.outbox=None
        self.token=None;self.busy=False;self.history=[];self.asked=''
        theme=desktop.theme;page=theme['background']
        frame=desktop.tab('Help');frame.columnconfigure(0,weight=1);frame.rowconfigure(1,weight=1)
        self.frame=frame
        top=ttk.Frame(frame);top.grid(row=0,column=0,sticky='ew')
        self.new_chat_button=ttk.Button(top,text='New chat',command=lambda:desktop.run(self.new_chat))
        self.new_chat_button.pack(side='right')
        box=ttk.Frame(frame);box.grid(row=1,column=0,sticky='nsew',pady=(4,0));box.rowconfigure(0,weight=1);box.columnconfigure(0,weight=1)
        self.output=tk.Text(box,wrap='word',state='disabled',height=12,highlightthickness=0,borderwidth=0,padx=0,pady=4,
                            background=page,foreground=theme['text'],font=theme.fonts['body'],cursor='arrow',
                            selectbackground=blend(theme['accent'],page,0.30),selectforeground=theme['text'])
        scrollbar=ttk.Scrollbar(box,orient='vertical',command=self.output.yview)
        self.output.configure(yscrollcommand=scrollbar.set)
        self.output.grid(row=0,column=0,sticky='nsew');scrollbar.grid(row=0,column=1,sticky='ns')
        # D-032 amendment: the user's messages, reports and sources are rounded bubbles; the tags only place them.
        self.fills={'user':blend(theme['accent'],page,0.16),'report':theme['surface'],'sources':theme['surface']}
        for tag,options in (('user',{'justify':'right','spacing1':16,'spacing3':2}),
                            ('who',{'font':theme.fonts['label'],'foreground':theme['muted'],'spacing1':16,'spacing3':3}),
                            ('bot',{'spacing3':2,'spacing2':2}),
                            ('thinking',{'foreground':theme['muted']}),
                            ('caption',{'font':theme.fonts['small'],'foreground':theme['muted'],'spacing1':5}),
                            ('report_title',{'font':theme.fonts['body_bold'],'spacing1':10,'spacing3':4}),
                            ('report',{'spacing3':2}),('sources',{'spacing1':6,'spacing3':2}),
                            ('empty',{'justify':'center','spacing1':56})):
            self.output.tag_configure(tag,**options)
        self.bubbles=[];self.messages=[];self.reflow_timer=None;self.side=16;self.pad=0
        self.steps=deque();self.render_timer=None;self.think_timer=None;self.thinking=None
        self.empty=None;self.answers={};self.answer_count=0
        self.output.bind('<Configure>',lambda _:self.schedule_reflow(),add='+')
        # D-064: the incident is chosen on Incidents (Ask the Assistant) and named here, instead of a tick box that
        # silently used whatever was selected there.
        self.incident=None;self.about=tk.StringVar()
        self.about_row=ttk.Frame(frame);self.about_row.grid(row=2,column=0,sticky='ew',pady=(8,0))
        ttk.Label(self.about_row,textvariable=self.about,style='Muted.TLabel').pack(side='left')
        ttk.Button(self.about_row,text='Remove',style='Link.TButton',
                   command=lambda:desktop.run(self.clear_incident)).pack(side='right')
        for label,question in reversed(self.INCIDENT_CHIPS):
            ttk.Button(self.about_row,text=label,command=lambda question=question:desktop.run(
                lambda:self.ask_question(question,include=True))).pack(side='right',padx=(0,6))
        self.about_row.grid_remove()
        # D-021: export the last report, recomputed by the service; D-052: every role (summary only for standard users).
        self.report=None;self.report_format=tk.StringVar(value='PDF')
        self.export_row=ttk.Frame(frame);self.export_row.grid(row=3,column=0,sticky='ew',pady=(8,0))
        self.export_button=ttk.Button(self.export_row,text='Export this report',state='disabled',
                                      command=lambda:desktop.run(self.export_report))
        self.export_button.pack(side='right')
        ttk.Combobox(self.export_row,textvariable=self.report_format,values=tuple(REPORT_FORMATS),state='readonly',
                     width=8).pack(side='right',padx=6)
        ttk.Label(self.export_row,text='Save this report as',style='Muted.TLabel').pack(side='right')
        self.export_row.grid_remove()
        # The message box: one rounded field with the send button inside it.
        self.composer=Card(frame,theme,padding=6,radius=18,outer='background',edge='control_border')
        self.composer.grid(row=4,column=0,sticky='ew',pady=(10,0))
        inner=self.composer.body;inner.columnconfigure(0,weight=1)
        self.question=tk.Entry(inner,relief='flat',borderwidth=0,highlightthickness=0,background=theme['surface'],
                               foreground=theme['text'],insertbackground=theme['text'],font=theme.fonts['body'],
                               disabledbackground=theme['surface'])
        self.question.grid(row=0,column=0,sticky='ew',padx=(10,6),ipady=6)
        self.hint=tk.Label(inner,text='Ask about RansomEye on this computer',background=theme['surface'],
                           foreground=theme['muted'],font=theme.fonts['body'],cursor='xterm')
        self.hint.bind('<Button-1>',lambda _:self.question.focus_set())
        self.question.bind('<Return>',lambda _:desktop.run(self.submit))
        for event in ('<KeyRelease>','<FocusIn>','<FocusOut>'):self.question.bind(event,lambda _:self.show_hint(),add='+')
        self.question.bind('<FocusIn>',lambda _:self.composer.set_ring('accent'),add='+')
        self.question.bind('<FocusOut>',lambda _:self.composer.set_ring(None),add='+')
        self.ask=ttk.Button(inner,text='Send  ↑',style='Accent.TButton',command=lambda:desktop.run(self.submit))
        self.ask.grid(row=0,column=1,padx=(0,2))
        self.status=tk.StringVar(value=DISCLAIMER)
        self.status_label=ttk.Label(frame,textvariable=self.status,style='Small.TLabel',anchor='center',justify='center')
        self.status_label.grid(row=5,column=0,sticky='ew',pady=(6,0))
        frame.bind('<Configure>',lambda event:self.centre(event.width) if event.widget is frame else None,add='+')
        self.greet();self.show_hint()

    # --- layout ---------------------------------------------------------------------------------------------

    def centre(self,width):
        """Keep the conversation, the message box and the rows between them in one centred column."""
        self.pad=max(0,(width-self.COLUMN)//2)
        for row in (self.about_row,self.export_row,self.composer,self.status_label):
            # A hidden row stays hidden: configuring its grid options would show it again.
            if row.winfo_exists() and row.winfo_manager():row.grid_configure(padx=self.pad)

    def column(self):
        return max(320,min(self.COLUMN,self.output.winfo_width()-32))

    def bubble_width(self,kind):
        """The user's messages take up to 75% of the column; a report or sources take all of it."""
        return self.column() if kind in ('report','sources') else int(self.column()*0.75)

    def schedule_reflow(self):
        if self.reflow_timer is None and not self.closed:
            self.reflow_timer=self.desktop.root.after(150,self.reflow)

    def reflow(self):
        """Centre the column and wrap every bubble again for the conversation's new width."""
        self.reflow_timer=None
        if self.closed:return
        self.side=side=max(16,(self.output.winfo_width()-self.column())//2)
        for tag in ('who','bot','thinking','caption','report_title','report','sources'):
            self.output.tag_configure(tag,lmargin1=side,lmargin2=side,rmargin=side)
        self.output.tag_configure('user',rmargin=side)
        for bubble,kind in self.bubbles:
            if bubble.winfo_exists():bubble.set_width(self.bubble_width(kind))

    def show_hint(self):
        """The grey prompt in the message box, while it is empty and not being typed in."""
        if self.closed or not self.hint.winfo_exists():return
        if self.question.get() or self.question.focus_get() is self.question:self.hint.place_forget()
        else:self.hint.place(in_=self.question,x=0,rely=0.5,anchor='w')

    # --- the conversation ------------------------------------------------------------------------------------

    def greet(self):
        """An empty chat: a greeting and a few questions to start from, which go once the first one is asked."""
        theme=self.desktop.theme;name=self.desktop.context['username']
        greeting=f'Hi {name}! How can I help?'
        self.messages.append(greeting)
        self.empty=holder=tk.Frame(self.output,background=theme['background'])
        tk.Label(holder,text=greeting,background=theme['background'],foreground=theme['text'],
                 font=theme.fonts['hero']).pack(pady=(0,6))
        tk.Label(holder,text='Ask how RansomEye works, what is happening on this computer now, about a past incident, '
                 'or for a report.',background=theme['background'],foreground=theme['muted'],font=theme.fonts['body'],
                 wraplength=520,justify='center').pack(pady=(0,18))
        grid=tk.Frame(holder,background=theme['background']);grid.pack()
        offered=[chip for chip in self.CHIPS if not chip[2]]
        for index,(label,question,_) in enumerate(offered):
            ttk.Button(grid,text=label,command=lambda question=question:self.desktop.run(
                lambda:self.ask_question(question))).grid(row=index//3,column=index%3,padx=5,pady=5,sticky='ew')
            grid.columnconfigure(index%3,uniform='offered')
        for widget in (holder,*holder.winfo_children()):
            widget.bind('<MouseWheel>',lambda event:self.output.yview_scroll(int(-event.delta/120),'units') or 'break')
        self.output.configure(state='normal')
        self.output.insert('end','\n',('empty',))
        self.output.window_create('end-1c',window=holder)
        self.output.tag_add('empty','1.0','end')
        self.output.configure(state='disabled')

    def leave_empty(self):
        if self.empty is None:return
        self.output.configure(state='normal');self.output.delete('1.0','end');self.output.configure(state='disabled')
        if self.empty.winfo_exists():self.empty.destroy()
        self.empty=None

    def new_chat(self):
        """D-048: forget the conversation, so the next question is not read as a follow-up."""
        if self.busy:raise ValueError('Wait for the current answer first')
        self.drop_rendering()
        self.history=[];self.report=None;self.clear_incident()
        self.export_button.configure(state='disabled');self.export_row.grid_remove()
        self.output.configure(state='normal')
        for bubble,_ in self.bubbles:bubble.destroy()
        if self.empty is not None and self.empty.winfo_exists():self.empty.destroy()
        self.output.delete('1.0','end');self.output.configure(state='disabled')
        self.bubbles=[];self.messages=[];self.answers={};self.empty=None
        self.status.set(DISCLAIMER)
        self.greet()

    def bubble(self,text,kind,index='end'):
        """A rounded message (D-032 amendment); the wheel still scrolls the conversation."""
        theme=self.desktop.theme
        font=theme.fonts['mono'] if kind=='report' else theme.fonts['body']
        bubble=Bubble(self.output,theme,text,fill=self.fills[kind],foreground=theme['text'],font=font,outer='background',
                      width=self.bubble_width(kind))
        for widget in (bubble,bubble.body):
            widget.bind('<MouseWheel>',lambda event:self.output.yview_scroll(int(-event.delta/120),'units') or 'break')
        self.output.window_create(index,window=bubble)
        self.bubbles.append((bubble,kind))
        return bubble

    def write(self,text,tags):
        self.output.configure(state='normal');self.output.insert('end',text,tags);self.output.configure(state='disabled')
        self.output.see('end')

    def show_user(self,text):
        self.leave_empty();self.messages.append(text)
        self.output.configure(state='normal')
        self.bubble(text,'user');self.output.tag_add('user','end-2c');self.output.insert('end','\n',('user',))
        self.output.configure(state='disabled');self.output.see('end')

    def say(self,text,caption=None,sources=()):
        """The Assistant's message: its name, the text written out, then one line on where the answer came from.

        Everything is recorded in `messages` at once; only the drawing is spread over about a second."""
        text=text.rstrip();self.messages.append(text)
        number=None
        if sources:
            self.answer_count+=1;number=self.answer_count
            caption=(caption+' · ' if caption else '')+f'Sources ({len(sources)})'
        if caption:self.messages.append(caption)
        self.enqueue(('call',lambda:(self.leave_empty(),self.write(NAME+'\n',('who',)))),('type',text+'\n',('bot',)))
        if caption:self.enqueue(('call',lambda:self.show_caption(caption,number,sources)))

    def show_caption(self,caption,number,sources):
        if not number:
            self.write(caption+'\n',('caption',));return
        lead,link=caption.rsplit('Sources',1)[0],'Sources'+caption.rsplit('Sources',1)[1]
        tag=f'sources{number}'
        self.output.tag_configure(tag,foreground=self.desktop.theme['accent'],underline=True)
        self.output.tag_bind(tag,'<Button-1>',lambda _:self.desktop.run(lambda:self.toggle_sources(number)))
        self.output.tag_bind(tag,'<Enter>',lambda _:self.output.configure(cursor='hand2'))
        self.output.tag_bind(tag,'<Leave>',lambda _:self.output.configure(cursor='arrow'))
        self.write(lead,('caption',));self.write(link,('caption',tag));self.write('\n',('caption',))
        mark=f'after{number}';self.output.mark_set(mark,'end-1c');self.output.mark_gravity(mark,'left')
        # The reviewed text the answer was written from, so it can be checked; incident facts are on Incidents.
        text="From RansomEye's reviewed help:\n\n"+'\n\n'.join(
            s['title'] if s['id']=='selected-incident' else f"{s['title']}: {s['text']}" for s in sources)
        self.answers[number]={'mark':mark,'text':text,'bubble':None}

    def toggle_sources(self,number=None):
        """Open or close the reviewed text under a written answer (the newest one by default)."""
        self.flush()
        if number is None:number=max(self.answers,default=None)
        answer=self.answers.get(number)
        if answer is None:raise ValueError('This answer has no sources to show')
        self.output.configure(state='normal')
        if answer['bubble'] is None:
            answer['bubble']=self.bubble(answer['text'],'sources',answer['mark'])
            self.output.insert(f"{answer['mark']}+1c",'\n',('sources',));self.output.tag_add('sources',answer['mark'])
            self.messages.append(answer['text'])
        else:
            self.output.delete(answer['mark'],f"{answer['mark']}+2c")
            self.bubbles=[pair for pair in self.bubbles if pair[0] is not answer['bubble']]
            answer['bubble'].destroy();answer['bubble']=None
            self.messages.remove(answer['text'])
        self.output.configure(state='disabled')

    def add_report(self,report):
        """A report as a card in the conversation; the export uses it."""
        self.report=report
        self.export_button.configure(state='normal');self.export_row.grid(padx=self.pad)
        title='Summary (from the incident and response databases)'
        body='\n'.join(f'{section} · {item}: {value}' for section,item,value in report['summary'])
        self.messages+=[title,body]
        def draw():
            self.output.configure(state='normal')
            self.output.insert('end',title+'\n',('report_title',))
            self.bubble(body,'report');self.output.tag_add('report','end-2c');self.output.insert('end','\n',('report',))
            self.output.configure(state='disabled');self.output.see('end')
        self.enqueue(('call',draw))

    def transcript(self):
        """Every message shown, as text (tests and checks read this; the bubbles are separate widgets)."""
        return '\n'.join(self.messages)

    # --- drawing an answer over a moment --------------------------------------------------------------------

    def enqueue(self,*steps):
        self.steps.extend(steps)
        if self.render_timer is None:self.render()

    def render(self):
        self.render_timer=None
        if self.closed:return
        while self.steps:
            step=self.steps[0]
            if step[0]=='call':
                self.steps.popleft();step[1]();continue
            _,text,tags=step
            if not self.TYPE_MS:
                self.steps.popleft();self.write(text,tags);continue
            words=text.split(' ');count=max(1,len(words)//self.TYPE_STEPS)
            self.write(' '.join(words[:count])+(' ' if len(words)>count else ''),tags)
            if len(words)>count:
                self.steps[0]=('type',' '.join(words[count:]),tags)
                self.render_timer=self.desktop.root.after(self.TYPE_MS,self.render);return
            self.steps.popleft()

    def flush(self):
        """Draw at once whatever is still being written out."""
        if self.render_timer:self.desktop.root.after_cancel(self.render_timer);self.render_timer=None
        speed,self.TYPE_MS=self.TYPE_MS,0
        try:self.render()
        finally:self.TYPE_MS=speed

    def drop_rendering(self):
        if self.render_timer:self.desktop.root.after_cancel(self.render_timer);self.render_timer=None
        self.steps.clear();self.stop_thinking()

    def start_thinking(self):
        """The Assistant's name and moving dots while the answer is being found."""
        self.output.configure(state='normal')
        self.output.mark_set('thinking','end-1c');self.output.mark_gravity('thinking','left')
        self.output.insert('end',NAME+'\n',('who',));self.output.insert('end','●\n',('thinking',))
        self.output.configure(state='disabled');self.output.see('end')
        self.thinking=1;self.think_timer=self.desktop.root.after(350,self.think)

    def think(self):
        self.think_timer=None
        if self.closed or self.thinking is None:return
        self.thinking=self.thinking%3+1
        self.output.configure(state='normal')
        self.output.delete('end-2l linestart','end-1c');self.output.insert('end',' '.join('●'*self.thinking)+'\n',('thinking',))
        self.output.configure(state='disabled')
        self.think_timer=self.desktop.root.after(350,self.think)

    def stop_thinking(self):
        if self.think_timer:self.desktop.root.after_cancel(self.think_timer);self.think_timer=None
        if self.thinking is None:return
        self.thinking=None
        if not self.output.winfo_exists():return
        self.output.configure(state='normal');self.output.delete('thinking','end-1c');self.output.configure(state='disabled')

    # --- asking -------------------------------------------------------------------------------------------------

    def attach_incident(self,window_id,description):
        """D-064: the next questions are about this incident (from Ask the Assistant on Incidents) until Remove."""
        self.incident=window_id
        self.about.set(f'Asking about {description}. Answers use its recorded facts.')
        self.about_row.grid(padx=self.pad)

    def clear_incident(self):
        self.incident=None;self.about.set('')
        if self.about_row.winfo_exists():self.about_row.grid_remove()

    def ask_question(self,question,*,include=False):
        if include and self.incident is None:
            raise ValueError('Open an incident on Incidents and press Ask the Assistant first')
        self.question.delete(0,'end');self.question.insert(0,question)
        self.submit()

    def submit(self):
        if self.busy:return
        self.desktop.service.security.authorize(self.desktop.token,'chat.read')
        question=self.question.get().strip()
        if not question or len(question)>1000:raise ValueError('Enter a question of 1–1000 characters')
        selected=(self.incident,) if self.incident else ()
        self.flush()  # an earlier answer still being written out is shown in full first
        self.busy=True;self.ask.configure(state='disabled');self.status.set('Looking it up…')
        self.show_user(question);self.question.delete(0,'end');self.show_hint();self.start_thinking()
        self.token=self.desktop.token;self.outbox=queue.Queue(maxsize=1);self.asked=question
        threading.Thread(target=query_worker,args=(self.desktop.service.data,self.token,question,selected[0] if selected else None,
                                                   self.outbox,tuple(self.history)),daemon=True).start()
        self.timer=self.desktop.root.after(100,self.check)

    def check(self):
        self.timer=None
        if self.closed:return
        try:kind,result=self.outbox.get_nowait()
        except queue.Empty:
            self.timer=self.desktop.root.after(100,self.check);return
        self.busy=False;self.ask.configure(state='normal');self.stop_thinking()
        if self.token!=self.desktop.token:return
        try:self.desktop.service.security.authorize(self.token,'chat.read')
        except AuthenticationError:
            self.desktop.token=None;self.desktop.show_login();return
        if kind=='auth':self.desktop.show_login();return
        if kind=='error':
            self.status.set('Help failed. Monitoring continues.')
            self.say('Sorry, something went wrong and I could not answer. Monitoring continues.');return
        seconds=f"{result['elapsed_ms']/1000:.1f} s"
        # D-063: plain words; the help version and status code stay in the audit record of each question.
        self.status.set(f"Written by the local model from {len(result['sources'])} reviewed help source(s) and checked · {seconds}"
                        if result.get('generated') else f"{STATUS_WORDS.get(result['status'],result['status'])} · {seconds}")
        report=result.get('report')
        self.export_button.configure(state='normal' if report else 'disabled')
        if not report:self.export_row.grid_remove()
        self.report=report
        # D-065: without the model the reply is one plain sentence; the matched help topics are no longer shown.
        # D-074: the sources of a written answer open from the "Sources" link under it.
        generated=bool(result.get('generated'))
        caption='Written by the local model from reviewed help, and checked' if generated else CAPTIONS.get(result['status'])
        shown=[s for s in result['sources']] if generated else ()
        self.say(result['answer'],None if report else caption,shown)
        if result['status'] in ('ANSWERED','GROUNDING_FALLBACK'):
            # D-048: kept for follow-up questions in this chat only; New chat and sign-out forget it.
            self.history=[*self.history,(self.asked,result['answer'][:2000])][-3:]
        if report:self.add_report(report)

    def show_report(self,report):
        """A periodic summary (D-028), shown as a report answer is and exportable the same way."""
        self.status.set('Periodic summary · from the local databases, not the model')
        self.say(report['text']);self.add_report(report)

    def export_report(self):
        if not self.report:raise ValueError('Ask for a report first, for example: Summarise detections from the last 7 days')
        self.desktop.service.security.authorize(self.desktop.token,'reports.export')
        destination=filedialog.askdirectory(parent=self.desktop.root,mustexist=True,title=EXPORT_FOLDER_TITLE)
        if not destination:return
        result=self.desktop.service.export_report(self.desktop.token,self.report['query'],destination,
                                                  fmt=REPORT_FORMATS[self.report_format.get()],verification=False)
        self.desktop.notice.set('Report saved: '+result['file']+'.'
                                +('' if self.desktop.context['role']=='admin' else ' It holds the summary only.'))

    def close(self):
        self.closed=True
        for name in ('timer','reflow_timer','render_timer','think_timer'):
            if getattr(self,name):
                try:self.desktop.root.after_cancel(getattr(self,name))
                except tk.TclError:pass
                setattr(self,name,None)
        self.steps.clear();self.thinking=None
        self.bubbles=[];self.answers={};self.empty=None  # widgets of a closed panel are not kept
        # The bounded daemon worker may finish, but no late result can reach another session.
        self.token=None;self.outbox=None
