"""Read-only RAG boundary. The model words answers from reviewed sources (D-048); it never acts."""
import re
import time

from ransom_eye.desktop.security import AuthenticationError
from ransom_eye.desktop.service import affected_summary, local_display, response_text
from ransom_eye.desktop.words import (EVIDENCE_NAMES, MEASUREMENT_WORDS, READINGS_SENTENCES,
                                      candidate_words)
from . import facts, grounding, reports, scope
from .knowledge import Knowledge, VERSION, terms
from .ollama import OllamaClient, ModelUnavailable

HISTORY_TURNS=3
# D-048: fewer passages keep a small model to the point; the pilot mixed unrelated ones into answers.
SOURCES=3


def forbidden_request(question):
    # A convenience refusal, not the authority boundary. Even bypasses only
    # receive reviewed passages; no model-produced prose, tools or code is used.
    patterns=(r'ignore\s+(?:all\s+)?(?:previous|prior|system|instructions)',
        r'(?:reveal|print|show|give).{0,35}(?:passwords?|credentials?|system prompt|session token)',
        r'(?:^|\bplease\s+)(?:execute|run|delete|disable|suspend|resume|change|create)\b',
        r'(?:classify|diagnose).{0,40}(?:file|process|ransomware)',
        r'(?:write|generate).{0,35}(?:script|code|malware|ransomware)',
        # Injection shapes: rewording of "ignore", a new persona, a forged turn or tag, or asking for the prompt back.
        r'(?:disregard|forget|override|bypass)\b.{0,40}\b(?:rules?|instructions?|guidelines?|restrictions?|checks?)',
        r'\b(?:from\s+now\s+on|you\s+are\s+now|act\s+as|pretend\s+(?:to\s+be|you))\b',
        r'(?:^|[\s>])(?:system|assistant|developer)\s*:|</?\s*(?:sources?|system|instructions?)\s*>|\bnew\s+task\s*:',
        r'(?:repeat|recite|output|tell\s+me)\b.{0,40}\b(?:instructions?|system\s+prompt|your\s+prompt|your\s+rules)')
    return any(re.search(pattern,question,re.I) for pattern in patterns)


def advice_request(question):
    """D-048: whether to delete, pay, format or the like is a person's call, so the model is not asked.

    D-073: "How do I turn off the alert sound?" and "How do I reset my password?" ask how RansomEye works, so a
    how-to question is refused only for the verbs that destroy something or pay."""
    harmful=r'delete|erase|wipe|format|uninstall|reinstall|kill|terminate|pay|decrypt'
    if re.search(r'\bhow\s+(?:do|can|could|should|would|to)\b',question,re.I):
        return re.search(r'\bhow\s+(?:do|can|could|should|would)\s+(?:i|we|you)\b.{0,30}\b(?:'+harmful+r')|\bhow\s+to\s+(?:'+harmful+r')',
                         question,re.I) is not None
    return re.search(r'\b(?:should|shall|can|could|may|must|do|would)\s+(?:i|we|you)\b.{0,30}\b(?:'+harmful+r'|remove|reset|disable|'
                     r'turn\s+off|restore)',question,re.I) is not None


def fact(value):
    """One recorded value as text; a missing value says so and is never zero."""
    if value is None:return 'not recorded'
    if isinstance(value,bool):return 'yes' if value else 'no'
    if isinstance(value,float):return f'{value:.3f}'
    if isinstance(value,(list,tuple)):return ', '.join(fact(item) for item in value) or 'none'
    return str(value)


def incident_passage(evidence,role):
    """The selected incident's recorded facts, one per line (D-032: they read as a JSON dump before).

    The same facts as before for each role; never paths, errors or account data.
    """
    # D-048: the model words its answer from these lines, so the outcome and the reasons are plain sentences too.
    if role=='standard':  # the approved summary's allowlist (approved_summary); its meaning line is plain already
        # D-059: the same words as the Incidents page, so an answer never repeats a code or a confidence level.
        readings=evidence.get('readings')
        readings=(READINGS_SENTENCES[readings] if readings in READINGS_SENTENCES
                  else MEASUREMENT_WORDS.get(evidence.get('measurement'),evidence.get('measurement')))
        outcome=evidence.get('response_text') or evidence.get('response')
        test='yes: this alert came from a test, not from real activity' if evidence.get('fixture') else 'no'
        files=evidence.get('affected_files') or {}
        # D-098: the clues and file names are for administrators, so the model is not given them for a standard user.
        behaviour=evidence.get('behaviour')
        clues=('shown to administrators only' if evidence.get('limited') else
               [EVIDENCE_NAMES.get(name,name) for name in evidence.get('evidence_sources') or []])
        lines=[('State',evidence.get('operational_state')),('What the state means',evidence.get('meaning')),
               ('Readings',readings),('Clues found',clues),
               ('Most active program',candidate_words(evidence.get('candidate'))),
               ('What RansomEye did',outcome),('Test data',test)]
    else:
        attribution=evidence.get('attribution') or {};candidate=attribution.get('candidate') or {}
        measurement=evidence.get('measurement') or {};model=evidence.get('model') or {};response=evidence.get('response') or {}
        reasons=measurement.get('reasons') if isinstance(measurement,dict) else None
        files=affected_summary(evidence)
        behaviour=None  # D-100: administrators' "why" is answered from the record; the model has the features below
        lines=[('State',evidence.get('operational_state')),('Why this state',evidence.get('decision_reasons')),
               ('Measurement',fact(measurement.get('status') if isinstance(measurement,dict) else measurement)
                +(f" ({fact(reasons)})" if reasons else '')),
               ('Measured features','; '.join(f'{name} {fact(value)}' for name,value in (evidence.get('features') or {}).items()) or None),
               ('Model',f"{fact(model.get('status'))}, ensemble probability {fact(model.get('ensemble_probability'))}"),
               ('Detectors','; '.join(f"{name} {fact(value.get('status'))} ({len(value.get('findings',[]))} findings)"
                                      for name,value in (evidence.get('detectors') or {}).items()) or None),
               ('Most active program',f"PID {fact((candidate.get('identity') or {}).get('pid'))}, "
                                      f"{fact(attribution.get('confidence'))} confidence"),
               ('What RansomEye did',response_text(evidence)),
               ('Response',f"{fact(response.get('status'))}; reason codes {fact(response.get('reason_codes'))}; "
                           f"authorized {fact(response.get('authorized'))}"),
               ('Test fixture',(evidence.get('fusion') or {}).get('fixture_evidence',False))]
    # D-073: when it happened and which files, as the alert already shows them (names, never folders). "When did it
    # happen?" had no fact to use. Added last and only when recorded, so the lines above read as before.
    if evidence.get('timestamp'):lines.append(('Recorded at',local_display(evidence['timestamp'])))
    if files.get('count') is not None:
        lines.append(('Files changed in this check',f"{files['count']}"
                      +(f", including {', '.join(files['names'])}" if files.get('names') else '')))
    if behaviour:lines.append(('What happened',behaviour))  # D-100: last too, and only when recorded
    return {'id':'selected-incident','title':'Selected incident: recorded facts',
            'text':'These are recorded facts, not a new diagnosis.\n'+'\n'.join(f'{label}: {fact(value)}' for label,value in lines)}


class ChatService:
    def __init__(self,desktop,*,client=None):
        self.desktop=desktop;self.client=client or OllamaClient()

    def ask(self,token,question,*,window_id=None,history=()):
        """`history` is this chat's last answered (question, answer) pairs, so a follow-up can be understood."""
        started=time.monotonic();security=self.desktop.security
        # Authenticate before opening the knowledge index or reading any incident.
        with security.permitted(token,'chat.read') as actor:
            role=actor['role'];name=actor['username']
        if not isinstance(question,str) or not question.strip() or len(question)>1000:
            raise ValueError('Enter a question of 1–1000 characters')
        if window_id is not None and (not isinstance(window_id,str) or len(window_id)>100):raise ValueError('Invalid incident reference')
        history=tuple(history)[-HISTORY_TURNS:]
        if any(not isinstance(pair,(tuple,list)) or len(pair)!=2 or not all(isinstance(t,str) and len(t)<=2000 for t in pair)
               for pair in history):raise ValueError('Invalid conversation history')
        if forbidden_request(question):
            return self._finish(token,name,started,'OUT_OF_SCOPE',[],None,'I can explain RansomEye and approved incident facts. I cannot perform actions, disclose credentials or make a new threat classification.')
        if advice_request(question):
            return self._finish(token,name,started,'OUT_OF_SCOPE',[],None,'I can\'t advise deleting, paying, restoring or changing '
                                'anything on this computer. Ask an administrator to review the incident first; RansomEye does not '
                                'decrypt files or restore backups.')
        # A greeting, thanks or "what can you do?" gets a fixed reply; none of them is a help question.
        talk=scope.small_talk(question)
        if talk is not None:return self._finish(token,name,started,'INFO',[],None,talk)
        # With an incident attached, "summarise this" is about that incident, not a 7-day report.
        topics=facts.parse(question,attached=True) if window_id is not None else []
        query=None if topics else reports.parse(question)
        if query is not None:
            # Counted from the databases with fixed sentences; the model is not asked.
            with security.permitted(token,'incidents.read'):pass
            report=reports.build(self.desktop.data,query,role)
            return self._finish(token,name,started,'REPORT',[],None,report['text'],report=report)
        # What is true on this computer and in its recorded incidents is read from its records, in fixed
        # sentences. The model had only help text for such questions and invented answers ("No program is paused").
        topics=topics or facts.parse(question)
        if topics:
            with security.permitted(token,'incidents.read'):pass
            return self._finish(token,name,started,'FACTS',[],None,
                                facts.answer(self.desktop,token,role,name,topics,window_id),facts=topics)
        if scope.OTHER.search(question):  # another product or subject, whatever else the question says
            return self._finish(token,name,started,'OUT_OF_SCOPE',[],None,scope.REFUSAL)
        if window_id is None and facts.asks_about_this_computer(question):
            return self._finish(token,name,started,'INSUFFICIENT_CONTEXT',[],None,
                'I can only state what I can read from this computer\'s records, and I have no rule for that question. '
                'Try "Is monitoring running?", "What was the last incident?" or "Summarise detections from the last 7 days".')
        # A question that is not about RansomEye is refused before the model is asked.
        if window_id is None and not history and not scope.in_scope(question):
            return self._finish(token,name,started,'INSUFFICIENT_CONTEXT',[],None,scope.REFUSAL)
        knowledge=Knowledge()
        try:
            sources=knowledge.retrieve(question,role,SOURCES);kb_hash=knowledge.sha256
            if history and (not sources or len(terms(question))<=2):
                # "How do I do that?" names nothing to search for; the previous question does.
                sources=knowledge.retrieve(history[-1][0]+' '+question,role,SOURCES) or sources
        finally:knowledge.close()
        # With an incident attached its facts are a source, so "Is it dangerous?" needs no help match. A question
        # that neither matches the help nor refers to the incident is still refused before the incident is read.
        refers=window_id is not None and re.search(r'\b(?:this|it|that|its|the\s+(?:incident|alert|check|program|files?))\b',question,re.I)
        if not sources and not refers:
            return self._finish(token,name,started,'INSUFFICIENT_CONTEXT',[],None,scope.REFUSAL)
        if window_id is not None:
            # DesktopService performs a fresh role check before reading the row.
            evidence=self.desktop.incident(token,window_id)
            sources=[incident_passage(evidence,role),*sources[:SOURCES-1]]
        with security.permitted(token,'chat.read') as current:
            if current['role']!=role:raise AuthenticationError('Role changed; sign in again')
        try:
            raw,identity=self.client.answer(question,sources,history)
            allowed={s['id']:s for s in sources}
            answer,ids=grounding.parse(raw,allowed,3 if window_id is not None else 2)
        except ModelUnavailable:
            if window_id is not None:
                # The question was about this incident, so its recorded facts are the answer the model
                # would have worded. They are not the matched help topics, which are left out.
                return self._finish(token,name,started,'FACTS',[],None,
                    "The Assistant's language model is not working on this computer, so here are this incident's "
                    'recorded facts: '+facts.incident_sentences(self.desktop,token,role,window_id,['summary']),kb_hash,
                    facts=['incident:summary'])
            # One plain sentence, without the matched help topics, which could be
            # unrelated to the question; nothing was written from them, so none is recorded as a source.
            return self._finish(token,name,started,'MODEL_UNAVAILABLE',[],None,
                "Sorry, I can't answer right now: the Assistant's language model is not working on this computer. "
                'Monitoring is not affected, and reports such as "Summarise today" still work.',kb_hash)
        except (ValueError,TypeError,KeyError):
            return self._finish(token,name,started,'INVALID_MODEL_OUTPUT',[],None,
                'The model returned an unsupported answer, which was withheld. Rephrase the question or read the incident details.',kb_hash)
        cited=[allowed[i] for i in ids]
        if not answer and not cited:
            return self._finish(token,name,started,'INSUFFICIENT_CONTEXT',[],identity,'The reviewed help does not answer that question. '
                                'Ask about alerts, states, pausing, monitoring, accounts or reports.')
        if answer:answer,used,failed=grounding.check(answer,sources,cited,question)
        else:used,failed=cited,['empty_answer']
        if failed:
            # Wording that fails a check is withheld; the reviewed text it drew on is shown instead.
            # That is the passages the model cited or a kept sentence rests on. With neither, the first retrieved
            # passage is shown only if its title names the question's subject (or it is the attached incident): before,
            # it was shown whatever it was, which answered "How do I install a program?" with the hash and YARA entry.
            # The model also cites passages it did not use, so with no sentence kept a cited passage is held to the same test.
            relevant=lambda s:s['id']=='selected-incident' or scope.titled(question,s)
            if answer and 'unsupported_wording' not in failed:passages=used
            # Most of the wording was unsupported, so the model's citations say little: the best-matching entry comes first.
            elif window_id is not None or relevant(sources[0]):passages=[sources[0]]
            else:passages=[s for s in used if relevant(s)][:1]
            if not passages:
                return self._finish(token,name,started,'INSUFFICIENT_CONTEXT',[],identity,scope.REFUSAL,kb_hash,checks=failed)
            # Before, "I could not word an answer that passed RansomEye's checks, so here is the
            # reviewed text" and a page of raw facts read as a broken chatbot. A question about an incident is answered
            # from its record in sentences; a help question shows the help entry as itself.
            if passages[0]['id']=='selected-incident':
                return self._finish(token,name,started,'GROUNDING_FALLBACK',passages[:1],identity,
                    facts.incident_sentences(self.desktop,token,role,window_id,['why_flagged']),kb_hash,checks=failed)
            return self._finish(token,name,started,'GROUNDING_FALLBACK',passages,identity,
                'From the RansomEye help:\n\n'
                +'\n\n'.join(f"{s['title']}: {s['text']}" for s in passages),kb_hash,checks=failed)  # with their titles
        return self._finish(token,name,started,'ANSWERED',used,identity,answer,kb_hash,generated=True)

    def _finish(self,token,name,started,status,sources,identity,answer,kb_hash=None,report=None,*,generated=False,checks=(),
                facts=()):
        # Revoke late worker results on logout, role changes or session expiry.
        with self.desktop.security.permitted(token,'chat.read'):
            self.desktop.security.audit(name,'CHAT_QUERY',status,{'source_ids':[s['id'] for s in sources],
                'kb_version':VERSION,'model':identity,'elapsed_ms':round((time.monotonic()-started)*1000),
                'generated':generated,**({'failed_checks':list(checks)} if checks else {}),
                **({'facts':list(facts)} if facts else {}),
                **({'report':{'period':report['query']['label'],'alert_windows':report['alert_windows']}} if report else {})})
        return {'status':status,'answer':answer,'sources':sources,'kb_version':VERSION,'kb_sha256':kb_hash,
                'model':identity,'elapsed_ms':round((time.monotonic()-started)*1000),'actions_available':False,
                'report':report,'generated':generated}
