"""D-048: checks a model-written answer against the sources it was given before anyone sees it.

The checks are mechanical, so they catch invented numbers, actions, commands, links and vocabulary,
not every misleading sentence; the reviewed sources are always shown under the answer.
"""
import json
import re

MAX_ANSWER=900
# Actions a user could take on the model's word; each must appear in a source, not only in the question.
ACTIONS=('delete','disable','turn off','uninstall','install','download','format','kill','terminate','end task',
         'restart','reboot','registry','command prompt','cmd','powershell','vssadmin','run','execute','pay',
         'decrypt','restore','email','telegram','password','trust','resume','pause','stop monitoring')
# Telling the user to do one of these needs a person's judgement, never a small model's wording.
DESTRUCTIVE=('delete','remove','erase','wipe','format','uninstall','reinstall','reset','disable','turn off','kill',
             'terminate','pay')
ADDRESSED=re.compile(r"^\s*(?:yes|no)\s*[,!.]|\byou\b|\byour\b|\blet's\b",re.I)
# Function words and connectives carry no claim, so they need no source.
STOP=frozenset('a an the is are was were be been being it its this that these those to of for in on at by with from as '
               'and or but not no if then so than too very can could will would should may might must do does did done '
               'has have had having i you your we our they them their he she his her me my what which who whom whose '
               'when where why how all any both each few more most other some such only own same just also there here '
               'into onto over under about after before again once up down out off yes ok okay please sure '
               'because due through via use used using like whether otherwise however therefore thus while still '
               'means mean meaning certain specific example instance way ways able need needs needed'.split())
SENTENCE=re.compile(r'(?<=[.!?])\s+')
LIST_MARKER=re.compile(r'(?:(?<=\s)|^)\(?[1-9][.)](?=\s)')


def stem(word):
    for suffix in ('ations','ation','ings','ing','ies','ied','ed','es','s','ly'):
        if len(word)>len(suffix)+3 and word.endswith(suffix):
            word=word[:-len(suffix)];break
    return word.rstrip('e') if len(word)>4 else word  # pause, pauses, paused and pausing all give "paus"


def words(text):
    tokens=re.findall(r'[a-z]+',re.sub(r"'s\b|n't\b",'',text.casefold()))
    return [stem(w) for w in tokens if w not in STOP and len(w)>2]


def verb(word):
    """A pattern for a verb's own forms (delete, deletes, deleted, deleting), not its nouns (deletion)."""
    if ' ' in word:return r'\b'+re.escape(word)+r'\b'
    base=word[:-1] if word.endswith('e') else word
    return r'\b'+re.escape(base)+r'(?:e|es|ed|ing|s)?\b'


def numbers(text,*,percent=False):
    """The numbers in a text, normalised; with percent, "90.9%" also stands for 0.909."""
    found=set()
    for match in re.finditer(r'(\d[\d,]*(?:\.\d+)?)(\s*%)?',LIST_MARKER.sub('',text)):
        value=match.group(1).rstrip('.').replace(',','')
        found.add(value.rstrip('0').rstrip('.') if '.' in value else value)
        if percent and match.group(2):found.add(f'{float(value)/100:.4f}'.rstrip('0').rstrip('.'))
    return found


def unstated(answer,evidence):
    """Numbers in the answer that the evidence does not state, in any of their written forms; list markers are not claims."""
    stated=numbers(evidence)
    return {n for n in re.findall(r'\d[\d,]*(?:\.\d+)?\s*%?',LIST_MARKER.sub('',answer)) if not numbers(n,percent=True)&stated}


def parse(raw,allowed,maximum):
    """The reply as (answer, ids), or a ValueError naming what is wrong with its shape."""
    if not isinstance(raw,str) or len(raw)>8192:raise ValueError('reply')
    result=json.loads(raw)
    if not isinstance(result,dict) or set(result)!={'answer','source_ids'}:raise ValueError('schema')
    answer,ids=result['answer'],result['source_ids']
    if not isinstance(answer,str) or len(answer)>MAX_ANSWER:raise ValueError('answer')
    if not isinstance(ids,list) or len(ids)>maximum or any(not isinstance(i,str) or i not in allowed for i in ids):
        raise ValueError('citation')
    if len(set(ids))!=len(ids):raise ValueError('citation')
    return answer.strip(),ids


def check(answer,provided,cited,question,*,support=0.75,shortest=4):
    """(answer to show, sources it rests on, names of failed checks), checked against every passage the model was given.

    The question is not evidence: a user (or text pasted into the question) could otherwise supply the words and
    numbers of any claim and have it shown as a checked answer. Only the passages count.
    Sentences whose words those passages do not support are dropped. The answer fails if it is too short, invents
    numbers, actions, links or code, tells the user to destroy something, or if no more than half of it is supported.
    The sources shown are the ones cited plus any passage a kept sentence draws on, so nothing used goes unshown."""
    if not answer:return answer,list(cited),[]
    failed=[]
    sources=' '.join(s['text']+' '+s.get('title','') for s in provided)
    if len(re.findall(r'[A-Za-z]+',answer))<shortest:failed.append('too_short')
    if unstated(answer,sources):failed.append('numbers')
    stated=' '+sources.casefold()+' '
    lowered=' '+answer.casefold()+' '
    if any(re.search(r'\b'+re.escape(stem(a)),lowered) and not re.search(r'\b'+re.escape(stem(a)),stated) for a in ACTIONS):
        failed.append('actions')
    if re.search(r'https?://|www\.|`|[a-z]:\\|\\\\',answer,re.I):failed.append('links_or_code')
    sentences=[s for s in SENTENCE.split(answer) if s.strip()]
    if any(ADDRESSED.search(s) and any(re.search(verb(d),s,re.I) for d in DESTRUCTIVE) for s in sentences):
        failed.append('advice')
    known=set(words(sources))
    kept=[s for s in sentences if not words(s) or sum(w in known for w in words(s))/len(words(s))>=support]
    if len(kept)*2<=len(sentences):failed.append('unsupported_wording')
    used=list(cited)
    for sentence in kept:
        content=words(sentence)
        if not content:continue
        best=max(provided,key=lambda s:sum(w in set(words(s['text']+' '+s.get('title',''))) for w in content))
        if best not in used:used.append(best)
    return ' '.join(kept),[s for s in provided if s in used],failed
