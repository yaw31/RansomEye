"""What the Assistant answers at all (D-073): a topic check before the model is asked, and fixed replies to small talk.

Before D-073 the only test was whether a question shared one word with the help text. "How do I change my Gmail
password?" shares "password", so the model was asked and RansomEye's own reset steps were shown as the answer.
The check here is mechanical too, so it is a filter, not a judgement of meaning: what passes it is still answered
only from reviewed text and still checked (grounding.py).
"""
import re

from . import grounding
from .knowledge import ADMIN_TEXT, ENTRIES, STOP

# D-100 (user, 7 December): shorter, with questions to try instead of "I have no reviewed help".
REFUSAL = ('That is outside what I can help with: I answer questions about RansomEye on this computer. Try "Why was '
           'this flagged?" from an incident, "Is any program paused?" or "Summarise detections from the last 7 days".')
ABOUT = ("I'm the RansomEye Assistant. You can ask me four kinds of question. How RansomEye works: \"What does Suspicious "
         "mean?\" or \"How do I export a report?\". What is true on this computer now: \"Is monitoring running?\" or \"Is any "
         "program paused?\". Recorded incidents: \"What was the last incident?\" or, from an incident, \"Why was this "
         "flagged?\". Reports: \"Summarise detections from the last 7 days\". I cannot take actions or change settings, and "
         "I do not answer questions that are not about RansomEye.")
GREETING = "Hello. I'm the RansomEye Assistant. Ask me about alerts, incidents, pausing, monitoring or reports on this computer."
THANKS = "You're welcome."

# Other products and subjects that share words with the help text ("password", "export", "pause", "monitor").
OTHER = re.compile(r"\b(?:gmail|hotmail|yahoo|outlook|excel|powerpoint|onedrive|chrome|firefox|safari|youtube|facebook|"
                   r"instagram|whatsapp|tiktok|netflix|spotify|discord|photoshop|android|iphone|ipad|macos|linux|ubuntu|"
                   r"wi-?fi|router|printer|bitcoin|cryptocurrenc(?:y|ies)|homework|assignment|essay|weather|recipe|"
                   r"website|browser|cpu|gpu|temperature)\b|"
                   r"\b(?:windows|microsoft|google|apple|bank|facebook)\s+(?:password|account|login|pin)\b|"
                   # Installing or updating software is general computer help; RansomEye has no such function to explain.
                   # ("download" is not here: people say "download the report" for an export.)
                   r"\b(?:install|uninstall|reinstall|upgrade)(?:s|ing)?\b", re.I)
# Words that name no subject. A question made only of these and help vocabulary is about RansomEye.
GENERAL = frozenset('''
    computer pc laptop machine device screen window button page tab menu click press open close find see show look
    check work works working happen happens happened happening problem issue wrong error fix help need want know tell
    give get got make made use used using thing things something anything everything nothing possible best better good
    bad safe sure really actually quickly easily still now today currently right moment time times long many much
    often new old first next last latest other another same different way ways kind kinds type types mean means
    meaning called name named exactly just only also even ever never always already yet again more less most least
    very too quite bit lot here there then than into onto over under before after during while because since until
    one two three some few several each every both either neither own myself yourself going come comes came take
    takes took put keep kept let lets seems looks try tried trying able unable please thanks thank hello'''.split())
# Malay and everyday Malaysian English function words, so "Apa maksud Suspicious?" is judged by "Suspicious".
MALAY = frozenset('''apa maksud maksudnya macam mana bagaimana kenapa mengapa bila siapa berapa boleh tak tidak ada
    saya aku kita kami awak anda ini itu yang dan atau untuk dengan dari pada ke di dalam akan sudah telah belum
    kena nak mahu perlu jadi lah kah pun sahaja saja juga tolong whats wats wat pls plz'''.split())


def _vocabulary():
    text = ' '.join(f'{title} {body}' for _, title, _, body in ENTRIES) + ' ' + ' '.join(ADMIN_TEXT.values())
    return frozenset(grounding.words(text)) | frozenset(re.findall(r'[a-z0-9]+', text.casefold()))


VOCABULARY = _vocabulary()


def terms(question):
    """The words of a question that could name a subject."""
    return [t for t in re.findall(r"[a-z][a-z0-9.']*", question.casefold().replace("'s", ''))
            if len(t) > 2 and t not in STOP and t not in GENERAL and t not in MALAY]


def known(term):
    return term in VOCABULARY or grounding.stem(term) in VOCABULARY or term.rstrip('.').endswith('.exe')


def in_scope(question):
    """Whether a help question is about RansomEye: it names no other product, and its subject words are mostly
    words of the reviewed help."""
    if OTHER.search(question):
        return False
    found = terms(question)
    familiar = [t for t in found if known(t)]
    foreign = [t for t in found if not known(t)]
    return bool(familiar) and len(foreign) < len(familiar)


def titled(question, source):
    """Whether a help entry's title names a subject word of the question."""
    title = set(grounding.words(source.get('title', ''))) | set(re.findall(r'[a-z0-9]+', source.get('title', '').casefold()))
    return any(t in title or grounding.stem(t) in title for t in terms(question))


def small_talk(question):
    """A fixed reply to a greeting, thanks or "what can you do?", else None."""
    text = re.sub(r"[^a-z' ]", ' ', question.casefold()).strip()
    text = ' '.join(text.split())
    if re.fullmatch(r"(?:hi|hello|hey|helo|hai|salam|good (?:morning|afternoon|evening))(?: there| assistant| ransomeye)?", text):
        return GREETING
    if re.fullmatch(r"(?:ok |okay )?(?:thanks|thank you|thank u|tq|terima kasih)(?: a lot| very much| so much)?", text):
        return THANKS
    if re.fullmatch(r"(?:help|help me|menu|what can you do|what do you do|what can i ask(?: you)?|who are you|what are you|"
                    r"how can you help(?: me)?|what can you help(?: me)? with|what is this|what is this assistant)", text):
        return ABOUT
    return None
