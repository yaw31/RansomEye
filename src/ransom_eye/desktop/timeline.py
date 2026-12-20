"""D-101 (user, 7 December): an incident's story in one place, in time order.

"How the other user know the program is resume?" The facts were on three pages: the pause on Response, the request
in the drawer, the review on Review. The incident detail now lists them as one timeline for every role: detected,
paused (automatically or by whom), resume requested (by whom), resumed or ended (by whom), and the review. Standard
users see the review's status, not its private notes (D-052).
"""
from datetime import datetime, timezone

VERIFY_ACTOR = 'automatic-verification'  # response.live.VERIFY_ACTOR: RansomEye's own pause check (D-010)
REVIEW_WORDS = {'OPEN': 'Open', 'ACKNOWLEDGED': 'Acknowledged', 'CLOSED': 'Closed'}
NOTE_SHOWN = 120


def moment(value):
    """A recorded time (ISO text or epoch seconds) as an aware datetime, or None."""
    if isinstance(value, (int, float)) and not isinstance(value, bool):
        return datetime.fromtimestamp(value, timezone.utc)
    try:
        parsed = datetime.fromisoformat(str(value).replace('Z', '+00:00'))
    except ValueError:
        return None
    return parsed if parsed.tzinfo else parsed.replace(tzinfo=timezone.utc)


def who(actor):
    return "RansomEye's own check" if actor == VERIFY_ACTOR else (actor or 'an administrator')


def events(incident, request=None, outcome=None, reviews=(), review_status=None):
    """[(datetime or None, text)] in time order; events without a time (an exit, a review status) come last."""
    state = incident.get('operational_state')
    program = ((incident.get('paused') or {}).get('name') or (incident.get('candidate') or {}).get('name')
               or ((incident.get('attribution') or {}).get('candidate') or {}).get('process_name'))
    if program and ('\\' in program or '/' in program):
        program = program.replace('/', '\\').rsplit('\\', 1)[-1]
    found = [(moment(incident.get('timestamp')), f'Rated {state}' + (f', {program} writing the most' if program else ''))]
    if outcome:
        how = ('Paused automatically by RansomEye' if outcome.get('how') == 'automatic'
               else f"Paused by {who(outcome.get('paused_by'))}")
        found.append((moment(outcome.get('paused_at')), how))
    if request:
        found.append((moment(request.get('requested_at')), f"{request['requested_by']} asked to resume it"))
        if request.get('status') == 'DECLINED':
            found.append((moment(request.get('decided_at')), f"Request declined by {who(request.get('decided_by'))}"))
    if outcome and outcome.get('then') in ('resumed', 'ended'):
        verb = 'Resumed' if outcome['then'] == 'resumed' else 'Ended'
        found.append((moment(outcome.get('at')), f"{verb} by {who(outcome.get('by'))}"
                      + (': it can run again' if verb == 'Resumed' else ': it cannot run again')))
    elif outcome and outcome.get('then') == 'exited':
        found.append((None, 'The program is no longer running'))
    for review in reviews:
        note = ' '.join(str(review.get('note') or '').split())
        note = note if len(note) <= NOTE_SHOWN else note[:NOTE_SHOWN - 1] + '…'
        found.append((moment(review.get('updated_at')),
                      f"Review {REVIEW_WORDS.get(review.get('status'), review.get('status'))} by {review.get('actor')}"
                      + (f': "{note}"' if note else '')))
    if not reviews and review_status:
        found.append((None, f'Review: {review_status}'))
    timed = sorted((item for item in found if item[0] is not None), key=lambda item: item[0])
    return timed + [item for item in found if item[0] is None]


def lines(found, day=None):
    """One line per event: the local time (with the date when it is not the incident's day) and what happened."""
    out = []
    for when, text in found:
        if when is None:
            out.append(f'• {text}')
            continue
        local = when.astimezone()
        stamp = local.strftime('%H:%M:%S') if day is None or local.date() == day else local.strftime('%Y-%m-%d %H:%M')
        out.append(f'{stamp} · {text}')
    return out
