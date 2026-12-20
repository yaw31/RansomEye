"""Human workflow metadata; never a detector verdict or corpus adjudication."""
import hashlib
import json

STATES = ('OPEN', 'ACKNOWLEDGED', 'CLOSED')
TRANSITIONS = {'OPEN': {'OPEN', 'ACKNOWLEDGED'},
               'ACKNOWLEDGED': set(STATES), 'CLOSED': {'CLOSED', 'OPEN'}}


def key(window_id):
    return 'incident_review:' + hashlib.sha256(window_id.encode('utf-8')).hexdigest()


def load(db, window_id, evidence_sha256):
    row = db.execute('SELECT value FROM settings WHERE key=?', (key(window_id),)).fetchone()
    if not row:
        return {'window_id': window_id, 'evidence_sha256': evidence_sha256,
                'status': 'OPEN', 'revision': 0, 'updated_at': None}
    value = json.loads(row[0])
    if (value['window_id'] != window_id or value['evidence_sha256'] != evidence_sha256
            or value['status'] not in STATES or type(value['revision']) is not int or value['revision'] < 1):
        raise ValueError('Incident review binding is invalid; original evidence must be preserved')
    return value


def next_state(current, expected_revision, status, note, now):
    if type(expected_revision) is not int or expected_revision < 0:
        raise ValueError('Invalid review revision')
    if current['revision'] != expected_revision:
        raise ValueError('Incident review changed. Reload before saving; your draft has been retained.')
    if not isinstance(status, str) or status not in STATES:
        raise ValueError('Unknown review status')
    if status not in TRANSITIONS[current['status']]:
        raise ValueError('Acknowledge an open incident before closing it; reopen a closed incident before acknowledging it again')
    if (not isinstance(note, str) or not 1 <= len(note.strip()) <= 2000
            or len(note) > 4000 or any(ord(c) < 32 and c not in '\n\r\t' for c in note)):
        raise ValueError('Enter a review note of 1–2000 characters without control characters')
    value = {**current, 'status': status, 'revision': current['revision'] + 1, 'updated_at': now}
    event = {**value, 'review_key': key(current['window_id']), 'previous_status': current['status'],
             'note': note.strip()}
    return value, event


def history(db, current, before=None):
    if before is not None and (type(before) is not int or before < 1):
        raise ValueError('Invalid review history cursor')
    rows = db.execute('''SELECT actor, detail FROM audit WHERE action='INCIDENT_REVIEW'
        AND json_extract(detail,'$.review_key')=? AND json_extract(detail,'$.revision')<?
        ORDER BY id DESC LIMIT 51''', (key(current['window_id']), before if before is not None else current['revision']+1)).fetchall()
    values = []
    for row in rows:
        value = json.loads(row['detail'])
        if value['evidence_sha256'] != current['evidence_sha256'] or value['window_id'] != current['window_id']:
            raise ValueError('Incident review history binding is invalid')
        values.append({**value, 'actor': row['actor']})
    return {'events': values[:50], 'next_before': values[49]['revision'] if len(values)>50 else None}
