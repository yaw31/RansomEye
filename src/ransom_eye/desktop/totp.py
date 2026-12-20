"""Time-based one-time passwords (RFC 6238, D-049) for two-step sign-in, standard library only.

Authenticator apps such as Google or Microsoft Authenticator use the same defaults: HMAC-SHA1,
6 digits, a 30-second step.
"""
import base64
import hashlib
import hmac
import re
import secrets
import struct
from urllib.parse import quote, urlencode

STEP = 30
DIGITS = 6
WINDOW = 1  # one step either side, for a phone clock that is a little off


def new_secret():
    """A random 160-bit key as unpadded base32, the form authenticator apps expect."""
    return base64.b32encode(secrets.token_bytes(20)).decode('ascii').rstrip('=')


def code(secret, step):
    """The code for one 30-second step (RFC 4226 dynamic truncation)."""
    key = base64.b32decode(secret.upper() + '=' * (-len(secret) % 8))
    digest = hmac.new(key, struct.pack('>Q', step), hashlib.sha1).digest()
    offset = digest[-1] & 0x0F
    value = struct.unpack('>I', digest[offset:offset + 4])[0] & 0x7FFFFFFF
    return f'{value % 10 ** DIGITS:0{DIGITS}d}'


def step_at(moment):
    return int(moment // STEP)


def matching_step(secret, candidate, moment, last_step=0):
    """The step a typed code belongs to, or None. A step at or before `last_step` was used already (no replay)."""
    candidate = re.sub(r'\s', '', str(candidate or ''))
    if not re.fullmatch(rf'\d{{{DIGITS}}}', candidate):
        return None
    now = step_at(moment)
    for step in range(now - WINDOW, now + WINDOW + 1):
        if step > last_step and hmac.compare_digest(code(secret, step), candidate):
            return step
    return None


def uri(secret, account, issuer='RansomEye'):
    """The otpauth:// link a QR code carries."""
    query = urlencode({'secret': secret, 'issuer': issuer, 'algorithm': 'SHA1', 'digits': DIGITS, 'period': STEP})
    return f'otpauth://totp/{quote(issuer)}:{quote(account)}?{query}'


def grouped(secret):
    """The key in groups of four, for typing into an app by hand."""
    return ' '.join(secret[index:index + 4] for index in range(0, len(secret), 4))
