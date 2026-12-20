"""Notification transports (D-020). Standard library plus certifi's roots; each send has a timeout.

Errors raised here are redacted by the dispatcher before they are stored;
the Telegram token is part of the request URL, so it is never put in an error.
"""
from email.message import EmailMessage
import json
import smtplib
import ssl
import sys
import urllib.error
import urllib.parse
import urllib.request

TIMEOUT = 10


class ChannelError(RuntimeError):
    pass


def tls_context():
    """Verify servers against Windows' trusted roots and Mozilla's (certifi).

    A fresh Windows keeps only a few roots and downloads the rest when a browser
    first needs them, which Python never does: the Phase 6 VM had 18, and Gmail
    and Telegram failed verification. Verification itself is never relaxed.
    """
    context = ssl.create_default_context()
    try:
        import certifi
    except ImportError:  # the system's roots alone, as before
        return context
    context.load_verify_locations(cafile=certifi.where())
    return context


def open_url(request, timeout):
    return urllib.request.urlopen(request, timeout=timeout, context=tls_context())


class EmailChannel:
    name = 'email'

    def __init__(self, env, *, smtp=smtplib.SMTP, smtp_ssl=smtplib.SMTP_SSL):
        self.env, self.smtp, self.smtp_ssl = env, smtp, smtp_ssl

    def send(self, subject, text):
        env = self.env
        message = EmailMessage()
        message['Subject'], message['From'], message['To'] = subject, env['RANSOMEYE_SMTP_FROM'], env['RANSOMEYE_SMTP_TO']
        message.set_content(text)
        context = tls_context()
        port = int(env['RANSOMEYE_SMTP_PORT'])
        if env.get('RANSOMEYE_SMTP_SECURITY', 'starttls').lower() == 'ssl':
            server = self.smtp_ssl(env['RANSOMEYE_SMTP_HOST'], port, timeout=TIMEOUT, context=context)
        else:
            server = self.smtp(env['RANSOMEYE_SMTP_HOST'], port, timeout=TIMEOUT)
            server.starttls(context=context)
        try:
            server.login(env['RANSOMEYE_SMTP_USER'], env['RANSOMEYE_SMTP_PASSWORD'])
            server.send_message(message)
        finally:
            try:
                server.quit()
            except (smtplib.SMTPException, OSError):
                pass


class TelegramChannel:
    name = 'telegram'

    def __init__(self, env, *, opener=open_url):
        self.env, self.opener = env, opener

    def _call(self, method, fields):
        url = f"https://api.telegram.org/bot{self.env['RANSOMEYE_TELEGRAM_TOKEN']}/{method}"
        body = urllib.parse.urlencode(fields).encode()
        try:
            with self.opener(urllib.request.Request(url, data=body, method='POST'), timeout=TIMEOUT) as reply:
                answer = json.loads(reply.read(1 << 20).decode('utf-8'))
        except urllib.error.HTTPError as exc:
            raise ChannelError(f'Telegram refused the message (HTTP {exc.code})') from None
        except (urllib.error.URLError, OSError, ValueError) as exc:
            raise ChannelError(f'Telegram unreachable ({type(exc).__name__})') from None
        if not answer.get('ok'):
            raise ChannelError(f"Telegram refused the message ({answer.get('error_code')})")
        return answer.get('result')

    def send(self, subject, text):
        self._call('sendMessage', {'chat_id': self.env['RANSOMEYE_TELEGRAM_CHAT_ID'], 'text': f'{subject}\n\n{text}'})

    # D-033: linking a user's chat. The user sends a one-time code to the bot; the desktop reads
    # the bot's waiting messages and records the chat the code came from.
    def bot_name(self):
        return (self._call('getMe', {}) or {}).get('username')

    def messages(self, offset=None):
        """(update id, chat id or None, text) of the bot's waiting messages, oldest first."""
        fields = {'timeout': 0, 'allowed_updates': '["message"]', **({'offset': offset} if offset else {})}
        found = []
        for update in self._call('getUpdates', fields) or []:
            if not isinstance(update, dict) or 'update_id' not in update:
                continue
            message = update.get('message') or {}
            chat = (message.get('chat') or {}).get('id')
            found.append((update['update_id'], None if chat is None else str(chat), str(message.get('text') or '')))
        return found


# D-052 (user, 5 November): the Windows "SystemHand" sound was too soft to hear. RansomEye plays its own alarm:
# three two-tone beeps (880 Hz, then 1,320 Hz) at 95% of full scale, about 1.4 s, with a third harmonic so it
# carries on small speakers. The Windows volume still applies.
ALERT_RATE = 22050
ALERT_PATTERN = ((880, 0.16), (0, 0.04), (1320, 0.16), (0, 0.12)) * 3
ALERT_PEAK = 0.95
_ALERT_WAV = None


def alert_wav():
    """The alarm as 16-bit mono WAV bytes, built once with the standard library."""
    global _ALERT_WAV
    if _ALERT_WAV is None:
        from array import array
        import io
        import math
        import wave
        values, fade = [], int(ALERT_RATE * 0.008)
        for frequency, seconds in ALERT_PATTERN:
            count = int(ALERT_RATE * seconds)
            for i in range(count):
                if not frequency:
                    values.append(0.0)
                    continue
                phase = 2 * math.pi * frequency * i / ALERT_RATE
                envelope = min(1.0, i / fade, (count - 1 - i) / fade)  # no click at either end of a beep
                values.append(envelope * (math.sin(phase) + 0.35 * math.sin(3 * phase)))  # a flattened, louder top
        scale = 32767 * ALERT_PEAK / max(abs(v) for v in values)
        samples = array('h', (int(v * scale) for v in values))
        buffer = io.BytesIO()
        with wave.open(buffer, 'wb') as out:
            out.setnchannels(1)
            out.setsampwidth(2)
            out.setframerate(ALERT_RATE)
            out.writeframes(samples.tobytes())
        _ALERT_WAV = buffer.getvalue()
    return _ALERT_WAV


class SoundChannel:
    """RansomEye's alarm, played on a background thread so a send never blocks (no-op off Windows)."""
    name = 'sound'

    def __init__(self):
        self.player = None  # the last playing thread, for tests

    def send(self, subject, text):
        if sys.platform != 'win32':
            return
        import threading
        import winsound

        def play():
            try:
                winsound.PlaySound(alert_wav(), winsound.SND_MEMORY)  # SND_MEMORY cannot be asynchronous
            except RuntimeError:
                winsound.PlaySound('SystemHand', winsound.SND_ALIAS)  # the old sound if the device refuses the WAV
        self.player = threading.Thread(target=play, name='ransomeye-alert-sound', daemon=True)
        self.player.start()


def build(name, env):
    return {'email': EmailChannel, 'telegram': TelegramChannel}[name](env)
