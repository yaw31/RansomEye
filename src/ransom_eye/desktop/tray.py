"""Windows tray transport. Callbacks enqueue intents; they never touch Tk/SQLite."""
import queue
import sys
import threading
import time


def draw_icon(state=None):
    """The eye-in-shield mark on the state's colour (D-029); grey while monitoring is stopped."""
    from PIL import Image, ImageDraw

    from .theme import PALETTES
    colours = PALETTES['light']
    fill = colours.get(state, colours['accent']) if state else colours['Unknown']
    image = Image.new('RGBA', (64, 64), (0, 0, 0, 0))
    draw = ImageDraw.Draw(image)
    draw.rounded_rectangle((4, 4, 60, 60), radius=14, fill=fill)
    draw.polygon([(18, 16), (32, 11), (46, 16), (46, 33), (32, 53), (18, 33)], outline='white', width=4)
    draw.ellipse((25, 24, 39, 36), outline='white', width=3)
    draw.ellipse((30, 28, 34, 32), fill='white')
    return image


def make_icon(emit):
    if sys.platform != 'win32':
        raise RuntimeError('The desktop tray is supported on Windows only')
    import pystray

    menu = pystray.Menu(
        pystray.MenuItem('Open RansomEye', lambda: emit('open'), default=True),
        pystray.MenuItem('Exit desktop (the monitor keeps running)', lambda: emit('exit')))
    return pystray.Icon('RansomEye', draw_icon(), 'RansomEye — open desktop', menu)


class Tray:
    def __init__(self, factory=make_icon, clock=time.monotonic):
        self.events = queue.SimpleQueue()
        self.factory = factory
        self.clock = clock
        self.icon = None
        self.thread = None
        self.ready = threading.Event()
        self.stopped = threading.Event()
        self.lock = threading.RLock()
        self.started_at = None
        self.failed = False

    @property
    def available(self):
        return self.ready.is_set() and not self.stopped.is_set() and self.thread.is_alive()

    def emit(self, action):
        if not self.stopped.is_set():
            self.events.put(action)

    def start(self):
        if self.thread is not None or self.stopped.is_set():
            return
        self.started_at = self.clock()
        self.thread = threading.Thread(target=self._run, name='RansomEye-tray', daemon=True)
        self.thread.start()

    def _setup(self, icon):
        try:
            with self.lock:
                if not self.stopped.is_set():
                    icon.visible = True
                    self.ready.set()
                    self.emit('ready')
                    return
        except Exception:
            self.emit('failed')
        # Setup runs after the backend is ready, so an early stop cannot be lost.
        icon.stop()

    def _run(self):
        try:
            icon = self.factory(self.emit)
            with self.lock:
                self.icon = icon
                if self.stopped.is_set():
                    return
            icon.run(setup=self._setup)
        except Exception:
            self.emit('failed')
        finally:
            self.ready.clear()
            if not self.stopped.is_set():
                self.emit('failed')

    def drain(self):
        result = []
        for _ in range(20):
            try: result.append(self.events.get_nowait())
            except queue.Empty: break
        if not self.failed and ('failed' in result or
                (not self.ready.is_set() and self.started_at is not None and self.clock()-self.started_at > 5)):
            self.failed = True
            result.append('failed')
            self.stop()
        return result

    def notify(self):
        if not self.available:
            return False
        try:
            # No incident fields, paths, process IDs, verdicts or account details.
            self.icon.notify('New alert activity. Open RansomEye and sign in to review incidents.', 'RansomEye')
            return True
        except Exception:
            self.emit('failed')
            return False

    def set_state(self, state):
        """Show the latest fused state in the icon's colour and tooltip; None while monitoring is stopped."""
        with self.lock:
            if state == getattr(self, 'state', 'unset'):
                return
            self.state = state
            icon = self.icon if self.ready.is_set() else None
        if icon is not None:
            try:
                icon.icon = draw_icon(state)
                icon.title = 'RansomEye — ' + (f'latest window {state}' if state else 'monitoring stopped')
            except Exception:
                self.emit('failed')

    def clear_notification(self):
        if self.icon is not None and self.ready.is_set():
            try: self.icon.remove_notification()
            except Exception: self.emit('failed')

    def stop(self):
        with self.lock:
            self.stopped.set()
            self.ready.clear()
            icon = self.icon
        if icon is not None:
            try: icon.stop()
            except Exception: pass
