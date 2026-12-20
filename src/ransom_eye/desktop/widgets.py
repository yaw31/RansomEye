"""Themed building blocks for the desktop (D-029): Canvas drawing only, no images.

Each widget takes the active `Theme` and asks it for colour tokens. None of
them reads data or calls the service; pages pass values in.
"""
import math
import tkinter as tk
import tkinter.font as tkfont
from tkinter import ttk

from .theme import NOTICE_TOKENS, RADIUS, blend, round_corners


def release_on_destroy(widget, *names):
    """Drop a composite widget's references to its children when it is destroyed.

    A parent attribute and the child's `master` point at each other. Left in
    place, that cycle keeps the Tk interpreter for the garbage collector, which
    may run on another thread and abort the process ("Tcl_AsyncDelete: async
    handler deleted by the wrong thread").
    """
    def release(event):
        if event.widget is widget:
            for name in names:
                setattr(widget, name, None)
    widget.bind('<Destroy>', release, add='+')


def rounded_rectangle(canvas, x0, y0, x1, y1, radius, **options):
    """A rounded rectangle as a smoothed polygon."""
    r = max(0, min(radius, (x1 - x0) / 2, (y1 - y0) / 2))
    points = [x0 + r, y0, x1 - r, y0, x1, y0, x1, y0 + r, x1, y1 - r, x1, y1, x1 - r, y1, x0 + r, y1,
              x0, y1, x0, y1 - r, x0, y0 + r, x0, y0]
    return canvas.create_polygon(points, smooth=True, splinesteps=12, **options)


class Card(tk.Canvas):
    """A surface with rounded corners. Put content in `body` (a Surface.TFrame).

    With fill=True the body takes the card's whole height (for cards that
    expand); otherwise the card is as tall as its content. `edge` is the
    outline's token: `border` for a card, `control_border` for a field.
    """

    def __init__(self, parent, theme, *, padding=16, radius=RADIUS['card'], fill=False, outer='background', tint=None,
                 edge='border'):
        super().__init__(parent, background=theme[outer], highlightthickness=0, borderwidth=0, height=2 * padding)
        self.theme, self.padding, self.radius, self.fill, self.tint = theme, padding, radius, fill, tint
        self.edge = edge
        self.ring = None
        self.body = ttk.Frame(self, style='Surface.TFrame')
        self.window = self.create_window(padding, padding, window=self.body, anchor='nw')
        self.bind('<Configure>', self._layout)
        if not fill:
            self.body.bind('<Configure>', self._fit, add='+')
        release_on_destroy(self, 'body')

    def _layout(self, event):
        width, height = event.width, event.height
        self._draw(width, height)
        self.itemconfigure(self.window, width=max(1, width - 2 * self.padding))
        if self.fill:
            self.itemconfigure(self.window, height=max(1, height - 2 * self.padding))

    def _draw(self, width, height):
        self.delete('card')
        fill = self.theme['surface'] if self.tint is None else blend(self.theme[self.tint], self.theme['surface'], 0.10)
        outline = self.theme[self.ring or self.tint or self.edge]
        rounded_rectangle(self, 1, 1, width - 2, height - 2, self.radius, fill=fill, outline=outline, tags='card')
        self.tag_lower('card')

    def set_ring(self, token):
        """Draw the outline in `token`, or the usual colour with None: a field shows its focus this way."""
        self.ring = token
        if self.body is not None:
            self._draw(self.winfo_width(), self.winfo_height())

    def _fit(self, _event=None):
        if self.body is None:
            return
        wanted = self.body.winfo_reqheight() + 2 * self.padding
        if int(self.cget('height')) != wanted:
            self.configure(height=wanted)


def field(parent, theme, factory, *, outer='surface', expand=False, scroll=False, **options):
    """A Text or Listbox inside a rounded 1 px border that turns accent with focus (D-032 amendment).

    Returns (container, widget); the caller places the container. With expand,
    the widget follows the container's height (a grid cell that grows); with
    scroll, a vertical scroll bar sits inside the border.
    """
    box = Card(parent, theme, padding=4, radius=RADIUS['control'], fill=expand, outer=outer, edge='control_border')
    widget = factory(box.body, highlightthickness=0, borderwidth=0, background=theme['surface'], **options)
    if scroll:
        bar = ttk.Scrollbar(box.body, orient='vertical', command=widget.yview)
        bar.pack(side='right', fill='y')
        widget.configure(yscrollcommand=bar.set)
    widget.pack(fill='both', expand=True)
    box.configure(height=widget.winfo_reqheight() + 2 * box.padding)  # never shorter than its content asks
    widget.bind('<FocusIn>', lambda _: box.set_ring('accent'), add='+')
    widget.bind('<FocusOut>', lambda _: box.set_ring(None), add='+')
    return box, widget


def wrapped_lines(font, text, width):
    """How many lines a Tk text with wrap='word' needs for `text` at `width` pixels."""
    lines = 0
    for paragraph in text.split('\n'):
        count, line = 1, ''
        for word in paragraph.split(' '):
            trial = f'{line} {word}' if line else word
            if font.measure(trial) <= width:
                line = trial
            elif not line:  # a word longer than the line is broken by characters
                count += font.measure(word) // max(1, width)
                line = word
            else:
                count += 1
                count += font.measure(word) // max(1, width)
                line = word
        lines += count
    return max(1, lines)


class Bubble(tk.Canvas):
    """A chat message in a rounded box (D-032 amendment): read-only text that can still be selected and copied.

    It is as wide as its longest line, at most `width` pixels, and as tall as
    its wrapped text; set_width wraps it again for a new width.
    """

    def __init__(self, parent, theme, message, *, fill, foreground, font, outer='surface', width=480):
        super().__init__(parent, background=theme[outer], highlightthickness=0, borderwidth=0)
        self.theme, self.fill, self.message = theme, fill, message
        self.body = tk.Text(self, wrap='word', font=font, background=fill, foreground=foreground, borderwidth=0,
                            highlightthickness=0, padx=0, pady=0, width=1, height=1, insertwidth=0, cursor='xterm')
        self.body.insert('1.0', message)
        self.body.configure(state='disabled')
        self.window = self.create_window(12, 8, window=self.body, anchor='nw')
        release_on_destroy(self, 'body')
        self.set_width(width)

    def set_width(self, width):
        if self.body is None:
            return
        font = tkfont.Font(font=self.body.cget('font'))
        natural = max((font.measure(line) for line in self.message.splitlines()), default=0) + 4
        inner = max(40, min(width - 24, natural))
        self.itemconfigure(self.window, width=inner)
        # The lines are counted from the font, as Tk wraps words: the text widget itself counts
        # them only once it is shown at its new width.
        height = wrapped_lines(font, self.message, inner - 2) * font.metrics('linespace')  # 2 px to spare
        self.itemconfigure(self.window, height=height)
        self.configure(width=inner + 24, height=height + 16)
        self.delete('box')
        rounded_rectangle(self, 1, 1, inner + 22, height + 14, RADIUS['card'], fill=self.fill, outline=self.fill,
                          tags='box')
        self.tag_lower('box')


class Badge(tk.Canvas):
    """A pill with an icon and a word; colour is never the only signal."""

    def __init__(self, parent, theme, text, token, *, icon=None, outer='surface', small=False):
        super().__init__(parent, background=theme[outer], highlightthickness=0, borderwidth=0)
        self.theme, self.outer, self.small = theme, outer, small
        self.set(text, token, icon=icon)

    def set(self, text, token, *, icon=None):
        theme, font = self.theme, self.theme.fonts['label']
        self.delete('all')
        glyph = theme.icon(icon) if icon else ''
        icon_font = theme.fonts['icon_small']
        text_width = tkfont.Font(font=font).measure(text)
        icon_width = tkfont.Font(font=icon_font).measure(glyph) + 6 if glyph else 0
        height = 20 if self.small else 24
        width = text_width + icon_width + 20
        self.configure(width=width, height=height)
        rounded_rectangle(self, 0, 0, width - 1, height - 1, height / 2, fill=theme[token], outline=theme[token])
        x = 10
        if glyph:
            self.create_text(x, height / 2, text=glyph, anchor='w', font=icon_font, fill=theme['on_state'])
            x += icon_width
        self.create_text(x, height / 2, text=text, anchor='w', font=font, fill=theme['on_state'])
        self.text, self.token = text, token


class StateBadge(Badge):
    """One of the four fused states (Benign, Suspicious, Malicious, Unknown), the same everywhere."""

    def __init__(self, parent, theme, state, **options):
        state = state if state in ('Benign', 'Suspicious', 'Malicious', 'Unknown') else 'Unknown'
        super().__init__(parent, theme, state, state, icon=state, **options)

    def set_state(self, state):
        state = state if state in ('Benign', 'Suspicious', 'Malicious', 'Unknown') else 'Unknown'
        self.set(state, state, icon=state)


class Toggle(tk.Canvas):
    """A switch bound to a BooleanVar; Space or a click flips it and calls `command`."""

    def __init__(self, parent, theme, variable, *, command=None, outer='surface'):
        # D-032 amendment: the focus ring is a rounded outline drawn here, not a square highlight.
        super().__init__(parent, width=46, height=28, background=theme[outer], highlightthickness=0, takefocus=1,
                         cursor='hand2')
        # The command is held by Tk (dropped with the widget), never as an attribute, so no cycle forms.
        self.theme, self.variable, self.enabled, self.focused = theme, variable, True, False
        self.command_name = self.register(command) if command else None
        self.bind('<Button-1>', self.flip)
        self.bind('<space>', self.flip)
        self.bind('<FocusIn>', lambda _: self._focus(True), add='+')
        self.bind('<FocusOut>', lambda _: self._focus(False), add='+')
        self.trace = variable.trace_add('write', lambda *_: self.draw())
        self.bind('<Destroy>', lambda _: self._untrace(), add='+')
        self.draw()

    def _untrace(self):
        try:
            self.variable.trace_remove('write', self.trace)
        except tk.TclError:
            pass
        self.variable = None  # drop the variable: no Tk object may be freed by another thread

    def set_enabled(self, enabled):
        self.enabled = enabled
        self.configure(cursor='hand2' if enabled else 'arrow', takefocus=1 if enabled else 0)
        self.draw()

    def state(self, spec=None):
        """ttk-style: state(['disabled']) or state(['!disabled']); returns the current state."""
        for flag in spec or ():
            if flag in ('disabled', '!disabled'):
                self.set_enabled(flag == '!disabled')
        return () if self.enabled else ('disabled',)

    def instate(self, spec):
        return all(('disabled' in self.state()) == (flag == 'disabled') for flag in spec)

    def flip(self, _event=None):
        if not self.enabled:
            return 'break'
        self.variable.set(not self.variable.get())
        if self.command_name:
            self.tk.call(self.command_name)
        return 'break'

    def _focus(self, focused):
        self.focused = focused
        if self.variable is not None:
            self.draw()

    def draw(self):
        theme, on = self.theme, bool(self.variable.get())
        self.delete('all')
        if self.focused:
            rounded_rectangle(self, 1, 1, 45, 27, 13, fill='', outline=theme['accent'], width=2)
        track = theme['accent'] if on else theme['raised']
        if not self.enabled:
            track = blend(track, theme['surface'], 0.45)
        edge = 'accent' if on else 'control_border' if self.enabled else 'border'
        rounded_rectangle(self, 4, 4, 42, 24, 10, fill=track, outline=theme[edge])
        x = 32 if on else 14
        knob = theme['on_accent'] if on else theme['muted']
        self.create_oval(x - 7, 7, x + 7, 21, fill=knob, outline=knob)


class Sparkline(tk.Canvas):
    """A small line chart; None values are gaps, never zero. Thresholds are dashed lines.

    A second series can be dashed too, so two lines differ by pattern as well as colour.
    """

    def __init__(self, parent, theme, *, height=64, minimum=0.0, maximum=1.0, thresholds=(), outer='surface',
                 token='accent'):
        super().__init__(parent, height=height, background=theme[outer], highlightthickness=0)
        self.theme, self.minimum, self.maximum = theme, minimum, maximum
        self.thresholds, self.token, self.values, self.empty = thresholds, token, [], 'Unavailable'
        self.bind('<Configure>', lambda _: self.draw())

    def set(self, values, *, empty='Unavailable'):
        self.set_series([(values, self.token)], empty=empty)

    def set_series(self, series, *, empty='Unavailable'):
        """Several lines on one chart: [(values, colour token), ...] or (values, token, dash pattern)."""
        self.series, self.empty = [(list(values), token, *dash[:1]) for values, token, *dash in series], empty
        self.values = self.series[0][0] if self.series else []
        self.draw()

    def draw(self):
        theme = self.theme
        self.delete('all')
        width, height = max(self.winfo_width(), 40), max(self.winfo_height(), 20)
        span = (self.maximum - self.minimum) or 1
        y = lambda value: height - 4 - (min(max(value, self.minimum), self.maximum) - self.minimum) / span * (height - 8)  # noqa: E731
        series = getattr(self, 'series', [(self.values, self.token)])
        if not any(v is not None and math.isfinite(v) for values, *_ in series for v in values):
            # D-059: no threshold lines through the placeholder text when there is nothing to compare.
            self.create_text(width / 2, height / 2, text=self.empty, fill=theme['muted'], font=theme.fonts['small'])
            return
        for level, token in self.thresholds:
            self.create_line(0, y(level), width, y(level), fill=theme[token], dash=(3, 3))
        for values, token, *dash in series:
            step = width / max(1, len(values) - 1)
            segment = []
            for index, value in enumerate(values):
                if value is None or not math.isfinite(value):
                    self._segment(segment, token, *dash)
                    segment = []
                    continue
                segment += [index * step, y(value)]
            self._segment(segment, token, *dash)

    def _segment(self, points, token, dash=None):
        if len(points) >= 4:
            self.create_line(*points, fill=self.theme[token], width=2, smooth=False, dash=dash or '')
        elif len(points) == 2:
            self.create_oval(points[0] - 2, points[1] - 2, points[0] + 2, points[1] + 2,
                             fill=self.theme[token], outline='')


class Meter(ttk.Frame):
    """A labelled horizontal bar from 0 to `maximum`; None reads "not measured"."""

    def __init__(self, parent, theme, label, *, maximum, unit='', style='Surface.TFrame', token='accent', width=None):
        super().__init__(parent, style=style)
        self.theme, self.maximum, self.unit, self.token = theme, maximum, unit, token
        surface = 'Surface.' if style.startswith('Surface') else ''
        top = ttk.Frame(self, style=style)
        top.pack(fill='x')
        ttk.Label(top, text=label, style=f'Muted.{surface}TLabel').pack(side='left')
        # No Tk variable here: meters are rebuilt often, and a variable freed by a background
        # thread's garbage collection would call into Tk from that thread.
        self.value_label = ttk.Label(top, text='not measured', style=f'{surface}TLabel')
        self.value_label.pack(side='right')
        self.bar = tk.Canvas(self, height=8, background=theme['surface' if surface else 'background'],
                             highlightthickness=0, **({'width': width} if width else {}))
        self.bar.pack(fill='x', pady=(4, 0))
        self.bar.bind('<Configure>', lambda _: self.draw())
        self.value = None
        release_on_destroy(self, 'bar', 'value_label')

    def set(self, value, text=None):
        self.value = value
        self.value_label.configure(text='not measured' if value is None else text or f'{value:g}{self.unit}')
        self.draw()

    def draw(self):
        theme = self.theme
        self.bar.delete('all')
        width = max(self.bar.winfo_width(), 20)
        rounded_rectangle(self.bar, 0, 0, width, 8, 4, fill=theme['raised'], outline=theme['raised'])
        if self.value is not None and self.maximum:
            share = min(max(self.value / self.maximum, 0), 1)
            if share > 0:
                rounded_rectangle(self.bar, 0, 0, max(8, width * share), 8, 4, fill=theme[self.token],
                                  outline=theme[self.token])


class Tooltip:
    """A short hint after hovering, for icon-only buttons."""

    def __init__(self, widget, theme, text):
        self.widget, self.theme, self.text, self.window, self.timer = widget, theme, text, None, None
        widget.bind('<Enter>', self.schedule, add='+')
        widget.bind('<Leave>', self.hide, add='+')
        widget.bind('<ButtonPress>', self.hide, add='+')

    def schedule(self, _event=None):
        self.hide()
        self.timer = self.widget.after(500, self.show)

    def show(self):
        self.timer = None
        text = self.text.get() if isinstance(self.text, tk.Variable) else self.text
        if not text or not self.widget.winfo_exists():
            return
        self.window = window = tk.Toplevel(self.widget)
        window.wm_overrideredirect(True)
        window.configure(background=self.theme['border'])
        tk.Label(window, text=text, font=self.theme.fonts['small'], background=self.theme['raised'],
                 foreground=self.theme['text'], padx=8, pady=4).pack(padx=1, pady=1)
        window.geometry(f'+{self.widget.winfo_rootx() + self.widget.winfo_width() + 6}+{self.widget.winfo_rooty()}')
        window.update_idletasks()
        round_corners(window)  # D-032 amendment: Windows 11 leaves such pop-ups square unless asked

    def hide(self, _event=None):
        if self.timer:
            self.widget.after_cancel(self.timer)
            self.timer = None
        if self.window is not None:
            self.window.destroy()
            self.window = None


class SidebarButton(tk.Canvas):
    """An icon and a label on a rounded highlight; hover, selected and keyboard focus states.

    D-032 amendment: a canvas draws the rounded highlight and focus ring behind
    the icon and label, which sit inside it clear of the corners.
    """

    def __init__(self, parent, theme, icon, text, command, *, variable=None, compact=False):
        super().__init__(parent, background=theme['sidebar'], highlightthickness=0, borderwidth=0, takefocus=1,
                         cursor='hand2', height=1)
        # Held by Tk, not as an attribute: Tk drops it with the widget, so no Python cycle keeps the desktop alive.
        self.theme, self.command_name, self.selected, self.text = theme, self.register(command), False, text
        self.hover = self.focused = False
        self.marker = tk.Frame(self, width=3, background=theme['sidebar'])
        self.marker.pack(side='left', fill='y', padx=(5, 0), pady=9)
        self.icon = tk.Label(self, text=theme.icon(icon), font=theme.fonts['icon'], width=2 if compact else 3,
                             background=theme['sidebar'], foreground=theme['muted'])
        self.icon.pack(side='left', padx=(1, 4) if compact else (6, 2), pady=7)
        self.label = tk.Label(self, text=text, textvariable=variable, font=theme.fonts['body'], anchor='w',
                              background=theme['sidebar'], foreground=theme['text'])
        if not compact:
            self.label.pack(side='left', fill='x', expand=True, padx=(0, 8))
        if compact or variable is not None:
            Tooltip(self, theme, variable if variable is not None else text)
        for widget in (self, self.icon, self.label, self.marker):  # added to the tooltip's bindings, never replacing them
            widget.bind('<Button-1>', self.activate, add='+')
            widget.bind('<Enter>', lambda _: self._paint(hover=True), add='+')
            widget.bind('<Leave>', lambda _: self._paint(), add='+')
        self.bind('<Return>', self.activate, add='+')
        self.bind('<space>', self.activate, add='+')
        self.bind('<FocusIn>', lambda _: self._focus(True), add='+')
        self.bind('<FocusOut>', lambda _: self._focus(False), add='+')
        self.bind('<Configure>', lambda _: self._paint(hover=self.hover), add='+')
        release_on_destroy(self, 'marker', 'icon', 'label')

    def set_icon(self, icon):
        self.icon.configure(text=self.theme.icon(icon))

    def activate(self, _event=None):
        self.focus_set()
        self.tk.call(self.command_name)
        return 'break'

    def set_selected(self, selected):
        self.selected = selected
        self._paint()

    def set_collapsed(self, collapsed):
        if collapsed:
            self.label.pack_forget()
        else:
            self.label.pack(side='left', fill='x', expand=True, padx=(0, 8))

    def _focus(self, focused):
        self.focused = focused
        self._paint(hover=self.hover)

    def _paint(self, hover=False):
        if self.icon is None:
            return  # destroyed
        theme, self.hover = self.theme, hover
        lit = self.selected or hover
        background = theme['raised'] if lit else theme['sidebar']
        for widget in (self.icon, self.label):
            widget.configure(background=background)
        self.marker.configure(background=theme['accent'] if self.selected else background)
        self.icon.configure(foreground=theme['accent'] if self.selected else theme['muted'])
        self.delete('highlight')
        width, height = self.winfo_width(), self.winfo_height()
        if (lit or self.focused) and width > 4 and height > 4:
            rounded_rectangle(self, 1, 1, width - 2, height - 2, RADIUS['control'], fill=background,
                              outline=theme['accent'] if self.focused else background, width=2 if self.focused else 1,
                              tags='highlight')


class BrandMark(tk.Canvas):
    """The RansomEye mark: an eye inside a shield, drawn to any size."""

    def __init__(self, parent, theme, *, size=32, outer='sidebar', token='accent'):
        super().__init__(parent, width=size, height=size, background=theme[outer], highlightthickness=0)
        self.theme, self.size, self.token = theme, size, token
        self.draw()

    def set_token(self, token):
        self.token = token
        self.draw()

    def draw(self, scale=1.0):
        s, color = self.size, self.theme[self.token]
        self.delete('all')
        inset = s * (1 - scale) / 2
        x0, x1, y0, y1 = s * 0.14 + inset, s * 0.86 - inset, s * 0.08 + inset, s * 0.94 - inset
        middle, notch = (x0 + x1) / 2, s * 0.05
        # Repeated points keep the top corners and the tip sharp in a smoothed polygon.
        shield = [x0, y0 + notch, x0, y0 + notch, middle, y0, x1, y0 + notch, x1, y0 + notch,
                  x1, y0 + s * 0.42, middle, y1, middle, y1, x0, y0 + s * 0.42]
        self.create_polygon(shield, smooth=True, fill='', outline=color, width=max(1.5, s / 16))
        cy, half = s * 0.47, s * 0.22
        eye = [middle - half, cy, middle, cy - s * 0.13, middle + half, cy, middle, cy + s * 0.13]
        self.create_polygon(eye, smooth=True, fill='', outline=color, width=max(1.2, s / 20))
        pupil = s * 0.07
        self.create_oval(middle - pupil, cy - pupil, middle + pupil, cy + pupil, fill=color, outline=color)


class Banner(tk.Frame):
    """The notice line as a dismissible banner: red for errors, amber for warnings, accent for the rest.

    It follows a StringVar; `kind` is read when the text changes. With
    expire_info_ms, an informational notice clears itself after that time;
    errors and warnings stay until closed.
    """

    def __init__(self, parent, theme, variable, *, outer='background', expire_info_ms=None):
        super().__init__(parent, background=theme[outer], height=1)
        self.theme, self.variable, self.kind = theme, variable, 'info'
        self.expire_info_ms, self.expiry, self.token, self.outer = expire_info_ms, None, 'accent', outer
        # D-032 amendment: a canvas draws the rounded, tinted box; the parts sit inside it, clear of the corners.
        self.inner = tk.Canvas(self, background=theme[outer], highlightthickness=0, borderwidth=0, height=1)
        self.inner.bind('<Configure>', lambda _: self._draw(), add='+')
        self.strip = tk.Frame(self.inner, width=3, background=theme['accent'])
        self.strip.pack(side='left', fill='y', padx=(6, 0), pady=9)
        self.icon = tk.Label(self.inner, font=theme.fonts['icon_small'], background=theme['surface'])
        self.icon.pack(side='left', padx=(8, 4), pady=8)
        self.text = tk.Label(self.inner, textvariable=variable, anchor='w', justify='left', font=theme.fonts['body'],
                             background=theme['surface'], foreground=theme['text'], wraplength=700)
        self.text.pack(side='left', fill='x', expand=True, pady=8)
        self.close = tk.Label(self.inner, text=theme.icon('close'), font=theme.fonts['icon_small'], cursor='hand2',
                              background=theme['surface'], foreground=theme['muted'], padx=6)
        self.close.pack(side='right', padx=(0, 6))
        self.close.bind('<Button-1>', lambda _: variable.set(''))
        self.inner.bind('<Configure>', lambda e: self.text.configure(wraplength=max(200, e.width - 90)), add='+')
        self.trace = variable.trace_add('write', lambda *_: self.show())
        self.bind('<Destroy>', lambda event: event.widget is self and self._untrace(), add='+')
        release_on_destroy(self, 'inner', 'strip', 'icon', 'text', 'close')
        self.show()

    def _draw(self):
        """The rounded box behind the notice, tinted and outlined in its colour."""
        if self.inner is None:
            return
        theme, inner = self.theme, self.inner
        inner.delete('box')
        width, height = inner.winfo_width(), inner.winfo_height()
        if width > 4 and height > 4:
            rounded_rectangle(inner, 1, 1, width - 2, height - 2, RADIUS['card'],
                              fill=blend(theme[self.token], theme['surface'], 0.14),
                              outline=blend(theme[self.token], theme['surface'], 0.45), tags='box')

    def _untrace(self):
        self._cancel_expiry()
        try:
            self.variable.trace_remove('write', self.trace)
        except tk.TclError:
            pass
        self.variable = None  # drop the variable: no Tk object may be freed by another thread

    def _cancel_expiry(self):
        if self.expiry is not None:
            try:
                self.after_cancel(self.expiry)
            except tk.TclError:
                pass
            self.expiry = None

    def _expire(self, message):
        self.expiry = None
        if self.variable is not None and self.variable.get() == message:
            self.variable.set('')

    def show(self):
        if self.inner is None or self.variable is None:
            return
        self._cancel_expiry()
        theme, message = self.theme, self.variable.get()
        if not message:
            self.inner.pack_forget()
            self.configure(height=1)
            return
        token, kind = NOTICE_TOKENS.get(self.kind, 'accent'), self.kind
        self.kind = 'info'  # a later plain notice is informational unless said otherwise
        self.token = token
        background = blend(theme[token], theme['surface'], 0.14)
        for widget in (self.icon, self.text, self.close):
            widget.configure(background=background)
        self.strip.configure(background=theme[token])
        self._draw()
        self.icon.configure(text=theme.icon({'error': 'Malicious', 'warning': 'Suspicious'}.get(kind, 'info')),
                            foreground=theme[token])
        self.inner.pack(fill='x')
        if kind == 'info' and self.expire_info_ms:
            self.expiry = self.after(self.expire_info_ms, lambda: self._expire(message))


def confirm(root, theme, title, message, *, action='Confirm', danger=False, parent=None, extra=None):
    """A modal yes/no dialog in the theme, centred on `parent` (default: root); True when confirmed.

    `extra(body)` may add controls between the message and the buttons, such as the export options.
    """
    owner = root if parent is None else parent
    dialog = tk.Toplevel(owner)
    dialog.title(title)
    dialog.transient(owner)
    dialog.configure(background=theme['background'])
    theme.style_window(dialog)  # D-032
    dialog.resizable(False, False)
    answer = tk.BooleanVar(value=False)
    card = Card(dialog, theme, padding=24)
    card.configure(width=420 + 2 * 24)  # a canvas asks for 10 cm by default: narrower than the wrapped message
    card.pack(fill='both', expand=True, padx=16, pady=16)
    ttk.Label(card.body, text=title, style='Heading.Surface.TLabel').pack(anchor='w')
    ttk.Label(card.body, text=message, style='Surface.TLabel', wraplength=420, justify='left').pack(anchor='w', pady=(8, 16))
    if extra is not None:
        extra(card.body)
    row = ttk.Frame(card.body, style='Surface.TFrame')
    row.pack(anchor='e')

    def close(value):
        answer.set(value)
        dialog.destroy()
    ttk.Button(row, text='Cancel', command=lambda: close(False)).pack(side='right', padx=(8, 0))
    ttk.Button(row, text=action, style='Danger.TButton' if danger else 'Accent.TButton',
               command=lambda: close(True)).pack(side='right')
    dialog.protocol('WM_DELETE_WINDOW', lambda: close(False))
    dialog.bind('<Escape>', lambda _: close(False))
    if owner.wm_attributes('-topmost'):
        dialog.attributes('-topmost', True)  # never behind the alert that asked; set first, as it resets the position
    dialog.update_idletasks()
    width, height = dialog.winfo_reqwidth(), dialog.winfo_reqheight()
    x = owner.winfo_rootx() + (owner.winfo_width() - width) // 2
    y = owner.winfo_rooty() + (owner.winfo_height() - height) // 3
    dialog.geometry(f'+{min(max(0, x), dialog.winfo_screenwidth() - width)}'
                    f'+{min(max(0, y), dialog.winfo_screenheight() - height)}')
    dialog.grab_set()
    dialog.wait_window()
    return answer.get()


class Calendar(tk.Frame):
    """A month of days to click (D-041): the Find dialog's date picker, with no extra dependency.

    `command(day)` receives a `datetime.date`. Days after `latest` are shown but cannot be chosen.
    """

    DAYS = ('Mo', 'Tu', 'We', 'Th', 'Fr', 'Sa', 'Su')

    def __init__(self, parent, theme, *, selected, command, latest=None):
        super().__init__(parent, background=theme['surface'])
        self.theme, self.command, self.latest = theme, command, latest
        self.selected = selected
        self.month = selected.replace(day=1)
        head = tk.Frame(self, background=theme['surface'])
        head.pack(fill='x', pady=(0, 6))
        self.title = tk.Label(head, background=theme['surface'], foreground=theme['text'], font=theme.fonts['body_bold'])
        self.previous = ttk.Button(head, text='‹', width=3, command=lambda: self.turn(-1))
        self.next = ttk.Button(head, text='›', width=3, command=lambda: self.turn(1))
        self.previous.pack(side='left')
        self.next.pack(side='right')
        self.title.pack(side='left', expand=True)
        self.grid_frame = tk.Frame(self, background=theme['surface'])
        self.grid_frame.pack()
        self.cells = {}
        self.draw()

    def turn(self, months):
        index = self.month.year * 12 + self.month.month - 1 + months
        self.month = self.month.replace(year=index // 12, month=index % 12 + 1)
        self.draw()

    def draw(self):
        import calendar
        import datetime
        theme = self.theme
        for child in self.grid_frame.winfo_children():
            child.destroy()
        self.cells = {}
        self.title.configure(text=self.month.strftime('%B %Y'))
        for column, name in enumerate(self.DAYS):
            tk.Label(self.grid_frame, text=name, width=4, background=theme['surface'], foreground=theme['muted'],
                     font=theme.fonts['label']).grid(row=0, column=column, pady=(0, 2))
        today = datetime.date.today()
        weeks = calendar.Calendar(firstweekday=0).monthdatescalendar(self.month.year, self.month.month)
        for row, week in enumerate(weeks, start=1):
            for column, day in enumerate(week):
                allowed = self.latest is None or day <= self.latest
                chosen = day == self.selected
                foreground = (theme['on_accent'] if chosen else theme['muted'] if day.month != self.month.month or not allowed
                              else theme['text'])
                cell = tk.Label(self.grid_frame, text=str(day.day), width=4, pady=3, font=theme.fonts['body'],
                                background=theme['accent'] if chosen else theme['surface'], foreground=foreground,
                                cursor='hand2' if allowed else 'arrow',
                                highlightthickness=1 if day == today and not chosen else 0,
                                highlightbackground=theme['accent'])
                cell.grid(row=row, column=column, padx=1, pady=1)
                if allowed:
                    cell.bind('<Button-1>', lambda _event, value=day: self.choose(value))
                self.cells[day] = cell
        last = self.latest is not None and (self.month.year, self.month.month) >= (self.latest.year, self.latest.month)
        self.next.state(['disabled'] if last else ['!disabled'])

    def choose(self, day):
        self.selected = day
        self.command(day)


def pick_date(owner, theme, anchor, selected, *, latest=None):
    """A calendar under `anchor`; returns the chosen `datetime.date`, or None when closed (D-041)."""
    popup = tk.Toplevel(owner)
    popup.title('Choose a date')
    popup.transient(owner)
    popup.configure(background=theme['background'])
    theme.style_window(popup)
    popup.resizable(False, False)
    answer = {'day': None}
    card = Card(popup, theme, padding=12)
    card.pack(padx=8, pady=8)

    def chosen(day):
        answer['day'] = day
        popup.destroy()
    Calendar(card.body, theme, selected=selected, command=chosen, latest=latest).pack()
    popup.bind('<Escape>', lambda _: popup.destroy())
    if owner.wm_attributes('-topmost'):
        popup.attributes('-topmost', True)
    popup.update_idletasks()
    x, y = anchor.winfo_rootx(), anchor.winfo_rooty() + anchor.winfo_height() + 2
    popup.geometry(f'+{min(max(0, x), popup.winfo_screenwidth() - popup.winfo_reqwidth())}'
                   f'+{min(max(0, y), popup.winfo_screenheight() - popup.winfo_reqheight())}')
    popup.grab_set()
    popup.wait_window()
    return answer['day']
