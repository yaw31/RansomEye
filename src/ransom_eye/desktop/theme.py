"""Desktop look (D-029): colour tokens, fonts, icon glyphs and the ttk style.

Presentation only. Every colour is defined once here, per theme; widgets ask
for tokens and never hard-code a colour. The fonts and the icon font are
those of Windows 11 with fallbacks, and icons fall back to text when no icon
font is installed.
"""
import base64
import ctypes
import io
import re
import sys
import tkinter as tk
import tkinter.font as tkfont
from tkinter import ttk

THEMES = ('dark', 'light')
STATES = ('Benign', 'Suspicious', 'Malicious', 'Unknown')

PALETTES = {
    'dark': {
        'background': '#0B1220', 'surface': '#121A2B', 'raised': '#1A2438', 'border': '#24324A',
        'control_border': '#536A90', 'text': '#E6EDF7', 'muted': '#8A9BB4', 'accent': '#22D3EE', 'on_accent': '#0B1220',
        'Benign': '#22C55E', 'Suspicious': '#F59E0B', 'Malicious': '#EF4444', 'Unknown': '#94A3B8',
        'on_state': '#0B1220', 'zebra': '#0F1727', 'selection': '#103244', 'sidebar': '#0E1626',
        'hero_from': '#0E1A2F', 'hero_to': '#121A2B',
    },
    'light': {
        'background': '#F4F6FA', 'surface': '#FFFFFF', 'raised': '#EEF2F8', 'border': '#D8DEE9',
        'control_border': '#7D8BA0', 'text': '#14202E', 'muted': '#5B6B80', 'accent': '#0E7490', 'on_accent': '#FFFFFF',
        'Benign': '#15803D', 'Suspicious': '#B45309', 'Malicious': '#B91C1C', 'Unknown': '#64748B',
        'on_state': '#FFFFFF', 'zebra': '#F8FAFC', 'selection': '#CFFAFE', 'sidebar': '#FFFFFF',
        'hero_from': '#E6F6FA', 'hero_to': '#FFFFFF',
    },
}
# `border` separates cards; `control_border` is the edge of a field or switch, at least 3:1 against what it
# sits on (WCAG 1.4.11; UI review, 29 October). Disabled controls keep `border`.
# Notices: errors in the Malicious colour, warnings in the Suspicious colour, the rest in the accent.
NOTICE_TOKENS = {'error': 'Malicious', 'warning': 'Suspicious', 'info': 'accent'}

SPACING = (4, 8, 12, 16, 24, 32)

# Segoe Fluent Icons and Segoe MDL2 Assets share these code points.
ICONS = {
    'overview': '', 'incidents': '', 'assistant': '', 'protection': '', 'response': '',
    'notifications': '', 'models': '', 'users': '', 'trust': '', 'audit': '',
    'diagnostics': '', 'review': '', 'account': '', 'theme_dark': '', 'theme_light': '',
    'mute': '', 'sound': '', 'quiet': '', 'sign_out': '', 'exit': '', 'menu': '',
    'search': '', 'refresh': '', 'export': '', 'play': '', 'stop': '',
    'Benign': '', 'Suspicious': '', 'Malicious': '', 'Unknown': '', 'info': '',
    'close': '', 'chevron': '', 'shield': '', 'eye': '', 'clock': '',
}
TEXT_ICONS = {'Benign': '✓', 'Suspicious': '!', 'Malicious': '×', 'Unknown': '?', 'close': '×', 'chevron': '›'}

FAMILIES = {
    'ui': ('Segoe UI', 'Arial'), 'semibold': ('Segoe UI Semibold', 'Segoe UI', 'Arial'),
    'display': ('Segoe UI Variable Display', 'Segoe UI Semibold', 'Segoe UI', 'Arial'),
    'mono': ('Cascadia Mono', 'Consolas', 'Courier New'),
    'icons': ('Segoe Fluent Icons', 'Segoe MDL2 Assets'),
}

# D-032: Windows draws title bars; DWMWA_USE_IMMERSIVE_DARK_MODE is 20 since Windows 10 20H1 and 19 before.
DARK_MODE_ATTRIBUTES = (20, 19)
# RedrawWindow: invalidate and repaint the frame now. Unlike SetWindowPos, it sends no position change,
# which would make Tk drop a position set before its next idle update (the confirm dialog's centring).
REDRAW_FRAME = 0x0001 | 0x0100 | 0x0400


def _dwm_set(hwnd, attribute, value):
    flag = ctypes.c_int(value)
    return ctypes.windll.dwmapi.DwmSetWindowAttribute(ctypes.c_void_p(hwnd), attribute, ctypes.byref(flag),
                                                      ctypes.sizeof(flag))


def _redraw_frame(hwnd):
    ctypes.windll.user32.RedrawWindow(ctypes.c_void_p(hwnd), None, None, REDRAW_FRAME)


def title_bar(window, dark, *, set_attribute=None, redraw=None):
    """Ask Windows for a dark or light title bar on a shown Tk window (D-032).

    False where it is not supported (another system, or Windows before 10
    1809); the window then keeps the system's title bar.
    """
    if set_attribute is None:
        if sys.platform != 'win32':
            return False
        set_attribute, redraw = _dwm_set, redraw or _redraw_frame
    try:
        hwnd = int(window.wm_frame(), 16)
        for attribute in DARK_MODE_ATTRIBUTES:
            if set_attribute(hwnd, attribute, 1 if dark else 0) == 0:
                if redraw:
                    redraw(hwnd)
                return True
    except (AttributeError, OSError, ValueError, tk.TclError):
        pass
    return False


# D-032 amendment: rounded corners everywhere. Cards use RADIUS['card'], controls RADIUS['control'];
# badges, chips, switches and scroll-bar thumbs are pills.
RADIUS = {'card': 8, 'control': 6}
# What a rounded control can sit on, and the prefix of the style variant whose corners take that colour.
SURFACE_PREFIXES = {'background': '', 'surface': 'Surface.', 'raised': 'Raised.', 'sidebar': 'Sidebar.'}
FITTED_CLASSES = ('TButton', 'TEntry', 'TCombobox', 'TScrollbar')
CORNER_PREFERENCE, ROUND_SMALL = 33, 3  # DWMWA_WINDOW_CORNER_PREFERENCE, DWMWCP_ROUNDSMALL (Windows 11)
COLOUR_PREFIX = re.compile(r'^C[0-9A-F]{6}\.')


def round_corners(window, *, set_attribute=None):
    """Ask Windows 11 to round a pop-up's corners: tooltips and drop-down lists, which it leaves square.

    False where it is not supported; the pop-up then stays square.
    """
    if set_attribute is None:
        if sys.platform != 'win32':
            return False
        set_attribute = _dwm_set
    try:
        return set_attribute(int(window.wm_frame(), 16), CORNER_PREFERENCE, ROUND_SMALL) == 0
    except (AttributeError, OSError, ValueError, tk.TclError):
        return False


class _Path:
    """A Tk window known only by its path name (a drop-down list), for round_corners."""

    def __init__(self, root, path):
        self.root, self.path = root, path

    def wm_frame(self):
        return self.root.tk.call('wm', 'frame', self.path)


def surface_colour(widget, style):
    """The background colour a widget shows: its ttk style's, or a Tk widget's own."""
    try:
        name = str(widget.cget('style')) or widget.winfo_class()
    except tk.TclError:
        return str(widget.cget('background'))
    return str(style.lookup(name, 'background') or style.lookup('.', 'background'))


def base_style(widget):
    """A control's style without its surface prefix ('Surface.Accent.TButton' -> 'Accent.TButton')."""
    name = str(widget.cget('style'))
    if not name:
        name = widget.winfo_class()
        if name == 'TScrollbar':
            name = ('Vertical.' if str(widget.cget('orient')) == 'vertical' else 'Horizontal.') + name
    for prefix in SURFACE_PREFIXES.values():
        if prefix and name.startswith(prefix):
            return name[len(prefix):]
    return COLOUR_PREFIX.sub('', name)


def corner_options(base, colour):
    """Style options that put `colour` in a rounded control's corners (and a scroll bar's trough)."""
    if base.endswith('TScrollbar'):
        return {'background': colour, 'troughcolor': colour, 'bordercolor': colour, 'lightcolor': colour,
                'darkcolor': colour}
    return {'background': colour}


FITTED_STYLES = ('TButton', 'Accent.TButton', 'Danger.TButton', 'Link.TButton', 'TEntry', 'TCombobox',
                 'Vertical.TScrollbar', 'Horizontal.TScrollbar')
# Every style clam configures; RansomEye's themes start from these settings (Theme._create_theme).
CLAM_STYLES = ('.', 'TButton', 'Toolbutton', 'TCheckbutton', 'TRadiobutton', 'TMenubutton', 'TEntry', 'TCombobox',
               'ComboboxPopdownFrame', 'TSpinbox', 'TNotebook.Tab', 'TLabelframe', 'TProgressbar', 'Sash', 'Treeview',
               'Heading')


def fit_corners(event):
    """<Map> of a rounded control: use the style variant whose corners have its parent's colour.

    A ttk image element shows the style's background colour where its image is
    transparent, so a button on a card needs the card's colour there. Bound per
    class once per Tk root; it keeps nothing alive, and reads the theme from the root.
    """
    widget = event.widget
    if isinstance(widget, str):
        return
    try:
        mode = getattr(widget._root(), 'ransomeye_mode', None)
        if mode is None:
            return
        colours, style = PALETTES[mode], ttk.Style(widget)
        colour = surface_colour(widget.nametowidget(widget.winfo_parent()), style)
        token = next((token for token in SURFACE_PREFIXES if colours[token].lower() == colour.lower()), None)
        prefix = SURFACE_PREFIXES[token] if token else 'C' + colour.lstrip('#').upper() + '.'
        base = base_style(widget)
        wanted = prefix + base
        if token is None:
            # A colour outside the palette: configure its variant once. Every `style configure`
            # redraws every widget, so the palette's variants are all made in Theme.apply.
            made = widget._root().__dict__.setdefault('ransomeye_variants', set())
            if (mode, wanted) not in made:
                style.configure(wanted, **corner_options(base, colour))
                made.add((mode, wanted))
        if str(widget.cget('style')) != wanted:
            widget.configure(style=wanted)
    except (tk.TclError, KeyError, ValueError):
        pass


class Theme:
    """The active palette, fonts and icon font for one Tk root."""

    def __init__(self, root, mode='dark'):
        if mode not in THEMES:
            raise ValueError('Theme must be dark or light')
        self.root, self.mode, self.rounded = root, mode, False
        self.colors = PALETTES[mode]
        available = set(tkfont.families(root))
        pick = lambda key: next((name for name in FAMILIES[key] if name in available), None)  # noqa: E731
        self.icon_family = pick('icons')
        ui, semibold, display, mono = (pick(key) or 'TkDefaultFont' for key in ('ui', 'semibold', 'display', 'mono'))
        self.fonts = {
            'body': (ui, 10), 'small': (ui, 9), 'body_bold': (semibold, 10), 'label': (semibold, 9),
            'heading': (semibold, 12), 'title': (semibold, 18), 'hero': (semibold, 20), 'display': (display, 26),
            'mono': (mono, 9), 'wordmark': (semibold, 15), 'icon': (self.icon_family or ui, 12),
            'icon_small': (self.icon_family or ui, 10), 'icon_large': (self.icon_family or ui, 28),
        }

    def __getitem__(self, token):
        return self.colors[token]

    def icon(self, name):
        """The glyph for an icon, or a short text stand-in without an icon font."""
        if self.icon_family:
            return ICONS[name]
        return TEXT_ICONS.get(name, '•')

    def state_image(self, state):
        """The name of a state's disc image for a table cell, or '' without the rounded elements (no Pillow)."""
        return f'ransomeye-{self.mode}-dot-{state}' if self.rounded and state in STATES else ''

    def style_window(self, window):
        """Keep a window's title bar in this theme (D-032): now if it is shown, and whenever it is shown.

        Windows makes the title bar when a window is first shown, so the
        request is repeated on each <Map>; the window remembers the last theme.
        """
        first = not hasattr(window, 'title_bar_dark')
        window.title_bar_dark = self.mode == 'dark'
        if first:
            window.bind('<Map>', lambda event: title_bar(window, window.title_bar_dark)
                        if event.widget is window else None, add='+')
        return title_bar(window, window.title_bar_dark) if window.winfo_ismapped() else False

    def apply(self):
        """Configure ttk and the option database. Widgets created afterwards take the theme."""
        c, f, root = self.colors, self.fonts, self.root
        style = ttk.Style(root)
        # D-032 amendment: RansomEye's own ttk themes, children of clam, whose controls are rounded images.
        name = 'ransomeye-' + self.mode
        if name not in style.theme_names():
            self._create_theme(style, name)
        style.theme_use(name)
        self.rounded = self._rounded_elements(style)
        root.ransomeye_mode = self.mode  # read by fit_corners; a string, so the root keeps no theme alive
        root.configure(background=c['background'])
        for pattern, value in (('*Background', c['background']), ('*Foreground', c['text']),
                               ('*Text.background', c['surface']), ('*Text.foreground', c['text']),
                               ('*Text.insertBackground', c['accent']), ('*Text.selectBackground', c['selection']),
                               ('*Text.selectForeground', c['text']), ('*Text.relief', 'flat'),
                               ('*Text.highlightThickness', 1), ('*Text.highlightBackground', c['border']),
                               ('*Text.highlightColor', c['accent']), ('*Text.font', f['body']),
                               ('*Listbox.background', c['surface']), ('*Listbox.foreground', c['text']),
                               ('*Listbox.selectBackground', c['selection']), ('*Listbox.selectForeground', c['text']),
                               ('*Listbox.relief', 'flat'), ('*Listbox.highlightThickness', 1),
                               ('*Listbox.highlightBackground', c['border']), ('*Listbox.highlightColor', c['accent']),
                               ('*Listbox.font', f['body']), ('*Menu.background', c['surface']),
                               ('*Menu.foreground', c['text']), ('*Menu.activeBackground', c['raised']),
                               ('*Menu.activeForeground', c['text']), ('*Menu.relief', 'flat'), ('*Menu.font', f['body']),
                               ('*Toplevel.background', c['background']), ('*Canvas.background', c['background']),
                               ('*Canvas.highlightThickness', 0),
                               ('*TCombobox*Listbox.background', c['surface']),
                               ('*TCombobox*Listbox.foreground', c['text']),
                               ('*TCombobox*Listbox.selectBackground', c['selection']),
                               ('*TCombobox*Listbox.selectForeground', c['text']),
                               # D-032 amendment: no square focus ring inside the drop-down list.
                               ('*TCombobox*Listbox.highlightThickness', 0)):
            root.option_add(pattern, value)
        style.configure('.', background=c['background'], foreground=c['text'], font=f['body'],
                        bordercolor=c['border'], darkcolor=c['background'], lightcolor=c['background'],
                        troughcolor=c['background'], focuscolor=c['accent'], selectbackground=c['selection'],
                        selectforeground=c['text'], insertcolor=c['accent'], fieldbackground=c['raised'])
        for base, background in (('', c['background']), ('Surface.', c['surface']), ('Sidebar.', c['sidebar']),
                                 ('Raised.', c['raised'])):
            style.configure(f'{base}TFrame', background=background)
            style.configure(f'{base}TLabel', background=background, foreground=c['text'], font=f['body'])
            style.configure(f'Muted.{base}TLabel', background=background, foreground=c['muted'], font=f['body'])
            style.configure(f'Small.{base}TLabel', background=background, foreground=c['muted'], font=f['small'])
            style.configure(f'Heading.{base}TLabel', background=background, foreground=c['text'], font=f['heading'])
            style.configure(f'Mono.{base}TLabel', background=background, foreground=c['text'], font=f['mono'])
            style.configure(f'{base}TCheckbutton', background=background, foreground=c['text'], font=f['body'],
                            indicatorbackground=c['raised'], indicatorforeground=c['accent'])
            style.map(f'{base}TCheckbutton', background=[('active', background)],
                      indicatorbackground=[('selected', c['accent']), ('disabled', c['background'])],
                      indicatorforeground=[('selected', c['on_accent'])], foreground=[('disabled', c['muted'])])
            # The same indicator colours as a checkbox: a selected choice is an accent disc (demo dry run 3).
            style.configure(f'{base}TRadiobutton', background=background, foreground=c['text'], font=f['body'],
                            indicatorbackground=c['raised'], indicatorforeground=c['accent'])
            style.map(f'{base}TRadiobutton', background=[('active', background)],
                      indicatorbackground=[('selected', c['accent']), ('disabled', c['background'])],
                      indicatorforeground=[('selected', c['on_accent'])], foreground=[('disabled', c['muted'])])
        style.configure('Title.TLabel', background=c['background'], foreground=c['text'], font=f['title'])
        style.configure('Title.Surface.TLabel', background=c['surface'], foreground=c['text'], font=f['title'])
        style.configure('Wordmark.Sidebar.TLabel', background=c['sidebar'], foreground=c['text'], font=f['wordmark'])
        style.configure('Section.Sidebar.TLabel', background=c['sidebar'], foreground=c['muted'], font=f['label'])
        for name, background, foreground, active in (
                ('TButton', c['raised'], c['text'], c['border']),
                ('Accent.TButton', c['accent'], c['on_accent'], c['accent']),
                ('Danger.TButton', c['Malicious'], c['on_state'], c['Malicious'])):
            if self.rounded:  # the image is the button; its background shows only in the corners (fit_corners)
                style.configure(name, background=c['background'], foreground=foreground, font=f['body_bold'],
                                padding=(12, 6))
                style.map(name, background=[], bordercolor=[], foreground=[('disabled', c['muted'])])
                continue
            style.configure(name, background=background, foreground=foreground, font=f['body_bold'], borderwidth=1,
                            bordercolor=c['border'] if name == 'TButton' else background, focusthickness=2,
                            focuscolor=c['accent'], padding=(12, 6), relief='flat')
            style.map(name, background=[('disabled', c['raised']), ('pressed', active), ('active', active)],
                      foreground=[('disabled', c['muted'])], bordercolor=[('focus', c['accent'])])
        if self.rounded:
            for name in ('TEntry', 'TCombobox'):
                style.configure(name, background=c['background'], fieldbackground=c['raised'], foreground=c['text'],
                                insertcolor=c['accent'], padding=(8, 5))
                style.map(name, background=[], bordercolor=[], lightcolor=[])
        else:
            style.configure('TEntry', fieldbackground=c['raised'], foreground=c['text'], bordercolor=c['control_border'],
                            lightcolor=c['raised'], darkcolor=c['raised'], insertcolor=c['accent'], padding=6)
            style.map('TEntry', bordercolor=[('focus', c['accent'])], lightcolor=[('focus', c['accent'])])
            style.configure('TCombobox', fieldbackground=c['raised'], background=c['raised'], foreground=c['text'],
                            arrowcolor=c['muted'], bordercolor=c['control_border'], lightcolor=c['raised'],
                            darkcolor=c['raised'], padding=4)
            style.map('TCombobox', bordercolor=[('focus', c['accent'])])
        style.map('TCombobox', fieldbackground=[('readonly', c['raised'])], foreground=[('readonly', c['text'])],
                  selectbackground=[('readonly', c['raised'])], selectforeground=[('readonly', c['text'])])
        style.configure('TMenubutton', background=c['raised'], foreground=c['text'], arrowcolor=c['muted'],
                        bordercolor=c['border'], padding=(10, 5), font=f['body'])
        style.map('TMenubutton', background=[('active', c['border'])])
        style.configure('Sidebar.TMenubutton', background=c['sidebar'], foreground=c['text'], arrowcolor=c['muted'],
                        bordercolor=c['sidebar'], padding=(8, 5), font=f['body'])
        style.map('Sidebar.TMenubutton', background=[('active', c['raised'])])
        # Tables sit in rounded cards: no square border line of their own (D-032 amendment).
        style.configure('Treeview', background=c['surface'], fieldbackground=c['surface'], foreground=c['text'],
                        rowheight=30, font=f['body'], bordercolor=c['surface'], lightcolor=c['surface'],
                        darkcolor=c['surface'], borderwidth=0)
        style.map('Treeview', background=[('selected', c['selection'])], foreground=[('selected', c['text'])])
        style.configure('Mono.Treeview', font=f['mono'], rowheight=26)
        # Every table is a flat list, so rows keep no space for an expand indicator (the Incidents state cell).
        style.layout('Item', [('Treeitem.padding', {'sticky': 'nswe', 'children': [
            ('Treeitem.image', {'side': 'left', 'sticky': ''}), ('Treeitem.text', {'sticky': 'nswe'})]})])
        style.configure('Treeview.Heading', background=c['raised'], foreground=c['muted'], font=f['label'],
                        bordercolor=c['border'], relief='flat', padding=(8, 6))
        style.map('Treeview.Heading', background=[('active', c['border'])])
        if self.rounded:  # a pill thumb on a trough of the parent's colour (fit_corners), with no arrows
            style.configure('TScrollbar', background=c['background'], troughcolor=c['background'],
                            bordercolor=c['background'], lightcolor=c['background'], darkcolor=c['background'],
                            gripcount=0)
            style.map('TScrollbar', background=[])
        else:
            style.configure('TScrollbar', background=c['raised'], troughcolor=c['surface'], bordercolor=c['surface'],
                            arrowcolor=c['muted'], lightcolor=c['raised'], darkcolor=c['raised'], gripcount=0)
            style.map('TScrollbar', background=[('active', c['border'])])
        style.configure('TNotebook', background=c['background'], borderwidth=0)
        style.configure('TNotebook.Tab', background=c['raised'], foreground=c['muted'], padding=(12, 6))
        style.map('TNotebook.Tab', background=[('selected', c['surface'])], foreground=[('selected', c['text'])])
        # Pages: the sidebar navigates, so the page notebook has no tab strip.
        style.layout('Pages.TNotebook.Tab', [])
        style.configure('Pages.TNotebook', background=c['background'], borderwidth=0, padding=0,
                        bordercolor=c['background'], lightcolor=c['background'], darkcolor=c['background'])
        style.configure('TSeparator', background=c['border'])
        style.configure('ComboboxPopdownFrame', background=c['surface'], bordercolor=c['border'], relief='solid',
                        borderwidth=1)
        style.configure('TProgressbar', background=c['accent'], troughcolor=c['raised'], bordercolor=c['raised'])
        # D-032: chips on the status bar (pills on its surface), and a text-only button ("Show details").
        style.configure('Chip.TLabel', background=c['surface'] if self.rounded else c['raised'], foreground=c['text'],
                        font=f['small'], padding=(10, 3))
        style.configure('Link.TButton', background=c['background'], foreground=c['accent'], font=f['body_bold'],
                        borderwidth=0, bordercolor=c['background'], padding=(0, 2), relief='flat', focuscolor=c['accent'])
        style.map('Link.TButton', background=[('active', c['background']), ('pressed', c['background'])],
                  foreground=[('active', c['text']), ('focus', c['text'])])
        if self.rounded:
            self._rounded_layouts(style)
            # Every surface variant now, before any widget exists: a later `style configure` redraws them all.
            for base in FITTED_STYLES:
                for token, prefix in SURFACE_PREFIXES.items():
                    if prefix:
                        style.configure(prefix + base, **corner_options(base, c[token]))
            self._fit_controls(root)
        self.style_window(root)
        return style

    def _create_theme(self, style, name):
        """A child of clam that starts with clam's style settings.

        A child theme inherits its parent's elements but none of its settings
        (button anchor and width, indicator margins, the sash, state maps), so they
        are copied as raw Tcl lists, which keeps their formatting.
        """
        call = self.root.tk.call
        style.theme_use('clam')
        settings = [(styled, call('ttk::style', 'configure', styled), call('ttk::style', 'map', styled))
                    for styled in CLAM_STYLES]
        style.theme_create(name, parent='clam')
        style.theme_use(name)
        for styled, configured, mapped in settings:
            if configured:
                call('ttk::style', 'configure', styled, *self.root.tk.splitlist(configured))
            if mapped:
                call('ttk::style', 'map', styled, *self.root.tk.splitlist(mapped))

    def _rounded_elements(self, style):
        """The rounded image elements of this theme (D-032 amendment); False without Pillow.

        Images are drawn four times larger and scaled down, so their edges are smooth,
        and made in Tcl by name: no Python image object can be freed by another thread.
        """
        try:
            from PIL import Image, ImageDraw
        except ImportError:
            return False
        if 'Accent.Button.border' in style.element_names():
            return True  # made once per theme and Tk interpreter
        c, radius, scale = self.colors, RADIUS['control'], 4

        def photo(part, width, height, fill, outline=None, line=1, corner=radius, inset=(0, 0, 0, 0), mark=None):
            image = Image.new('RGBA', (width * scale, height * scale), (0, 0, 0, 0))
            draw = ImageDraw.Draw(image)
            left, top, right, bottom = inset
            draw.rounded_rectangle((left * scale, top * scale, (width - right) * scale - 1, (height - bottom) * scale - 1),
                                   corner * scale, fill=fill, outline=outline, width=line * scale if outline else 0)
            if mark:
                points, colour = mark
                draw.line([(x * scale, y * scale) for x, y in points], fill=colour, width=2 * scale, joint='curve')
            buffer = io.BytesIO()
            image.resize((width, height), Image.LANCZOS).save(buffer, format='PNG')
            name = f'ransomeye-{self.mode}-{part}'
            self.root.tk.call('image', 'create', 'photo', name, '-data',
                              base64.b64encode(buffer.getvalue()).decode('ascii'))
            return name

        # ttk fills the stretched middle of an image by tiling it, so images are about the size of the
        # controls: a few tiles each (24 px images made the admin pages take seconds to draw).
        # Buttons: 96x48 images whose 8 px edges keep their corners at any size.
        for kind, fill in (('Button', c['raised']), ('Accent.Button', c['accent']), ('Danger.Button', c['Malicious'])):
            plain = kind == 'Button'
            hover = c['border'] if plain else blend(fill, c['text'], 0.82)
            pressed = blend(c['accent'], c['raised'], 0.25) if plain else blend(fill, c['text'], 0.68)
            edge, ring = (c['border'], c['accent']) if plain else (None, c['text'])
            style.element_create(
                f'{kind}.border', 'image', photo(f'{kind}-normal', 96, 48, fill, edge),
                ('disabled', photo(f'{kind}-disabled', 96, 48, c['raised'])),
                ('pressed', photo(f'{kind}-pressed', 96, 48, pressed, edge)),
                ('focus', 'active', photo(f'{kind}-focus-hover', 96, 48, hover, ring, 2)),
                ('active', photo(f'{kind}-hover', 96, 48, hover, edge)),
                ('focus', photo(f'{kind}-focus', 96, 48, fill, ring, 2)),
                border=8, padding=0, width=16, height=16, sticky='nsew')  # large images, small minimum size
        # Entry and combobox fields, and the combobox's chevron.
        field = (photo('field', 160, 48, c['raised'], c['control_border']),
                 ('disabled', photo('field-disabled', 160, 48, c['background'], c['border'])),
                 ('focus', photo('field-focus', 160, 48, c['raised'], c['accent'])))
        for name in ('Entry.field', 'Combobox.field'):
            style.element_create(name, 'image', *field, border=8, padding=0, width=16, height=16, sticky='nsew')
        chevron = [(8, 6), (11, 9), (14, 6)]
        style.element_create('Combobox.downarrow', 'image',
                             photo('chevron', 22, 14, (0, 0, 0, 0), mark=(chevron, c['muted'])),
                             ('disabled', photo('chevron-disabled', 22, 14, (0, 0, 0, 0), mark=(chevron, c['border']))),
                             sticky='')
        # Status-bar chips are pills.
        style.element_create('Chip.border', 'image', photo('chip', 160, 24, c['raised'], corner=11), border=11,
                             padding=0, width=24, height=22, sticky='nsew')
        # Check boxes: a 16 px rounded square, then 6 px of space before the label.
        box, tick = (1, 1, 7, 1), ([(5, 9), (8, 12), (13, 6)], c['on_accent'])
        dim = blend(c['accent'], c['surface'], 0.45)
        style.element_create(
            'Checkbutton.indicator', 'image', photo('check-off', 24, 18, c['raised'], c['muted'], corner=4, inset=box),
            ('disabled', 'selected', photo('check-on-disabled', 24, 18, dim, dim, corner=4, inset=box, mark=tick)),
            ('disabled', photo('check-off-disabled', 24, 18, c['background'], c['border'], corner=4, inset=box)),
            ('selected', photo('check-on', 24, 18, c['accent'], c['accent'], corner=4, inset=box, mark=tick)),
            ('active', photo('check-off-hover', 24, 18, c['raised'], c['accent'], corner=4, inset=box)),
            sticky='')
        # A disc in each state's colour for a table's State cell, 6 px before the word (UI review item 5).
        for state in STATES:
            photo(f'dot-{state}', 18, 12, c[state], corner=6, inset=(0, 0, 6, 0))
        # Scroll bars: an 8 px pill thumb, lighter while pointed at or dragged.
        for orient, size, inset in (('Vertical', (12, 160), (2, 0, 2, 0)), ('Horizontal', (160, 12), (0, 2, 0, 2))):
            style.element_create(
                f'{orient}.Scrollbar.thumb', 'image',
                photo(f'{orient}-thumb', *size, c['border'], corner=4, inset=inset),
                ('pressed', photo(f'{orient}-thumb-pressed', *size, c['muted'], corner=4, inset=inset)),
                ('active', photo(f'{orient}-thumb-hover', *size, blend(c['muted'], c['border'], 0.6), corner=4,
                                 inset=inset)),
                border=6, padding=0, width=size[0] if orient == 'Vertical' else 24,
                height=24 if orient == 'Vertical' else size[1], sticky='nsew')
        return True

    @staticmethod
    def _rounded_layouts(style):
        """Layouts that draw the rounded elements; focus is part of each image, not a square ring."""
        def button(element):
            return [(element, {'sticky': 'nsew', 'children': [('Button.padding', {'sticky': 'nsew', 'children': [
                ('Button.label', {'sticky': 'nsew'})]})]})]
        style.layout('TButton', button('Button.border'))
        style.layout('Accent.TButton', button('Accent.Button.border'))
        style.layout('Danger.TButton', button('Danger.Button.border'))
        style.layout('Link.TButton', [('Button.padding', {'sticky': 'nsew', 'children': [
            ('Button.label', {'sticky': 'nsew'})]})])  # text only; focus shows as the hover colour
        style.layout('TCombobox', [('Combobox.field', {'sticky': 'nsew', 'children': [
            ('Combobox.downarrow', {'side': 'right', 'sticky': ''}),
            ('Combobox.padding', {'sticky': 'nsew', 'children': [('Combobox.textarea', {'sticky': 'nsew'})]})]})])
        style.layout('Chip.TLabel', [('Chip.border', {'sticky': 'nsew', 'children': [
            ('Label.padding', {'sticky': 'nsew', 'children': [('Label.label', {'sticky': 'nsew'})]})]})])
        for orient, sticky in (('Vertical', 'ns'), ('Horizontal', 'we')):
            style.layout(f'{orient}.TScrollbar', [(f'{orient}.Scrollbar.trough', {'sticky': sticky, 'children': [
                (f'{orient}.Scrollbar.thumb', {'expand': '1', 'sticky': 'nswe'})]})])

    @staticmethod
    def _fit_controls(root):
        """Once per Tk root: rounded controls take their parent's colour in their corners when shown,
        and drop-down lists get rounded corners. The bindings hold no theme or widget."""
        if getattr(root, 'ransomeye_fitting', False):
            return
        for name in FITTED_CLASSES:
            root.bind_class(name, '<Map>', fit_corners, add='+')
        # The drop-down list is a Tk toplevel unknown to tkinter, so it is named by its path.
        command = root.register(lambda path: round_corners(_Path(root, path)))
        root.tk.call('bind', 'ComboboxPopdown', '<Map>', '+' + command + ' %W')
        root.ransomeye_fitting = True


def luminance(color):
    channels = [int(color[i:i + 2], 16) / 255 for i in (1, 3, 5)]
    linear = [c / 12.92 if c <= 0.03928 else ((c + 0.055) / 1.055) ** 2.4 for c in channels]
    return 0.2126 * linear[0] + 0.7152 * linear[1] + 0.0722 * linear[2]


def contrast(first, second):
    """WCAG contrast ratio of two #RRGGBB colours."""
    a, b = sorted((luminance(first), luminance(second)), reverse=True)
    return (a + 0.05) / (b + 0.05)


def blend(color, onto, amount):
    """`amount` of `color` over `onto` (both #RRGGBB)."""
    mix = [round(int(color[i:i + 2], 16) * amount + int(onto[i:i + 2], 16) * (1 - amount)) for i in (1, 3, 5)]
    return '#' + ''.join(f'{value:02X}' for value in mix)


def text_pairs(mode):
    """(foreground, background, minimum ratio) for every text use in the theme."""
    c = PALETTES[mode]
    pairs = []
    for background in ('background', 'surface', 'raised', 'sidebar', 'zebra', 'selection'):
        pairs += [(c['text'], c[background], 4.5), (c['muted'], c[background], 4.5)]
    for background in ('background', 'surface'):
        pairs += [(c['accent'], c[background], 4.5)] + [(c[state], c[background], 3.0) for state in STATES]
    pairs += [(c['on_accent'], c['accent'], 4.5)] + [(c['on_state'], c[state], 4.5) for state in STATES]
    return pairs


def boundary_pairs(mode):
    """(edge, background, 3.0) for every enabled control edge and what it sits on (WCAG 1.4.11)."""
    c = PALETTES[mode]
    return [(c['control_border'], c[background], 3.0) for background in ('background', 'surface', 'sidebar', 'zebra')]
