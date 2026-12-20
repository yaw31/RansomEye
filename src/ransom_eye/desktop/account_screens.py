"""The start screen's account flows (D-049): sign-in with a two-step code, two-step setup with a QR code and
recovery codes, account requests, forgotten passwords and a temporary password's replacement.

A mixin of Desktop, so it uses the desktop's helpers (field, button, run, say, clear) and its service.
"""
import base64
import io
import queue
import threading
import tkinter as tk
from tkinter import filedialog, ttk

from . import totp
from .security import PASSWORD_RULES, AuthenticationError, SecondFactorRequired, password_checks, password_strength
from .widgets import Banner, BrandMark, Card

STRENGTH = {'weak': 'Weak', 'fair': 'Fair', 'strong': 'Strong'}
STRENGTH_TOKENS = {'weak': 'Malicious', 'fair': 'Suspicious', 'strong': 'Benign'}
CODE_LIFETIME_SECONDS = 300  # how long the first step's password waits for its code
# D-066: why the reset screen sent no code (DesktopService.request_password_reset).
RESET_NOT_SENT = {
    'EMAIL_OFF': 'No code was sent: email is not set up on this computer. Ask an administrator to reset your password.',
    'NO_ADDRESS': 'No code was sent: there is no active account with a confirmed email address by that name. Ask an '
                  'administrator to reset your password.',
    'TOO_SOON': 'A code was sent less than a minute ago: use that one, or ask again in a minute.',
}


class AccountScreens:
    # The username and password of a sign-in waiting for its code or setup; login checks them with the code.
    pending_login = None
    first_run = False

    # Shared pieces --------------------------------------------------------------------------------------------
    def entry_card(self, title, subtitle, *, width=460):
        """A centred card on the start screen with the brand, a title and a line under it; returns its body."""
        self.clear()
        self.frame.configure(padding=0)
        if self.tray:
            self.tray.clear_notification()
        theme = self.theme
        # D-069 (user, 11 November): the footer has its own line, and the card sits in a scroller. A card taller than
        # the window, such as the reset screen with a notice in a short window, scrolls instead of being cut off.
        ttk.Label(self.frame, textvariable=self.tray_status, style='Small.TLabel').pack(side='bottom', pady=(4, 10))
        holder, fit = self.entry_scroller()
        card = Card(holder, theme, padding=32)
        card.configure(width=width)
        card.pack(expand=True, pady=12)  # centred while it fits; from the top, scrolling, when it does not
        card.bind('<Configure>', fit, add='+')  # the card grows with a notice, its window item must too
        body = card.body
        brand = ttk.Frame(body, style='Surface.TFrame')
        brand.pack(anchor='w')
        BrandMark(brand, theme, size=44, outer='surface').pack(side='left', padx=(0, 12))
        names = ttk.Frame(brand, style='Surface.TFrame')
        names.pack(side='left')
        ttk.Label(names, text='RansomEye', style='Title.Surface.TLabel').pack(anchor='w')
        ttk.Label(names, text='Local ransomware detection and response', style='Small.Surface.TLabel').pack(anchor='w')
        ttk.Label(body, text=title, style='Heading.Surface.TLabel').pack(anchor='w', pady=(20, 0))
        if subtitle:  # D-066: the sign-in card has none
            ttk.Label(body, text=subtitle, style='Muted.Surface.TLabel', wraplength=width - 70, justify='left').pack(anchor='w')
        return body

    def entry_scroller(self):
        """The start screen's area (D-069): its content is centred, and scrolls when taller than the window.

        Returns the inner frame and the function that fits the scroll area to it."""
        canvas = tk.Canvas(self.frame, background=self.theme['background'], highlightthickness=0)
        bar = ttk.Scrollbar(self.frame, orient='vertical', command=canvas.yview)
        inner = ttk.Frame(canvas)
        window = canvas.create_window(0, 0, window=inner, anchor='nw')
        canvas.configure(yscrollcommand=bar.set)
        canvas.pack(side='left', fill='both', expand=True)
        self.entry_canvas, self.entry_inner = canvas, inner

        def fit(_event=None):
            if not canvas.winfo_exists():
                return
            needed, shown = inner.winfo_reqheight(), canvas.winfo_height()
            height = max(needed, shown)  # a taller window item centres a card that fits
            canvas.itemconfigure(window, width=canvas.winfo_width(), height=height)
            canvas.configure(scrollregion=(0, 0, canvas.winfo_width(), height))
            if needed > shown + 1:
                if not bar.winfo_ismapped():
                    bar.pack(side='right', fill='y')
            elif bar.winfo_ismapped():
                bar.pack_forget()
                canvas.yview_moveto(0)
        canvas.bind('<Configure>', fit)

        def wheel(event):
            if canvas.winfo_exists() and bar.winfo_ismapped():
                canvas.yview_scroll(-1 if event.delta > 0 else 1, 'units')
        canvas.bind('<Enter>', lambda _: canvas.bind_all('<MouseWheel>', wheel))
        canvas.bind('<Leave>', lambda _: canvas.unbind_all('<MouseWheel>'))

        def forget(event):  # a queued scroll must not outlive the screen (or the window)
            if event.widget is canvas and self.reveal_job is not None:
                self.root.after_cancel(self.reveal_job)
                self.reveal_job = None
        canvas.bind('<Destroy>', forget, add='+')
        return inner, fit

    reveal_job = None

    def queue_reveal(self):
        if self.reveal_job is None and not self.closed:
            self.reveal_job = self.root.after_idle(self.run_reveal)

    def run_reveal(self):
        self.reveal_job = None
        self.reveal_notice()

    def reveal_notice(self):
        """D-069: scroll a tall start screen so a new notice, and the buttons under it, are in view."""
        canvas, banner = getattr(self, 'entry_canvas', None), getattr(self, 'banner', None)
        if canvas is None or banner is None or not canvas.winfo_exists() or not banner.winfo_exists():
            return
        canvas.update_idletasks()
        total, shown = self.entry_inner.winfo_reqheight(), canvas.winfo_height()
        if total <= shown or not self.notice.get():
            return
        top = banner.winfo_rooty() - self.entry_inner.winfo_rooty()
        first, last = canvas.yview()
        bottom = top + banner.winfo_height() + 60  # and the button row
        if top < first * total or bottom > last * total:
            canvas.yview_moveto(max(0, min(bottom - shown, total - shown)) / total)

    def entry_actions(self, body, actions, *, links=()):
        """The notice banner, then the buttons: (label, callback, primary) pairs; links go on a row below."""
        self.notice = tk.StringVar()
        self.banner = Banner(body, self.theme, self.notice, outer='surface')
        self.banner.pack(fill='x', pady=(12, 0))
        self.notice.trace_add('write', lambda *_: self.queue_reveal())  # D-069, after the banner has drawn it
        row = ttk.Frame(body, style='Surface.TFrame')
        row.pack(fill='x', pady=(14, 0))
        buttons = []
        for label, callback, primary in actions:
            button = self.button(row, label, callback, style='Accent.TButton' if primary else 'TButton')
            button.pack_configure(padx=(0, 8))
            buttons.append(button)
        if links:
            line = ttk.Frame(body, style='Surface.TFrame')
            line.pack(fill='x', pady=(6, 0))
            for label, callback in links:
                self.button(line, label, callback, style='Link.TButton').pack_configure(padx=(0, 16))
        return row, buttons

    def password_checklist(self, parent, password, name=None):
        """D-049: the rules for a new password, ticked off as they are typed, and its strength. `name` returns the
        username to keep out of the password. Returns the function that redraws it."""
        theme = self.theme
        background = theme['surface'] if self.surface(parent) else theme['background']
        box = tk.Frame(parent, background=background)
        box.pack(fill='x', pady=(6, 0))
        lines = {key: tk.Label(box, anchor='w', background=background, font=theme.fonts['small']) for key, _ in PASSWORD_RULES}
        for label in lines.values():
            label.pack(anchor='w')
        strength = tk.Label(box, anchor='w', background=background, font=theme.fonts['label'])
        strength.pack(anchor='w', pady=(3, 0))

        def update(_event=None):
            value, owner = password.get(), (name() if name else '')
            checks = password_checks(value, owner)
            for key, text in PASSWORD_RULES:
                lines[key].configure(text=('✓  ' if checks[key] else '○  ') + text,
                                     foreground=theme['Benign'] if checks[key] else theme['muted'])
            level = password_strength(value, owner) if value else None
            strength.configure(text='Strength: ' + (STRENGTH[level] if level else '—'),
                               foreground=theme[STRENGTH_TOKENS[level]] if level else theme['muted'])
        # Widget bindings that run at once, not a variable trace or a deferred call: Tk drops them with the entry, so a
        # closed page or desktop leaves no callback behind in the interpreter (test_desktop_cleanup).
        def redraw(_event):
            try:
                update()
            except tk.TclError:  # the page is being taken down
                pass
        for sequence in ('<KeyRelease>', '<FocusOut>'):
            password.bind(sequence, redraw, add='+')
        # Kept on the desktop, never on the entry: entry -> update -> entry would be a reference cycle, and a Tk
        # object freed by the cycle collector on another thread aborts Tcl ("async handler deleted by the wrong thread").
        self.checklist_update = update
        update()
        return update

    def send_reset_code(self, job):
        """Send an emailed reset code off the UI thread, record whether it left, and say so (D-066)."""
        from ransom_eye.notify import dispatcher
        from ransom_eye.notify.config import mask
        outbox = queue.SimpleQueue()
        threading.Thread(target=lambda: outbox.put(dispatcher.send_code(job['env'], job['address'], job['code'], purpose='reset')),
                         name='RansomEye-reset-code', daemon=True).start()
        self.say('Sending a code…')
        notice = self.notice

        def check():
            try:
                ok, message = outbox.get_nowait()
            except queue.Empty:
                if not self.closed:
                    self.root.after(200, check)
                return
            self.run(lambda: self.service.finish_reset_code(job['username'], ok, message))
            if self.notice is notice:  # still on the reset screen; the reason is in Audit, not on the start screen
                self.say(f"Code sent to {mask(job['address'])}. Type it below within 15 minutes." if ok else
                         'The code could not be sent. Try again, or ask an administrator to reset your password.',
                         'info' if ok else 'error')
        self.root.after(200, check)

    # The start screen ----------------------------------------------------------------------------------------
    def show_login(self, mode='signin', notice=None):
        """Sign-in, or the first administrator's account, and the other start-screen flows. Nothing is pre-filled."""
        self.token = None
        self.context = None
        if mode != 'code':
            self.pending_login = None
        setup = self.service.security.needs_setup()
        if setup:
            mode = 'setup'
        {'signin': lambda: self.signin_screen(False), 'setup': lambda: self.signin_screen(True), 'code': self.code_screen,
         'register': self.register_screen, 'forgot': self.forgot_screen}[mode]()
        if notice:
            self.say(notice)

    def signin_screen(self, setup):
        # D-066 (user, 10 November): the sign-in card is the title and the two fields, without the grey lines under them.
        body = self.entry_card('Create the first administrator' if setup else 'Sign in',
                               'Step 1 of 3. Next, you set up two-step sign-in, then choose what to protect.' if setup
                               else None)
        self.name = self.field(body, 'Username')
        self.password = self.field(body, 'Password', secret=True)
        self.confirm = None
        if setup:
            self.confirm = self.field(body, 'Confirm password', secret=True)
            self.password_checklist(body, self.password, self.name.get)
        row, _ = self.entry_actions(body, [('Create administrator' if setup else 'Sign in', lambda: self.sign_in(setup), True)],
                                    links=() if setup else (('Forgot password?', lambda: self.show_login('forgot')),
                                                            ('Create an account', lambda: self.show_login('register'))))
        self.button(row, 'Exit desktop', self.exit_desktop).pack_configure(side='right', padx=0)  # D-092: asks first
        for field in filter(None, (self.name, self.password, self.confirm)):
            field.bind('<Return>', lambda _: self.run(lambda: self.sign_in(setup)))
        self.name.focus_set()

    def sign_in(self, setup=False):
        name = self.name.get()
        password = self.password.get()
        self.password.delete(0, 'end')
        if setup:
            confirm = self.confirm.get()
            self.confirm.delete(0, 'end')
            if password != confirm:
                raise ValueError('Passwords do not match')
            self.service.security.bootstrap(name, password, require_mfa=True)  # D-049: every account needs two steps
            self.first_run = True
        try:
            self.token = self.service.security.login(name, password)
        except SecondFactorRequired:
            self.pending_login = {'name': name, 'password': password, 'at': self.service.security.clock()}
            self.show_login('code')
            return
        self.pending_login = {'name': name, 'password': password, 'at': self.service.security.clock()}
        self.after_sign_in()

    def code_screen(self):
        body = self.entry_card('Two-step sign-in', 'Type the 6-digit code your authenticator app shows for RansomEye. '
                               'Lost your phone? Type one of your recovery codes instead.')
        self.code = self.field(body, 'Code')
        self.entry_actions(body, [('Verify', self.verify_code, True), ('Back', lambda: self.show_login('signin'), False)])
        self.code.bind('<Return>', lambda _: self.run(self.verify_code))
        self.code.focus_set()

    def verify_code(self):
        pending = self.pending_login
        if not pending or self.service.security.clock() - pending['at'] > CODE_LIFETIME_SECONDS:
            self.show_login('signin', 'Sign in again: the code step timed out.')
            return
        code = self.code.get()
        self.code.delete(0, 'end')
        try:
            self.token = self.service.security.login(pending['name'], pending['password'], code)
        except SecondFactorRequired:
            raise ValueError('Type the 6-digit code from your authenticator app, or a recovery code') from None
        except AuthenticationError:
            # A wrong code counts like a wrong password: five lock the account for 5 minutes.
            raise ValueError("That code didn't work. Check the app shows RansomEye and try its current code; after 5 "
                             'wrong tries the account is locked for 5 minutes.') from None
        self.after_sign_in()

    def after_sign_in(self):
        """A new password or two-step setup comes first if the account owes one (D-049); then setup or home."""
        needs = self.service.security.setup_needs(self.token)
        if needs['password']:
            self.new_password_screen()
        elif needs['mfa']:
            self.two_step_screen(self.after_sign_in)
        else:
            self.pending_login = None
            self.context = self.service.context(self.token)
            if self.first_run and self.context['role'] == 'admin':
                self.first_run = False
                self.show_setup()
            else:
                self.show_home()

    # Two-step setup and recovery codes -----------------------------------------------------------------------
    def two_step_screen(self, then):
        """Set up the authenticator: scan the QR code (or type the key), then confirm with a code from the app."""
        import segno
        setup = self.service.security.begin_mfa(self.token)
        self.mfa_pending = setup
        body = self.entry_card('Set up two-step sign-in',
                               'Signing in will need your password and a code from your phone. Install an authenticator app '
                               'such as Microsoft Authenticator or Google Authenticator, add an account and scan this code.',
                               width=520)
        picture = io.BytesIO()
        segno.make(setup['uri'], error='m').save(picture, kind='png', scale=4, border=3, dark='#000000', light='#FFFFFF')
        self.mfa_qr = tk.PhotoImage(data=base64.b64encode(picture.getvalue()).decode('ascii'), format='png')
        tk.Label(body, image=self.mfa_qr, borderwidth=0).pack(anchor='center', pady=(12, 6))
        ttk.Label(body, text="Can't scan it? Choose to enter a setup key in the app, with time-based codes:",
                  style='Small.Surface.TLabel').pack(anchor='w')
        key = ttk.Entry(body, font=self.theme.fonts['mono'])
        key.insert(0, totp.grouped(setup['secret']))
        key.configure(state='readonly')
        key.pack(fill='x', pady=(2, 0))
        self.mfa_code = self.field(body, 'Code from the app')
        self.entry_actions(body, [('Confirm', lambda: self.confirm_two_step(then), True), ('Sign out', self.logout, False)])
        self.mfa_code.bind('<Return>', lambda _: self.run(lambda: self.confirm_two_step(then)))
        self.mfa_code.focus_set()

    def confirm_two_step(self, then):
        code = self.mfa_code.get()
        self.mfa_code.delete(0, 'end')
        codes = self.service.security.finish_mfa(self.token, code)
        self.mfa_pending = None
        self.recovery_screen(codes, then)

    def recovery_screen(self, codes, then):
        """The new recovery codes, shown once: each opens the account once if the phone is lost."""
        body = self.entry_card('Save your recovery codes',
                               'If you lose your phone, each code signs you in once in place of the app\'s code. Keep them '
                               'somewhere safe, away from this computer. They are not shown again.', width=520)
        self.recovery_codes = list(codes)
        text = tk.Text(body, height=(len(codes) + 1) // 2, width=30, font=self.theme.fonts['mono'], relief='flat',
                       background=self.theme['raised'], foreground=self.theme['text'], padx=12, pady=8)
        for index in range(0, len(codes), 2):
            text.insert('end', '    '.join(codes[index:index + 2]) + '\n')
        text.configure(state='disabled')
        text.pack(fill='x', pady=(12, 0))
        row, _ = self.entry_actions(body, [("I've saved them", then, True)])
        self.button(row, 'Copy', self.copy_recovery_codes)
        self.button(row, 'Save to file…', self.save_recovery_codes)

    def copy_recovery_codes(self):
        self.root.clipboard_clear()
        self.root.clipboard_append('\n'.join(self.recovery_codes))
        self.say('Copied. Paste them somewhere safe, then clear the clipboard.')

    def save_recovery_codes(self):
        path = filedialog.asksaveasfilename(parent=self.root, title='Save recovery codes', defaultextension='.txt',
                                            initialfile='RansomEye recovery codes.txt', filetypes=(('Text files', '*.txt'),))
        if not path:
            return
        with open(path, 'w', encoding='utf-8') as stream:
            stream.write('RansomEye recovery codes. Each works once.\n\n' + '\n'.join(self.recovery_codes) + '\n')
        self.say('Saved. Keep the file somewhere safe, away from this computer.')

    def two_step_card(self, body):
        """The Account page's two-step card: its state, and setting it up or renewing the recovery codes."""
        status = self.service.security.mfa_status(self.token)
        text = (f"On, with {status['recovery_codes']} recovery codes left." if status['enabled'] else
                'Not set up.' + (' Every account needs it: set it up now.' if status['required'] else ''))
        ttk.Label(body, text=text, style='Surface.TLabel').pack(anchor='w')
        if status['enabled']:
            code = self.field(body, 'Code from the app', hint='New recovery codes replace all the old ones.')

            def renew():
                typed = code.get()
                code.delete(0, 'end')
                codes = self.service.security.new_recovery_codes(self.token, typed)
                self.recovery_screen(codes, lambda: self.show_home('Account'))
            self.button(self.actions(body), 'New recovery codes', renew, style='Accent.TButton').pack_configure(padx=0)
        else:
            self.button(self.actions(body), 'Set up two-step sign-in',
                        lambda: self.two_step_screen(lambda: self.show_home('Account')), style='Accent.TButton').pack_configure(padx=0)

    def show_secret(self, title, message, secret):
        """A small window that shows a secret once, with Copy (an administrator's temporary password)."""
        theme = self.theme
        dialog = tk.Toplevel(self.root)
        dialog.title(title)
        dialog.transient(self.root)
        dialog.resizable(False, False)
        dialog.configure(background=theme['surface'])
        frame = ttk.Frame(dialog, style='Surface.TFrame', padding=20)
        frame.pack(fill='both', expand=True)
        ttk.Label(frame, text=message, style='Surface.TLabel', wraplength=380, justify='left').pack(anchor='w')
        value = ttk.Entry(frame, font=theme.fonts['mono'], width=28)
        value.insert(0, secret)
        value.configure(state='readonly')
        value.pack(fill='x', pady=(10, 0))
        row = ttk.Frame(frame, style='Surface.TFrame')
        row.pack(fill='x', pady=(12, 0))

        def copy():
            self.root.clipboard_clear()
            self.root.clipboard_append(secret)
        ttk.Button(row, text='Copy', command=copy).pack(side='left')
        ttk.Button(row, text='Close', style='Accent.TButton', command=dialog.destroy).pack(side='right')
        self.secret_dialog = dialog
        return dialog

    # Temporary passwords, account requests, forgotten passwords ---------------------------------------------
    def new_password_screen(self):
        """An administrator reset the password: choose your own before anything else (D-049)."""
        body = self.entry_card('Choose a new password', 'An administrator gave you a temporary password. Choose your own to '
                               'continue; you then sign in with it.')
        new = self.field(body, 'New password', secret=True)
        confirm = self.field(body, 'Confirm new password', secret=True)
        owner = (self.pending_login or {}).get('name', '')
        self.password_checklist(body, new, lambda: owner)

        def change():
            value, repeated = new.get(), confirm.get()
            for field in (new, confirm):
                field.delete(0, 'end')
            if value != repeated:
                raise ValueError('Passwords do not match')
            current = (self.pending_login or {}).get('password')
            if current is None:
                self.show_login('signin', 'Sign in again with the temporary password.')
                return
            self.service.security.change_password(self.token, current, value)
            self.show_login('signin', 'Password changed. Sign in with your new password.')
        self.entry_actions(body, [('Change password', change, True), ('Sign out', self.logout, False)])
        new.focus_set()

    def register_screen(self):
        body = self.entry_card('Create an account', 'Ask for a standard account. An administrator approves it before you can '
                               'sign in, and you then set up two-step sign-in.')
        name = self.field(body, 'Username', hint='3–32 letters, digits, dots, underscores or hyphens.')
        password = self.field(body, 'Password', secret=True)
        confirm = self.field(body, 'Confirm password', secret=True)
        self.password_checklist(body, password, name.get)

        def request():
            value, repeated = password.get(), confirm.get()
            for field in (password, confirm):
                field.delete(0, 'end')
            if value != repeated:
                raise ValueError('Passwords do not match')
            self.service.security.register(name.get(), value)
            self.show_login('signin', 'Request sent. You can sign in once an administrator approves it.')
        self.entry_actions(body, [('Send request', request, True), ('Back to sign in', lambda: self.show_login('signin'), False)])
        name.focus_set()

    def forgot_screen(self):
        body = self.entry_card('Reset your password', 'RansomEye emails a code to the address confirmed on your Account page '
                               '(My alerts). No address there? Ask an administrator to reset your password.')
        name = self.field(body, 'Username')
        row = ttk.Frame(body, style='Surface.TFrame')
        row.pack(fill='x')

        def send():
            # D-066 (user, 10 November): say what happened. The same words before (VM, 10 November) made a code that
            # was never sent, for an account without an address, look like broken email.
            job = self.service.request_password_reset(name.get())
            if job['status'] == 'SEND':
                self.send_reset_code(job)
                return
            self.say(RESET_NOT_SENT[job['status']], 'warning')
        self.button(row, 'Email me a code', send).pack_configure(padx=0)
        code = self.field(body, 'Code from the email')
        new = self.field(body, 'New password', secret=True)
        confirm = self.field(body, 'Confirm new password', secret=True)
        self.password_checklist(body, new, name.get)

        def reset():
            value, repeated, typed = new.get(), confirm.get(), code.get()
            for field in (new, confirm, code):
                field.delete(0, 'end')
            if value != repeated:
                raise ValueError('Passwords do not match')
            self.service.security.complete_reset(name.get(), typed, value)
            self.show_login('signin', 'Password changed. Sign in with your new password and your two-step code.')
        self.entry_actions(body, [('Set new password', reset, True), ('Back to sign in', lambda: self.show_login('signin'), False)])
        name.focus_set()
