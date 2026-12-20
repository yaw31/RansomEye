"""Local account store. Application RBAC does not replace OS file permissions."""
from contextlib import contextmanager
import hashlib
import hmac
import json
from pathlib import Path
import re
import secrets
import sqlite3
import time

import bcrypt

from . import totp

# alerts.own (D-033): every user chooses where their own email and Telegram alerts go.
# account.mfa (D-049): every user sets up and manages their own two-step sign-in.
# D-052: 'reports.export' lets every role save the summary reports it is shown; incident evidence stays
# 'incidents.export' (administrators).
PERMISSIONS = {
    'standard': frozenset({'incidents.read', 'agent.status', 'account.password', 'notifications.read', 'response.request', 'chat.read',
                           'alerts.own', 'account.mfa', 'reports.export'}),
    'admin': frozenset({'incidents.read', 'incidents.raw', 'incidents.review', 'incidents.export', 'agent.status', 'agent.start', 'agent.stop', 'agent.diagnostics',
                        'account.password', 'notifications.read', 'users.manage', 'settings.manage',
                        'trust.manage', 'audit.read', 'response.resume', 'response.request', 'chat.read', 'alerts.own', 'account.mfa',
                        'reports.export'}),
}
# D-049: a session that still needs a new password or two-step setup may do only that.
SETUP_PERMISSIONS = frozenset({'account.password', 'account.mfa'})
DEFAULT_SETTINGS = {'watch_path':'', 'history_seconds':5, 'quiet_mode':False,
                    'bcrypt_cost':12, 'detection_config':None, 'sensitivity':'standard'}
# D-049: account policy, a settings row of its own so saving the monitor settings never touches it. Its default is
# off, so programs and tests that make a throwaway store sign in with a password; the desktop turns it on when it
# creates the first administrator, and an upgraded store has it on.
ACCOUNT_POLICY = {'mfa_required':False}
TABLES_V1 = {'users','sessions','audit','settings','trust'}
TABLES = TABLES_V1|{'recovery_codes','resets'}
# D-049 password rules for every new password, in the order the desktop's checklist shows them.
PASSWORD_RULES = (('length','At least 12 characters'),('upper','An uppercase letter (A–Z)'),('lower','A lowercase letter (a–z)'),
                  ('digit','A number (0–9)'),('symbol','A symbol, such as ! # or -'),('name','Not your username'))
RECOVERY_CODES = 10
RECOVERY_LETTERS = 'ABCDEFGHJKLMNPQRSTUVWXYZ23456789'  # no 0/O or 1/I to misread
RESET_SECONDS, RESET_TRIES, RESET_INTERVAL = 15 * 60, 5, 60
MFA_SETUP_SECONDS = 10 * 60
MAX_PENDING_ACCOUNTS = 10


class AuthenticationError(PermissionError):pass


class SecondFactorRequired(AuthenticationError):
    """D-049: the password was right; sign in again with it and the authenticator code."""


def username(value):
    if not isinstance(value,str) or not re.fullmatch(r'[A-Za-z0-9_.-]{3,32}',value):
        raise ValueError('Username must contain 3–32 letters, digits, dots, underscores or hyphens')
    return value.casefold()


def password_bytes(value):
    """The limits every password has, old or new; sign-in checks only these, so older passwords still work."""
    if not isinstance(value,str):raise ValueError('Password is required')
    raw=value.encode('utf-8')
    if len(value)<12 or len(raw)>72 or '\x00' in value:
        raise ValueError('Use at least 12 characters and at most 72 UTF-8 bytes; null characters are not allowed')
    return raw


def password_checks(value,name=''):
    """Each D-049 rule -> whether `value` meets it; the desktop ticks them off as the user types."""
    value=value if isinstance(value,str) else '';name=(name or '').strip().casefold()
    return {'length':len(value)>=12 and len(value.encode('utf-8'))<=72,
            'upper':any(c.isupper() for c in value),'lower':any(c.islower() for c in value),
            'digit':any(c.isdigit() for c in value),'symbol':any(not c.isalnum() and not c.isspace() for c in value),
            'name':bool(value) and not (len(name)>=3 and name in value.casefold())}


def password_strength(value,name=''):
    """Weak, fair or strong: every rule met is fair, and 16 or more characters on top of that is strong."""
    met=sum(password_checks(value,name).values())
    if met<len(PASSWORD_RULES):return 'weak'
    return 'strong' if len(value)>=16 else 'fair'


def new_password(value,name=''):
    """A new password's bytes, or a ValueError naming each rule it misses."""
    raw=password_bytes(value)
    missing=[label for key,label in PASSWORD_RULES if not password_checks(value,name)[key]]
    if missing:raise ValueError('The password needs: '+'; '.join(label[0].lower()+label[1:] for label in missing))
    return raw


def generate_password(length=16):
    """A random password that meets every rule, for an administrator's reset and for throwaway test stores."""
    rng=secrets.SystemRandom()
    groups=('ABCDEFGHJKLMNPQRSTUVWXYZ','abcdefghijkmnpqrstuvwxyz','23456789','!#%+-=?@')
    chars=[rng.choice(group) for group in groups]+[rng.choice(''.join(groups)) for _ in range(length-len(groups))]
    rng.shuffle(chars)
    return ''.join(chars)


def normalized_recovery_code(value):
    return re.sub(r'[\s-]','',str(value or '')).upper()


AUDIT_GENESIS='0'*64


def audit_entry_sha256(previous,row_id,occurred_at,actor,action,outcome,detail):
    """D-072: an audit record's hash covers the record before it, so a changed, added or removed record shows.

    It is evidence of accidental or casual changes, not a defence against someone who can rewrite the whole
    database file: they could recompute every hash, and removing the newest records leaves a valid shorter chain."""
    body=json.dumps([previous,row_id,repr(float(occurred_at)),actor,action,outcome,detail],ensure_ascii=True,separators=(',',':'))
    return hashlib.sha256(body.encode('ascii')).hexdigest()


class SecurityStore:
    def __init__(self,path,*,clock=time.time):
        self.path=Path(path);self.path.parent.mkdir(parents=True,exist_ok=True);self.clock=clock
        self.db=sqlite3.connect(self.path,timeout=10,isolation_level=None)
        self.db.row_factory=sqlite3.Row
        self.db.execute('PRAGMA foreign_keys=ON')
        self.db.execute('BEGIN IMMEDIATE')
        tables={r[0] for r in self.db.execute("SELECT name FROM sqlite_master WHERE type='table'")}
        version=self.db.execute('PRAGMA user_version').fetchone()[0]
        fresh=not tables and version==0
        if fresh:
            schema='''
                CREATE TABLE users(username TEXT PRIMARY KEY, password_hash BLOB NOT NULL, role TEXT NOT NULL CHECK(role IN ('admin','standard')),
                    enabled INTEGER NOT NULL, failures INTEGER NOT NULL DEFAULT 0, locked_until REAL NOT NULL DEFAULT 0);
                CREATE TABLE sessions(token_hash TEXT PRIMARY KEY, username TEXT NOT NULL REFERENCES users(username), expires_at REAL NOT NULL);
                CREATE TABLE audit(id INTEGER PRIMARY KEY, occurred_at REAL NOT NULL, actor TEXT, action TEXT NOT NULL, outcome TEXT NOT NULL, detail TEXT NOT NULL);
                CREATE TABLE settings(key TEXT PRIMARY KEY, value TEXT NOT NULL);
                CREATE TABLE trust(id INTEGER PRIMARY KEY, path TEXT NOT NULL, sha256 TEXT NOT NULL, reason TEXT NOT NULL, UNIQUE(path,sha256));
                PRAGMA user_version=1;'''
            for statement in schema.split(';'):
                if statement.strip():self.db.execute(statement)
            self.db.execute('INSERT INTO settings VALUES (?,?)',('monitor',json.dumps(DEFAULT_SETTINGS)))
            tables,version=set(TABLES_V1),1
        if 'audit' in tables and 'entry_sha256' not in {r[1] for r in self.db.execute('PRAGMA table_info(audit)')}:
            # D-072: start the hash chain; records already there are chained as they stand today.
            self.db.execute('ALTER TABLE audit ADD COLUMN previous_sha256 TEXT')
            self.db.execute('ALTER TABLE audit ADD COLUMN entry_sha256 TEXT')
            previous=AUDIT_GENESIS
            for row in self.db.execute('SELECT id,occurred_at,actor,action,outcome,detail FROM audit ORDER BY id').fetchall():
                digest=audit_entry_sha256(previous,*tuple(row))
                self.db.execute('UPDATE audit SET previous_sha256=?,entry_sha256=? WHERE id=?',(previous,digest,row['id']))
                previous=digest
        if version==1 and tables==TABLES_V1:
            self._upgrade(existing=not fresh)
        elif version!=2 or tables!=TABLES:
            self.db.execute('ROLLBACK');self.db.close();raise ValueError('Unsupported account database')
        self.db.execute('COMMIT')
        # Fixed-work fallback for nonexistent usernames; never used as an account credential.
        self._dummy=bcrypt.hashpw(secrets.token_bytes(32),bcrypt.gensalt(rounds=12))

    def _upgrade(self,*,existing):
        """Schema 2 (D-049): account requests, temporary passwords, two-step sign-in, reset codes and a time index for audit.

        Existing accounts stay active with their passwords; an existing install requires two-step sign-in from now on,
        so each person sets it up at their next sign-in."""
        for statement in (
                "ALTER TABLE users ADD COLUMN status TEXT NOT NULL DEFAULT 'active' CHECK(status IN ('active','pending'))",
                'ALTER TABLE users ADD COLUMN must_change INTEGER NOT NULL DEFAULT 0',
                'ALTER TABLE users ADD COLUMN mfa_secret TEXT',
                'ALTER TABLE users ADD COLUMN mfa_step INTEGER NOT NULL DEFAULT 0',
                'ALTER TABLE users ADD COLUMN requested_at REAL',
                "ALTER TABLE sessions ADD COLUMN scope TEXT NOT NULL DEFAULT 'full' CHECK(scope IN ('full','setup'))",
                'CREATE TABLE recovery_codes(username TEXT NOT NULL REFERENCES users(username) ON DELETE CASCADE, salt BLOB NOT NULL, '
                'code_hash BLOB NOT NULL, PRIMARY KEY(username,code_hash))',
                'CREATE TABLE resets(username TEXT PRIMARY KEY REFERENCES users(username) ON DELETE CASCADE, code_hash TEXT NOT NULL, '
                'requested_at REAL NOT NULL, expires_at REAL NOT NULL, tries INTEGER NOT NULL DEFAULT 0)',
                'CREATE INDEX audit_time ON audit(occurred_at)',
                'PRAGMA user_version=2'):
            self.db.execute(statement)
        if existing:
            self._set_policy(mfa_required=True)
            self.audit(None,'ACCOUNT_STORE_UPGRADED','SUCCESS',{'schema':2,'mfa_required':True})

    @contextmanager
    def transaction(self):
        self.db.execute('BEGIN IMMEDIATE')
        try:
            yield
            self.db.execute('COMMIT')
        except BaseException:
            self.db.execute('ROLLBACK');raise

    def audit(self,actor,action,outcome,detail=None):
        # The record and its chain entry are written under one write lock, so two writers cannot fork the chain.
        own=not self.db.in_transaction
        if own:self.db.execute('BEGIN IMMEDIATE')
        try:
            last=self.db.execute('SELECT entry_sha256 FROM audit WHERE entry_sha256 IS NOT NULL ORDER BY id DESC LIMIT 1').fetchone()
            previous=last['entry_sha256'] if last else AUDIT_GENESIS
            occurred=float(self.clock());text=json.dumps(detail or {},sort_keys=True,allow_nan=False)
            row_id=self.db.execute('INSERT INTO audit(occurred_at,actor,action,outcome,detail) VALUES (?,?,?,?,?)',
                (occurred,actor,action,outcome,text)).lastrowid
            self.db.execute('UPDATE audit SET previous_sha256=?,entry_sha256=? WHERE id=?',
                (previous,audit_entry_sha256(previous,row_id,occurred,actor,action,outcome,text),row_id))
            if own:self.db.execute('COMMIT')
        except BaseException:
            if own:self.db.execute('ROLLBACK')
            raise

    def needs_setup(self):return self.db.execute("SELECT COUNT(*) FROM users WHERE status='active'").fetchone()[0]==0

    def _settings(self):return json.loads(self.db.execute('SELECT value FROM settings WHERE key=?',('monitor',)).fetchone()[0])

    def _policy(self):
        row=self.db.execute('SELECT value FROM settings WHERE key=?',('accounts',)).fetchone()
        return {**ACCOUNT_POLICY,**(json.loads(row[0]) if row else {})}

    def _set_policy(self,**changes):
        self.db.execute('INSERT OR REPLACE INTO settings VALUES (?,?)',('accounts',json.dumps({**self._policy(),**changes})))

    def _hash(self,password,name=''):return bcrypt.hashpw(new_password(password,name),bcrypt.gensalt(rounds=self._settings()['bcrypt_cost']))

    def mfa_required(self):return bool(self._policy()['mfa_required'])

    def bootstrap(self,name,password,*,require_mfa=False):
        """The first administrator. The desktop passes require_mfa=True, so every account needs two-step sign-in (D-049)."""
        name=username(name);hashed=self._hash(password,name)
        with self.transaction():
            if not self.needs_setup():raise PermissionError('Initial administrator already exists')
            self.db.execute("DELETE FROM users WHERE status='pending'")  # no request can predate the first administrator
            self.db.execute('INSERT INTO users(username,password_hash,role,enabled) VALUES (?,?,?,1)',(name,hashed,'admin'))
            if require_mfa:self._set_policy(mfa_required=True)
            self.audit(name,'BOOTSTRAP','SUCCESS',{'mfa_required':bool(require_mfa)})

    def login(self,name,password,code=None):
        """A session token. With two-step sign-in set up, `code` (authenticator or recovery code) is needed too:
        without it SecondFactorRequired is raised and no failure is counted; a wrong code counts like a wrong password.
        A session that still needs a new password or two-step setup has the 'setup' scope."""
        try:name=username(name);raw=password_bytes(password)
        except ValueError:
            bcrypt.checkpw(b'invalid-login',self._dummy)
            self.audit(None,'LOGIN','DENIED');raise AuthenticationError('Invalid credentials or temporarily locked account')
        denied=pending=second=False;token=None
        with self.transaction():
            row=self.db.execute('SELECT * FROM users WHERE username=?',(name,)).fetchone()
            try:valid=bcrypt.checkpw(raw,row['password_hash'] if row else self._dummy)
            except ValueError:valid=False
            usable=row and row['enabled'] and row['locked_until']<=self.clock()
            if valid and row and row['status']=='pending':
                self.audit(name,'LOGIN','DENIED',{'reason':'awaiting approval'});pending=True
            elif valid and usable and row['mfa_secret'] and code is None:
                self.audit(name,'LOGIN','SECOND_FACTOR');second=True
            elif not usable or not valid or (row['mfa_secret'] and not self._second_factor(row,code)):
                if row and row['enabled'] and row['locked_until']<=self.clock():
                    failures=row['failures']+1
                    self.db.execute('UPDATE users SET failures=?, locked_until=? WHERE username=?',
                        (0 if failures>=5 else failures,self.clock()+300 if failures>=5 else 0,name))
                self.audit(name,'LOGIN','DENIED',{'factor':'second'} if valid and usable else {});denied=True
            else:
                self.db.execute('UPDATE users SET failures=0,locked_until=0 WHERE username=?',(name,))
                self.db.execute('DELETE FROM sessions WHERE expires_at<=?',(self.clock(),))
                scope='setup' if row['must_change'] or (not row['mfa_secret'] and self.mfa_required()) else 'full'
                token=secrets.token_urlsafe(32)
                self.db.execute('INSERT INTO sessions(token_hash,username,expires_at,scope) VALUES (?,?,?,?)',
                                (self._token_hash(token),name,self.clock()+3600,scope))
                self.audit(name,'LOGIN','SUCCESS',{'scope':scope} if scope!='full' else None)
        if pending:raise AuthenticationError('This account is waiting for an administrator to approve it')
        if second:raise SecondFactorRequired('Enter the 6-digit code from your authenticator app')
        if denied:raise AuthenticationError('Invalid credentials or temporarily locked account')
        return token

    def _second_factor(self,row,code):
        """An authenticator code (once per step) or an unused recovery code, which is then spent."""
        if code is None:return False
        step=totp.matching_step(row['mfa_secret'],code,self.clock(),row['mfa_step'])
        if step is not None:
            self.db.execute('UPDATE users SET mfa_step=? WHERE username=?',(step,row['username']));return True
        typed=normalized_recovery_code(code)
        if len(typed)!=10:return False
        for saved in self.db.execute('SELECT salt,code_hash FROM recovery_codes WHERE username=?',(row['username'],)).fetchall():
            if hmac.compare_digest(self._recovery_hash(typed,saved['salt']),saved['code_hash']):
                self.db.execute('DELETE FROM recovery_codes WHERE username=? AND code_hash=?',(row['username'],saved['code_hash']))
                self.audit(row['username'],'RECOVERY_CODE_USED','SUCCESS',
                           {'left':self.db.execute('SELECT COUNT(*) FROM recovery_codes WHERE username=?',(row['username'],)).fetchone()[0]})
                return True
        return False

    @staticmethod
    def _recovery_hash(code,salt):return hashlib.pbkdf2_hmac('sha256',code.encode(),salt,100_000)

    @staticmethod
    def _token_hash(token):
        if not isinstance(token,str) or not token:raise AuthenticationError('Sign in required')
        return hashlib.sha256(token.encode()).hexdigest()

    def authorize(self,token,permission):
        token_hash=self._token_hash(token)
        row=self.db.execute('SELECT u.username,u.role,u.enabled,s.expires_at,s.scope FROM sessions s JOIN users u USING(username) WHERE token_hash=?',(token_hash,)).fetchone()
        if not row or not row['enabled'] or row['expires_at']<=self.clock():raise AuthenticationError('Session expired; sign in again')
        if row['scope']!='full' and permission not in SETUP_PERMISSIONS:
            raise AuthenticationError('Finish setting up your account first')
        if permission not in PERMISSIONS[row['role']]:
            raise PermissionError('This action requires administrator permission')
        return dict(row)

    @contextmanager
    def permitted(self,token,permission):
        # Authorization and mutation share the lock; user/role changes cannot
        # race a protected write within this service transaction.
        try:
            with self.transaction():
                user=self.authorize(token,permission)
                yield user
        except PermissionError:
            self.audit(None,permission,'DENIED')
            raise

    def setup_needs(self,token):
        """What a new session must do before anything else: a new password, two-step setup, or nothing (D-049)."""
        with self.permitted(token,'account.mfa') as actor:
            row=self.db.execute('SELECT must_change,mfa_secret FROM users WHERE username=?',(actor['username'],)).fetchone()
            return {'password':bool(row['must_change']),'mfa':not row['mfa_secret'] and self.mfa_required()}

    def logout(self,token):
        with self.transaction():
            try:user=self.authorize(token,'account.password')['username']
            except AuthenticationError:user=None
            self.db.execute('DELETE FROM sessions WHERE token_hash=?',(self._token_hash(token),))
            self.audit(user,'LOGOUT','SUCCESS')

    def create_user(self,token,name,password,role):
        with self.permitted(token,'users.manage') as actor:
            name=username(name)
            if role not in PERMISSIONS:raise ValueError('Unknown role')
            hashed=self._hash(password,name)
            try:self.db.execute('INSERT INTO users(username,password_hash,role,enabled) VALUES (?,?,?,1)',(name,hashed,role))
            except sqlite3.IntegrityError as exc:raise ValueError('Username already exists') from exc
            self.audit(actor['username'],'USER_CREATED','SUCCESS',{'username':name,'role':role})

    def register(self,name,password):
        """D-049: anyone at the computer may ask for a standard account; it signs in only after an administrator approves it."""
        name=username(name);hashed=self._hash(password,name)
        with self.transaction():
            if self.needs_setup():raise PermissionError('Create the first administrator first')
            if self.db.execute('SELECT 1 FROM users WHERE username=?',(name,)).fetchone():raise ValueError('That username is taken')
            if self.db.execute("SELECT COUNT(*) FROM users WHERE status='pending'").fetchone()[0]>=MAX_PENDING_ACCOUNTS:
                raise ValueError('Too many account requests are waiting. Ask an administrator.')
            self.db.execute("INSERT INTO users(username,password_hash,role,enabled,status,requested_at) VALUES (?,?,'standard',0,'pending',?)",
                            (name,hashed,self.clock()))
            self.audit(name,'ACCOUNT_REQUESTED','PENDING',{'role':'standard'})

    def account_requests(self,token):
        with self.permitted(token,'users.manage'):
            return [dict(r) for r in self.db.execute("SELECT username,requested_at FROM users WHERE status='pending' ORDER BY requested_at")]

    def decide_request(self,token,name,approve):
        with self.permitted(token,'users.manage') as actor:
            name=username(name)
            if not self.db.execute("SELECT 1 FROM users WHERE username=? AND status='pending'",(name,)).fetchone():
                raise ValueError('No request is waiting for that account')
            if approve:self.db.execute("UPDATE users SET status='active',enabled=1 WHERE username=?",(name,))
            else:self.db.execute('DELETE FROM users WHERE username=?',(name,))
            self.audit(actor['username'],'ACCOUNT_APPROVED' if approve else 'ACCOUNT_REJECTED','SUCCESS',{'username':name})

    def users(self,token):
        with self.permitted(token,'users.manage'):
            return [dict(r) for r in self.db.execute("SELECT username,role,enabled,mfa_secret IS NOT NULL AS mfa FROM users "
                                                     "WHERE status='active' ORDER BY username")]

    def update_user(self,token,name,role,enabled):
        with self.permitted(token,'users.manage') as actor:
            name=username(name)
            if role not in PERMISSIONS or type(enabled) is not bool:raise ValueError('Invalid account settings')
            row=self.db.execute('SELECT * FROM users WHERE username=?',(name,)).fetchone()
            if not row:raise ValueError('Account not found')
            if row['status']=='pending':raise ValueError('Approve or reject this account request first')
            if row['role']=='admin' and row['enabled'] and (role!='admin' or not enabled):
                count=self.db.execute("SELECT COUNT(*) FROM users WHERE role='admin' AND enabled=1").fetchone()[0]
                if count<=1:raise ValueError('The last enabled administrator must be retained')
            self.db.execute('UPDATE users SET role=?,enabled=? WHERE username=?',(role,int(enabled),name))
            self.db.execute('DELETE FROM sessions WHERE username=?',(name,))
            self.audit(actor['username'],'USER_UPDATED','SUCCESS',{'username':name,'role':role,'enabled':enabled})

    def change_password(self,token,current,new):
        with self.permitted(token,'account.password') as actor:
            row=self.db.execute('SELECT password_hash FROM users WHERE username=?',(actor['username'],)).fetchone()
            if not bcrypt.checkpw(password_bytes(current),row[0]):raise ValueError('Current password is incorrect')
            if current==new:raise ValueError('Choose a password different from the current one')
            self.db.execute('UPDATE users SET password_hash=?,must_change=0 WHERE username=?',(self._hash(new,actor['username']),actor['username']))
            self.db.execute('DELETE FROM sessions WHERE username=?',(actor['username'],))
            self.audit(actor['username'],'PASSWORD_CHANGED','SUCCESS')

    def reset_password(self,token,name):
        """An administrator's reset (D-049): a random temporary password, shown once, that must be changed at sign-in.
        Two-step sign-in is unchanged, so the temporary password alone does not open the account."""
        with self.permitted(token,'users.manage') as actor:
            name=username(name)
            if not self.db.execute("SELECT 1 FROM users WHERE username=? AND status='active'",(name,)).fetchone():
                raise ValueError('Account not found')
            temporary=generate_password()
            self.db.execute('UPDATE users SET password_hash=?,must_change=1,failures=0,locked_until=0 WHERE username=?',
                            (self._hash(temporary,name),name))
            self.db.execute('DELETE FROM sessions WHERE username=?',(name,))
            self.db.execute('DELETE FROM resets WHERE username=?',(name,))
            self.audit(actor['username'],'PASSWORD_RESET','SUCCESS',{'username':name,'by':'administrator'})
            return temporary

    def create_reset_code(self,name):
        """A 6-digit emailed reset code for an active account (D-049), as ('CREATED', code); ('INACTIVE', None) for an
        account that is not active and enabled, ('TOO_SOON', None) if one was asked for in the last minute (D-066).
        The caller has already checked the account has a confirmed address; only the code's hash is kept."""
        name=username(name)
        with self.transaction():
            if not self.db.execute("SELECT 1 FROM users WHERE username=? AND status='active' AND enabled=1",(name,)).fetchone():
                return 'INACTIVE',None
            last=self.db.execute('SELECT requested_at FROM resets WHERE username=?',(name,)).fetchone()
            if last and last[0]>self.clock()-RESET_INTERVAL:return 'TOO_SOON',None
            code=f'{secrets.randbelow(10**6):06d}'
            self.db.execute('INSERT OR REPLACE INTO resets(username,code_hash,requested_at,expires_at,tries) VALUES (?,?,?,?,0)',
                            (name,self._reset_hash(name,code),self.clock(),self.clock()+RESET_SECONDS))
            self.audit(name,'PASSWORD_RESET_CODE','REQUESTED')
            return 'CREATED',code

    @staticmethod
    def _reset_hash(name,code):return hashlib.sha256(f'reset\x00{name}\x00{code}'.encode()).hexdigest()

    def complete_reset(self,name,code,password):
        """Set a new password with an emailed code. Five wrong codes, or 15 minutes, end it. Sessions end; two-step stays."""
        try:name=username(name)
        except ValueError:raise ValueError('The code is wrong or has expired. Ask for a new one.') from None
        problem=None
        with self.transaction():
            row=self.db.execute('SELECT * FROM resets WHERE username=?',(name,)).fetchone()
            if not row or row['expires_at']<=self.clock() or row['tries']>=RESET_TRIES:
                problem='The code is wrong or has expired. Ask for a new one.'
            elif not hmac.compare_digest(row['code_hash'],self._reset_hash(name,re.sub(r'\s','',str(code or '')))):
                self.db.execute('UPDATE resets SET tries=tries+1 WHERE username=?',(name,))
                self.audit(name,'PASSWORD_RESET','DENIED',{'by':'email code'})
                problem='The code is wrong or has expired. Ask for a new one.'
            else:
                hashed=self._hash(password,name)
                self.db.execute('UPDATE users SET password_hash=?,must_change=0,failures=0,locked_until=0 WHERE username=?',(hashed,name))
                self.db.execute('DELETE FROM resets WHERE username=?',(name,))
                self.db.execute('DELETE FROM sessions WHERE username=?',(name,))
                self.audit(name,'PASSWORD_RESET','SUCCESS',{'by':'email code'})
        if problem:raise ValueError(problem)  # after the transaction, so a wrong try is still counted

    # Two-step sign-in (D-049): the person's own authenticator app, set up with a QR code, plus recovery codes.
    def begin_mfa(self,token):
        """A key for the signed-in person's authenticator; it takes effect only once a code from it is confirmed.

        D-062: an unconfirmed key is shown again until it expires, so signing out and back in (or reopening the
        screen) keeps the app entry already scanned working; a new key was made each time before (VM, 9 Nov)."""
        with self.permitted(token,'account.mfa') as actor:
            name=actor['username']
            raw=self.db.execute('SELECT value FROM settings WHERE key=?',('mfa_pending:'+name,)).fetchone()
            pending=json.loads(raw[0]) if raw else None
            if pending and pending['expires']>self.clock():
                secret=pending['secret']
                self.audit(name,'MFA_SETUP','STARTED',{'same_key':True})
            else:
                secret=totp.new_secret()
                self.db.execute('INSERT OR REPLACE INTO settings VALUES (?,?)',
                                ('mfa_pending:'+name,json.dumps({'secret':secret,'expires':self.clock()+MFA_SETUP_SECONDS})))
                self.audit(name,'MFA_SETUP','STARTED')
            return {'secret':secret,'uri':totp.uri(secret,name),'username':name}

    def finish_mfa(self,token,code):
        """Confirm the new key with a code from the app; returns the new recovery codes, shown once."""
        problem=None
        with self.permitted(token,'account.mfa') as actor:
            name=actor['username']
            raw=self.db.execute('SELECT value FROM settings WHERE key=?',('mfa_pending:'+name,)).fetchone()
            pending=json.loads(raw[0]) if raw else None
            step=None if not pending or pending['expires']<=self.clock() else totp.matching_step(pending['secret'],code,self.clock())
            if step is None:
                self.audit(name,'MFA_SETUP','DENIED')
                problem='That code does not match. Check the app shows RansomEye, then type its current code.'
            else:
                self.db.execute('UPDATE users SET mfa_secret=?,mfa_step=? WHERE username=?',(pending['secret'],step,name))
                self.db.execute('DELETE FROM settings WHERE key=?',('mfa_pending:'+name,))
                codes=self._new_recovery_codes(name)
                # The session that set it up is complete unless a new password is still owed.
                if not self.db.execute('SELECT must_change FROM users WHERE username=?',(name,)).fetchone()[0]:
                    self.db.execute("UPDATE sessions SET scope='full' WHERE token_hash=?",(self._token_hash(token),))
                self.audit(name,'MFA_SETUP','SUCCESS')
        if problem:raise ValueError(problem)
        return codes

    def _new_recovery_codes(self,name):
        rng=secrets.SystemRandom();codes=[]
        self.db.execute('DELETE FROM recovery_codes WHERE username=?',(name,))
        for _ in range(RECOVERY_CODES):
            code=''.join(rng.choice(RECOVERY_LETTERS) for _ in range(10));salt=secrets.token_bytes(16)
            self.db.execute('INSERT INTO recovery_codes VALUES (?,?,?)',(name,salt,self._recovery_hash(code,salt)))
            codes.append(f'{code[:5]}-{code[5:]}')
        return codes

    def mfa_status(self,token):
        with self.permitted(token,'account.mfa') as actor:
            row=self.db.execute('SELECT mfa_secret FROM users WHERE username=?',(actor['username'],)).fetchone()
            left=self.db.execute('SELECT COUNT(*) FROM recovery_codes WHERE username=?',(actor['username'],)).fetchone()[0]
            return {'enabled':row['mfa_secret'] is not None,'recovery_codes':left,'required':self.mfa_required()}

    def new_recovery_codes(self,token,code):
        """Replace the recovery codes; the current authenticator code proves the app is still at hand."""
        problem=None
        with self.permitted(token,'account.mfa') as actor:
            row=self.db.execute('SELECT * FROM users WHERE username=?',(actor['username'],)).fetchone()
            step=row['mfa_secret'] and totp.matching_step(row['mfa_secret'],code,self.clock(),row['mfa_step'])
            if not step:
                self.audit(row['username'],'RECOVERY_CODES_RENEWED','DENIED');problem='Type the current code from your authenticator app'
            else:
                self.db.execute('UPDATE users SET mfa_step=? WHERE username=?',(step,row['username']))
                codes=self._new_recovery_codes(row['username'])
                self.audit(row['username'],'RECOVERY_CODES_RENEWED','SUCCESS')
        if problem:raise ValueError(problem)
        return codes

    def reset_mfa(self,token,name):
        """An administrator clears a person's two-step sign-in (a lost phone); they set it up again at their next sign-in."""
        with self.permitted(token,'users.manage') as actor:
            name=username(name)
            if not self.db.execute("SELECT 1 FROM users WHERE username=? AND status='active'",(name,)).fetchone():
                raise ValueError('Account not found')
            self.db.execute('UPDATE users SET mfa_secret=NULL,mfa_step=0 WHERE username=?',(name,))
            self.db.execute('DELETE FROM settings WHERE key=?',('mfa_pending:'+name,))  # D-062: no older key returns
            self.db.execute('DELETE FROM recovery_codes WHERE username=?',(name,))
            self.db.execute('DELETE FROM sessions WHERE username=?',(name,))
            self.audit(actor['username'],'MFA_RESET','SUCCESS',{'username':name})

    def require_two_step(self):
        """D-076: two-step sign-in cannot be turned off; no method turns it off. The desktop calls this at every start,
        so a store where an earlier version switched it off requires it again. True when it was off."""
        with self.transaction():
            if self.mfa_required():return False
            self._set_policy(mfa_required=True)
            self.audit(None,'MFA_REQUIRED','ON',{'reason':'two-step sign-in is always required'})
            return True

    def audit_rows(self,token,*,actor=None,action=None,outcome=None,since=None,until=None,text=None,limit=100):
        """The newest audit records, optionally filtered (D-049): exact actor, action and outcome, a time range in
        epoch seconds (since inclusive, until exclusive) and words that must all appear in the actor, action or detail."""
        if not isinstance(limit,int) or not 1<=limit<=1000:raise ValueError('Invalid limit')
        clauses,values=[],[]
        for column,value in (('actor',actor),('action',action),('outcome',outcome)):
            if value:clauses.append(f'{column}=?');values.append(str(value))
        for operator,value in (('>=',since),('<',until)):
            if value is not None:clauses.append(f'occurred_at{operator}?');values.append(float(value))
        for word in str(text or '').split()[:5]:
            pattern='%'+word.replace('\\','\\\\').replace('%','\\%').replace('_','\\_')+'%'
            clauses.append("(COALESCE(actor,'') LIKE ? ESCAPE '\\' OR action LIKE ? ESCAPE '\\' OR detail LIKE ? ESCAPE '\\')")
            values+= [pattern]*3
        where=' WHERE '+' AND '.join(clauses) if clauses else ''
        with self.permitted(token,'audit.read'):
            return [dict(r) for r in self.db.execute(f'SELECT * FROM audit{where} ORDER BY id DESC LIMIT ?',(*values,limit))]

    def audit_chain(self,token):
        """Whether every audit record still matches its hash chain (D-072): INTACT, BROKEN at a record, or EMPTY."""
        with self.permitted(token,'audit.read'):
            rows=self.db.execute('SELECT id,occurred_at,actor,action,outcome,detail,previous_sha256,entry_sha256 '
                                 'FROM audit ORDER BY id').fetchall()
        previous=AUDIT_GENESIS
        for count,row in enumerate(rows,start=1):
            if row['entry_sha256'] is None:reason='this record has no chain entry'
            elif row['previous_sha256']!=previous:reason='a record before this one was removed, added or changed'
            elif row['entry_sha256']!=audit_entry_sha256(previous,*tuple(row)[:6]):reason='this record was changed'
            else:
                previous=row['entry_sha256'];continue
            return {'status':'BROKEN','records':len(rows),'checked':count,'record_id':row['id'],'reason':reason,'head_sha256':None}
        return {'status':'INTACT' if rows else 'EMPTY','records':len(rows),'checked':len(rows),'record_id':None,'reason':None,
                'head_sha256':previous if rows else None}

    def audit_choices(self,token):
        """The actors, actions and outcomes recorded so far, for the Audit page's filters."""
        with self.permitted(token,'audit.read'):
            return {column:[r[0] for r in self.db.execute(f'SELECT DISTINCT {column} FROM audit WHERE {column} IS NOT NULL ORDER BY 1')]
                    for column in ('actor','action','outcome')}

    def close(self):self.db.close()
