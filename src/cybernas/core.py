"""Shared plumbing: running the computer's tools, the admin runner, settings and the log.
CyberNAS never asks for or stores the computer's password. When it runs as root (Full Admin Mode service)
admin actions run directly; otherwise each admin action is queued and run with the system's own
password prompt (pkexec) from the desktop window, or shown as a command to run with sudo."""
import hashlib, hmac, json, os, pwd, re, secrets, shlex, shutil, stat, subprocess, threading, time

SEARCH_PATH = '/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin'
ROOT_DATA = '/var/lib/cybernas'
USER_RE = re.compile(r'[a-z_][a-z0-9_.-]{0,31}')
_CTRL = re.compile(r'[\x00-\x08\x0b-\x1f\x7f]')
_lock = threading.RLock()
PASSWORD_HOOKS = []   # called after the admin password changes (the web server ends every session)


def is_root():
    return os.geteuid() == 0


class UnsafeDataDir(RuntimeError):
    pass


def dir_is_root_safe(d):
    """True when folder d and every folder above it belong to root and nobody else can write to them.
    The root service only keeps its settings, password hash, log and tokens in such a folder, so no other
    account can swap a file for a link (or edit the settings) to make root write or trust something else."""
    try:
        st = os.lstat(d)
    except OSError:
        return False
    if stat.S_ISLNK(st.st_mode) or not stat.S_ISDIR(st.st_mode) or st.st_uid != 0 or st.st_mode & 0o022:
        return False
    p = os.path.dirname(os.path.abspath(d))
    while True:
        try:
            st = os.stat(p)
        except OSError:
            return False
        if st.st_uid != 0 or (st.st_mode & 0o022 and not st.st_mode & stat.S_ISVTX):
            return False
        if p == '/':
            return True
        p = os.path.dirname(p)


def data_dir():
    d = os.environ.get('CYBERNAS_DATA')
    if not d:
        d = ROOT_DATA if is_root() else os.path.join(os.path.expanduser('~'), '.local', 'share', 'cybernas')
    d = os.path.abspath(d)
    os.makedirs(d, mode=0o700, exist_ok=True)
    if is_root() and not dir_is_root_safe(d):
        raise UnsafeDataDir('CyberNAS is running with admin rights, so it only uses a data folder that belongs to root '
                            'and that no other account can change. %s is not like that. Run install-system.sh again '
                            '(Repair > Turn on Full Admin Mode): it moves the settings to %s.' % (d, ROOT_DATA))
    return d


def path(*p):
    return os.path.join(data_dir(), *p)


def search_path():
    # as root only the system folders are searched, never a PATH an ordinary account could have changed
    return SEARCH_PATH if is_root() else os.environ.get('PATH', '') + ':' + SEARCH_PATH


def which(tool):
    return shutil.which(tool, path=search_path()) or ''


def clean(s):
    """Text with control characters replaced, for logs and one-line values."""
    return _CTRL.sub('?', str(s))


def has_ctrl(s):
    return bool(re.search(r'[\x00-\x1f\x7f]', s or ''))


class Result:
    def __init__(self, rc, out, err):
        self.rc, self.out, self.err = rc, out, err

    @property
    def ok(self):
        return self.rc == 0

    def text(self):
        return (self.out + ('\n' + self.err if self.err.strip() else '')).strip()


def run(args, timeout=60, input=None, env=None):
    args = [str(a) for a in args]
    if any('\x00' in a for a in args):
        return Result(2, '', 'invalid argument')
    if args and not args[0].startswith('/'):
        args[0] = which(args[0]) or args[0]
    try:
        e = dict(os.environ, LC_ALL='C', **(env or {}))
        if is_root():
            e['PATH'] = SEARCH_PATH
        r = subprocess.run(args, capture_output=True, text=True, timeout=timeout, input=input, env=e)
        return Result(r.returncode, r.stdout, r.stderr)
    except FileNotFoundError as e:
        return Result(127, '', str(e))
    except subprocess.TimeoutExpired:
        return Result(124, '', 'timed out')
    except Exception as e:
        return Result(1, '', str(e))


def jrun(args, timeout=60):
    r = run(args, timeout)
    if not r.ok:
        return None
    try:
        return json.loads(r.out)
    except ValueError:
        return None


def write_private(p, text, mode=0o600):
    """Writes a small file only the owner can read: never follows a link, replaces the file atomically."""
    tmp = '%s.tmp-%s' % (p, secrets.token_hex(4))
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | os.O_CLOEXEC, mode)
    try:
        with os.fdopen(fd, 'w') as f:
            f.write(text)
        os.replace(tmp, p)
    except BaseException:
        try: os.unlink(tmp)
        except OSError: pass
        raise


def read_private(p):
    fd = os.open(p, os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC)
    with os.fdopen(fd) as f:
        return f.read()


# ---------------- log ----------------
def log(msg, level='info'):
    # continuation lines are indented, so text from a request can't fake a log line of its own
    line = '%s [%s] %s\n' % (time.strftime('%Y-%m-%d %H:%M:%S'), clean(level), clean(msg).replace('\n', '\n    ').replace('\r', ''))
    try:
        p = path('cybernas.log')
        with _lock:
            fd = os.open(p, os.O_WRONLY | os.O_APPEND | os.O_CREAT | os.O_NOFOLLOW | os.O_CLOEXEC, 0o600)
            with os.fdopen(fd, 'a') as f:
                f.write(line)
            if os.path.getsize(p) > 2_000_000:
                os.replace(p, path('cybernas.log.1'))
    except (OSError, RuntimeError):
        pass


def log_tail(n=200):
    try:
        return read_private(path('cybernas.log')).splitlines(True)[-n:]
    except OSError:
        return []


# ---------------- settings ----------------
DEFAULTS = {'port': 8686, 'bind': '0.0.0.0', 'share_root': '', 'share_name': 'CyberNAS', 'share_readonly': False,
            'theme': 'normal', 'backups': [], 'snap_keep': 14, 'temp_alert_c': 80, 'disk_alert_pct': 90}


def load():
    with _lock:
        try:
            c = json.loads(read_private(path('config.json')))
            if not isinstance(c, dict): c = {}
        except (OSError, ValueError):
            c = {}
        out = dict(DEFAULTS); out.update(c)
        if not out['share_root'] or not isinstance(out['share_root'], str):
            out['share_root'] = path('share')
        if not isinstance(out.get('backups'), list):
            out['backups'] = []
        return out


def save(c):
    with _lock:
        write_private(path('config.json'), json.dumps(c, indent=1))


def update(**kw):
    c = load(); c.update(kw); save(c); return c


# ---------------- password ----------------
def _hash(pw, salt):
    return hashlib.pbkdf2_hmac('sha256', pw.encode(), bytes.fromhex(salt), 240000).hex()


def ensure_password():
    """First run: makes a random admin password and writes it (owner-only) to admin-password.txt."""
    c = load()
    if c.get('pw_hash'):
        return None
    pw = '-'.join(secrets.token_hex(3) for _ in range(4))
    set_password(pw)
    pf = path('admin-password.txt')
    write_private(pf, 'CyberNAS login\nUser: admin\nPassword: %s\n\nChange it any time in CyberNAS > Settings.\n' % pw)
    log('created the first admin password (saved in admin-password.txt)')
    return pf


def set_password(pw):
    salt = secrets.token_hex(16)
    update(pw_salt=salt, pw_hash=_hash(pw, salt))
    for h in PASSWORD_HOOKS:
        try: h()
        except Exception: pass


def check_password(pw):
    if not isinstance(pw, str) or not pw or len(pw) > 1024:
        return False
    c = load()
    if not c.get('pw_hash') or not c.get('pw_salt'):
        return False
    try:
        return hmac.compare_digest(_hash(pw, c['pw_salt']), c['pw_hash'])
    except (ValueError, TypeError):
        return False


def desktop_token():
    p = path('desktop.token')
    try:
        t = read_private(p).strip()
        if len(t) >= 32:
            return t
    except OSError:
        pass
    t = secrets.token_urlsafe(32)
    write_private(p, t)
    return t


# ---------------- admin runner ----------------
PENDING = {}   # id -> {argv, why, state, result, created}


class NeedsAdmin(Exception):
    def __init__(self, pid, argv, why, display=None):
        super().__init__(why); self.pid, self.argv, self.why = pid, argv, why
        self.display = list(display) if display else list(argv)


def admin(argv, why, timeout=600, input=None, display=None):
    """Runs argv as root. Raises NeedsAdmin (with a queued id) when CyberNAS isn't running as root.
    display is the plain command shown to type by hand with sudo (defaults to argv)."""
    if is_root():
        r = run(argv, timeout, input=input)
        log('admin: %s -> %s' % (shlex.join(display or argv)[:300], r.rc))
        return r
    pid = secrets.token_hex(6)
    PENDING[pid] = {'argv': list(argv), 'why': why, 'state': 'waiting', 'result': None, 'created': time.time(), 'input': input}
    for k in [k for k, v in PENDING.items() if time.time() - v['created'] > 3600]:
        PENDING.pop(k, None)
    raise NeedsAdmin(pid, argv, why, display)


# The admin helpers (installer.py, install-system.sh, setup-shares.sh) live in the app folder, which the user's
# own account can change. Root never opens them by path: CyberNAS reads the helper once, when the step is queued,
# and root receives exactly those bytes on stdin together with their SHA-256 (shown in the password window).
# This small fixed program (python3 -I, no user paths) checks the hash before running anything, so a file
# swapped or edited after the step was queued, or a link planted in its place, is never run as root.
HELPER_BOOT = (
    "import hashlib,os,sys\n"
    "k,n,h,name=sys.argv[1],int(sys.argv[2]),sys.argv[3],sys.argv[4]\n"
    "b=b''\n"
    "while len(b)<n:\n"
    " c=os.read(0,n-len(b))\n"
    " if not c:break\n"
    " b+=c\n"
    "if k not in('sh','py')or len(b)!=n or hashlib.sha256(b).hexdigest()!=h:sys.exit('CyberNAS: the helper did not match what was approved; nothing was run.')\n"
    "a=sys.argv[5:]\n"
    "if k=='sh':os.execv('/bin/sh',['/bin/sh','-c',b.decode('ascii'),name]+a)\n"
    "sys.argv=[name]+a\n"
    "exec(compile(b,name,'exec'),{'__name__':'__main__','__file__':name,'__builtins__':__builtins__})\n")
HELPER_MAX = 256 * 1024


class HelperError(RuntimeError):
    pass


def read_helper(p):
    """The helper's bytes: a regular, non-linked file of plain ASCII text owned by root or this account."""
    try:
        fd = os.open(p, os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC)
    except OSError:
        raise HelperError('%s is missing from the CyberNAS app folder.' % os.path.basename(p))
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode) or st.st_nlink != 1 or st.st_uid not in (0, os.geteuid()) or st.st_mode & 0o022 or st.st_size > HELPER_MAX:
            raise HelperError('%s in the CyberNAS app folder is not safe to run (link, wrong owner, or writable by others).' % os.path.basename(p))
        b = b''
        while True:
            c = os.read(fd, 65536)
            if not c: break
            b += c
            if len(b) > HELPER_MAX: raise HelperError('%s is too big.' % os.path.basename(p))
    finally:
        os.close(fd)
    try:
        b.decode('ascii')
    except UnicodeDecodeError:
        raise HelperError('%s is not plain text.' % os.path.basename(p))
    return b


def helper_argv(p, args):
    """(argv, stdin text) that runs helper file p with args as root from the bytes read now."""
    kind = 'py' if p.endswith('.py') else 'sh'
    b = read_helper(p)
    args = [str(a) for a in args]
    if any(re.search(r'[\x00-\x09\x0b-\x1f\x7f]', a) for a in args): raise HelperError('Bad argument for %s.' % os.path.basename(p))
    return ['/usr/bin/python3', '-I', '-c', HELPER_BOOT, kind, str(len(b)), hashlib.sha256(b).hexdigest(), p] + args, b.decode('ascii')


def admin_helper(p, args, why, timeout=600, input=None):
    """Runs helper file p (installer.py or a .sh script) as root with one password prompt."""
    argv, code = helper_argv(p, args)
    disp = (['/usr/bin/python3', '-I'] if p.endswith('.py') else ['/bin/sh']) + [p] + [str(a) for a in args]
    return admin(argv, why, timeout, input=code + (input or ''), display=disp)


def admin_script(lines, why, timeout=600):
    """Several admin steps as one password prompt."""
    return admin(['/bin/sh', '-ec', '\n'.join(lines)], why, timeout)


def current_user():
    try:
        return pwd.getpwuid(os.getuid()).pw_name
    except KeyError:
        return str(os.getuid())


def owner_user():
    """The person CyberNAS works for: the account it runs as, or (Full Admin Mode, running as root) the account
    that turned Full Admin Mode on, so Samba passwords, groups and drive shares go to that person, not root."""
    if is_root():
        u = load().get('owner_user') or ''
        if isinstance(u, str) and USER_RE.fullmatch(u):
            try:
                pwd.getpwnam(u); return u
            except KeyError:
                pass
    return current_user()


def human(n):
    n = float(n or 0)
    for u in ('B', 'KB', 'MB', 'GB', 'TB', 'PB'):
        if n < 1024 or u == 'PB':
            return ('%.0f %s' if u == 'B' else '%.1f %s') % (n, u)
        n /= 1024
