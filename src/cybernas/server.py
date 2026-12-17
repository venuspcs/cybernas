"""CyberNAS web interface: one small server for the browser UI, the desktop window, the built-in file
share (browser + WebDAV) and media streaming. Python standard library only."""
import base64, re, socket, stat, subprocess, email.utils, html, ipaddress, json, mimetypes, os, secrets, shlex, shutil, threading, time, traceback, urllib.parse
from http.server import ThreadingHTTPServer, BaseHTTPRequestHandler
from . import core, features, VERSION

Fail = features.Fail
_lan = {'ip': '', 't': 0}


def note_lan_client(ip):
    """Remembers that another device reached CyberNAS (so the Network page knows the firewall lets it through)."""
    now = time.time()
    if _lan['ip'] == ip and now - _lan['t'] < 600:
        return
    _lan.update(ip=ip, t=now)
    try:
        core.update(lan_seen=time.strftime('%Y-%m-%d %H:%M'), lan_seen_ip=core.clean(ip)[:64])
    except (OSError, RuntimeError):
        pass


WEB = os.path.join(os.path.dirname(os.path.abspath(__file__)), 'web')
SESSIONS = {}          # token -> expiry
FAILS = {}             # ip -> [times]
SESSION_SECS = 12 * 3600
MAX_SESSIONS = 64
_slock = threading.Lock()
PAGE_RE = re.compile(r'[a-z]{1,20}')
WRITE_METHODS = ('POST', 'PUT', 'DELETE', 'MKCOL', 'MOVE', 'COPY', 'PROPPATCH', 'LOCK', 'UNLOCK')
# Files from the share are shown inside the page only when they are plain media or text. Everything else
# (web pages, SVG, XML/XHTML, PDF, scripts...) is downloaded, and every file answer carries a sandbox policy,
# so a file someone put in the share can never run script as CyberNAS.
INLINE_TYPES = ('image/png', 'image/jpeg', 'image/gif', 'image/webp', 'image/bmp', 'image/avif', 'text/plain')
FILE_CSP = "sandbox; default-src 'none'; img-src 'self' data:; media-src 'self'; style-src 'unsafe-inline'"
PAGE_CSP = ("default-src 'self'; script-src 'self'; img-src 'self' data: blob:; media-src 'self' blob:; style-src 'self' 'unsafe-inline'; "
            "object-src 'none'; base-uri 'none'; form-action 'self'; frame-ancestors 'none'")


def new_session():
    t = secrets.token_urlsafe(32); now = time.time()
    with _slock:
        for k in [k for k, v in SESSIONS.items() if v <= now]:
            SESSIONS.pop(k, None)
        while len(SESSIONS) >= MAX_SESSIONS:
            SESSIONS.pop(min(SESSIONS, key=SESSIONS.get), None)
        SESSIONS[t] = now + SESSION_SECS
    return t


def end_all_sessions():
    with _slock:
        SESSIONS.clear()


core.PASSWORD_HOOKS.append(end_all_sessions)


def too_many(ip):
    now = time.time()
    with _slock:
        if len(FAILS) > 1000:
            for k in [k for k, v in FAILS.items() if not v or now - v[-1] > 300]:
                FAILS.pop(k, None)
        FAILS[ip] = [t for t in FAILS.get(ip, []) if now - t < 300]
        return len(FAILS[ip]) >= 6


def note_fail(ip):
    with _slock:
        FAILS.setdefault(ip, []).append(time.time())


# ---------------- host names (DNS rebinding protection) ----------------
def split_host(h):
    h = (h or '').strip().lower()
    if h.startswith('['):
        return h[1:h.find(']')] if ']' in h else ''
    return h.rsplit(':', 1)[0] if h.count(':') == 1 else h


def host_allowed(h):
    """True for the names this NAS really answers to: any IP address, localhost, its own computer name
    (also .lan/.local/.home and its Tailscale name) and names added to "allowed_hosts" in config.json.
    A web page on some other site that points its own name at this NAS (DNS rebinding) is refused."""
    name = split_host(h).rstrip('.')
    if not name:
        return False
    try:
        ipaddress.ip_address(name); return True
    except ValueError:
        pass
    if name == 'localhost':
        return True
    me = socket.gethostname().lower().split('.')[0]
    names = {me} | {me + s for s in ('.lan', '.local', '.home', '.localdomain', '.home.arpa', '.internal')}
    try:
        names.add(socket.getfqdn().lower().rstrip('.'))
    except Exception:
        pass
    try:
        names |= {x.lower().rstrip('.') for x in core.load().get('allowed_hosts', []) if isinstance(x, str)}
    except Exception:
        pass
    if name in names:
        return True
    return name.startswith(me + '.') and name.endswith('.ts.net')


# ---------------- the built-in share ----------------
BAD_NAME = re.compile(r'[\x00-\x1f\x7f/\\]')


def clean_name(n, what='file name'):
    n = (n or '').strip() if isinstance(n, str) else ''
    if not n or n in ('.', '..') or n.startswith('.') or BAD_NAME.search(n) or len(n.encode()) > 255:
        raise Fail('Bad %s.' % what)
    return n


def _rel(rel):
    rel = urllib.parse.unquote(rel or '') if isinstance(rel, str) else ''
    if '\x00' in rel:
        raise Fail('Bad path.')
    return rel.lstrip('/')


def share_root_real():
    return os.path.realpath(features.share_root())


def share_path(rel):
    """A path inside the share for reading: links are followed only while they stay inside the share."""
    root = share_root_real()
    p = os.path.realpath(os.path.join(root, _rel(rel)))
    if p != root and not p.startswith(root + os.sep):
        raise Fail('That path is outside the share.')
    return root, p


def share_entry(rel):
    """A path inside the share for changes: the real folder it is in (inside the share) and its own name.
    A link at the end is never followed, so deleting or renaming a link changes only the link."""
    root = share_root_real()
    r = _rel(rel).rstrip('/')
    if not r:
        return root, root, ''
    parent, name = os.path.split(r)
    _, pdir = share_path(parent)
    if name in ('', '.', '..'):
        raise Fail('Bad path.')
    return root, pdir, name


def open_dir_fd(root, real_dir):
    """Opens a folder of the share by walking down from the share folder one step at a time without following
    links. If a folder was swapped for a link after the path was checked, this refuses instead of following it."""
    fd = os.open(root, os.O_RDONLY | os.O_DIRECTORY | os.O_CLOEXEC)
    try:
        rel = os.path.relpath(real_dir, root)
        if rel != '.':
            for part in rel.split(os.sep):
                if part in ('', '.', '..'):
                    raise Fail('That path is outside the share.')
                nfd = os.open(part, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC, dir_fd=fd)
                os.close(fd); fd = nfd
        return fd
    except OSError:
        os.close(fd)
        raise Fail('That folder is missing, or it changed into a link. Reload and try again.')
    except BaseException:
        os.close(fd)
        raise


def open_share_file(root, p):
    """(fd, stat) of a regular file in the share, opened without following links (see open_dir_fd)."""
    dfd = open_dir_fd(root, os.path.dirname(p))
    try:
        fd = os.open(os.path.basename(p), os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC | os.O_NONBLOCK, dir_fd=dfd)
    finally:
        os.close(dfd)
    st = os.fstat(fd)
    if not stat.S_ISREG(st.st_mode):
        os.close(fd); raise Fail('That is not a file.')
    return fd, st


def _give_to_folder_owner(dfd, name):
    """Full Admin Mode runs as root: new files get the owner of the folder they are in, not root."""
    if core.is_root():
        try:
            st = os.fstat(dfd); os.chown(name, st.st_uid, st.st_gid, dir_fd=dfd, follow_symlinks=False)
        except OSError:
            pass


def _exists(dfd, name):
    try:
        return os.stat(name, dir_fd=dfd, follow_symlinks=False)
    except FileNotFoundError:
        return None


def remove_entry(dfd, name):
    st = os.stat(name, dir_fd=dfd, follow_symlinks=False)
    if stat.S_ISDIR(st.st_mode):
        shutil.rmtree(name, dir_fd=dfd)
    else:
        os.unlink(name, dir_fd=dfd)


class H(BaseHTTPRequestHandler):
    server_version = 'CyberNAS/' + VERSION
    protocol_version = 'HTTP/1.1'

    def log_message(self, fmt, *a):
        pass

    def handle_one_request(self):
        try:
            super().handle_one_request()
        except (ConnectionError, TimeoutError):
            self.close_connection = True
        finally:
            ip = self.client_address[0] if isinstance(self.client_address, tuple) else ''
            if ip and not ip.startswith('127.') and ip != '::1':
                note_lan_client(ip)

    def parse_request(self):
        if not super().parse_request():
            return False
        if not self.host_ok():
            self.close_connection = True
            self.send(421, 'CyberNAS does not answer to that name. Open it by its address or computer name.', 'text/plain')
            return False
        if self.command in WRITE_METHODS and not self.origin_ok():
            self.close_connection = True
            self.send(403, {'error': 'A request from another web site was refused.'})
            return False
        return True

    # ---------- helpers ----------
    def host_ok(self):
        h = self.headers.get('Host')
        return True if h is None else host_allowed(h)

    def origin_ok(self):
        """Changes are only accepted from CyberNAS's own page (or from tools that send no Origin, like WebDAV clients)."""
        o = self.headers.get('Origin')
        if o is None:
            return self.headers.get('Sec-Fetch-Site') in (None, 'same-origin', 'none')
        if o.strip().lower() == 'null':
            return False
        try:
            u = urllib.parse.urlsplit(o.strip())
        except ValueError:
            return False
        return u.scheme in ('http', 'https') and u.netloc.lower() == (self.headers.get('Host') or '').strip().lower()

    def cookie_token(self):
        for part in (self.headers.get('Cookie') or '').split(';'):
            k, _, v = part.strip().partition('=')
            if k == 'cnsess': return v
        return ''

    def authed(self):
        t = self.cookie_token()
        if t:
            with _slock:
                if SESSIONS.get(t, 0) > time.time():
                    SESSIONS[t] = time.time() + SESSION_SECS; return True
        a = self.headers.get('Authorization') or ''
        if a.startswith('Basic '):
            ip = self.client_address[0]
            if too_many(ip): return False
            try:
                u, _, p = base64.b64decode(a[6:], validate=True).decode().partition(':')
            except Exception:
                return False
            if u == 'admin' and core.check_password(p): return True
            note_fail(ip)
        return False

    def is_local(self):
        return self.client_address[0] in ('127.0.0.1', '::1')

    def client_on_server(self):
        """True when the browser runs on this computer: loopback or one of this computer's own addresses."""
        ip = self.client_address[0]
        if ip.startswith('::ffff:'): ip = ip[7:]
        if ip in ('127.0.0.1', '::1') or ip.startswith('127.'): return True
        try:
            own = {a[4][0] for fam in (socket.AF_INET, socket.AF_INET6) for a in socket.getaddrinfo(socket.gethostname(), None, fam)}
        except Exception:
            own = set()
        own |= {ip_ for _, ip_ in features.lan_ips()}
        try:
            r = subprocess.run(['ip', '-o', 'addr'], capture_output=True, text=True, timeout=10)
            own |= {m.split('/')[0] for m in re.findall(r'inet6? (\S+)', r.stdout)}
        except Exception:
            pass
        return ip in own

    def server_ip_for_client(self):
        try:
            ip = self.connection.getsockname()[0]
        except Exception:
            ip = ''
        if ip.startswith('::ffff:'): ip = ip[7:]
        if not ip or ip in ('0.0.0.0', '::') or ip.startswith('127.') or ip == '::1':
            ips = [i for _, i in features.lan_ips() if not i.startswith('100.')] or [i for _, i in features.lan_ips()]
            ip = ips[0] if ips else socket.gethostname()
        return ip

    def send(self, code, body=b'', ctype='application/json', headers=None):
        if isinstance(body, (dict, list)): body = json.dumps(body).encode()
        elif isinstance(body, str): body = body.encode()
        self.send_response(code)
        self.send_header('Content-Type', ctype); self.send_header('Content-Length', str(len(body)))
        self.send_header('X-Frame-Options', 'DENY'); self.send_header('X-Content-Type-Options', 'nosniff')
        self.send_header('Referrer-Policy', 'no-referrer'); self.send_header('Cache-Control', 'no-store')
        for k, v in (headers or {}).items(): self.send_header(k, v)
        self.end_headers()
        if self.command != 'HEAD': self.wfile.write(body)

    def content_length(self):
        try:
            n = int(self.headers.get('Content-Length') or 0)
        except ValueError:
            raise Fail('Bad request.')
        if n < 0:
            raise Fail('Bad request.')
        return n

    def body(self, limit=1_000_000):
        n = self.content_length()
        if n > limit: raise Fail('Too much data.')
        return self.rfile.read(n) if n else b''

    def jbody(self):
        try:
            d = json.loads(self.body() or b'{}')
        except ValueError:
            return {}
        return d if isinstance(d, dict) else {}

    def need_auth(self):
        if self.path.startswith('/dav'):
            self.send(401, 'Login needed', 'text/plain', {'WWW-Authenticate': 'Basic realm="CyberNAS"'})
        else:
            self.send(401, {'error': 'login'})

    def csrf_ok(self):
        return self.headers.get('X-CyberNAS') == '1'

    def oops(self, where):
        core.log('%s %s: %s' % (where, self.path, traceback.format_exc()[-800:]), 'error')
        try: self.send(500, {'error': 'Something went wrong. The details are in the CyberNAS log (Alerts & Logs).'})
        except Exception: pass

    # ---------- GET ----------
    def do_HEAD(self):
        self.do_GET()

    def do_GET(self):
        try:
            u = urllib.parse.urlsplit(self.path); q = dict(urllib.parse.parse_qsl(u.query)); p = u.path
            if p in ('/', '/index.html'): return self.static('index.html')
            if p in ('/app.js', '/app.css', '/icon.svg'): return self.static(p[1:])
            if p == '/desktop-login':
                if self.is_local() and secrets.compare_digest(q.get('token', '').encode(), core.desktop_token().encode()):
                    pg = q.get('page', '')
                    pg = pg if PAGE_RE.fullmatch(pg) else ''
                    return self.send(302, '', 'text/plain', {'Location': '/' + ('#' + pg if pg else ''), 'Set-Cookie': 'cnsess=%s; HttpOnly; SameSite=Strict; Path=/' % new_session()})
                return self.send(403, 'no', 'text/plain')
            if p == '/api/hello': return self.send(200, {'app': 'CyberNAS', 'version': VERSION, 'login': self.authed(), 'theme': core.load()['theme']})
            if p.startswith('/api/pending/') and p.count('/') == 3:
                if not self.desktop_ok(): return self.send(403, {'error': 'no'})
                e = core.PENDING.get(p.split('/')[3])
                if not e: return self.send(404, {'error': 'gone'})
                e['state'] = 'running'
                return self.send(200, {'argv': e['argv'], 'why': e['why'], 'input': e.get('input')})
            if not self.authed(): return self.need_auth()
            if p == '/api/pages': return self.send(200, [{'id': a, 'title': b} for a, b in features.PAGES])
            if p == '/api/install-progress':
                try: txt = core.read_private(core.path('install-progress.log'))[-20000:]
                except OSError: txt = ''
                return self.send(200, {'text': txt})
            if p.startswith('/api/page/'):
                return self.send(200, features.page(p.split('/')[3]))
            if p.startswith('/api/pending/') and p.endswith('/status'):
                e = core.PENDING.get(p.split('/')[3])
                return self.send(200, {'state': e['state'], 'result': e['result']} if e else {'state': 'gone'})
            if p == '/api/files': return self.list_files(q.get('path', ''))
            if p.startswith('/files/'): return self.send_file(*share_path(p[7:]), q.get('dl') == '1')
            if p.startswith('/dav'): return self.send_file(*share_path(p[4:]), False, dav=True)
            self.send(404, {'error': 'not found'})
        except Fail as e:
            self.send(400, {'error': str(e)})
        except (BrokenPipeError, ConnectionResetError):
            pass
        except Exception:
            self.oops('GET')

    def desktop_ok(self):
        return self.is_local() and secrets.compare_digest(self.headers.get('X-Desktop-Token', '').encode(), core.desktop_token().encode())

    def static(self, name):
        f = os.path.join(WEB, name)
        ct = mimetypes.guess_type(f)[0] or 'text/plain'
        with open(f, 'rb') as fh:
            data = fh.read()
        self.send(200, data, ct + ('; charset=utf-8' if ct.startswith('text') or ct.endswith('javascript') else ''), {'Content-Security-Policy': PAGE_CSP})

    def list_files(self, rel):
        root, p = share_path(rel)
        if not os.path.isdir(p): raise Fail('Not a folder.')
        out = []
        with os.scandir(p) as it:
            ents = sorted(it, key=lambda e: e.name.lower())
        for e in ents:
            if e.name.startswith('.cn-'): continue
            try:
                st = e.stat()
                isdir = e.is_dir()
            except OSError:
                continue
            out.append({'name': e.name, 'dir': isdir, 'size': st.st_size, 'mtime': st.st_mtime, 'type': mimetypes.guess_type(e.name)[0] or ''})
        du = shutil.disk_usage(p)
        self.send(200, {'path': os.path.relpath(p, root) if p != root else '', 'items': out, 'readonly': core.load()['share_readonly'], 'free': du.free, 'root': root})

    def send_file(self, root, p, download, dav=False):
        if os.path.isdir(p):
            if dav: return self.send(200, '<html><body>CyberNAS share. Use a WebDAV client.</body></html>', 'text/html', {'Content-Security-Policy': FILE_CSP})
            raise Fail('That is a folder.')
        try:
            fd, st = open_share_file(root, p)
        except (OSError, Fail):
            return self.send(404, {'error': 'not found'})
        with os.fdopen(fd, 'rb') as f:
            size = st.st_size; ct = mimetypes.guess_type(p)[0] or 'application/octet-stream'
            start, end, code = 0, size - 1, 200
            rng = self.headers.get('Range', '')
            if rng.startswith('bytes='):
                a, _, b = rng[6:].split(',')[0].partition('-')
                try:
                    if a: start = int(a); end = int(b) if b else size - 1
                    else: start = max(0, size - int(b))
                    end = min(end, size - 1); code = 206
                except ValueError:
                    pass
                if start < 0 or start > end or start >= size:
                    return self.send(416, '', 'text/plain', {'Content-Range': 'bytes */%d' % size})
            inline = ct.startswith(('video/', 'audio/')) or ct in INLINE_TYPES
            self.send_response(code)
            self.send_header('Content-Type', ct); self.send_header('Accept-Ranges', 'bytes'); self.send_header('Content-Length', str(end - start + 1))
            self.send_header('Last-Modified', email.utils.formatdate(st.st_mtime, usegmt=True)); self.send_header('X-Content-Type-Options', 'nosniff')
            self.send_header('Content-Security-Policy', FILE_CSP); self.send_header('X-Frame-Options', 'DENY')
            if download or not inline: self.send_header('Content-Disposition', "attachment; filename*=UTF-8''" + urllib.parse.quote(os.path.basename(p)))
            if code == 206: self.send_header('Content-Range', 'bytes %d-%d/%d' % (start, end, size))
            self.end_headers()
            if self.command == 'HEAD': return
            f.seek(start); left = end - start + 1
            while left > 0:
                chunk = f.read(min(1 << 20, left))
                if not chunk: break
                self.wfile.write(chunk); left -= len(chunk)

    # ---------- POST ----------
    def do_POST(self):
        try:
            u = urllib.parse.urlsplit(self.path); q = dict(urllib.parse.parse_qsl(u.query)); p = u.path
            ip = self.client_address[0]
            if p == '/api/login':
                if too_many(ip): return self.send(429, {'error': 'Too many tries. Wait 5 minutes.'})
                d = self.jbody()
                if d.get('user', 'admin') == 'admin' and core.check_password(d.get('password', '')):
                    core.log('login from %s' % ip)
                    return self.send(200, {'ok': True}, headers={'Set-Cookie': 'cnsess=%s; HttpOnly; SameSite=Strict; Path=/' % new_session()})
                note_fail(ip); core.log('failed login from %s' % ip, 'warn')
                return self.send(403, {'error': 'Wrong password.'})
            if p.startswith('/api/pending/') and p.endswith('/result'):
                if not self.desktop_ok(): return self.send(403, {'error': 'no'})
                e = core.PENDING.get(p.split('/')[3])
                if not e: return self.send(404, {'error': 'gone'})
                d = self.jbody()
                try: rc = int(d.get('rc', 1))
                except (TypeError, ValueError): rc = 1
                e['state'] = 'done'
                e['result'] = {'ok': rc == 0, 'cancelled': rc in (126, 127), 'message': ((str(d.get('out') or '')) + '\n' + str(d.get('err') or '')).strip()[-20000:] or ('Done.' if rc == 0 else 'Failed (code %d).' % rc)}
                core.log('admin via desktop: %s -> %s' % (shlex.join(e['argv'])[:300], rc))
                return self.send(200, {'ok': True})
            if not self.authed(): return self.need_auth()
            if not self.csrf_ok(): return self.send(403, {'error': 'missing header'})
            if p == '/api/logout':
                with _slock: SESSIONS.pop(self.cookie_token(), None)
                return self.send(200, {'ok': True}, headers={'Set-Cookie': 'cnsess=; Max-Age=0; Path=/'})
            if p.startswith('/api/action/') and p.count('/') == 4:
                _, _, _, page, aid = p.split('/', 4)
                return self.do_action(lambda: features.act(page, aid, self.jbody()))
            if p == '/api/install':
                pkg = self.jbody().get('package', '')
                return self.do_action(lambda: features.install_package(pkg))
            if p in ('/api/upload', '/api/mkdir', '/api/delete', '/api/rename'):
                if core.load()['share_readonly']: raise Fail('The share is read-only (Shares > Built-in share settings).')
                return self.file_op(p, q)
            self.send(404, {'error': 'not found'})
        except Fail as e:
            self.send(400, {'error': str(e)})
        except (BrokenPipeError, ConnectionResetError):
            pass
        except FileNotFoundError:
            self.send(404, {'error': 'Not found. Reload the page.'})
        except OSError as e:
            self.send(400, {'error': 'That did not work: %s.' % (e.strerror or 'file error')})
        except Exception:
            self.oops('POST')

    def do_action(self, fn):
        try:
            r = fn()
            if isinstance(r, dict) and 'ask' in r: return self.send(200, r)
            return self.send(200, {'ok': True, 'message': r.text() if isinstance(r, core.Result) else str(r or 'Done.')})
        except core.NeedsAdmin as e:
            argv = list(getattr(e, 'display', None) or e.argv)
            # Commands that got their secret on stdin from the app ask for it on the terminal instead when typed by hand.
            if argv[:2] == ['smbpasswd', '-s'] or (argv[:1] == ['smbpasswd'] and '-s' in argv[:3]):
                argv.remove('-s')
            if argv[-1:] == ['--password-stdin']:
                argv = argv[:-1]
            local = 'sudo ' + shlex.join(argv)
            remote_client = not self.client_on_server()
            user = core.current_user()
            remote = ('ssh -t %s@%s ' + chr(34) + '%s' + chr(34)) % (user, self.server_ip_for_client(), local.replace(chr(92), chr(92) * 2).replace(chr(34), chr(92) + chr(34)).replace('$', chr(92) + '$').replace(chr(96), chr(92) + chr(96)))
            return self.send(200, {'needs_admin': True, 'id': e.pid, 'why': e.why, 'command': local,
                                   'remote_command': remote, 'remote_client': remote_client})

    def write_upload(self, root, d, name, n):
        """Streams the request body into a new file of the share: a random hidden temporary name created
        exclusively (never through a link), then moved into place."""
        dfd = open_dir_fd(root, d)
        tmp = '.cn-upload-' + secrets.token_hex(8)
        try:
            fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | os.O_CLOEXEC, 0o644, dir_fd=dfd)
            try:
                with os.fdopen(fd, 'wb') as f:
                    left = n
                    while left > 0:
                        chunk = self.rfile.read(min(1 << 20, left))
                        if not chunk: break
                        f.write(chunk); left -= len(chunk)
                if left: raise Fail('Upload cut off.')
                old = _exists(dfd, name)
                if old and stat.S_ISDIR(old.st_mode): raise Fail('A folder with that name is already there.')
                os.replace(tmp, name, src_dir_fd=dfd, dst_dir_fd=dfd)
            except BaseException:
                try: os.unlink(tmp, dir_fd=dfd)
                except OSError: pass
                raise
            _give_to_folder_owner(dfd, name)
        finally:
            os.close(dfd)

    def file_op(self, p, q):
        if p == '/api/upload':
            root, d = share_path(q.get('path', ''))
            if not os.path.isdir(d): raise Fail('Not a folder.')
            name = clean_name(os.path.basename(q.get('name', '')))
            n = self.content_length()
            if n > shutil.disk_usage(d).free - (1 << 30): raise Fail('Not enough free space.')
            self.write_upload(root, d, name, n)
            core.log('uploaded %s' % os.path.relpath(os.path.join(d, name), root))
            return self.send(200, {'ok': True})
        d = self.jbody()
        root, pdir, name = share_entry(d.get('path', ''))
        if not name: raise Fail('Can\'t change the share folder itself.')
        dfd = open_dir_fd(root, pdir)
        try:
            if p == '/api/mkdir':
                os.mkdir(clean_name(name, 'folder name'), 0o755, dir_fd=dfd); _give_to_folder_owner(dfd, name)
            elif p == '/api/delete':
                remove_entry(dfd, name)
                core.log('deleted %s' % os.path.relpath(os.path.join(pdir, name), root))
            elif p == '/api/rename':
                new = clean_name(os.path.basename(d.get('name', '') if isinstance(d.get('name'), str) else ''), 'name')
                if _exists(dfd, name) is None: raise FileNotFoundError(name)
                if _exists(dfd, new) is not None: raise Fail('Something called %s is already there.' % new)
                os.rename(name, new, src_dir_fd=dfd, dst_dir_fd=dfd)
        finally:
            os.close(dfd)
        return self.send(200, {'ok': True})

    # ---------- WebDAV ----------
    def do_OPTIONS(self):
        self.send(200, '', 'text/plain', {'DAV': '1', 'Allow': 'OPTIONS, GET, HEAD, PUT, DELETE, MKCOL, PROPFIND, MOVE', 'MS-Author-Via': 'DAV'})

    def dav_guard(self, entry=False):
        if not self.path.startswith('/dav'): self.send(405, 'no', 'text/plain'); return None
        if not self.authed(): self.need_auth(); return None
        rel = urllib.parse.urlsplit(self.path).path[4:]
        return share_entry(rel) if entry else share_path(rel)

    def do_PROPFIND(self):
        try:
            g = self.dav_guard()
            if not g: return
            self.body(); root, p = g
            if not os.path.exists(p): return self.send(404, 'not found', 'text/plain')
            depth = self.headers.get('Depth', '1')
            items = [p] + ([os.path.join(p, n) for n in sorted(os.listdir(p)) if not n.startswith('.cn-')] if os.path.isdir(p) and depth != '0' else [])
            out = ['<?xml version="1.0" encoding="utf-8"?>', '<D:multistatus xmlns:D="DAV:">']
            for it in items:
                try: st = os.stat(it)
                except OSError: continue
                rel = os.path.relpath(it, root); href = '/dav/' + ('' if rel == '.' else urllib.parse.quote(rel)) + ('/' if os.path.isdir(it) and rel != '.' else '')
                isd = os.path.isdir(it)
                out.append('<D:response><D:href>%s</D:href><D:propstat><D:prop><D:displayname>%s</D:displayname>%s<D:getlastmodified>%s</D:getlastmodified>%s</D:prop><D:status>HTTP/1.1 200 OK</D:status></D:propstat></D:response>' % (
                    html.escape(href), html.escape(core.clean(os.path.basename(it) if rel != '.' else core.load()['share_name'])),
                    '<D:resourcetype><D:collection/></D:resourcetype>' if isd else '<D:resourcetype/><D:getcontentlength>%d</D:getcontentlength><D:getcontenttype>%s</D:getcontenttype>' % (st.st_size, html.escape(mimetypes.guess_type(it)[0] or 'application/octet-stream')),
                    email.utils.formatdate(st.st_mtime, usegmt=True), ''))
            out.append('</D:multistatus>')
            self.send(207, '\n'.join(out), 'application/xml; charset=utf-8')
        except Fail as e:
            self.send(403, str(e), 'text/plain')
        except Exception:
            self.oops('PROPFIND')

    def _dav_write(self):
        g = self.dav_guard(entry=True)
        if not g: return None
        if core.load()['share_readonly']: self.send(403, 'read-only share', 'text/plain'); return None
        return g

    def do_PUT(self):
        try:
            g = self._dav_write()
            if not g: return
            root, pdir, name = g
            try: name = clean_name(name)
            except Fail: return self.send(409, 'bad path', 'text/plain')
            n = self.content_length()
            if n > shutil.disk_usage(pdir).free - (1 << 30): return self.send(507, 'not enough free space', 'text/plain')
            self.write_upload(root, pdir, name, n); self.send(201, '', 'text/plain')
        except Fail as e:
            self.send(403, str(e), 'text/plain')
        except OSError:
            self.send(409, 'could not write', 'text/plain')

    def do_MKCOL(self):
        try:
            g = self._dav_write()
            if not g: return
            root, pdir, name = g
            if not name: return self.send(405, 'exists', 'text/plain')
            name = clean_name(name, 'folder name')
            dfd = open_dir_fd(root, pdir)
            try: os.mkdir(name, 0o755, dir_fd=dfd); _give_to_folder_owner(dfd, name)
            finally: os.close(dfd)
            self.send(201, '', 'text/plain')
        except FileExistsError:
            self.send(405, 'exists', 'text/plain')
        except Fail as e:
            self.send(403, str(e), 'text/plain')
        except OSError:
            self.send(409, 'could not create', 'text/plain')

    def do_DELETE(self):
        try:
            g = self._dav_write()
            if not g: return
            root, pdir, name = g
            if not name: return self.send(403, 'no', 'text/plain')
            dfd = open_dir_fd(root, pdir)
            try: remove_entry(dfd, name)
            finally: os.close(dfd)
            self.send(204, '', 'text/plain')
        except Fail as e:
            self.send(403, str(e), 'text/plain')
        except FileNotFoundError:
            self.send(404, '', 'text/plain')
        except OSError:
            self.send(409, 'could not delete', 'text/plain')

    def do_MOVE(self):
        try:
            g = self._dav_write()
            if not g: return
            root, pdir, name = g
            if not name: return self.send(403, 'no', 'text/plain')
            dest = urllib.parse.urlsplit(self.headers.get('Destination', '')).path
            if not dest.startswith('/dav'): return self.send(400, 'bad', 'text/plain')
            _, ddir, dname = share_entry(dest[4:])
            dname = clean_name(dname)
            sfd = open_dir_fd(root, pdir)
            try:
                dfd = open_dir_fd(root, ddir)
                try:
                    if _exists(sfd, name) is None: return self.send(404, '', 'text/plain')
                    old = _exists(dfd, dname)
                    if old is not None:
                        if self.headers.get('Overwrite', 'T').upper() == 'F': return self.send(412, 'exists', 'text/plain')
                        if stat.S_ISDIR(old.st_mode): return self.send(409, 'a folder is there', 'text/plain')
                    os.rename(name, dname, src_dir_fd=sfd, dst_dir_fd=dfd)
                finally:
                    os.close(dfd)
            finally:
                os.close(sfd)
            self.send(201, '', 'text/plain')
        except Fail as e:
            self.send(403, str(e), 'text/plain')
        except OSError:
            self.send(409, 'could not move', 'text/plain')


def scheduler():
    while True:
        time.sleep(30)
        try: features.scheduler_tick()
        except Exception as e: core.log('scheduler: %s' % e, 'error')


def make_server(port=None, bind=None):
    c = core.load()
    srv = ThreadingHTTPServer((bind or c['bind'], int(port or c['port'])), H)
    srv.daemon_threads = True
    return srv


def serve(port=None, bind=None):
    try:
        pf = core.ensure_password(); core.desktop_token()
    except core.UnsafeDataDir as e:
        print('CyberNAS: ' + str(e), flush=True); raise SystemExit(1)
    try:
        features.share_root()
    except Fail as e:
        core.log('share folder: %s' % e, 'warn')
    srv = make_server(port, bind)
    threading.Thread(target=scheduler, daemon=True).start()
    core.log('web interface listening on %s:%s (data %s)%s' % (srv.server_address[0], srv.server_address[1], core.data_dir(), ' - first password in ' + pf if pf else ''))
    print('CyberNAS %s web interface on port %s' % (VERSION, srv.server_address[1]), flush=True)
    srv.serve_forever()
