"""CyberNAS 1.0.0 security test suite.

Runs against the CyberNAS code in CYBERNAS_SRC (default: ../src next to this folder), for example the code
unpacked from a release tarball. Everything happens in one temporary folder that is removed at the end; a test
web server runs on 127.0.0.1 only. Nothing is installed and no admin command is ever run (as a normal account,
every admin step is only queued, so the tests read the exact command that would run).

    python3 tests/test_security.py            (or: CYBERNAS_SRC=/path/to/CyberNAS-1.0.0-x86_64 python3 ...)
"""
import warnings
warnings.simplefilter('ignore', ResourceWarning)
import base64, http.client, json, os, re, shutil, socket, stat, subprocess, sys, tempfile, threading, time, unittest

HERE = os.path.dirname(os.path.abspath(__file__))
SRC = os.path.abspath(os.environ.get('CYBERNAS_SRC') or os.path.join(HERE, '..', 'src'))
TMP = tempfile.mkdtemp(prefix='cn-sectest-')
DATA = os.path.join(TMP, 'data'); SHARE = os.path.join(TMP, 'share'); OUT = os.path.join(TMP, 'outside')
for d in (DATA, SHARE, OUT): os.makedirs(d, mode=0o700)
os.environ['CYBERNAS_DATA'] = DATA
os.environ['PYTHONDONTWRITEBYTECODE'] = '1'
sys.dont_write_bytecode = True
sys.path.insert(0, SRC)
from cybernas import core, features, installer, server, VERSION   # noqa: E402

PW = 'test-password-123'
SRV = None; PORT = 0


def setUpModule():
    global SRV, PORT
    core.save({'share_root': SHARE})
    core.set_password(PW)
    core.desktop_token()
    s = socket.socket(); s.bind(('127.0.0.1', 0)); PORT = s.getsockname()[1]; s.close()
    SRV = server.make_server(PORT, '127.0.0.1')
    threading.Thread(target=SRV.serve_forever, daemon=True).start()


def tearDownModule():
    if SRV:
        SRV.shutdown(); SRV.server_close()
    shutil.rmtree(TMP, ignore_errors=True)


# ---------------- helpers ----------------
def call(method, path, body=None, headers=None, host=None):
    c = http.client.HTTPConnection('127.0.0.1', PORT, timeout=30)
    h = {'X-CyberNAS': '1'}; h.update(headers or {})
    if isinstance(body, dict):
        body = json.dumps(body).encode(); h.setdefault('Content-Type', 'application/json')
    c.putrequest(method, path, skip_host=True, skip_accept_encoding=True)
    c.putheader('Host', host if host is not None else '127.0.0.1:%d' % PORT)
    for k, v in h.items():
        if v is not None: c.putheader(k, v)
    if body is not None: c.putheader('Content-Length', str(len(body)))
    c.endheaders(body)
    r = c.getresponse(); data = r.read(); hd = {k.lower(): v for k, v in r.getheaders()}; c.close()
    try: js = json.loads(data)
    except ValueError: js = None
    return r.status, (js if js is not None else data), hd


def login():
    st, d, hd = call('POST', '/api/login', {'password': PW})
    assert st == 200, (st, d)
    return hd['set-cookie'].split(';')[0]


class Authed(unittest.TestCase):
    cookie = None

    @classmethod
    def setUpClass(cls):
        server.FAILS.clear(); cls.cookie = login()

    def req(self, method, path, body=None, headers=None, host=None):
        h = {'Cookie': self.cookie}; h.update(headers or {})
        st, d, hd = call(method, path, body, h, host)
        if st == 401:   # a test elsewhere ended every session (password change): sign in again
            type(self).cookie = login(); h['Cookie'] = self.cookie
            st, d, hd = call(method, path, body, h, host)
        return st, d, hd

    def dav(self, method, path, body=None, headers=None):
        h = {'Authorization': 'Basic ' + base64.b64encode(('admin:' + PW).encode()).decode(), 'X-CyberNAS': None}
        h.update(headers or {})
        return call(method, path, body, h)


def queued(fn, *a, **kw):
    """Runs a feature action as a normal account and returns the admin command it queued (never run)."""
    try:
        r = fn(*a, **kw)
    except core.NeedsAdmin as e:
        return e.argv
    raise AssertionError('expected an admin step, got %r' % (r,))


class Patch:
    def __init__(self, obj, **kw): self.obj, self.kw, self.old = obj, kw, {}
    def __enter__(self):
        for k, v in self.kw.items(): self.old[k] = getattr(self.obj, k); setattr(self.obj, k, v)
    def __exit__(self, *e):
        for k, v in self.old.items(): setattr(self.obj, k, v)


def which_all(t): return '/usr/bin/' + t


# =====================================================================
class T01_CommandInjection(unittest.TestCase):
    def test_no_shell_true_or_os_system(self):
        for root, _, files in os.walk(os.path.join(SRC, 'cybernas')):
            for f in files:
                if f.endswith('.py'):
                    s = open(os.path.join(root, f)).read()
                    self.assertNotIn('shell=True', s, f); self.assertNotRegex(s, r'os\.(system|popen)\(', f)

    def test_smb_add_rejects_newline_backslash_and_system_folders(self):
        with Patch(features, which=which_all):
            for bad in (SHARE + '\n   root preexec = /bin/sh -c id', SHARE + '\nCNEOF\nreboot', '/etc', '/usr/lib', '/'):
                with self.assertRaises(features.Fail, msg=repr(bad)):
                    features.act('shares', 'smb_add', {'name': 'Media', 'folder': bad})
            d = os.path.join(SHARE, 'bs\\x'); os.mkdir(d)
            with self.assertRaises(features.Fail): features.act('shares', 'smb_add', {'name': 'Media', 'folder': d})
            os.rmdir(d)
            for name in ('[global]', 'a b', 'x;reboot', '-x', '../x'):
                with self.assertRaises(features.Fail): features.act('shares', 'smb_add', {'name': name, 'folder': SHARE})
            argv = queued(features.act, 'shares', 'smb_add', {'name': 'Media', 'folder': SHARE, 'ro': True})
            script = argv[2]
            self.assertIn("<<'CNEOF'", script)                      # quoted heredoc: no shell expansion
            self.assertIn('   path = %s\n' % os.path.realpath(SHARE), script)
            self.assertIn('testparm -s', script)                     # a bad smb.conf is rolled back

    def test_nfs_add_quotes_for_exports_and_uses_printf(self):
        d = os.path.join(SHARE, 'My Movies'); os.makedirs(d, exist_ok=True)
        with Patch(features, which=which_all):
            argv = queued(features.act, 'shares', 'nfs_add', {'folder': d, 'clients': '192.168.1.0/24', 'ro': True})
            s = argv[2]
            self.assertIn("printf '%s\\n'", s); self.assertNotIn('echo ', s.split('\n')[1])
            self.assertIn('"%s" 192.168.1.0/24(ro,sync,no_subtree_check)' % os.path.realpath(d), s)
            for cl in ('192.168.1.0/24;reboot', '-o x', '* rw', '$(id)', 'a\nb'):
                with self.assertRaises(features.Fail, msg=cl): features.act('shares', 'nfs_add', {'folder': d, 'clients': cl})
        os.rmdir(d)

    def test_backup_destination_option_injection(self):
        for bad in ('--rsh=sh -c id:x', '-e sh x:y', 'u@-oProxyCommand=id:/x', 'host:-e', 'u@host:/a;reboot', 'u@host:/a b',
                    'u@host:$(id)', 'u@ho_st:/x', '/etc', '/usr/local', '/', 'x\ny', SHARE + '/inside'):
            with self.assertRaises(features.Fail, msg=repr(bad)):
                features.act('backups', 'add', {'name': 'j1', 'src': SHARE, 'dest': bad})
        self.assertEqual(features.check_dest('backup@192.168.1.20:/backups/nas', SHARE), 'backup@192.168.1.20:/backups/nas')
        self.assertEqual(features.check_dest('nas.lan:backups', SHARE), 'nas.lan:backups')

    def test_backup_runs_rsync_with_end_of_options_marker(self):
        seen = []
        def fake_run(args, timeout=60, **k):
            seen.append(list(args)); return core.Result(0, 'ok', '')
        dest = os.path.join(OUT, 'bk')
        with Patch(features, run=fake_run):
            features.run_backup({'name': 'j', 'src': SHARE, 'dest': dest})
        rs = [a for a in seen if a and a[0] == 'rsync'][0]
        self.assertEqual(rs[-3], '--'); self.assertEqual(rs[-1], os.path.realpath(dest))
        # a tampered job in config.json is checked again when it runs
        with Patch(features, run=fake_run):
            with self.assertRaises(features.Fail): features.run_backup({'name': 'j', 'src': SHARE, 'dest': '--rsh=id:x'})
        shutil.rmtree(dest, ignore_errors=True)

    def test_docker_container_names_cant_be_options(self):
        with Patch(features, docker_ok=lambda: False, which=which_all):
            for bad in ('-f', '--help', '--tail=1', 'a b', 'x;id', ''):
                with self.assertRaises(features.Fail, msg=bad): features.act('apps', 'logs', {'name': bad})
            argv = queued(features.act, 'apps', 'logs', {'name': 'jellyfin'})
            self.assertEqual(argv, ['docker', 'logs', '--tail', '150', 'jellyfin'])
        with Patch(features, docker_ok=lambda: True, containers=lambda: [{'Names': 'jellyfin'}]):
            with self.assertRaises(features.Fail): features.act('apps', 'start', {'name': 'notthere'})

    def test_docker_volume_paths(self):
        d = os.path.join(SHARE, 'a:b'); os.makedirs(d, exist_ok=True)
        with Patch(features, which=which_all, docker_ok=lambda: False):
            with self.assertRaises(features.Fail): features.act('media', 'install_docker', {'media': d})
            with self.assertRaises(features.Fail): features.act('media', 'install_docker', {'media': '/etc'})
        os.rmdir(d)

    def test_network_inputs(self):
        conns = core.Result(0, 'Wired connection 1\n-x\n', '')
        with Patch(features, run=lambda *a, **k: conns):
            for dns in ('1.1.1.1; reboot', '$(id)', 'evil.example'):
                with self.assertRaises(features.Fail): features.act('network', 'static', {'conn': 'Wired connection 1', 'ip': '192.168.1.50/24', 'gw': '192.168.1.1', 'dns': dns})
            argv = queued(features.act, 'network', 'static', {'conn': 'Wired connection 1', 'ip': '192.168.1.50/24', 'gw': '192.168.1.1', 'dns': '1.1.1.1, 9.9.9.9'})
            self.assertEqual(argv[:5], ['nmcli', 'connection', 'modify', 'id', 'Wired connection 1'])
            self.assertEqual(argv[-1], '1.1.1.1,9.9.9.9')
        for sub in ('192.168.1.0/24 to any', '1.2.3.4', '300.1.1.1/24', 'x'):
            with self.assertRaises(features.Fail): features.open_port(sub)
        self.assertEqual(queued(features.open_port, '192.168.1.7/24')[3], '192.168.1.0/24')
        with self.assertRaises(features.Fail): features.act('network', 'hostname', {'name': '-rf'})

    def test_users_inputs(self):
        argv = queued(features.act, 'users', 'adduser', {'name': 'bob', 'full': 'Bob:0:0\nroot'})
        self.assertEqual(argv[-2:], ['--', 'bob']); self.assertNotIn(':', argv[argv.index('-c') + 1]); self.assertNotIn('\n', argv[argv.index('-c') + 1])
        for bad in ('-o', '1abc', 'a b', 'Root!'):
            with self.assertRaises(features.Fail): features.act('users', 'adduser', {'name': bad})
        with self.assertRaises(features.Fail): features.act('users', 'perms', {'folder': '/etc', 'group': 'users', 'mode': 'read and write'})
        with self.assertRaises(features.Fail): features.act('users', 'perms', {'folder': SHARE, 'group': 'no-such-group-xyz', 'mode': 'read and write'})

    def test_md_array_name_cant_inject(self):
        with Patch(features, md_arrays=lambda: [{'name': 'md0;reboot', 'state': 'active', 'level': '', 'devices': '', 'health': 'healthy'}]):
            with self.assertRaises(features.Fail): features.act('storage', 'md_check', {'name': 'md0;reboot'})

    def test_vm_gets_vnc_password_and_safe_iso(self):
        iso = os.path.join(OUT, 'd.iso'); open(iso, 'w').close()
        with Patch(features, which=which_all):
            argv = queued(features.act, 'vms', 'create', {'name': 'test1', 'iso': iso, 'ram': '-5', 'cpus': '99999', 'disk': '0'})
            g = argv[argv.index('--graphics') + 1]
            self.assertRegex(g, r'^vnc,listen=0\.0\.0\.0,password=\S{8}$')
            self.assertEqual(argv[argv.index('--memory') + 1], '256'); self.assertEqual(argv[argv.index('--vcpus') + 1], '256')
            bad = os.path.join(OUT, 'a,b.iso'); open(bad, 'w').close()
            with self.assertRaises(features.Fail): features.act('vms', 'create', {'name': 'test1', 'iso': bad})
        os.remove(iso); os.remove(bad)

    def test_practice_pool_checks_loop_backing_file(self):
        argv = queued(features.act, 'storage', 'practice_create', {'size': 256})
        s = argv[2]
        self.assertIn('/loop/backing_file', s); self.assertIn('[ -L "$f" ]', s)
        self.assertLess(s.index('backing_file'), s.index('mkfs.btrfs'))
        img = os.path.join(DATA, 'practice', 'disk1.img')
        self.assertTrue(stat.S_ISREG(os.lstat(img).st_mode))
        os.remove(img); os.symlink(os.path.join(OUT, 'victim'), img)
        with self.assertRaises(features.Fail): features.act('storage', 'practice_create', {'size': 256})
        self.assertFalse(os.path.exists(os.path.join(OUT, 'victim')))
        shutil.rmtree(os.path.join(DATA, 'practice'))

    def test_dispatch_only_known_pages(self):
        for name in ('setup_shares', 'install_package', '__class__', '../x'):
            with self.assertRaises(features.Fail): features.page(name)
        with self.assertRaises(features.Fail): features.act('setup_shares', 'setup_shares2', {})
        with self.assertRaises(features.Fail): features.act('settings', 'theme; id', {})


# =====================================================================
class T02_NvidiaAndApt(unittest.TestCase):
    def test_system_update_never_removes(self):
        argv = queued(features.act, 'updates', 'upgrade', {})
        s = argv[2]
        self.assertIn('apt-get -s upgrade', s); self.assertIn('^Remv', s); self.assertIn('--no-remove', s)
        self.assertIn('NV_BEFORE', s); self.assertIn('NV_AFTER', s)
        self.assertLess(s.index('apt-get -s upgrade'), s.index('apt-get upgrade -y'))

    def test_no_removal_commands_anywhere(self):
        for root, _, files in os.walk(SRC):
            for f in files:
                if f.endswith(('.py', '.sh')):
                    s = open(os.path.join(root, f)).read()
                    self.assertNotRegex(s, r'apt(-get)?\s+(-\S+\s+)*(remove|purge|autoremove)', f)
                    self.assertNotRegex(s, r"'apt-get', '(remove|purge|autoremove)'", f)
                    for m in re.finditer(r"apt-get', 'install', '-y'.*|apt-get (install|upgrade) -y.*", s):
                        self.assertIn('--no-remove', m.group(0), f)

    def test_installer_stops_when_nvidia_would_be_removed(self):
        fake = [{'key': 'samba', 'label': 'SMB shares', 'installed': False, 'package': 'samba', 'note': ''}]
        sim = {'rc': 0, 'install': ['samba'], 'remove': ['nvidia-open'], 'nvidia_remove': ['nvidia-open'], 'out': '', 'err': ''}
        msgs = []
        with Patch(installer, missing=lambda page=None: fake, simulate=lambda p: sim, which=lambda t: '/usr/bin/' + t):
            rc = installer.root_install(None, None, progress=msgs.append, simulate_only=True)
        self.assertEqual(rc, 3); self.assertTrue(any('NVIDIA' in m and 'STOPPED' in m for m in msgs))
        sim2 = dict(sim, remove=['libfoo'], nvidia_remove=[])
        with Patch(installer, missing=lambda page=None: fake, simulate=lambda p: sim2, which=lambda t: '/usr/bin/' + t):
            self.assertEqual(installer.root_install(None, None, progress=msgs.append, simulate_only=True), 3)


# =====================================================================
class T03_PrivilegeBoundary(unittest.TestCase):
    def test_root_data_dir_must_be_root_only(self):
        self.assertFalse(core.dir_is_root_safe(DATA))       # owned by this account
        self.assertFalse(core.dir_is_root_safe('/tmp'))     # everyone can write there
        self.assertTrue(core.dir_is_root_safe('/usr'))
        with Patch(core, is_root=lambda: True):
            with self.assertRaises(core.UnsafeDataDir): core.data_dir()

    def test_root_never_uses_a_user_path(self):
        fake = os.path.join(TMP, 'bin'); os.makedirs(fake, exist_ok=True)
        p = os.path.join(fake, 'ls'); open(p, 'w').write('#!/bin/sh\necho pwned\n'); os.chmod(p, 0o755)
        old = os.environ['PATH']; os.environ['PATH'] = fake + ':' + old
        try:
            self.assertEqual(core.which('ls'), p)          # an ordinary account may use its own PATH
            with Patch(core, is_root=lambda: True, data_dir=lambda: '/nonexistent'):
                self.assertNotEqual(core.which('ls'), p)
                self.assertEqual(core.run(['sh', '-c', 'echo "$PATH"']).out.strip(), core.SEARCH_PATH)
            with Patch(os, geteuid=lambda: 0):
                self.assertNotEqual(installer.which('ls'), p)
        finally:
            os.environ['PATH'] = old

    def test_installer_logs_never_follow_links(self):
        victim = os.path.join(OUT, 'victim.txt'); open(victim, 'w').write('keep'); os.chmod(victim, 0o600)
        ln = os.path.join(TMP, 'progress.log'); os.symlink(victim, ln)
        self.assertIsNone(installer.safe_open(ln, None, 'w'))
        pr = installer.Progress(ln); pr('hello')
        self.assertIsNone(pr.path)
        hl = os.path.join(TMP, 'hard.log'); os.link(victim, hl)
        self.assertIsNone(installer.safe_open(hl, None, 'a'))
        self.assertEqual(open(victim).read(), 'keep'); self.assertEqual(stat.S_IMODE(os.stat(victim).st_mode), 0o600)
        os.remove(ln); os.remove(hl)
        d = os.path.join(TMP, 'logs'); os.mkdir(d, 0o700)
        os.symlink(OUT, os.path.join(d, 'install-logs'))
        self.assertIsNone(installer.write_log(['x'], None, d))
        self.assertEqual(sorted(os.listdir(OUT)), ['victim.txt'])
        os.remove(victim); shutil.rmtree(d)

    def test_installer_rejects_bad_user(self):
        self.assertEqual(installer.cli(['--simulate', '--user', 'root;id']), 2)

    def test_install_system_script(self):
        s = open(os.path.join(SRC, 'install-system.sh')).read()
        self.assertIn('Environment=CYBERNAS_DATA=$SYS', s); self.assertIn('SYS=/var/lib/cybernas', s)
        self.assertIn('cp -R --no-dereference', s); self.assertIn('! -type f ! -type d -exec rm -f', s)
        self.assertIn('chown -R root:root', s); self.assertIn('chmod 700 "$SYS"', s); self.assertIn('setup-shares.sh', s)
        self.assertIn('WorkingDirectory=/opt/cybernas', s); self.assertNotIn('Environment=CYBERNAS_DATA=$DATA', s)
        self.assertIn('*[!a-z0-9_.-]*', s)
        r = subprocess.run(['sh', os.path.join(SRC, 'install-system.sh'), 'x', '/tmp'], capture_output=True, text=True)
        if os.geteuid() != 0: self.assertEqual(r.returncode, 1)

    def test_root_helpers_run_from_hashed_bytes_not_paths(self):
        import hashlib
        here = SRC
        jobs = {'full_admin': lambda: features.full_admin_mode(here),
                'setup_shares': lambda: features.act_setup_shares('setup_shares2', {'pw': 'abcdefg', 'pw2': 'abcdefg'}),
                'install': lambda: features.install_admin('Install x', 60, tool=installer.TOOLS[0][0])}
        for name, fn in jobs.items():
            try:
                fn(); self.fail(name + ' did not queue')
            except core.NeedsAdmin as e:
                a = e.argv
                self.assertEqual(a[:4], ['/usr/bin/python3', '-I', '-c', core.HELPER_BOOT], name)
                kind, n, h, path = a[4:8]
                data = open(path, 'rb').read()
                self.assertEqual((int(n), h), (len(data), hashlib.sha256(data).hexdigest()), name)
                self.assertEqual(kind, 'py' if path.endswith('.py') else 'sh')
                self.assertTrue(core.PENDING[e.pid]['input'].startswith(data.decode()), name)
                self.assertEqual(e.display[-len(a[8:]) if a[8:] else len(e.display):], a[8:])
                self.assertNotIn(path, a[:4])
        # the bootstrap runs exactly the approved bytes, passes the rest of stdin on, and refuses anything else
        script = b'IFS= read -r x; echo "got $x $1 $0"\n'
        boot = [sys.executable, '-I', '-c', core.HELPER_BOOT, 'sh', str(len(script)), hashlib.sha256(script).hexdigest(), 'helper.sh', 'arg1']
        r = subprocess.run(boot, input=script.decode() + 'secret\n', capture_output=True, text=True)
        self.assertEqual(r.stdout.strip(), 'got secret arg1 helper.sh', r.stderr)
        evil = b'echo pwned #' + b'x' * (len(script) - 12)
        r = subprocess.run(boot, input=evil.decode(), capture_output=True, text=True)
        self.assertNotEqual(r.returncode, 0); self.assertNotIn('pwned', r.stdout)
        r = subprocess.run(boot[:4] + ['py'] + boot[5:], input='print(1)'.ljust(len(script)), capture_output=True, text=True)
        self.assertNotEqual(r.returncode, 0)
        pyc = b'import sys\nprint("py", sys.argv[1:], __name__)\n'
        r = subprocess.run([sys.executable, '-I', '-c', core.HELPER_BOOT, 'py', str(len(pyc)), hashlib.sha256(pyc).hexdigest(), 'h.py', '--root'], input=pyc.decode(), capture_output=True, text=True)
        self.assertEqual(r.stdout.strip(), "py ['--root'] __main__", r.stderr)
        # helpers that are links, hard links, writable by others or not plain text are refused
        d = os.path.join(TMP, 'helpers'); os.makedirs(d, exist_ok=True)
        good = os.path.join(d, 'good.sh'); open(good, 'w').write('echo ok\n'); os.chmod(good, 0o644)
        self.assertEqual(core.read_helper(good), b'echo ok\n')
        ln = os.path.join(d, 'ln.sh'); os.symlink(good, ln)
        hl = os.path.join(d, 'hl.sh'); os.link(good, hl)
        for bad in (ln, hl, os.path.join(d, 'missing.sh')):
            with self.assertRaises(core.HelperError): core.read_helper(bad)
        os.remove(hl)
        os.chmod(good, 0o666)
        with self.assertRaises(core.HelperError): core.read_helper(good)
        os.chmod(good, 0o644); open(good, 'wb').write('echo \u00e9\n'.encode())
        with self.assertRaises(core.HelperError): core.read_helper(good)
        with self.assertRaises(core.HelperError): core.helper_argv(good.replace('good', 'x'), [])
        shutil.rmtree(d)

    def test_install_system_manifest_blocks_changed_files(self):
        s = open(os.path.join(SRC, 'install-system.sh')).read()
        snip = s[s.index('MANIFEST="'):]; snip = snip[:snip.index('\nfi\n') + 4]
        new = os.path.join(TMP, 'mf'); os.makedirs(os.path.join(new, 'cybernas'), exist_ok=True)
        open(os.path.join(new, 'cybernas', 'a.py'), 'w').write('A\n'); open(os.path.join(new, 'setup-shares.sh'), 'w').write('S\n')
        man = features.app_manifest(new)
        def run(m):
            shutil.rmtree(new + '.c', ignore_errors=True); shutil.copytree(new, new + '.c')
            return subprocess.run(['sh', '-c', 'set -eu; NEW="$1"; set -- u d "$2"; ' + snip + ' echo PASSED', 'x', new + '.c', m], capture_output=True, text=True)
        self.assertIn('PASSED', run(man).stdout)
        self.assertNotIn('PASSED', run(man.replace(man[:3], 'fff' if man[:3] != 'fff' else 'eee', 1)).stdout)
        self.assertNotIn('PASSED', run(man.split('\n')[0]).stdout)              # extra file not in the list
        self.assertNotIn('PASSED', run(man + '\n' + '0' * 64 + '  ./../etc/passwd').stdout)
        self.assertIn('PASSED', run('').stdout)                                  # by hand with sudo: no list
        shutil.rmtree(new); shutil.rmtree(new + '.c', ignore_errors=True)

    def test_find_script_is_generic_and_finds_a_local_nas(self):
        s = open(os.path.join(SRC, 'cybernas-find.sh')).read()
        self.assertNotRegex(s, r'\b(?:\d{1,3}\.){3}\d{1,3}\b(?<!127\.0\.0\.1)')
        fake = os.path.join(TMP, 'fakebin'); os.makedirs(fake, exist_ok=True)
        xo = os.path.join(fake, 'xdg-open'); open(xo, 'w').write('#!/bin/sh\necho "OPENED $1"\n'); os.chmod(xo, 0o755)
        env = dict(os.environ, PATH=fake + ':' + os.environ['PATH'], CYBERNAS_PORT=str(PORT), HOME=os.path.join(TMP, 'fh'))
        r = subprocess.run(['sh', os.path.join(SRC, 'cybernas-find.sh'), '127.0.0.1'], capture_output=True, text=True, env=env, timeout=60)
        self.assertIn('OPENED http://127.0.0.1:%d/' % PORT, r.stdout, r.stderr)
        r = subprocess.run(['sh', os.path.join(SRC, 'cybernas-find.sh'), 'bad;host'], capture_output=True, text=True, env=dict(env, CYBERNAS_PORT=str(PORT)), timeout=120)
        self.assertIn('OPENED', r.stdout)                                         # bad name skipped, still found locally
        shutil.rmtree(fake)

    def test_no_personal_info_in_source(self):
        """No real home-network details in shipped files: only example IPv4 addresses, no Tailscale (100.64.0.0/10)
        addresses, no home or media folders of a named user. Extra private words (names, host names) can be listed,
        one per line, in a file named by CYBERNAS_PRIVATE_WORDS, kept outside the repository."""
        ok_ips = {'0.0.0.0', '1.1.1.1', '9.9.9.9', '127.0.0.1', '192.168.0.0'}
        words = []
        wf = os.environ.get('CYBERNAS_PRIVATE_WORDS')
        if wf and os.path.isfile(wf):
            words = [w.strip().lower() for w in open(wf) if w.strip()]
        for root, _, files in os.walk(SRC):
            for f in files:
                s = open(os.path.join(root, f), errors='replace').read()
                for ip in re.findall(r'(?<![\d.])(?:\d{1,3}\.){3}\d{1,3}(?![\d.])', s):
                    self.assertTrue(ip in ok_ips or ip.startswith('192.168.1.'), '%s: %s' % (f, ip))
                self.assertNotRegex(s, r'/(?:home|media)/[a-z][a-z0-9_-]*/', f)
                low = s.lower()
                for w in words:
                    self.assertNotIn(w, low, '%s: a private word' % f)

    def test_setup_shares_validates_whole_values(self):
        sh = os.path.join(SRC, 'setup-shares.sh')
        for user, net in (('bob\n[global]', '192.168.1.0/24'), ('bob', '192.168.1.0/24\nx'), ('-bob', '192.168.1.0/24'),
                          ('bob', '999.1.1.1/24'), ('bob', '1.2.3.4/40'), ('Bob$', '192.168.1.0/24')):
            r = subprocess.run(['sh', sh, user, net], capture_output=True, text=True)
            self.assertEqual(r.returncode, 2, (user, net, r.stdout))
        r = subprocess.run(['sh', sh, 'bob', '192.168.1.0/24', '--weird'], capture_output=True, text=True)
        self.assertEqual(r.returncode, 2)

    def test_installer_script_input_checks(self):
        home = os.path.join(TMP, 'home'); os.makedirs(home, exist_ok=True)
        env = dict(os.environ, HOME=home)
        r = subprocess.run(['sh', os.path.join(SRC, 'install.sh'), '--root', os.path.join(TMP, 'a"$(id)'), '--no-service'], capture_output=True, text=True, env=env)
        self.assertEqual(r.returncode, 2, r.stdout + r.stderr)
        r = subprocess.run(['sh', os.path.join(SRC, 'install.sh'), '--web-launcher', 'http://a;touch x/'], capture_output=True, text=True, env=env)
        self.assertEqual(r.returncode, 2, r.stdout + r.stderr)
        shutil.rmtree(home)

    def test_gui_admin_runner(self):
        s = open(os.path.join(SRC, 'cybernas', 'gui.py')).read()
        self.assertIn('path=core.SEARCH_PATH', s); self.assertIn("re.fullmatch(r'[0-9a-f]{12}', pid)", s)
        self.assertNotIn("core.which(argv[0])", s)

    def test_owner_user_in_full_admin_mode(self):
        me = core.current_user()
        with Patch(core, is_root=lambda: True, load=lambda: {'owner_user': me}):
            self.assertEqual(core.owner_user(), me)
        with Patch(core, is_root=lambda: True, load=lambda: {'owner_user': 'x;id'}):
            self.assertEqual(core.owner_user(), me)


# =====================================================================
class T04_SecretsAndFiles(unittest.TestCase):
    def test_secret_files_are_owner_only(self):
        d2 = tempfile.mkdtemp(dir=TMP)
        old = os.environ['CYBERNAS_DATA']; os.environ['CYBERNAS_DATA'] = d2
        try:
            core.ensure_password(); core.desktop_token(); core.log('x')
            for f in ('config.json', 'admin-password.txt', 'desktop.token', 'cybernas.log'):
                self.assertEqual(stat.S_IMODE(os.stat(os.path.join(d2, f)).st_mode), 0o600, f)
            self.assertEqual(stat.S_IMODE(os.stat(d2).st_mode) & 0o077, 0)
        finally:
            os.environ['CYBERNAS_DATA'] = old

    def test_writes_never_follow_links(self):
        d2 = tempfile.mkdtemp(dir=TMP); victim = os.path.join(TMP, 'v2'); open(victim, 'w').write('keep')
        old = os.environ['CYBERNAS_DATA']; os.environ['CYBERNAS_DATA'] = d2
        try:
            os.symlink(victim, os.path.join(d2, 'cybernas.log')); core.log('should not land in victim')
            os.symlink(victim, os.path.join(d2, 'config.json')); core.save({'a': 1})
            self.assertFalse(os.path.islink(os.path.join(d2, 'config.json')))
            os.symlink(victim, os.path.join(d2, 'desktop.token')); core.desktop_token()
            self.assertEqual(open(victim).read(), 'keep')
        finally:
            os.environ['CYBERNAS_DATA'] = old

    def test_log_lines_cant_be_forged(self):
        core.log('hello\n2026-01-01 00:00:00 [info] login from 1.2.3.4\x1b[31m')
        tail = ''.join(core.log_tail(5))
        self.assertIn('\n    2026-01-01 00:00:00 [info] login from 1.2.3.4?', tail)
        self.assertNotIn('\x1b', tail)

    def test_no_secrets_or_banned_words_in_source(self):
        for root, _, files in os.walk(SRC):
            for f in files:
                s = open(os.path.join(root, f), errors='replace').read()
                self.assertNotRegex(s.lower(), r'payhip', f)
                self.assertNotRegex(s, r'-----BEGIN [A-Z ]*PRIVATE KEY-----', f)
                self.assertNotRegex(s, r'(ghp|gho|github_pat|xox[bp]|sk)-?_?[A-Za-z0-9]{20,}', f)
                self.assertFalse(f.endswith(('.pyc', '.token', '.log')) or f in ('config.json', 'admin-password.txt'), f)


# =====================================================================
class T05_Web(Authed):
    def test_needs_login(self):
        st, _, _ = call('GET', '/api/page/dashboard'); self.assertEqual(st, 401)
        st, _, _ = call('GET', '/files/x'); self.assertEqual(st, 401)
        st, _, hd = call('PROPFIND', '/dav/', b'', {'Depth': '0'}); self.assertEqual(st, 401); self.assertIn('basic', hd['www-authenticate'].lower())

    def test_cookie_flags(self):
        st, _, hd = call('POST', '/api/login', {'password': PW})
        self.assertIn('HttpOnly', hd['set-cookie']); self.assertIn('SameSite=Strict', hd['set-cookie'])

    def test_csrf_header_and_origin(self):
        st, d, _ = self.req('POST', '/api/action/settings/theme', {'theme': 'normal'}, {'X-CyberNAS': None}); self.assertEqual(st, 403)
        st, d, _ = self.req('POST', '/api/action/settings/theme', {'theme': 'normal'}, {'Origin': 'http://evil.example'}); self.assertEqual(st, 403)
        st, d, _ = self.req('POST', '/api/action/settings/theme', {'theme': 'normal'}, {'Origin': 'null'}); self.assertEqual(st, 403)
        st, d, _ = self.req('POST', '/api/action/settings/theme', {'theme': 'normal'}, {'Sec-Fetch-Site': 'cross-site'}); self.assertEqual(st, 403)
        st, d, _ = self.req('PUT', '/dav/x.txt', b'x', {'Origin': 'http://evil.example'}); self.assertEqual(st, 403)
        st, d, _ = self.req('POST', '/api/action/settings/theme', {'theme': 'normal'}, {'Origin': 'http://127.0.0.1:%d' % PORT}); self.assertEqual(st, 200, d)
        st, d, _ = self.req('POST', '/api/action/settings/theme', {'theme': 'normal'}); self.assertEqual(st, 200, d)

    def test_dns_rebinding_host_check(self):
        me = socket.gethostname().lower().split('.')[0]
        for h in ('evil.example', 'evil.example:%d' % PORT, me + '.evil.example', 'x' + me + '.lan', me + '.ts.net.evil.example'):
            st, _, _ = call('GET', '/api/hello', host=h); self.assertEqual(st, 421, h)
            st, _, _ = call('POST', '/api/login', {'password': PW}, host=h); self.assertEqual(st, 421, h)
        for h in ('127.0.0.1:%d' % PORT, 'localhost:%d' % PORT, '[::1]:%d' % PORT, '192.168.1.248:8686', me, me + '.lan:8686',
                  me.upper() + '.local', me + '.tail1234.ts.net', '100.100.100.100'):
            st, _, _ = call('GET', '/api/hello', host=h); self.assertEqual(st, 200, h)

    def test_desktop_login(self):
        st, _, _ = call('GET', '/desktop-login?token=wrong'); self.assertEqual(st, 403)
        tok = core.desktop_token()
        st, _, hd = call('GET', '/desktop-login?token=%s&page=x%%0d%%0aSet-Cookie:%%20a=b' % tok)
        self.assertEqual(st, 302); self.assertEqual(hd['location'], '/')
        st, _, hd = call('GET', '/desktop-login?token=%s&page=shares' % tok); self.assertEqual(hd['location'], '/#shares')
        st, _, _ = call('GET', '/api/pending/abcdefabcdef'); self.assertEqual(st, 403)
        st, _, _ = call('POST', '/api/pending/abcdefabcdef/result', {'rc': 0}, {'X-Desktop-Token': 'nope'}); self.assertEqual(st, 403)

    def test_security_headers_and_csp(self):
        st, body, hd = call('GET', '/')
        csp = hd['content-security-policy']
        for part in ("script-src 'self'", "object-src 'none'", "frame-ancestors 'none'", "base-uri 'none'"): self.assertIn(part, csp)
        self.assertEqual(hd['x-frame-options'], 'DENY'); self.assertEqual(hd['x-content-type-options'], 'nosniff')
        st, d, hd = self.req('GET', '/api/pages'); self.assertEqual(hd['x-content-type-options'], 'nosniff'); self.assertEqual(hd['cache-control'], 'no-store')

    def test_frontend_has_no_html_injection_sinks(self):
        js = open(os.path.join(SRC, 'cybernas', 'web', 'app.js')).read()
        self.assertNotRegex(js, r'innerHTML|outerHTML|insertAdjacentHTML|document\.write|\beval\(|new Function|javascript:')
        self.assertIn("e.textContent = v", js)
        self.assertNotRegex(open(os.path.join(SRC, 'cybernas', 'web', 'index.html')).read(), r'<script>|\son[a-z]+=')

    def test_active_files_never_render_in_our_origin(self):
        for name, body in (('evil.html', b'<script>alert(1)<\/script>'), ('evil.svg', b'<svg xmlns="http://www.w3.org/2000/svg"><script>alert(1)<\/script></svg>'),
                           ('evil.xml', b'<x:script xmlns:x="http://www.w3.org/1999/xhtml">alert(1)</x:script>'), ('evil.xhtml', b'<html/>'),
                           ('evil.pdf', b'%PDF'), ('evil.js', b'alert(1)')):
            open(os.path.join(SHARE, name), 'wb').write(body)
            for path in ('/files/' + name, '/dav/' + name):
                st, d, hd = self.req('GET', path) if path.startswith('/files') else self.dav('GET', path)
                self.assertEqual(st, 200, path); self.assertIn('attachment', hd.get('content-disposition', ''), path)
                self.assertIn('sandbox', hd['content-security-policy']); self.assertEqual(hd['x-content-type-options'], 'nosniff')
            os.remove(os.path.join(SHARE, name))
        open(os.path.join(SHARE, 'ok.png'), 'wb').write(b'\x89PNG')
        st, d, hd = self.req('GET', '/files/ok.png')
        self.assertNotIn('content-disposition', hd); self.assertIn('sandbox', hd['content-security-policy'])
        os.remove(os.path.join(SHARE, 'ok.png'))

    def test_webdav_listing_escapes_names(self):
        n = '<img src=x onerror=alert(1)>.txt'
        open(os.path.join(SHARE, n), 'w').write('x')
        st, d, _ = self.dav('PROPFIND', '/dav/', b'', {'Depth': '1'})
        self.assertEqual(st, 207); self.assertNotIn(b'<img', d); self.assertIn(b'&lt;img', d)
        os.remove(os.path.join(SHARE, n))

    def test_bad_lengths_and_types(self):
        st, d, _ = self.req('POST', '/api/action/settings/theme', b'[1,2]', {'Content-Type': 'application/json'}); self.assertEqual(st, 400)
        st, d, _ = call('POST', '/api/login', {'password': ['x']}); self.assertEqual(st, 403)
        server.FAILS.clear()
        c = socket.create_connection(('127.0.0.1', PORT), timeout=10)
        c.sendall(('POST /api/upload?path=&name=a.bin HTTP/1.1\r\nHost: 127.0.0.1:%d\r\nCookie: %s\r\nX-CyberNAS: 1\r\nContent-Length: -5\r\n\r\n' % (PORT, self.cookie)).encode())
        resp = c.recv(200); c.close()
        self.assertTrue(resp.startswith(b'HTTP/1.1 400') or resp.startswith(b'HTTP/1.1 401'), resp)

    def test_errors_do_not_leak_internals(self):
        with Patch(features, page=lambda n: 1 / 0):
            st, d, _ = self.req('GET', '/api/page/dashboard')
        self.assertEqual(st, 500); self.assertNotIn('division', json.dumps(d))


# =====================================================================
class T06_PathTraversalAndLinks(Authed):
    def setUp(self):
        for base in (SHARE, OUT):
            for n in os.listdir(base):
                p = os.path.join(base, n)
                shutil.rmtree(p) if os.path.isdir(p) and not os.path.islink(p) else os.remove(p)
        open(os.path.join(OUT, 'secret.txt'), 'w').write('outside secret')
        os.makedirs(os.path.join(OUT, 'dir')); open(os.path.join(OUT, 'dir', 'keep.txt'), 'w').write('keep')

    def test_traversal_blocked(self):
        for q in ('../../etc', '..%2F..%2Fetc', '/../outside', '%00'):
            st, d, _ = self.req('GET', '/api/files?path=' + q); self.assertIn(st, (400, 404), q)
        for p in ('/files/..%2F..%2Fetc%2Fpasswd', '/files/../outside/secret.txt', '/dav/..%2Foutside%2Fsecret.txt', '/files/%00'):
            st, d, _ = self.req('GET', p); self.assertNotEqual(st, 200, p); self.assertNotIn(b'outside secret', d if isinstance(d, bytes) else b'')
        st, d, _ = self.req('POST', '/api/delete', {'path': '../outside/secret.txt'}); self.assertEqual(st, 400)
        st, d, _ = self.req('POST', '/api/mkdir', {'path': '../outside/newdir'}); self.assertEqual(st, 400)
        st, d, _ = self.req('POST', '/api/rename', {'path': 'x', 'name': '../../escape'}); self.assertIn(st, (400, 404))
        st, d, _ = self.dav('PUT', '/dav/../outside/x.txt', b'x'); self.assertNotIn(st, (200, 201))
        open(os.path.join(SHARE, 'f.txt'), 'w').write('x')
        st, d, _ = self.dav('MOVE', '/dav/f.txt', None, {'Destination': 'http://127.0.0.1:%d/dav/../outside/f.txt' % PORT}); self.assertNotEqual(st, 201)
        self.assertEqual(sorted(os.listdir(OUT)), ['dir', 'secret.txt'])

    def test_links_out_of_the_share_are_not_followed(self):
        os.symlink(os.path.join(OUT, 'secret.txt'), os.path.join(SHARE, 'evil'))
        os.symlink(os.path.join(OUT, 'dir'), os.path.join(SHARE, 'evildir'))
        for p in ('/files/evil', '/files/evildir/keep.txt', '/dav/evil'):
            st, d, _ = self.req('GET', p) if p.startswith('/files') else self.dav('GET', p)
            self.assertNotEqual(st, 200, p)
        st, d, _ = self.req('GET', '/api/files?path=evildir'); self.assertEqual(st, 400)
        # deleting a link removes only the link
        st, d, _ = self.req('POST', '/api/delete', {'path': 'evildir'}); self.assertEqual(st, 200, d)
        st, d, _ = self.req('POST', '/api/delete', {'path': 'evil'}); self.assertEqual(st, 200, d)
        self.assertTrue(os.path.exists(os.path.join(OUT, 'dir', 'keep.txt'))); self.assertTrue(os.path.exists(os.path.join(OUT, 'secret.txt')))
        self.assertFalse(os.path.lexists(os.path.join(SHARE, 'evil')))

    def test_links_inside_the_share_still_work_for_reading(self):
        os.makedirs(os.path.join(SHARE, 'real')); open(os.path.join(SHARE, 'real', 'a.txt'), 'w').write('inside')
        os.symlink(os.path.join(SHARE, 'real'), os.path.join(SHARE, 'alias'))
        st, d, _ = self.req('GET', '/files/alias/a.txt'); self.assertEqual((st, d), (200, b'inside'))
        st, d, _ = self.req('POST', '/api/rename', {'path': 'alias', 'name': 'alias2'}); self.assertEqual(st, 200, d)
        self.assertTrue(os.path.islink(os.path.join(SHARE, 'alias2'))); self.assertTrue(os.path.isdir(os.path.join(SHARE, 'real')))

    def test_upload_never_writes_through_links(self):
        victim = os.path.join(OUT, 'secret.txt')
        os.symlink(victim, os.path.join(SHARE, 'up.txt'))
        os.symlink(victim, os.path.join(SHARE, 'up2.txt.cn-upload'))   # the old fixed temporary name
        st, d, _ = self.req('POST', '/api/upload?path=&name=up.txt', b'NEW', {'Content-Type': 'application/octet-stream'}); self.assertEqual(st, 200, d)
        st, d, _ = self.req('POST', '/api/upload?path=&name=up2.txt', b'NEW', {'Content-Type': 'application/octet-stream'}); self.assertEqual(st, 200, d)
        st, d, _ = self.dav('PUT', '/dav/up.txt', b'NEW2'); self.assertEqual(st, 201)
        self.assertEqual(open(victim).read(), 'outside secret')
        self.assertFalse(os.path.islink(os.path.join(SHARE, 'up.txt'))); self.assertEqual(open(os.path.join(SHARE, 'up.txt')).read(), 'NEW2')
        self.assertFalse([n for n in os.listdir(SHARE) if n.startswith('.cn-upload')])

    def test_folder_swapped_for_a_link_is_refused(self):
        os.makedirs(os.path.join(SHARE, 'a'))
        root = os.path.realpath(SHARE); checked = os.path.join(root, 'a')
        os.rmdir(checked); os.symlink(os.path.join(OUT, 'dir'), checked)      # the race: after the check, before the use
        with self.assertRaises(features.Fail): server.open_dir_fd(root, checked)
        with self.assertRaises((features.Fail, OSError)): server.open_share_file(root, os.path.join(checked, 'keep.txt'))

    def test_names_and_overwrites(self):
        for bad in ('.hidden', '..', 'a\nb', 'a\\b', ''):
            st, d, _ = self.req('POST', '/api/mkdir', {'path': bad}); self.assertEqual(st, 400, bad)
            st, d, _ = self.req('POST', '/api/upload?path=&name=' + bad.replace('\n', '%0a').replace('\\', '%5c'), b'x'); self.assertEqual(st, 400, bad)
        open(os.path.join(SHARE, 'one'), 'w').write('1'); open(os.path.join(SHARE, 'two'), 'w').write('2')
        st, d, _ = self.req('POST', '/api/rename', {'path': 'one', 'name': 'two'}); self.assertEqual(st, 400)
        self.assertEqual(open(os.path.join(SHARE, 'two')).read(), '2')
        st, d, _ = self.dav('MOVE', '/dav/one', None, {'Destination': 'http://127.0.0.1:%d/dav/two' % PORT, 'Overwrite': 'F'}); self.assertEqual(st, 412)
        st, d, _ = self.req('POST', '/api/delete', {'path': ''}); self.assertEqual(st, 400)
        st, d, _ = self.dav('DELETE', '/dav/'); self.assertEqual(st, 403)
        self.assertTrue(os.path.isdir(SHARE))

    def test_system_folders_cant_become_the_share(self):
        for f in ('/', '/etc', '/root', '/usr/share', '/var/lib', '/proc/self'):
            with self.assertRaises(features.Fail, msg=f): features.act('shares', 'builtin', {'name': 'CyberNAS', 'folder': f})
        cfg = core.load(); bad = dict(cfg, share_root='/etc'); core.save(bad)
        try:
            st, d, _ = self.req('GET', '/api/files?path='); self.assertEqual(st, 400)
            st, d, _ = self.req('GET', '/files/passwd'); self.assertNotEqual(st, 200)
        finally:
            core.save(cfg)
        self.assertFalse(features.is_system_path('/var/lib/cybernas/share')); self.assertTrue(features.is_system_path('/var/lib/cybernas'))
        self.assertFalse(features.is_system_path('/media/alice/Backup')); self.assertFalse(features.is_system_path('/run/media/u/disk'))


# =====================================================================
class T07_SessionsAndBruteForce(unittest.TestCase):
    def test_password_change_ends_every_session(self):
        server.FAILS.clear()
        a = login(); b = login()
        st, d, _ = call('POST', '/api/action/settings/password', {'old': PW, 'new': PW, 'new2': PW}, {'Cookie': a})
        self.assertEqual(st, 200, d)
        for ck in (a, b):
            st, _, _ = call('GET', '/api/pages', headers={'Cookie': ck}); self.assertEqual(st, 401)

    def test_session_table_is_capped(self):
        for _ in range(server.MAX_SESSIONS + 20): server.new_session()
        self.assertLessEqual(len(server.SESSIONS), server.MAX_SESSIONS)

    def test_login_lockout(self):
        server.FAILS.clear()
        for _ in range(6): call('POST', '/api/login', {'password': 'wrong'})
        st, d, _ = call('POST', '/api/login', {'password': PW}); self.assertEqual(st, 429)
        hdr = {'Authorization': 'Basic ' + base64.b64encode(('admin:' + PW).encode()).decode(), 'X-CyberNAS': None}
        st, _, _ = call('PROPFIND', '/dav/', b'', dict(hdr, Depth='0')); self.assertEqual(st, 401)
        server.FAILS.clear()
        st, _, _ = call('PROPFIND', '/dav/', b'', dict(hdr, Depth='0')); self.assertEqual(st, 207)


if __name__ == '__main__':
    r = unittest.main(verbosity=2, exit=False, warnings='ignore').result
    left = os.path.exists(TMP)
    print('temp folder removed: %s' % (not left))
    sys.exit(0 if r.wasSuccessful() and not left else 1)
