"""Install everything missing (CyberNAS 1.0.0).

Used by the Dashboard button, the per-page "Install what this page needs" button, and the command line
(cybernas install-missing). The root part is this same file run by pkexec or sudo:
    installer.py --root --user NAME --progress FILE [--page PAGE] [--jellyfin] [--homeassistant]
From the app, root gets this file's bytes on stdin with their SHA-256 (core.HELPER_BOOT), never its path.

Safety: before installing, apt-get -s simulates the install. If ANY package would be removed,
the install stops; if one of them is an NVIDIA package the message says so. apt runs with --no-remove, so it can
never remove anything. Afterwards the NVIDIA driver and module are checked and the result is shown."""
import argparse, os, pwd, re, shutil, stat, subprocess, sys, time

SEARCH_PATH = '/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin'

# key, label, packages (alternatives), pages, how to tell it's there, why
TOOLS = [
    ('smartmontools', 'Drive health (SMART)', ['smartmontools'], ['disks'], {'cmd': 'smartctl'}, 'Reads each drive health report.'),
    ('btrfs', 'btrfs pools', ['btrfs-progs'], ['storage'], {'cmd': 'mkfs.btrfs'}, 'Creates and repairs btrfs pools.'),
    ('mdadm', 'Software RAID', ['mdadm'], ['storage'], {'cmd': 'mdadm'}, 'Classic Linux RAID arrays.'),
    ('losetup', 'Practice pool (loopback)', ['mount'], ['storage'], {'cmd': 'losetup'}, 'Lets the practice pool use image files.'),
    ('zfs', 'ZFS pools (optional)', ['zfsutils-linux'], ['storage'], {'cmd': 'zpool'}, 'ZFS pools. Needs the ZFS kernel module (DKMS).'),
    ('samba', 'SMB shares', ['samba'], ['shares'], {'cmd': 'smbd'}, 'Windows-style network shares.'),
    ('nfs', 'NFS shares', ['nfs-kernel-server'], ['shares'], {'cmd': 'exportfs'}, 'NFS shares for Linux computers.'),
    ('webdav-client', 'WebDAV network drive support', ['gvfs-backends'], ['shares'], {'file': ['/usr/libexec/gvfsd-dav', '/usr/lib/gvfs/gvfsd-dav']}, 'Lets this computer mount a CyberNAS share as a network drive.'),
    ('docker', 'Docker apps', ['docker.io', 'docker-ce', 'moby-engine'], ['apps', 'media', 'homeassistant'], {'cmd': 'docker'}, 'Runs apps such as Jellyfin and Home Assistant.'),
    ('libvirt', 'Virtual machines (libvirt)', ['libvirt-daemon-system'], ['vms'], {'cmd': 'virsh'}, 'Manages virtual machines.'),
    ('qemu', 'Virtual machines (QEMU)', ['qemu-system-x86'], ['vms'], {'cmd': 'qemu-system-x86_64'}, 'The engine that runs virtual machines.'),
    ('virtinst', 'Create virtual machines', ['virtinst'], ['vms'], {'cmd': 'virt-install'}, 'Creates virtual machines from an ISO.'),
    ('rsync', 'Backups', ['rsync'], ['backups'], {'cmd': 'rsync'}, 'Fast backups that copy only what changed.'),
    ('network', 'Network settings', ['network-manager'], ['network'], {'cmd': 'nmcli'}, 'Shows and changes network settings.'),
]


USER_RE = re.compile(r'[a-z_][a-z0-9_.-]{0,31}')


def which(t):
    # as root only the system folders are searched, never a PATH an ordinary account could have changed
    return shutil.which(t, path=SEARCH_PATH if os.geteuid() == 0 else os.environ.get('PATH', '') + ':' + SEARCH_PATH) or ''


def _owner_ids(user):
    try:
        pw = pwd.getpwnam(user) if user and USER_RE.fullmatch(user) else None
    except KeyError:
        pw = None
    return (pw.pw_uid, pw.pw_gid) if pw else None


def _dir_ok(d, user):
    """A folder root may write into: a real folder (not a link) owned by root or by the user, and not writable
    by everyone else. Anything else could let another account redirect root's writes with a link."""
    try:
        st = os.lstat(d)
    except OSError:
        return False
    if stat.S_ISLNK(st.st_mode) or not stat.S_ISDIR(st.st_mode):
        return False
    if os.geteuid() != 0:
        return True
    ids = _owner_ids(user)
    return st.st_uid in ((0,) + ((ids[0],) if ids else ())) and not st.st_mode & 0o022


def safe_open(path, user=None, mode='a'):
    """Opens a log file for writing without ever following a link or writing through a hard link, and hands it
    to the user it is for. Returns a file object, or None when the place is not safe."""
    path = os.path.abspath(path)
    if not _dir_ok(os.path.dirname(path), user):
        return None
    flags = os.O_WRONLY | os.O_CREAT | os.O_NOFOLLOW | os.O_CLOEXEC | (os.O_APPEND if mode == 'a' else os.O_TRUNC)
    try:
        fd = os.open(path, flags, 0o600)
    except OSError:
        return None
    st = os.fstat(fd)
    if not stat.S_ISREG(st.st_mode) or st.st_nlink != 1:
        os.close(fd); return None
    if os.geteuid() == 0:
        ids = _owner_ids(user)
        if st.st_uid not in (0,) + ((ids[0],) if ids else ()):
            os.close(fd); return None
        if ids:
            try: os.fchown(fd, ids[0], ids[1])
            except OSError: pass
    try: os.fchmod(fd, 0o600)
    except OSError: pass
    return os.fdopen(fd, mode)


def present(det):
    if 'cmd' in det:
        return bool(which(det['cmd']))
    return any(os.path.exists(f) for f in det.get('file', []))


def pkg_installed(p):
    try:
        r = subprocess.run(['dpkg-query', '-W', '-f=${db:Status-Abbrev}', p], capture_output=True, text=True, timeout=20)
        return r.stdout.strip().startswith('ii')
    except Exception:
        return False


_cand = {}


def candidate(p):
    if p in _cand and time.time() - _cand[p][0] < 300:
        return _cand[p][1]
    c = _candidate(p); _cand[p] = (time.time(), c); return c


def _candidate(p):
    todo = [q for t in TOOLS for q in t[2]] + ['zfs-dkms']
    if p not in todo:
        todo.append(p)
    try:
        r = subprocess.run(['apt-cache', 'policy'] + todo, capture_output=True, text=True, timeout=60)
        now, name, cand = time.time(), None, ''
        blocks = []
        for line in r.stdout.splitlines():
            if line and not line[0].isspace() and line.endswith(':'):
                if name: blocks.append((name, cand))
                name, cand = line[:-1], ''
            elif name and 'Candidate:' in line:
                cand = line.split('Candidate:', 1)[1].strip()
        if name: blocks.append((name, cand))
        for n, c in blocks:
            _cand[n] = (now, '' if c == '(none)' else c)
        if p in _cand:
            return _cand[p][1]
    except Exception:
        pass
    try:
        r = subprocess.run(['apt-cache', 'policy', p], capture_output=True, text=True, timeout=30)
        m = re.search(r'Candidate:\s*(\S+)', r.stdout)
        return '' if not m or m.group(1) == '(none)' else m.group(1)
    except Exception:
        return ''


TOOL_FILTER = None


def status(page=None):
    out = []
    for key, label, pkgs, pages, det, why in TOOLS:
        if page and page not in pages:
            continue
        if TOOL_FILTER and key != TOOL_FILTER:
            continue
        ok = present(det)
        pkg, note = '', ''
        if not ok:
            for p in pkgs:
                if candidate(p):
                    pkg = p; break
            if not pkg:
                note = 'not available in this computer\'s software sources' + (' (ZFS is in "contrib"; enable it in the software sources)' if key == 'zfs' else '')
        out.append({'key': key, 'label': label, 'installed': ok, 'package': pkg, 'packages': pkgs, 'pages': pages, 'why': why, 'note': note})
    return out


def missing(page=None):
    return [t for t in status(page) if not t['installed']]


# ---------------- simulation and NVIDIA check ----------------
def simulate(pkgs):
    r = subprocess.run(['apt-get', '-s', 'install', '--no-install-recommends'] + pkgs, capture_output=True, text=True, timeout=300,
                       env=dict(os.environ, LC_ALL='C'))
    inst = [l.split()[1] for l in r.stdout.splitlines() if l.startswith('Inst ')]
    remv = [l.split()[1] for l in r.stdout.splitlines() if l.startswith('Remv ')]
    return {'rc': r.returncode, 'install': inst, 'remove': remv, 'nvidia_remove': [p for p in remv if 'nvidia' in p.lower()],
            'out': r.stdout, 'err': r.stderr}


def nvidia_packages():
    r = subprocess.run(['dpkg-query', '-W', '-f=${db:Status-Abbrev} ${Package} ${Version}\n'], capture_output=True, text=True, timeout=60)
    out = []
    for l in r.stdout.splitlines():
        p = l.split()
        if len(p) >= 3 and p[0].startswith('ii') and p[1].startswith('nvidia'):
            out.append(p[1] + ' ' + p[2])
    return sorted(out)


def nvidia_check(before=None):
    lines, ok = [], True
    now = nvidia_packages()
    if before is None and not now and not which('nvidia-smi'):
        return True, ['No NVIDIA driver is installed on this computer, so there is nothing to check.']
    if before is not None:
        gone = [p for p in before if p not in now]
        if gone:
            ok = False; lines.append('PROBLEM: these NVIDIA packages are no longer installed: ' + ', '.join(gone))
        else:
            lines.append('All %d NVIDIA packages are still installed.' % len(before))
    if which('nvidia-smi'):
        r = subprocess.run(['nvidia-smi', '--query-gpu=name,driver_version', '--format=csv,noheader'], capture_output=True, text=True, timeout=30)
        if r.returncode == 0:
            lines.append('nvidia-smi OK: ' + r.stdout.strip().replace('\n', '; '))
        else:
            ok = False; lines.append('PROBLEM: nvidia-smi failed: ' + (r.stderr or r.stdout).strip()[:300])
    try:
        mods = open('/proc/modules').read()
        lines.append('NVIDIA kernel module is loaded.' if re.search(r'^nvidia ', mods, re.M) else 'Note: the NVIDIA kernel module is not loaded right now (normal if the driver is not in use).')
    except OSError:
        pass
    return ok, lines


# ---------------- progress ----------------
LOG_LINES = []


class Progress:
    def __init__(self, path=None, user=None):
        self.path, self.user = path, user
        if path:
            f = safe_open(path, user, 'w')
            if f: f.close()
            else: self.path = None

    def __call__(self, text):
        print(text, flush=True)
        LOG_LINES.append(text)
        if self.path:
            f = safe_open(self.path, self.user, 'a')
            if f:
                with f: f.write(text + '\n')


# ---------------- the root install ----------------
def root_install(user, page=None, jellyfin=False, homeassistant=False, progress=None, simulate_only=False, logdir=None):
    say = progress or Progress()
    if not simulate_only and os.geteuid() != 0:
        say('This step must run as administrator.'); return 1
    if not which('apt-get'):
        say('CyberNAS can install tools only on Debian-based systems (apt-get).'); return 1
    todo = missing(page)
    pkgs = [t['package'] for t in todo if t['package']]
    unavailable = [t for t in todo if not t['package']]
    say('CyberNAS: install %s' % ('what the %s page needs' % page if page else 'everything missing'))
    if todo:
        say('Missing: ' + ', '.join('%s%s' % (t['label'], ' (' + t['package'] + ')' if t['package'] else ' - ' + t['note']) for t in todo))
    else:
        say('Nothing is missing. All tools are already installed.')
    before_nv = nvidia_packages()
    apt_lines = []; apt_output = []; apt_failed = 0
    rc_final = 0
    summary = []
    if pkgs:
        if not simulate_only:
            say('[1/5] Refreshing the package list...')
            subprocess.run(['apt-get', 'update', '-q'], capture_output=True, text=True, timeout=900)
        say('[%s] Checking with apt-get -s what would be installed and removed...' % ('1/1' if simulate_only else '2/5'))
        if 'zfsutils-linux' in pkgs and candidate('zfs-dkms'):
            s = simulate(pkgs + ['zfs-dkms'])
            if s['rc'] == 0 and not s['remove']:
                pkgs = pkgs + ['zfs-dkms']
            else:
                say('The ZFS kernel module (zfs-dkms) can\'t be installed safely here, so only the ZFS tools will be installed.')
        sim = simulate(pkgs)
        say('Would install %d packages: %s' % (len(sim['install']), ', '.join(sim['install']) or 'none'))
        say('Would remove %d packages%s' % (len(sim['remove']), (': ' + ', '.join(sim['remove'])) if sim['remove'] else ''))
        if sim['nvidia_remove']:
            say('STOPPED: installing would REMOVE NVIDIA driver packages (%s). Nothing was changed.' % ', '.join(sim['nvidia_remove']))
            return 3
        if sim['remove']:
            say('STOPPED: installing would remove other packages (%s). CyberNAS never removes packages. Nothing was changed.' % ', '.join(sim['remove']))
            return 3
        if sim['rc'] != 0:
            say('STOPPED: apt could not plan the install:\n' + (sim['err'] or sim['out'])[-1500:]); return 4
        say('NVIDIA check: no NVIDIA package would be removed (%d NVIDIA packages installed now).' % len(before_nv))
        if simulate_only:
            return 0
        say('[3/5] Installing (nothing will be removed)...')
        env = dict(os.environ, LC_ALL='C', DEBIAN_FRONTEND='noninteractive')
        p = subprocess.Popen(['apt-get', 'install', '-y', '-q', '--no-remove', '--no-install-recommends', '-o', 'Dpkg::Options::=--force-confold'] + pkgs,
                             stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True, env=env)
        for line in p.stdout:
            line = line.rstrip()
            apt_lines.append(line)
            if line.startswith(('Setting up', 'Unpacking', 'E:', 'Removing')) or 'newly installed' in line:
                say('   ' + line[:200])
        rc = p.wait()
        apt_output.extend(apt_lines)
        if rc != 0:
            apt_failed = rc
            say('APT FAILED: apt-get could not finish installing (exit code %d). Some packages may be installed but not set up.' % rc)
            errs = [l for l in apt_lines if re.search(r'(^E:|error|Error|failed|Failed|dpkg: )', l)]
            for l in errs[-12:]:
                say('   ' + l[:220])
            if any('dpkg' in l for l in errs):
                say('   A package failed to set itself up (a dpkg error). The full apt output is in the install log.')
            rc_final = 5
    elif simulate_only:
        say('Nothing to install.')
        return 0
    say('[4/5] Checking what is installed now...')
    todo_keys = [x['key'] for x in todo]
    for t in status(page):
        if t['key'] in todo_keys:
            summary.append('%s %s' % ('OK     ' if t['installed'] else 'FAILED ', t['label'] + (' (' + t['package'] + ')' if t['package'] else '')))
    for t in unavailable:
        summary.append('SKIPPED %s: %s' % (t['label'], t['note']))
    if user:
        import grp as _g
        for grp, tool in (('docker', 'docker'), ('libvirt', 'virsh')):
            if not which(tool):
                continue
            try:
                members = _g.getgrnam(grp).gr_mem
            except KeyError:
                continue
            try:
                primary = _g.getgrgid(pwd.getpwnam(user).pw_gid).gr_name == grp
            except KeyError:
                primary = False
            if user in members or primary:
                summary.append('OK     %s is already in the "%s" group' % (user, grp))
            else:
                r = subprocess.run(['usermod', '-aG', grp, user], capture_output=True, text=True)
                summary.append(('OK     added %s to the "%s" group (log out and back in to use it)' % (user, grp)) if r.returncode == 0 else 'FAILED  could not add %s to %s: %s' % (user, grp, r.stderr.strip()))
    if which('zpool'):
        r = subprocess.run(['modprobe', '-n', 'zfs'], capture_output=True, text=True)
        if r.returncode == 0:
            summary.append('OK     ZFS kernel module is available')
        else:
            summary.append('NOTE   ZFS tools are installed but the ZFS kernel module is not available%s. ZFS pools won\'t work until it is built (this needs dkms and the kernel headers).' % (' (zfs-dkms is installed; see /var/lib/dkms)' if pkg_installed('zfs-dkms') else ''))
    for want, name, image, port in ((jellyfin, 'jellyfin', 'jellyfin/jellyfin:latest', 8096),
                                    (homeassistant, 'homeassistant', 'ghcr.io/home-assistant/home-assistant:stable', 8123)):
        if not want:
            continue
        if not which('docker'):
            summary.append('SKIPPED %s: Docker is not installed' % name); continue
        have = subprocess.run(['docker', 'ps', '-a', '--format', '{{.Names}}'], capture_output=True, text=True)
        if name in have.stdout.split():
            subprocess.run(['docker', 'start', name], capture_output=True)
            summary.append('OK     %s container already exists (started)' % name); continue
        say('Downloading and starting %s (this can take a while)...' % name)
        base = '/srv/cybernas/' + name
        if name == 'jellyfin':
            os.makedirs(base + '/config', exist_ok=True); os.makedirs(base + '/cache', exist_ok=True)
            vols = ['-v', base + '/config:/config', '-v', base + '/cache:/cache']
            extra = []
        else:
            os.makedirs(base, exist_ok=True)
            vols = ['-v', base + ':/config']; extra = ['-e', 'TZ=America/Chicago']
        r = subprocess.run(['docker', 'run', '-d', '--name', name, '--restart', 'unless-stopped', '--net', 'host'] + extra + vols + [image],
                           capture_output=True, text=True, timeout=3600)
        summary.append(('OK     %s is running on port %d' % (name, port)) if r.returncode == 0 else 'FAILED  %s: %s' % (name, (r.stderr or r.stdout).strip()[-300:]))
    say('[5/5] Checking the NVIDIA driver...')
    nv_ok, nv_lines = nvidia_check(before_nv)
    for l in nv_lines:
        say('   ' + l)
    say('')
    say('===== Summary =====')
    for l in summary or ['Nothing needed installing.']:
        say(l)
    say('NVIDIA driver: ' + ('OK' if nv_ok else 'PROBLEM - see above'))
    failed = any(l.startswith('FAILED') for l in summary) or not nv_ok or bool(rc_final)
    if apt_failed:
        bad = [l.split()[1].split(':')[0] for l in apt_output if 'dpkg: error processing package' in l]
        say('RESULT: FAILED - apt could not finish (exit code %d)%s. Everything listed OK above is installed; see the errors above.' % (apt_failed, (' while setting up ' + ', '.join(sorted(set(bad)))) if bad else ''))
    else:
        say('RESULT: ' + ('some things failed' if failed else 'success'))
    if not simulate_only:
        if not logdir and getattr(say, 'path', None):
            logdir = os.path.dirname(os.path.abspath(say.path))
        lp = write_log(apt_output, user, logdir)
        if lp: say('Install log: ' + lp)
    return 1 if failed else 0


def log_path(user):
    """Install log in the CyberNAS data folder (CYBERNAS_DATA), or the user's own data folder."""
    d = os.environ.get('CYBERNAS_DATA')
    if not d and user:
        try:
            home = pwd.getpwnam(user).pw_dir
            for cand in (os.path.join(home, '.local', 'share', 'cybernas'),):
                if os.path.isdir(cand): d = cand
        except KeyError:
            pass
    if not d:
        d = '/var/lib/cybernas' if os.path.isdir('/var/lib/cybernas') else None
    return d


def write_log(apt_output, user, logdir=None):
    import time as _t
    d = logdir or log_path(user)
    if not d or not _dir_ok(d, user): return None
    text = '\n'.join(LOG_LINES) + '\n\n===== full apt output =====\n' + '\n'.join(apt_output) + '\n'
    try:
        ld = os.path.join(d, 'install-logs')
        if not os.path.lexists(ld):
            os.mkdir(ld, 0o700)
            ids = _owner_ids(user) if os.geteuid() == 0 else None
            if ids: os.chown(ld, ids[0], ids[1], follow_symlinks=False)
        p = os.path.join(ld, 'install-%s.log' % _t.strftime('%Y%m%d-%H%M%S'))
        f = safe_open(p, user, 'w')
        if not f: return None
        with f: f.write(text)
        f = safe_open(os.path.join(d, 'install-last.log'), user, 'w')
        if f:
            with f: f.write(text)
        return p
    except OSError:
        return None


def cli(argv):
    ap = argparse.ArgumentParser(prog='cybernas install-missing', description='Install every tool CyberNAS features need (asks for sudo).')
    ap.add_argument('--simulate', action='store_true', help='only show what would be installed/removed and the NVIDIA check (no root needed)')
    ap.add_argument('--page', help='only what this page needs (disks, storage, shares, apps, media, homeassistant, vms, backups, network)')
    ap.add_argument('--jellyfin', action='store_true', help='also set up the Jellyfin server in Docker')
    ap.add_argument('--homeassistant', action='store_true', help='also set up Home Assistant in Docker')
    ap.add_argument('--yes', '-y', action='store_true', help='don\'t ask before installing')
    ap.add_argument('--tool', help=argparse.SUPPRESS)
    ap.add_argument('--root', action='store_true', help=argparse.SUPPRESS)
    ap.add_argument('--user', help=argparse.SUPPRESS)
    ap.add_argument('--progress', help=argparse.SUPPRESS)
    ap.add_argument('--logdir', help=argparse.SUPPRESS)
    a = ap.parse_args(argv)
    if a.user is not None and not (USER_RE.fullmatch(a.user) and _owner_ids(a.user)):
        print('Unknown user.'); return 2
    if a.page and a.page not in {p for t in TOOLS for p in t[3]}:
        print('No tools are listed for page "%s".' % a.page); return 2
    global TOOL_FILTER
    if a.tool:
        if a.tool not in [t[0] for t in TOOLS]:
            print('Unknown tool.'); return 2
        TOOL_FILTER = a.tool
    prog = Progress(a.progress, a.user)
    if a.simulate:
        return root_install(None, a.page, progress=prog, simulate_only=True)
    if a.root:
        if os.geteuid() != 0:
            print('The --root step must be started by pkexec or sudo.'); return 1
        return root_install(a.user, a.page, a.jellyfin, a.homeassistant, prog, logdir=a.logdir)
    user = os.environ.get('SUDO_USER') or pwd.getpwuid(os.getuid()).pw_name
    if os.geteuid() == 0:
        return root_install(user, a.page, a.jellyfin, a.homeassistant, prog, logdir=a.logdir)
    todo = missing(a.page)
    print('CyberNAS install-missing%s' % (' (page: %s)' % a.page if a.page else ''))
    if not todo and not (a.jellyfin or a.homeassistant):
        print('Nothing is missing. All tools are already installed.'); return 0
    for t in todo:
        print('  missing: %-32s %s' % (t['label'], t['package'] or t['note']))
    if not a.yes:
        if not sys.stdin.isatty():
            print('Run this in a terminal (over SSH use: ssh -t ...) so it can ask, or add --yes.'); return 2
        if input('Install these now? Nothing will be removed, and it stops if any NVIDIA package would be removed. [y/N] ').strip().lower() != 'y':
            print('Cancelled. Nothing was changed.'); return 0
        if not (a.jellyfin or a.homeassistant) and which('docker'):
            if input('Also set up the Jellyfin server in Docker? It is a big download. [y/N] ').strip().lower() == 'y': a.jellyfin = True
            if input('Also set up Home Assistant in Docker? It is a big download. [y/N] ').strip().lower() == 'y': a.homeassistant = True
    logdir = os.environ.get('CYBERNAS_DATA') or ''
    cmd = ['sudo', sys.executable, '-I', os.path.abspath(__file__), '--root', '--user', user] + (['--logdir', logdir] if logdir else []) + (['--page', a.page] if a.page else []) + \
          (['--jellyfin'] if a.jellyfin else []) + (['--homeassistant'] if a.homeassistant else [])
    print('Asking for the administrator password (sudo)...', flush=True)
    return subprocess.call(cmd)


if __name__ == '__main__':
    sys.exit(cli(sys.argv[1:]))
