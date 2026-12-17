"""Every CyberNAS page: what it shows (page_*) and what it can do (act_*). The web interface and the
desktop window both use these. Anything missing is detected and offered with a plain explanation."""
import glob, hashlib, ipaddress, json, os, re, secrets, shlex, shutil, socket, stat, time
from datetime import datetime
from . import core, installer, VERSION, DONATE_URL
from .core import run, jrun, which, admin, admin_script, human

PAGES = [('about', 'About'), ('dashboard', 'Dashboard'), ('disks', 'Disks & Health'), ('storage', 'Storage Pools'),
         ('snapshots', 'Snapshots'), ('shares', 'Shares'), ('files', 'Files & Streaming'), ('users', 'Users & Groups'),
         ('media', 'Jellyfin Media'), ('homeassistant', 'Home Assistant'), ('vms', 'Virtual Machines'),
         ('apps', 'Docker Apps'), ('backups', 'Backups & Sync'), ('alerts', 'Alerts & Logs'), ('services', 'Services'),
         ('network', 'Network'), ('repair', 'Repair'), ('updates', 'Updates'), ('settings', 'Settings')]


class Fail(Exception):
    pass


def missing(tool, package, why):
    return {'tool': tool, 'package': package, 'why': why}


def kv(title, items):
    return {'kind': 'kv', 'title': title, 'items': [[str(a), '' if b is None else str(b)] for a, b in items]}


def table(title, cols, rows, empty='Nothing here yet.'):
    return {'kind': 'table', 'title': title, 'cols': cols, 'rows': rows, 'empty': empty}


def note(text, level='info', title=''):
    return {'kind': 'note', 'title': title, 'text': text, 'level': level}


def ra(id, label, danger=False, **args):
    return {'id': id, 'label': label, 'danger': danger, 'args': args}


def action(id, label, help='', fields=(), danger=False, confirm=''):
    return {'id': id, 'label': label, 'help': help, 'fields': list(fields), 'danger': danger, 'confirm': confirm}


def field(name, label, type='text', default='', options=None, placeholder=''):
    return {'name': name, 'label': label, 'type': type, 'default': default, 'options': options or [], 'placeholder': placeholder}


def safe_name(s, what='name'):
    s = (s or '').strip()
    if not re.fullmatch(r'[A-Za-z0-9][A-Za-z0-9._-]{0,31}', s):
        raise Fail('Please use a %s of letters, numbers, dot, dash or underscore (no spaces).' % what)
    return s


def safe_path(p, must_exist=True):
    p = (p or '').strip() if isinstance(p, str) else ''
    if not p or core.has_ctrl(p):
        raise Fail('Please type a folder (no line breaks or control characters).')
    p = os.path.realpath(os.path.expanduser(p))
    if not p or p == '/' or (must_exist and not os.path.exists(p)):
        raise Fail('That folder does not exist: %s' % core.clean(p))
    return p


# Folders CyberNAS will never share, hand out, mirror into, restore over or change permissions on: the
# operating system itself. (Reading them for a backup or snapshot is still allowed.)
SYSTEM_TREES = ('/bin', '/boot', '/dev', '/etc', '/lib', '/lib32', '/lib64', '/libx32', '/proc', '/root', '/run', '/sbin', '/sys',
                '/usr', '/var/lib', '/var/log', '/var/cache', '/var/spool', '/var/backups', '/snap', '/opt/cybernas')
SYSTEM_EXACT = ('/', '/home', '/media', '/mnt', '/srv', '/var', '/opt', '/tmp', '/var/tmp')
SYSTEM_OK = ('/run/media/', '/var/lib/cybernas/')


def is_system_path(p):
    p = os.path.realpath(p)
    if any((p + '/').startswith(ok) and p + '/' != ok for ok in SYSTEM_OK):
        return False
    if p in SYSTEM_EXACT:
        return True
    return any(p == t or p.startswith(t + '/') for t in SYSTEM_TREES)


def not_system(p, what='That folder'):
    if is_system_path(p):
        raise Fail('%s (%s) is part of the operating system, so CyberNAS will not use it for this. Pick a data folder instead.' % (what, core.clean(p)))
    return p


def plain_path(p, what='folder'):
    """Paths written into config files (smb.conf, exports, Docker -v): no characters that could start a new line,
    a line continuation or another option."""
    if re.search(r'[\x00-\x1f\x7f\\"]', p):
        raise Fail('The %s name has a character CyberNAS can\'t put in a config file safely (line break, backslash or quote). Rename it first.' % what)
    return p


CONTAINER_RE = re.compile(r'[A-Za-z0-9][A-Za-z0-9_.-]{0,127}')


# ======================= dashboard =======================
_prev = {}


def cpu_pct():
    with open('/proc/stat') as f:
        v = [int(x) for x in f.readline().split()[1:]]
    idle, tot = v[3] + v[4], sum(v)
    p = _prev.get('cpu')
    _prev['cpu'] = (idle, tot)
    if not p or tot == p[1]:
        time.sleep(0.2); return cpu_pct()
    return round(100 * (1 - (idle - p[0]) / (tot - p[1])), 1)


def mem():
    m = {}
    with open('/proc/meminfo') as f:
        for l in f:
            k, v = l.split(':'); m[k] = int(v.split()[0]) * 1024
    used = m['MemTotal'] - m['MemAvailable']
    return used, m['MemTotal'], m.get('SwapTotal', 0) - m.get('SwapFree', 0), m.get('SwapTotal', 0)


def net_rates():
    now = time.time(); cur = {}
    with open('/proc/net/dev') as f:
        for l in f.readlines()[2:]:
            name, rest = l.split(':', 1); v = rest.split(); name = name.strip()
            if name == 'lo' or name.startswith(('veth', 'br-', 'docker', 'lxcbr', 'virbr')):
                continue
            cur[name] = (int(v[0]), int(v[8]))
    p = _prev.get('net'); _prev['net'] = (now, cur)
    out = []
    for n, (rx, tx) in cur.items():
        if p and n in p[1] and now > p[0]:
            dt = now - p[0]; out.append((n, (rx - p[1][n][0]) / dt, (tx - p[1][n][1]) / dt))
        else:
            out.append((n, 0, 0))
    return out


def temps():
    out = []
    for d in glob.glob('/sys/class/hwmon/hwmon*'):
        try:
            name = open(d + '/name').read().strip()
        except OSError:
            continue
        for t in sorted(glob.glob(d + '/temp*_input'))[:6]:
            try:
                c = int(open(t).read()) / 1000
            except (OSError, ValueError):
                continue
            lab = t.replace('_input', '_label')
            label = open(lab).read().strip() if os.path.exists(lab) else os.path.basename(t)[:-6]
            if 0 < c < 150:
                out.append((name, label, c))
    return out


def lan_ips():
    r = run(['ip', '-4', '-j', 'addr'])
    ips = []
    try:
        for i in json.loads(r.out):
            if i['ifname'] == 'lo' or i['ifname'].startswith(('docker', 'br-', 'lxcbr', 'virbr', 'veth')):
                continue
            for a in i.get('addr_info', []):
                ips.append((i['ifname'], a['local']))
    except (ValueError, KeyError):
        pass
    return ips


def mounts():
    d = jrun(['findmnt', '-J', '-b', '-o', 'TARGET,SOURCE,FSTYPE,SIZE,USED,AVAIL,USE%', '-t', 'btrfs,ext4,xfs,zfs,vfat,exfat,ntfs,ntfs3,f2fs,nfs,nfs4,cifs'])
    seen, out = set(), []
    for fs in (d or {}).get('filesystems', []):
        stack = [fs]
        while stack:
            f = stack.pop(); stack.extend(f.get('children', []))
            src = (f.get('source') or '').split('[')[0]
            if src in seen or f['target'].startswith(('/snap', '/var/lib/docker', '/boot')):
                continue
            seen.add(src); out.append(f)
    return out


def page_dashboard():
    c = cpu_pct(); u, t, su, st = mem()
    try:
        load = open('/proc/loadavg').read().split()[:3]
        up = float(open('/proc/uptime').read().split()[0])
    except OSError:
        load, up = ['?'] * 3, 0
    bars = [{'label': 'Processor (CPU)', 'pct': c, 'detail': '%s%% busy, load %s' % (c, ' / '.join(load))},
            {'label': 'Memory (RAM)', 'pct': round(100 * u / t, 1), 'detail': '%s of %s used' % (human(u), human(t))}]
    if st:
        bars.append({'label': 'Swap', 'pct': round(100 * su / st, 1), 'detail': '%s of %s' % (human(su), human(st))})
    for m in mounts():
        size = int(m.get('size') or 0)
        if size:
            bars.append({'label': 'Disk ' + m['target'], 'pct': round(100 * int(m.get('used') or 0) / size, 1),
                         'detail': '%s free of %s (%s)' % (human(m.get('avail')), human(size), m.get('fstype'))})
    tl = temps()
    hot = max([x[2] for x in tl], default=0)
    secs = [{'kind': 'bars', 'title': 'Right now', 'items': bars},
            kv('This computer', [('Name', socket.gethostname()), ('Up for', '%dd %dh %dm' % (up // 86400, up % 86400 // 3600, up % 3600 // 60)),
                                 ('Web interface', ', '.join('http://%s:%s' % (ip, core.load()['port']) for _, ip in lan_ips()) or 'no network'),
                                 ('Hottest sensor', '%.0f\u00b0C' % hot if tl else 'no sensors found'), ('CyberNAS', VERSION)]),
            table('Network traffic', ['Connection', 'Download', 'Upload'], [[n, human(rx) + '/s', human(tx) + '/s'] for n, rx, tx in net_rates()]),
            table('Temperatures', ['Chip', 'Sensor', 'Temperature'], [[a, b, '%.0f\u00b0C' % c] for a, b, c in tl[:16]], 'No temperature sensors found.')]
    al = alerts()
    if al:
        secs.insert(0, note(' \u2022 '.join(a['text'] for a in al[:4]), 'warn', 'Needs a look'))
    return {'title': 'Dashboard', 'intro': 'Live view of this NAS. It updates every few seconds.', 'refresh': 3, 'sections': secs}


# ======================= disks =======================
def disks():
    d = jrun(['lsblk', '-J', '-b', '-o', 'NAME,PATH,SIZE,TYPE,MODEL,SERIAL,FSTYPE,MOUNTPOINTS,ROTA,TRAN,LABEL'])
    return [x for x in (d or {}).get('blockdevices', []) if x.get('type') == 'disk' and not x['name'].startswith(('zram', 'ram'))]


_udisks = {'t': 0, 'drives': {}}


def _ud_get(path, iface, prop):
    r = run(['gdbus', 'call', '--system', '--dest', 'org.freedesktop.UDisks2', '--object-path', path,
             '--method', 'org.freedesktop.DBus.Properties.Get', iface, prop], 10)
    return r.out.strip() if r.ok else None


def udisks_health():
    """Drive health that the system already knows (udisks2), readable without the admin password.
    Returns {serial: {...}}. Empty if udisks2 or gdbus isn't there."""
    if time.time() - _udisks['t'] < 60:
        return _udisks['drives']
    out = {}
    if which('gdbus'):
        r = run(['gdbus', 'introspect', '--system', '--dest', 'org.freedesktop.UDisks2', '--object-path', '/org/freedesktop/UDisks2/drives'], 10)
        for name in re.findall(r'node\s+(\S+)\s*\{', r.out) if r.ok else []:
            p = '/org/freedesktop/UDisks2/drives/' + name
            m = re.search(r"<'(.*)'>", _ud_get(p, 'org.freedesktop.UDisks2.Drive', 'Serial') or '')
            if not m or not m.group(1):
                continue
            info = {}
            fail = _ud_get(p, 'org.freedesktop.UDisks2.Drive.Ata', 'SmartFailing')
            if fail is not None:
                info['state'] = 'FAILING' if 'true' in fail else 'Healthy'
                t = _ud_get(p, 'org.freedesktop.UDisks2.Drive.Ata', 'SmartTemperature') or ''
                h = _ud_get(p, 'org.freedesktop.UDisks2.Drive.Ata', 'SmartPowerOnSeconds') or ''
                mt, mh = re.search(r'<([\d.]+)', t), re.search(r'uint64 (\d+)', h)
                if mt and float(mt.group(1)) > 0: info['temp'] = round(float(mt.group(1)) - 273.15)
                if mh: info['hours'] = int(mh.group(1)) // 3600
            else:
                warn = _ud_get(p, 'org.freedesktop.UDisks2.NVMe.Controller', 'SmartCriticalWarning')
                if warn is not None:
                    info['state'] = 'Healthy' if '[]' in warn else 'WARNING'
                    t = _ud_get(p, 'org.freedesktop.UDisks2.NVMe.Controller', 'SmartTemperature') or ''
                    h = _ud_get(p, 'org.freedesktop.UDisks2.NVMe.Controller', 'SmartPowerOnHours') or ''
                    mt, mh = re.search(r'uint16 (\d+)', t), re.search(r'uint64 (\d+)', h)
                    if mt and int(mt.group(1)) > 0: info['temp'] = int(mt.group(1)) - 273
                    if mh: info['hours'] = int(mh.group(1))
            if info:
                out[m.group(1)] = info
    _udisks.update(t=time.time(), drives=out)
    return out


def smart(dev, serial=''):
    if not which('smartctl'):
        u = udisks_health().get(serial or '')
        return dict(u, source='udisks') if u else None
    r = run(['smartctl', '-j', '-H', '-A', dev], 30)
    try:
        j = json.loads(r.out)
    except ValueError:
        j = {}
    if 'smart_status' not in j:
        u = udisks_health().get(serial or '')
        if u: return dict(u, source='udisks')
        return {'state': 'needs admin to read'}
    ok = j.get('smart_status', {}).get('passed')
    return {'state': 'Healthy' if ok else ('FAILING' if ok is False else 'unknown'), 'temp': j.get('temperature', {}).get('current'),
            'hours': j.get('power_on_time', {}).get('hours')}


def in_use(dev):
    """True if the disk or any of its partitions is mounted, swap, or part of a pool."""
    d = jrun(['lsblk', '-J', '-o', 'NAME,MOUNTPOINTS,FSTYPE', dev]) or {}
    stack = list(d.get('blockdevices', []))
    while stack:
        x = stack.pop(); stack.extend(x.get('children', []))
        if any(x.get('mountpoints') or []) or (x.get('fstype') or '') in ('swap', 'linux_raid_member', 'zfs_member', 'LVM2_member', 'crypto_LUKS'):
            return True
    return False


def page_disks():
    rows, miss = [], []
    if not which('smartctl'):
        if udisks_health():
            miss.append(missing('smartctl', 'smartmontools', 'Health, temperature and power-on hours below come from the system\'s own drive monitor (udisks2). Installing smartmontools adds full SMART reports and self-tests.'))
        else:
            miss.append(missing('smartctl', 'smartmontools', 'Reads each drive\'s built-in health report (SMART) so CyberNAS can warn you before a drive dies.'))
    for d in disks():
        s = smart(d['path'], d.get('serial') or '') or {}
        parts = []
        stack = list(d.get('children', []))
        while stack:
            p = stack.pop(); stack.extend(p.get('children', []))
            mp = ', '.join(m for m in (p.get('mountpoints') or []) if m)
            parts.append('%s %s%s' % (p['name'], p.get('fstype') or '', (' at ' + mp) if mp else ''))
        rows.append({'cells': [d['path'], d.get('model') or '', human(d['size']), ('HDD' if d.get('rota') else 'SSD') + (' / ' + d['tran'] if d.get('tran') else ''),
                               s.get('state', 'install smartmontools' if not which('smartctl') else 'n/a'),
                               ('%s\u00b0C' % s['temp']) if s.get('temp') else '', ('%s h' % s['hours']) if s.get('hours') else '',
                               '; '.join(parts) or 'empty (no partitions)', 'in use' if in_use(d['path']) else 'free'],
                     'actions': [ra('smart_test', 'Quick health test', dev=d['path']), ra('smart_report', 'Full health report', dev=d['path'])]})
    return {'title': 'Disks & Health', 'intro': 'Every drive in this computer, its health and what is on it. "In use" drives are never offered for new pools.',
            'sections': [table('Drives', ['Drive', 'Model', 'Size', 'Kind', 'Health', 'Temp', 'Power-on', 'Partitions', 'Status'], rows)],
            'missing': miss, 'actions': [action('identify', 'Blink / identify a drive (reads it for 20 seconds)', fields=[field('dev', 'Drive', 'select', options=[d['path'] for d in disks()])])]}


def act_disks(id, a):
    dev = a.get('dev', '')
    if dev not in [d['path'] for d in disks()]:
        raise Fail('Unknown drive.')
    if id == 'smart_test':
        if not which('smartctl'): raise Fail('Install smartmontools first (see "Missing tools" above).')
        r = admin(['smartctl', '-t', 'short', dev], 'Start a 2-minute health self-test on %s' % dev)
        return r.text()
    if id == 'smart_report':
        if which('smartctl'):
            rr = run(['smartctl', '-a', dev], 60)
            if rr.ok and 'Permission denied' not in rr.text():
                return rr.text()
        d = [x for x in disks() if x['path'] == dev][0]
        u = udisks_health().get(d.get('serial') or '')
        if u:
            why = 'smartctl needs the admin password' if which('smartctl') else "smartmontools isn't installed"
            return ('%s, so this is the short report from the system\'s own drive monitor (udisks2):\n' % why) + '\n'.join(
                '%s: %s' % (k, v) for k, v in [('Drive', dev), ('Model', d.get('model')), ('Health', u.get('state')),
                                              ('Temperature', '%s C' % u['temp'] if u.get('temp') else 'n/a'), ('Power-on hours', u.get('hours', 'n/a'))])
        if not which('smartctl'): raise Fail('Install smartmontools first.')
        return admin(['smartctl', '-a', dev], 'Read the full health report of %s' % dev).text()
    if id == 'identify':
        r = admin(['dd', 'if=' + dev, 'of=/dev/null', 'bs=1M', 'count=4000', 'iflag=direct', 'status=none'], 'Read %s for a few seconds so its activity light blinks' % dev, 60)
        return 'Done. The drive whose light was busy is %s.' % dev
    raise Fail('Unknown action')


# ======================= storage pools =======================
def btrfs_pools():
    out = []
    for m in mounts():
        if m.get('fstype') == 'btrfs':
            r = run(['btrfs', 'filesystem', 'df', m['target']])
            out.append({'mount': m['target'], 'source': m['source'], 'size': m.get('size'), 'used': m.get('used'), 'profile': ' '.join(l.split(':')[0] for l in r.out.splitlines() if l.startswith('Data'))})
    return out


def md_arrays():
    try:
        txt = open('/proc/mdstat').read()
    except OSError:
        return []
    out = []
    for l in txt.splitlines():
        m = re.match(r'(md\S+) : (\S+) (\S+)? ?(.*)', l)
        if m:
            out.append({'name': m.group(1), 'state': m.group(2), 'level': m.group(3) or '', 'devices': m.group(4)})
    for a in out:
        mm = re.search(re.escape(a['name']) + r' :.*?\n.*?\[([U_]+)\]', txt)
        a['health'] = 'DEGRADED' if mm and '_' in mm.group(1) else 'healthy'
    return out


def zpools():
    if not which('zpool'):
        return []
    r = run(['zpool', 'list', '-H', '-o', 'name,size,alloc,free,health'])
    return [dict(zip(['name', 'size', 'alloc', 'free', 'health'], l.split('\t'))) for l in r.out.splitlines() if l.strip()]


def free_disks():
    return [d['path'] for d in disks() if not in_use(d['path'])]


def practice_dir():
    return core.path('practice')


def practice_images(size_mb):
    """Makes (or resizes) the two practice image files as this account, never through a link."""
    pd = practice_dir(); os.makedirs(pd, mode=0o700, exist_ok=True)
    st = os.lstat(pd)
    if not os.path.isdir(pd) or os.path.islink(pd) or st.st_uid != os.getuid():
        raise Fail('The practice folder %s is not a plain folder of this account.' % pd)
    pd = os.path.realpath(pd); imgs = []
    for i in (1, 2):
        p = os.path.join(pd, 'disk%d.img' % i)
        try:
            fd = os.open(p, os.O_WRONLY | os.O_CREAT | os.O_NOFOLLOW | os.O_CLOEXEC, 0o600)
        except OSError:
            raise Fail('%s is not a plain file (it may be a link), so the practice pool was not made.' % p)
        try:
            if not stat.S_ISREG(os.fstat(fd).st_mode): raise Fail('%s is not a plain file.' % p)
            os.ftruncate(fd, size_mb * 1024 * 1024)
        finally:
            os.close(fd)
        imgs.append(p)
    return imgs, os.path.join(pd, 'mnt')


def page_storage():
    miss = []
    if not which('mkfs.btrfs'): miss.append(missing('mkfs.btrfs', 'btrfs-progs', 'Creates and repairs btrfs pools (snapshots, checksums, RAID1).'))
    if not which('mdadm'): miss.append(missing('mdadm', 'mdadm', 'Classic Linux software RAID (RAID 0/1/5/6/10) for any filesystem.'))
    if not which('zpool'): miss.append(missing('zpool', 'zfsutils-linux', 'ZFS pools (optional; needs the ZFS kernel module, which takes a while to build).'))
    bp = btrfs_pools()
    secs = [table('btrfs pools', ['Mounted at', 'Device', 'Used', 'Size', 'Layout'],
                  [{'cells': [p['mount'], p['source'], human(p['used']), human(p['size']), p['profile']],
                    'actions': [ra('scrub', 'Scrub (check every block)', mount=p['mount']), ra('scrub_status', 'Scrub status', mount=p['mount']),
                                ra('usage', 'Detailed usage', mount=p['mount']), ra('balance', 'Rebalance', mount=p['mount'])]} for p in bp]),
            table('RAID arrays (mdadm)', ['Array', 'State', 'Level', 'Health', 'Members'],
                  [{'cells': [a['name'], a['state'], a['level'], a['health'], a['devices']], 'actions': [ra('md_detail', 'Details', name=a['name']), ra('md_check', 'Check (scrub)', name=a['name'])]} for a in md_arrays()],
                  'No RAID arrays.' if which('mdadm') else 'mdadm is not installed.'),
            table('ZFS pools', ['Pool', 'Size', 'Used', 'Free', 'Health'],
                  [{'cells': [z['name'], z['size'], z['alloc'], z['free'], z['health']], 'actions': [ra('zscrub', 'Scrub', name=z['name']), ra('zstatus', 'Status', name=z['name'])]} for z in zpools()],
                  'No ZFS pools.' if which('zpool') else 'ZFS is not installed (optional).')]
    if not which('losetup'):
        miss.append(missing('losetup', 'mount', 'The practice pool uses loopback files, which need losetup.'))
    pr = []
    if os.path.isdir(practice_dir()):
        for d in sorted(os.listdir(practice_dir())):
            if d.endswith('.img'):
                pr.append([d, human(os.path.getsize(os.path.join(practice_dir(), d)))])
    secs.append(table('Practice pool files (safe, loopback)', ['Image file', 'Size'], pr, 'None. Use "Practice pool" to try pool steps without touching real drives.'))
    fd = free_disks()
    secs.append(note('Drives free for a new pool: %s' % (', '.join(fd) if fd else 'none (every drive is in use, which is normal on a single-drive computer).'), 'info'))
    acts = [action('create_btrfs', 'Create a btrfs pool', 'Erases the chosen drives and makes one pool. Only free (unused) drives are listed.',
                   [field('devs', 'Drives (pick 1 or more)', 'multiselect', options=fd), field('profile', 'Layout', 'select', 'raid1', ['single', 'raid0', 'raid1', 'raid10', 'raid1c3']),
                    field('label', 'Pool name', placeholder='tank')], danger=True, confirm='This erases everything on the chosen drives.'),
            action('create_md', 'Create a RAID array (mdadm)', 'Builds a classic RAID array from free drives, then formats it ext4.',
                   [field('devs', 'Drives', 'multiselect', options=fd), field('level', 'RAID level', 'select', '1', ['0', '1', '5', '6', '10']), field('label', 'Name', placeholder='md0')],
                   danger=True, confirm='This erases everything on the chosen drives.'),
            action('expand_btrfs', 'Expand a btrfs pool (add a drive)', fields=[field('mount', 'Pool', 'select', options=[p['mount'] for p in bp]), field('dev', 'New drive', 'select', options=fd)],
                   danger=True, confirm='The new drive will be erased and added to the pool.'),
            action('repair_md', 'Repair a RAID array (re-add a replaced drive)', fields=[field('name', 'Array', 'select', options=[a['name'] for a in md_arrays()]), field('dev', 'Replacement drive', 'select', options=fd)], danger=True, confirm='The replacement drive will be erased.'),
            action('practice_create', 'Practice pool (loopback files, no real drives)', 'Makes 2 small image files, joins them as a btrfs RAID1 pool and mounts it, so you can try scrub, snapshots and repair safely.',
                   [field('size', 'Size of each file (MB)', 'number', '512')]),
            action('practice_remove', 'Remove the practice pool', 'Unmounts it and deletes the image files.')]
    return {'title': 'Storage Pools', 'intro': 'Pools join drives together into one big, protected space. Create, expand, scrub (check) and repair them here.', 'sections': secs, 'missing': miss, 'actions': acts}


def _check_free(devs):
    fd = free_disks()
    for d in devs:
        if d not in fd:
            raise Fail('%s is in use or unknown, so CyberNAS will not touch it.' % d)


def act_storage(id, a):
    mounts_ok = [p['mount'] for p in btrfs_pools()]
    if id in ('scrub', 'scrub_status', 'usage', 'balance'):
        m = a.get('mount')
        if m not in mounts_ok: raise Fail('Unknown pool.')
        if id == 'scrub': return admin(['btrfs', 'scrub', 'start', m], 'Start a scrub (checks every block) on %s' % m).text() or 'Scrub started. Check "Scrub status" later.'
        if id == 'scrub_status':
            r = run(['btrfs', 'scrub', 'status', m])
            return r.text() if r.ok else admin(['btrfs', 'scrub', 'status', m], 'Read scrub status of %s' % m).text()
        if id == 'usage':
            r = run(['btrfs', 'filesystem', 'usage', m])
            return r.text() if r.ok and 'ERROR' not in r.text() else admin(['btrfs', 'filesystem', 'usage', m], 'Read detailed usage of %s' % m).text()
        if id == 'balance': return admin(['btrfs', 'balance', 'start', '-dusage=50', '-musage=50', m], 'Rebalance half-empty chunks on %s' % m, 7200).text()
    if id in ('md_detail', 'md_check', 'repair_md'):
        n = a.get('name', '')
        if not re.fullmatch(r'md[A-Za-z0-9_]{1,32}', n or '') or n not in [x['name'] for x in md_arrays()]: raise Fail('Unknown array.')
        if id == 'md_detail': return admin(['mdadm', '--detail', '/dev/' + n], 'Show details of /dev/%s' % n).text()
        if id == 'md_check': return admin(['sh', '-c', 'echo check > /sys/block/%s/md/sync_action' % n], 'Start a check of /dev/%s' % n).text() or 'Check started.'
        _check_free([a.get('dev')])
        return admin(['mdadm', '--manage', '/dev/' + n, '--add', a['dev']], 'Add %s to /dev/%s and rebuild' % (a['dev'], n)).text() or 'Rebuild started.'
    if id in ('zscrub', 'zstatus'):
        n = a.get('name', '')
        if n not in [z['name'] for z in zpools()]: raise Fail('Unknown pool.')
        return (run(['zpool', 'status', n]) if id == 'zstatus' else admin(['zpool', 'scrub', n], 'Scrub ZFS pool %s' % n)).text() or 'Scrub started.'
    if id == 'create_btrfs':
        devs = a.get('devs') or []
        if not devs: raise Fail('Pick at least one drive.')
        _check_free(devs); label = safe_name(a.get('label') or 'tank', 'pool name'); prof = a.get('profile', 'single')
        if prof not in ('single', 'raid0', 'raid1', 'raid10', 'raid1c3'): raise Fail('Unknown layout.')
        mp = '/srv/cybernas/' + label
        return admin_script(['mkfs.btrfs -f -L %s -d %s -m %s %s' % (label, prof, 'raid1' if len(devs) > 1 and prof != 'single' else 'dup', ' '.join(map(shlex.quote, devs))),
                             'mkdir -p %s' % mp, 'mount -o compress=zstd LABEL=%s %s' % (label, mp),
                             'grep -q "LABEL=%s " /etc/fstab || echo "LABEL=%s %s btrfs compress=zstd,nofail 0 0" >> /etc/fstab' % (label, label, mp)],
                            'Erase %s and create btrfs pool "%s" (%s) mounted at %s' % (', '.join(devs), label, prof, mp), 3600).text() or 'Pool created at ' + mp
    if id == 'create_md':
        devs = a.get('devs') or []; lvl = a.get('level', '1')
        need = {'0': 2, '1': 2, '5': 3, '6': 4, '10': 4}.get(lvl)
        if not need: raise Fail('Unknown RAID level.')
        if len(devs) < need: raise Fail('RAID %s needs at least %d drives.' % (lvl, need))
        _check_free(devs); name = safe_name(a.get('label') or 'md0')
        mp = '/srv/cybernas/' + name
        return admin_script(['mdadm --create /dev/md/%s --run --level=%s --raid-devices=%d %s' % (name, lvl, len(devs), ' '.join(map(shlex.quote, devs))),
                             'mkfs.ext4 -F -L %s /dev/md/%s' % (name, name), 'mkdir -p %s' % mp, 'mount /dev/md/%s %s' % (name, mp),
                             'mdadm --detail --scan > /etc/mdadm/mdadm.conf.cybernas'],
                            'Erase %s and build RAID %s "%s" at %s' % (', '.join(devs), lvl, name, mp), 3600).text() or 'Array created.'
    if id == 'expand_btrfs':
        m = a.get('mount')
        if m not in mounts_ok: raise Fail('Unknown pool.')
        _check_free([a.get('dev')])
        return admin(['btrfs', 'device', 'add', '-f', a['dev'], m], 'Erase %s and add it to the pool at %s' % (a['dev'], m)).text() or 'Drive added. Run "Rebalance" to spread data onto it.'
    if id == 'practice_create':
        size = max(256, min(4096, int(a.get('size') or 512)))
        imgs, mnt = practice_images(size)
        q = shlex.quote
        # The image files are made here, as this account. The admin step checks that each loop device really is
        # backed by that plain file (not a link to a real drive) before formatting anything.
        def attach(var, img):
            return ['%s=$(losetup -f --show %s)' % (var, q(img)),
                    'B=$(cat /sys/block/$(basename "$%s")/loop/backing_file)' % var,
                    'if [ "$B" != %s ] || [ ! -f "$B" ] || [ -L "$B" ]; then losetup -d "$%s"; echo "%s is not a plain image file, so nothing was formatted."; exit 1; fi' % (q(img), var, os.path.basename(img))]
        return admin_script(['for f in %s %s; do if [ ! -f "$f" ] || [ -L "$f" ]; then echo "Practice image $f is not a plain file; stopped."; exit 1; fi; done' % (q(imgs[0]), q(imgs[1]))]
                            + attach('L1', imgs[0]) + attach('L2', imgs[1]) +
                            ['mkfs.btrfs -f -L cnpractice -d raid1 -m raid1 "$L1" "$L2"', 'mkdir -p %s' % q(mnt), 'mount "$L1" %s' % q(mnt),
                             'chown %d %s' % (os.getuid(), q(mnt)), 'echo "Practice pool mounted at %s using $L1 $L2"' % mnt],
                            'Create a practice btrfs RAID1 pool from two %d MB image files (no real drives touched)' % size).text()
    if id == 'practice_remove':
        pd = practice_dir(); mnt = os.path.join(pd, 'mnt')
        return admin_script(['umount %s 2>/dev/null || true' % shlex.quote(mnt),
                             'for l in $(losetup -j %s -O NAME -n) $(losetup -j %s -O NAME -n); do losetup -d $l; done' % (shlex.quote(pd + '/disk1.img'), shlex.quote(pd + '/disk2.img')),
                             'rm -f %s/disk1.img %s/disk2.img' % (shlex.quote(pd), shlex.quote(pd)), 'rmdir %s 2>/dev/null || true' % shlex.quote(mnt), 'echo Practice pool removed'],
                            'Remove the practice pool and its image files').text()
    raise Fail('Unknown action')


# ======================= snapshots =======================
def snap_root():
    return core.path('snapshots')


def is_subvol(p):
    try:
        return os.stat(p).st_ino == 256 and run(['stat', '-f', '-c', '%T', p]).out.strip() == 'btrfs'
    except OSError:
        return False


def snap_targets():
    c = core.load(); t = [c['share_root']]
    for j in c.get('backups', []):
        if j.get('snapshot') and os.path.isdir(j.get('src', '')): t.append(j['src'])
    return list(dict.fromkeys(t))


def snapshots():
    out = []
    root = snap_root()
    if os.path.isdir(root):
        for n in sorted(os.listdir(root), reverse=True):
            p = os.path.join(root, n)
            try:
                meta = json.load(open(os.path.join(root, '.' + n + '.json')))
            except (OSError, ValueError):
                meta = {}
            out.append({'name': n, 'path': p, 'kind': 'btrfs' if is_subvol(p) else 'copy', 'source': meta.get('source', '?'), 'note': meta.get('note', '')})
    return out


def make_snapshot(src, note_=''):
    src = safe_path(src)
    root = snap_root(); os.makedirs(root, exist_ok=True)
    name = '%s_%s' % (os.path.basename(src.rstrip('/')) or 'root', datetime.now().strftime('%Y-%m-%d_%H%M%S'))
    dest = os.path.join(root, name)
    if is_subvol(src) and run(['stat', '-f', '-c', '%T', root]).out.strip() == 'btrfs':
        r = run(['btrfs', 'subvolume', 'snapshot', '-r', src, dest])
        if not r.ok:
            r = admin(['btrfs', 'subvolume', 'snapshot', '-r', src, dest], 'Take an instant read-only snapshot of %s' % src)
        kind = 'btrfs (instant, read-only)'
    else:
        prev = [s['path'] for s in snapshots() if s['source'] == src and s['kind'] == 'copy']
        args = ['rsync', '-a', '--delete'] + (['--link-dest=' + prev[0]] if prev else []) + [src.rstrip('/') + '/', dest + '/']
        r = run(args, 7200); kind = 'copy (unchanged files are hard-linked, so it takes little space)'
    if not r.ok:
        raise Fail('Snapshot failed: ' + r.text()[-400:])
    json.dump({'source': src, 'note': note_, 'time': time.time()}, open(os.path.join(root, '.' + name + '.json'), 'w'))
    core.log('snapshot %s of %s' % (name, src))
    prune(src)
    return 'Snapshot "%s" saved (%s).' % (name, kind)


def delete_snapshot(name):
    s = [x for x in snapshots() if x['name'] == name]
    if not s: raise Fail('Unknown snapshot.')
    p = s[0]['path']
    if s[0]['kind'] == 'btrfs':
        r = run(['btrfs', 'subvolume', 'delete', p])
        if not r.ok and run(['btrfs', 'property', 'set', '-ts', p, 'ro', 'false']).ok:   # owner can unlock and remove it without admin
            try: shutil.rmtree(p); r = core.Result(0, 'deleted', '')
            except OSError: pass
        if not r.ok:
            r = admin(['btrfs', 'subvolume', 'delete', p], 'Delete snapshot %s' % name)
    else:
        shutil.rmtree(p); r = core.Result(0, 'deleted', '')
    try: os.remove(os.path.join(snap_root(), '.' + name + '.json'))
    except OSError: pass
    core.log('deleted snapshot ' + name)
    return 'Snapshot %s deleted.' % name


def prune(src):
    keep = int(core.load().get('snap_keep', 14))
    old = [s for s in snapshots() if s['source'] == src][keep:]
    for s in old:
        try: delete_snapshot(s['name'])
        except Exception as e: core.log('prune failed %s: %s' % (s['name'], e), 'warn')


def page_snapshots():
    rows = [{'cells': [s['name'], s['kind'], s['source'], s['note']],
             'actions': [ra('browse', 'What\'s inside', name=s['name']), ra('restore', 'Restore (copy back to a new folder)', name=s['name']),
                         ra('restore_over', 'Restore over the original', True, name=s['name']), ra('delete', 'Delete', True, name=s['name'])]} for s in snapshots()]
    t = snap_targets()
    secs = [table('Snapshots', ['Snapshot', 'Kind', 'Of folder', 'Note'], rows, 'No snapshots yet. Take one below.'),
            kv('How it works', [('Saved in', snap_root()), ('Kept per folder', core.load()['snap_keep']),
                                ('Instant btrfs snapshots', ', '.join(x for x in t if is_subvol(x)) or 'none (folders that are btrfs subvolumes get instant snapshots)')])]
    return {'title': 'Snapshots', 'intro': 'A snapshot freezes a folder exactly as it is now, so you can get files back after a mistake, a bad update or ransomware.',
            'sections': secs, 'actions': [action('take', 'Take a snapshot now', fields=[field('src', 'Folder', 'select', t[0], t + ['(type a folder below)']), field('other', 'Or another folder', placeholder='/srv/data'), field('note', 'Note (optional)')]),
                                          action('keep', 'How many snapshots to keep per folder', fields=[field('n', 'Keep', 'number', core.load()['snap_keep'])])]}


def act_snapshots(id, a):
    if id == 'take':
        src = a.get('other') or a.get('src')
        if not src or src.startswith('('): raise Fail('Pick a folder.')
        return make_snapshot(src, a.get('note', ''))
    if id == 'keep':
        core.update(snap_keep=max(1, min(500, int(a.get('n') or 14)))); return 'Saved.'
    s = [x for x in snapshots() if x['name'] == a.get('name')]
    if not s: raise Fail('Unknown snapshot.')
    s = s[0]
    if id == 'browse':
        items = []
        for dp, dn, fn in os.walk(s['path']):
            for f in fn:
                items.append(os.path.relpath(os.path.join(dp, f), s['path']))
                if len(items) >= 300: break
            if len(items) >= 300: break
        return '%d files shown:\n' % len(items) + '\n'.join(items)
    if id == 'delete':
        return delete_snapshot(s['name'])
    if id in ('restore', 'restore_over'):
        src = s['source']
        if id == 'restore':
            dest = os.path.join(os.path.dirname(src.rstrip('/')), os.path.basename(src.rstrip('/')) + '-restored-' + datetime.now().strftime('%Y%m%d-%H%M%S'))
            args = ['rsync', '-a', s['path'] + '/', dest + '/']
        else:
            not_system(src, 'The original folder')
            make_snapshot(src, 'automatic, before restore of ' + s['name'])
            dest = src; args = ['rsync', '-a', '--delete', '--exclude=.cn-*', s['path'] + '/', src.rstrip('/') + '/']
        r = run(args, 7200)
        if not r.ok: raise Fail(r.text()[-400:])
        core.log('restored %s to %s' % (s['name'], dest))
        return 'Restored to %s.' % dest
    raise Fail('Unknown action')


# ======================= shares =======================
def smb_shares():
    if not which('testparm') or not os.path.exists('/etc/samba/smb.conf'):
        return []
    r = run(['testparm', '-s', '--suppress-prompt'], 20)
    try: conf = open('/etc/samba/smb.conf').read()
    except OSError: conf = ''
    out, cur = [], None
    for l in r.out.splitlines():
        l = l.strip()
        m = re.match(r'\[(.+)\]', l)
        if m:
            cur = {'name': m.group(1), 'path': '', 'ro': 'Yes', 'mine': (SMB_BEGIN % m.group(1)) in conf} if m.group(1) not in ('global', 'printers', 'print$') else None
            if cur: out.append(cur)
        elif cur and '=' in l:
            k, v = [x.strip() for x in l.split('=', 1)]
            if k == 'path': cur['path'] = v
            if k in ('read only',): cur['ro'] = v
            if k in ('writeable', 'writable', 'write ok'): cur['ro'] = 'No' if v.lower() in ('yes', 'true') else 'Yes'
    return out


def nfs_exports():
    out = []
    for f in ['/etc/exports'] + glob.glob('/etc/exports.d/*.exports'):
        try:
            for l in open(f):
                l = l.strip()
                if l and not l.startswith('#'):
                    p = shlex.split(l); out.append({'path': p[0], 'clients': ' '.join(p[1:]), 'file': f})
        except OSError:
            pass
    return out


def share_root():
    c = core.load(); p = c['share_root']
    if core.has_ctrl(p) or not os.path.isabs(p) or is_system_path(p):
        raise Fail('The built-in share folder (%s) is not allowed: it must be a data folder, not part of the operating system. Change it in Shares > Built-in share settings.' % core.clean(p))
    if not os.path.isdir(p):
        parent = os.path.dirname(p.rstrip('/'))
        if os.path.isdir(parent) and run(['stat', '-f', '-c', '%T', parent]).out.strip() == 'btrfs':
            run(['btrfs', 'subvolume', 'create', p])
        os.makedirs(p, exist_ok=True)
    return p


def page_shares():
    c = core.load(); miss = []
    smbd = which('smbd'); nfs = which('exportfs')
    if not smbd: miss.append(missing('smbd', 'samba', 'Windows-style network shares (SMB). Windows, Mac, Linux, phones and TVs can all open them.'))
    if not nfs: miss.append(missing('exportfs', 'nfs-kernel-server', 'NFS shares: the fastest way for other Linux computers to use the NAS.'))
    ips = [ip for _, ip in lan_ips()]
    url = 'http://%s:%s' % (ips[0] if ips else 'this-computer', c['port'])
    try: sr = share_root()
    except Fail as e: sr = str(e)
    secs = [kv('Built-in share (always on, nothing to install)', [('Name', c['share_name']), ('Folder', sr), ('Access', 'read-only' if c['share_readonly'] else 'read and write'),
                                                                   ('In a browser', url + '/#files'), ('As a network drive (WebDAV)', 'webdav://%s:%s/dav/  (Linux: Dolphin or Files; Windows: Map network drive -> %s/dav/)' % (ips[0] if ips else 'this-computer', c['port'], url)),
                                                                   ('Login', 'admin + your CyberNAS password')]),
            table('SMB shares (Samba)', ['Share', 'Folder', 'Read only', 'State'], [{'cells': [s['name'], s['path'] or '(each user\'s home)', s['ro'], 'active' if smbd else 'off (Samba not installed)'], 'actions': [ra('smb_remove', 'Remove share', True, name=s['name'])] if s['mine'] else []} for s in smb_shares()],
                  'No SMB shares.' if smbd else 'Samba is not installed, so SMB shares are off. The built-in share above works now.'),
            note('Links (symlinks) inside a share that point to a folder outside that share are not followed by Samba, so they look empty or broken on other computers. To share another folder, add it as its own share instead of linking to it.', 'info', 'About links in shares'),
            table('NFS exports', ['Folder', 'Who can connect', 'File'], [{'cells': [e['path'], e['clients'], e['file']], 'actions': [ra('nfs_remove', 'Remove export', True, path=e['path'])] if e['file'].endswith('cybernas.exports') else []} for e in nfs_exports()],
                  'No NFS exports.' if nfs else 'NFS server is not installed.')]
    acts = [action('builtin', 'Built-in share settings', fields=[field('name', 'Share name', default=c['share_name']), field('folder', 'Folder', default=c['share_root']), field('ro', 'Read only', 'checkbox', c['share_readonly'])]),
            action('smb_add', 'Add an SMB share', 'Shares a folder with Windows, Mac, Linux and phones.', [field('name', 'Share name', placeholder='Media'), field('folder', 'Folder', default=c['share_root']), field('ro', 'Read only', 'checkbox', True), field('guest', 'Allow guests (no password)', 'checkbox', False)]),
            action('setup_shares', 'Set up sharing for my network', 'One admin prompt: opens the firewall to your home network (%s) for Samba, Jellyfin (8096) and Home Assistant (8123); sets your Samba password (leave it empty to keep the current one); adds the [Backup] and [Data] drive shares if they are missing (smb.conf is backed up first); checks smb.conf and restarts Samba. Safe to run again.' % lan_subnet()),
            action('nfs_add', 'Add an NFS export', 'For other Linux computers on your network.', [field('folder', 'Folder', default=c['share_root']), field('clients', 'Who can connect', default='192.168.0.0/16'), field('ro', 'Read only', 'checkbox', True)])]
    return {'title': 'Shares', 'intro': 'Shares let other computers, phones and TVs on your network open folders on this NAS.', 'sections': secs, 'missing': miss, 'actions': acts}


SMB_BEGIN, SMB_END = '# >>> cybernas share %s', '# <<< cybernas share %s'



def setup_shares_script():
    return os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), 'setup-shares.sh')


def act_setup_shares(id, a):
    """Shares/Repair: 'setup_shares' asks for the Samba password, 'setup_shares2' runs the script with one admin prompt."""
    if not os.path.exists(setup_shares_script()): raise Fail('setup-shares.sh is missing from the CyberNAS app folder.')
    user = core.owner_user(); subnet = lan_subnet()
    if id == 'setup_shares':
        return {'ask': [field('pw', 'Samba password for %s (leave empty to keep the current one)' % user, 'password'),
                        field('pw2', 'Repeat the Samba password', 'password')],
                'then': 'setup_shares2', 'args': {}}
    pw = a.get('pw') or ''
    if not isinstance(pw, str): raise Fail('Bad password.')
    if pw != (a.get('pw2') or ''): raise Fail('The two Samba passwords did not match. Nothing was changed.')
    if pw and (len(pw) < 6 or core.has_ctrl(pw)): raise Fail('Use a Samba password of at least 6 characters.')
    try:
        return core.admin_helper(setup_shares_script(), [user, subnet, '--password-stdin'], 'Set up sharing for %s (firewall, Samba password, [Backup] and [Data] shares)' % subnet, 300, input=pw + '\n').text() or 'Done.'
    except core.HelperError as e:
        raise Fail(str(e))


def act_shares(id, a):
    if id in ('setup_shares', 'setup_shares2'): return act_setup_shares(id, a)
    if id == 'builtin':
        folder = a.get('folder') or core.load()['share_root']
        if not isinstance(folder, str) or core.has_ctrl(folder): raise Fail('Please type a folder (no line breaks).')
        folder = not_system(os.path.realpath(os.path.expanduser(folder)), 'The share folder')
        core.update(share_name=safe_name(a.get('name') or 'CyberNAS', 'share name'), share_root=folder, share_readonly=bool(a.get('ro')))
        share_root(); return 'Saved. The built-in share now uses %s.' % folder
    if id == 'smb_add':
        if not which('smbd'): raise Fail('Samba is not installed. Install "samba" from Missing tools first.')
        name = safe_name(a.get('name'), 'share name'); folder = plain_path(not_system(safe_path(a.get('folder'))))
        block = '\n'.join([SMB_BEGIN % name, '[%s]' % name, '   path = %s' % folder, '   read only = %s' % ('yes' if a.get('ro') else 'no'),
                           '   guest ok = %s' % ('yes' if a.get('guest') else 'no'), '   browseable = yes', SMB_END % name, ''])
        return admin_script(['grep -q "^\\[%s\\]" /etc/samba/smb.conf && { echo "A share called %s already exists"; exit 1; } || true' % (name, name),
                             'cp /etc/samba/smb.conf /etc/samba/smb.conf.cybernas-bak', 'cat >> /etc/samba/smb.conf <<\'CNEOF\'\n%sCNEOF' % block,
                             'testparm -s >/dev/null 2>&1 || { cp /etc/samba/smb.conf.cybernas-bak /etc/samba/smb.conf; echo "Samba rejected the change; nothing changed."; exit 1; }',
                             'systemctl reload smbd || systemctl restart smbd', 'echo "Share %s is on. Add a Samba password for a user on the Users page."' % name],
                            'Add SMB share "%s" for %s' % (name, folder)).text()
    if id == 'smb_remove':
        name = safe_name(a.get('name'), 'share name')
        return admin_script(['cp /etc/samba/smb.conf /etc/samba/smb.conf.cybernas-bak',
                             "sed -i '/^%s$/,/^%s$/d' /etc/samba/smb.conf" % (re.escape(SMB_BEGIN % name).replace('/', '\\/'), re.escape(SMB_END % name).replace('/', '\\/')),
                             'systemctl reload smbd || true', 'echo "Removed (only shares added by CyberNAS can be removed here)."'], 'Remove SMB share "%s"' % name).text()
    if id == 'nfs_add':
        if not which('exportfs'): raise Fail('The NFS server is not installed.')
        folder = plain_path(not_system(safe_path(a.get('folder')))); cl = a.get('clients') or ''
        if not isinstance(cl, str) or not re.fullmatch(r'[0-9A-Za-z][0-9A-Za-z./:*-]{0,99}', cl): raise Fail('Who can connect should look like 192.168.1.0/24.')
        # exports(5) quotes with double quotes (not shell quotes); printf writes the line exactly
        line = '%s %s(%s,sync,no_subtree_check)' % (('"%s"' % folder) if re.search(r'\s', folder) else folder, cl, 'ro' if a.get('ro') else 'rw')
        return admin_script(['mkdir -p /etc/exports.d', "printf '%%s\\n' %s >> /etc/exports.d/cybernas.exports" % shlex.quote(line), 'exportfs -ra', 'echo Exported'], 'Export %s over NFS to %s' % (folder, cl)).text()
    if id == 'nfs_remove':
        p = a.get('path', '')
        lines = [l for l in open('/etc/exports.d/cybernas.exports').read().splitlines() if l.strip() and shlex.split(l)[0] != p] if os.path.exists('/etc/exports.d/cybernas.exports') else []
        return admin_script(['printf %%s %s > /etc/exports.d/cybernas.exports' % shlex.quote('\n'.join(lines) + ('\n' if lines else '')), 'exportfs -ra', 'echo Removed'], 'Stop exporting %s' % p).text()
    raise Fail('Unknown action')


# ======================= users =======================
def human_users():
    out = []
    for l in open('/etc/passwd'):
        p = l.strip().split(':')
        if len(p) >= 7 and (int(p[2]) >= 1000 and int(p[2]) < 60000):
            out.append({'name': p[0], 'uid': p[2], 'home': p[5], 'shell': p[6], 'full': p[4].split(',')[0]})
    return out


def groups_of(u):
    r = run(['id', '-nG', u]); return r.out.split()


def page_users():
    rows = [{'cells': [u['name'], u['full'], u['uid'], ', '.join(groups_of(u['name']))],
             'actions': [ra('smbpass', 'Set Samba password', name=u['name']), ra('addgroup', 'Add to group', name=u['name']), ra('deluser', 'Delete user', True, name=u['name'])]} for u in human_users()]
    grs = []
    for l in open('/etc/group'):
        p = l.strip().split(':')
        if len(p) >= 4 and (int(p[2]) >= 1000 and int(p[2]) < 60000 or p[0] in ('sudo', 'docker', 'libvirt', 'sambashare', 'users', 'video', 'render')):
            grs.append([p[0], p[2], p[3].replace(',', ', ')])
    return {'title': 'Users & Groups', 'intro': 'People who can use the NAS. Shares and folders can be limited to certain users or groups.',
            'sections': [table('Users', ['User', 'Full name', 'ID', 'Groups'], rows), table('Groups', ['Group', 'ID', 'Members'], grs),
                         kv('CyberNAS login', [('User', 'admin'), ('Change password', 'Settings page')])],
            'actions': [action('adduser', 'Add a user', fields=[field('name', 'Username'), field('full', 'Full name')]),
                        action('addgrp', 'Add a group', fields=[field('name', 'Group name')]),
                        action('perms', 'Set folder permissions', 'Gives a group access to a folder and everything in it.', [field('folder', 'Folder', default=core.load()['share_root']), field('group', 'Group', 'select', options=[g[0] for g in grs]), field('mode', 'Access', 'select', 'read and write', ['read and write', 'read only'])])]}


def act_users(id, a):
    if id == 'adduser':
        n = safe_name(a.get('name'), 'username').lower()
        if not core.USER_RE.fullmatch(n): raise Fail('A username must start with a letter and use lowercase letters, numbers, dot, dash or underscore.')
        full = re.sub(r'[\x00-\x1f\x7f:]', '', str(a.get('full') or ''))[:60]
        return admin(['useradd', '-m', '-s', '/bin/bash', '-c', full, '--', n], 'Add user %s' % n).text() or 'User %s added. Set a password with "Set Samba password" or passwd.' % n
    if id == 'addgrp':
        n = safe_name(a.get('name'), 'group name').lower()
        return admin(['groupadd', n], 'Add group %s' % n).text() or 'Group added.'
    users = [u['name'] for u in human_users()]
    if id == 'perms':
        folder = not_system(safe_path(a.get('folder'))); g = safe_name(a.get('group'), 'group')
        try: __import__('grp').getgrnam(g)
        except KeyError: raise Fail('Unknown group.')
        m = 'g+rwX' if a.get('mode') == 'read and write' else 'g+rX,g-w'
        return admin_script(['chgrp -R -- %s %s' % (g, shlex.quote(folder)), 'chmod -R -- %s %s' % (m, shlex.quote(folder)), 'find %s -type d -exec chmod g+s {} +' % shlex.quote(folder), 'echo Done'],
                            'Give group %s %s access to %s' % (g, a.get('mode'), folder)).text()
    n = a.get('name')
    if n not in users: raise Fail('Unknown user.')
    if id == 'deluser':
        if n in (core.current_user(), core.owner_user()): raise Fail('CyberNAS will not delete the account it is running as or works for.')
        return admin(['userdel', n], 'Delete user %s (their files are kept)' % n).text() or 'User deleted. Their home folder was kept.'
    if id == 'addgroup':
        return {'ask': [field('group', 'Group to join')], 'then': 'addgroup2', 'args': {'name': n}}
    if id == 'addgroup2':
        g = safe_name(a.get('group'), 'group')
        try: __import__('grp').getgrnam(g)
        except KeyError: raise Fail('Unknown group.')
        return admin(['usermod', '-aG', g, '--', n], 'Add %s to group %s' % (n, g)).text() or 'Done. It takes effect next time they log in.'
    if id == 'smbpass':
        if not which('smbpasswd'): raise Fail('Samba is not installed.')
        return {'ask': [field('pw', 'New Samba password', 'password')], 'then': 'smbpass2', 'args': {'name': n}}
    if id == 'smbpass2':
        pw = a.get('pw') or ''
        if not isinstance(pw, str) or len(pw) < 6 or core.has_ctrl(pw): raise Fail('Use at least 6 characters (no line breaks).')
        return admin(['smbpasswd', '-s', '-a', n], 'Set the Samba password for %s' % n, input=pw + '\n' + pw + '\n').text() or 'Samba password set.'
    raise Fail('Unknown action')


# ======================= docker helpers =======================
def docker_ok():
    if not which('docker'): return None
    return run(['docker', 'info', '--format', '{{.ServerVersion}}'], 15).ok


def containers():
    r = run(['docker', 'ps', '-a', '--format', '{{json .}}'], 20)
    out = []
    for l in r.out.splitlines():
        try: out.append(json.loads(l))
        except ValueError: pass
    return out


def port_open(port, host='127.0.0.1'):
    try:
        with socket.create_connection((host, port), 1): return True
    except OSError:
        return False


def docker_path(p):
    """A host folder for docker -v: a ':' or ',' would let the folder name add mounts or options."""
    if re.search(r'[:,\x00-\x1f\x7f]', p):
        raise Fail('Docker can\'t use a folder whose name has ":" or "," (%s). Rename it first.' % core.clean(p))
    return not_system(p)


def docker_run(argv, why):
    if docker_ok():
        r = run(['docker'] + argv, 1800)
        if not r.ok: raise Fail(r.text()[-600:])
        return r
    return admin(['docker'] + argv, why, 1800)


def docker_missing():
    if not which('docker'):
        return [missing('docker', 'docker.io', 'Runs apps (Jellyfin, Home Assistant, Nextcloud...) in tidy, separate containers.')]
    return []


def docker_note():
    if which('docker') and not docker_ok():
        return note('Docker is installed but your account can\'t talk to it, so app actions ask for the admin password. Use Repair > "Let me manage Docker" to fix that (log out and back in afterwards).', 'warn')
    return None


def svc_state(unit, user=False):
    r = run(['systemctl'] + (['--user'] if user else []) + ['is-active', unit]); return r.out.strip() or 'unknown'


def svc_enabled(unit):
    return run(['systemctl', 'is-enabled', unit]).out.strip() or 'not installed'


# ======================= media (Jellyfin) =======================
def page_media():
    c = core.load(); ips = [ip for _, ip in lan_ips()]
    jsys = svc_enabled('jellyfin.service') not in ('not installed', '', 'not-found')
    jc = [x for x in containers() if 'jellyfin' in (x.get('Image', '') + x.get('Names', '')).lower()] if docker_ok() else []
    up = port_open(8096)
    flat = 'org.jellyfin.JellyfinDesktop' in run(['flatpak', 'list', '--app', '--columns=application']).out if which('flatpak') else False
    how = 'system service (%s)' % svc_state('jellyfin') if jsys else ('Docker container "%s" (%s)' % (jc[0]['Names'], jc[0]['State']) if jc else ('running (found on port 8096)' if up else 'not installed'))
    secs = [kv('Jellyfin server', [('Status', how), ('Open it', 'http://%s:8096' % (ips[0] if ips else 'localhost') if up else '\u2014'), ('Jellyfin Desktop app (player only)', 'installed' if flat else 'not installed')]),
            note('CyberNAS also streams on its own: open Files & Streaming, click any video, music or photo and it plays right in the browser (phones too). Jellyfin adds posters, libraries, users and TV apps.', 'info')]
    if flat and not (jsys or jc or up):
        secs.append(note('The Jellyfin Desktop app on this computer is only a player. To serve movies to your other devices you need the Jellyfin server, which CyberNAS can install below.', 'warn'))
    exists = bool(jc) or jsys or (not docker_ok() and up)
    acts = [] if exists else [action('install_docker', 'Install Jellyfin server (Docker)', 'Runs the official Jellyfin server in Docker. Your share folder is given to it read-only as /media.', [field('media', 'Media folder', default=c['share_root'])]),
            action('install_apt', 'Install Jellyfin server (system package)', 'Uses the Debian "jellyfin" package if your software sources have it.')]
    if jc:
        n = jc[0]['Names']
        acts += [action('restart', 'Restart Jellyfin'), action('stop', 'Stop Jellyfin'), action('start', 'Start Jellyfin')]
    elif exists and not jsys and which('docker'):
        # container exists but this account can't talk to Docker: the buttons ask for the admin password
        acts += [action('restart', 'Restart Jellyfin'), action('stop', 'Stop Jellyfin'), action('start', 'Start Jellyfin')]
    m = docker_missing()
    dn = docker_note()
    if dn: secs.append(dn)
    return {'title': 'Jellyfin Media', 'intro': 'Stream your movies, shows, music and photos to TVs, phones and computers.', 'sections': secs, 'missing': m, 'actions': acts}


def act_media(id, a):
    if id == 'install_docker':
        if not which('docker'): raise Fail('Install Docker first (see Missing tools).')
        media = docker_path(safe_path(a.get('media') or core.load()['share_root']))
        cfg = '/srv/cybernas/jellyfin' if core.is_root() else core.path('apps', 'jellyfin')
        os.makedirs(cfg + '/config', exist_ok=True); os.makedirs(cfg + '/cache', exist_ok=True)
        docker_run(['run', '-d', '--name', 'jellyfin', '--restart', 'unless-stopped', '--net', 'host', '-v', cfg + '/config:/config', '-v', cfg + '/cache:/cache',
                    '-v', media + ':/media:ro', 'jellyfin/jellyfin:latest'], 'Download and start the Jellyfin server in Docker')
        return 'Jellyfin is starting. Open http://this-computer:8096 in a minute to finish its setup.'
    if id == 'install_apt':
        return install_package('jellyfin')
    if id in ('restart', 'stop', 'start'):
        if not which('docker'): raise Fail('Docker is not installed.')
        if not docker_ok():
            return admin(['docker', id, 'jellyfin'], '%s the Jellyfin container' % id.title()).text() or 'Done.'
        if not any(x.get('Names') == 'jellyfin' for x in containers()): raise Fail('The Jellyfin server is not installed yet. Use "Install Jellyfin server" first.')
        docker_run([id, 'jellyfin'], '%s Jellyfin' % id.title()); return 'Done.'
    raise Fail('Unknown action')


# ======================= Home Assistant =======================
def page_homeassistant():
    ips = [ip for _, ip in lan_ips()]
    hc = [x for x in containers() if 'home-assistant' in x.get('Image', '') or 'homeassistant' in x.get('Names', '')] if docker_ok() else []
    up = port_open(8123)
    st = 'Docker container "%s" (%s)' % (hc[0]['Names'], hc[0]['State']) if hc else ('running (found on port 8123)' if up else 'not installed')
    secs = [kv('Home Assistant', [('Status', st), ('Open it', 'http://%s:8123' % (ips[0] if ips else 'localhost') if up else '\u2014')]),
            note('Home Assistant controls lights, sensors, cameras, solar and batteries from one screen, all offline on your own network.', 'info')]
    dn = docker_note()
    if dn: secs.append(dn)
    exists = bool(hc) or (not docker_ok() and up)
    acts = [] if exists else [action('install', 'Install Home Assistant (Docker)', 'Runs the official Home Assistant Container. Setup finishes in your browser on port 8123.')]
    if exists: acts += [action('restart', 'Restart'), action('stop', 'Stop'), action('start', 'Start')]
    return {'title': 'Home Assistant', 'intro': 'Smart home control that keeps working with no internet.', 'sections': secs, 'missing': docker_missing(), 'actions': acts}


def act_homeassistant(id, a):
    if id == 'install':
        if not which('docker'): raise Fail('Install Docker first.')
        cfg = '/srv/cybernas/homeassistant' if core.is_root() else core.path('apps', 'homeassistant')
        os.makedirs(cfg, exist_ok=True)
        docker_run(['run', '-d', '--name', 'homeassistant', '--restart', 'unless-stopped', '--net', 'host', '-e', 'TZ=' + (os.environ.get('TZ') or 'America/Chicago'),
                    '-v', cfg + ':/config', 'ghcr.io/home-assistant/home-assistant:stable'], 'Download and start Home Assistant in Docker')
        return 'Home Assistant is starting. Open http://this-computer:8123 in a couple of minutes.'
    if id in ('restart', 'stop', 'start'):
        if not which('docker'): raise Fail('Docker is not installed.')
        if not docker_ok():
            return admin(['docker', id, 'homeassistant'], '%s the Home Assistant container' % id.title()).text() or 'Done.'
        if not any(x.get('Names') == 'homeassistant' for x in containers()): raise Fail('Home Assistant is not installed yet. Use "Install Home Assistant" first.')
        docker_run([id, 'homeassistant'], '%s Home Assistant' % id.title()); return 'Done.'
    raise Fail('Unknown action')


# ======================= VMs =======================
def virsh(args, root_ok=True):
    r = run(['virsh', '-c', 'qemu:///system'] + args, 30)
    return r


def page_vms():
    miss = []
    if not which('virsh'): miss.append(missing('virsh', 'libvirt-daemon-system', 'Runs virtual machines (Windows, other Linux, Home Assistant OS) on the NAS.'))
    if not which('qemu-system-x86_64'): miss.append(missing('qemu-system-x86_64', 'qemu-system-x86', 'The engine that actually runs the virtual machines.'))
    rows, err = [], ''
    if which('virsh'):
        r = virsh(['list', '--all', '--name'])
        if r.ok:
            for n in [x for x in r.out.splitlines() if x.strip()]:
                st = virsh(['domstate', n]).out.strip()
                rows.append({'cells': [n, st], 'actions': [ra('start', 'Start', name=n), ra('shutdown', 'Shut down', name=n), ra('force', 'Force off', True, name=n), ra('autostart', 'Start with NAS', name=n)]})
        else:
            err = 'Can\'t list VMs: ' + r.text()[-200:] + ' (add yourself to the "libvirt" group on the Users page).'
    secs = [table('Virtual machines', ['Name', 'State'], rows, err or ('No virtual machines.' if which('virsh') else 'The VM tools are not installed.'))]
    acts = [action('create', 'Create a VM from an ISO', 'Makes a new VM and starts the installer. Watch it with Virtual Machine Manager or any VNC viewer.',
                   [field('name', 'Name', placeholder='win11'), field('iso', 'Installer ISO file', placeholder='/srv/isos/debian.iso'), field('ram', 'Memory (MB)', 'number', '4096'), field('cpus', 'Processors', 'number', '2'), field('disk', 'Disk size (GB)', 'number', '40')])]
    if not which('virt-install'): miss.append(missing('virt-install', 'virtinst', 'Creates new virtual machines from an installer ISO.'))
    return {'title': 'Virtual Machines', 'intro': 'Run whole other computers inside the NAS.', 'sections': secs, 'missing': miss, 'actions': acts}


def act_vms(id, a):
    if id == 'create':
        if not which('virt-install'): raise Fail('Install virtinst and libvirt first.')
        n = safe_name(a.get('name'), 'VM name'); iso = plain_path(safe_path(a.get('iso')), 'ISO file')
        if ',' in iso: raise Fail('The ISO file name has a comma; rename it first.')
        ram = max(256, min(1048576, int(a.get('ram') or 4096))); cpus = max(1, min(256, int(a.get('cpus') or 2))); disk = max(1, min(65536, int(a.get('disk') or 40)))
        vncpw = secrets.token_urlsafe(8)[:8]   # the VM screen is reachable on the network, so it gets a password
        r = admin(['virt-install', '--connect', 'qemu:///system', '--name', n, '--memory', str(ram), '--vcpus', str(cpus),
                   '--disk', 'size=%d' % disk, '--cdrom', iso, '--os-variant', 'detect=on,require=off', '--graphics', 'vnc,listen=0.0.0.0,password=' + vncpw, '--noautoconsole'],
                  'Create virtual machine %s' % n, 600).text()
        return (r + '\n' if r else '') + 'VNC password for the VM screen: %s' % vncpw
    n = a.get('name', '')
    names = virsh(['list', '--all', '--name']).out.split()
    if not n or n not in names or n.startswith('-') or id not in ('start', 'shutdown', 'force', 'autostart'): raise Fail('Unknown VM.')
    cmd = {'start': ['start', n], 'shutdown': ['shutdown', n], 'force': ['destroy', n], 'autostart': ['autostart', n]}[id]
    r = virsh(cmd)
    if not r.ok: r = admin(['virsh', '-c', 'qemu:///system'] + cmd, '%s VM %s' % (id, n))
    return r.text()


# ======================= Docker apps =======================
CATALOG = {'Syncthing (sync folders between devices)': ['-d', '--name', 'syncthing', '--restart', 'unless-stopped', '--net', 'host', '-v', '{data}/syncthing:/var/syncthing', 'syncthing/syncthing:latest'],
           'Nextcloud (your own cloud drive)': ['-d', '--name', 'nextcloud', '--restart', 'unless-stopped', '-p', '8080:80', '-v', '{data}/nextcloud:/var/www/html', 'nextcloud:latest'],
           'Kiwix (offline Wikipedia and libraries)': ['-d', '--name', 'kiwix', '--restart', 'unless-stopped', '-p', '8090:8080', '-v', '{share}:/data:ro', 'ghcr.io/kiwix/kiwix-serve:latest', '*.zim'],
           'Uptime Kuma (watch your services)': ['-d', '--name', 'uptime-kuma', '--restart', 'unless-stopped', '-p', '3001:3001', '-v', '{data}/uptime-kuma:/app/data', 'louislam/uptime-kuma:1']}


def page_apps():
    secs, ok = [], docker_ok()
    if ok:
        secs.append(table('Apps (containers)', ['Name', 'Image', 'State', 'Ports'],
                          [{'cells': [c['Names'], c['Image'], c['Status'], c.get('Ports', '')], 'actions': [ra('start', 'Start', name=c['Names']), ra('stop', 'Stop', name=c['Names']), ra('restart', 'Restart', name=c['Names']), ra('logs', 'Logs', name=c['Names'])]} for c in containers()]))
    elif which('docker'):
        secs.append(note('Docker is installed (service: %s) but your account is not in the "docker" group, so CyberNAS can\'t list apps without the admin password. Fix it with Repair > "Let me manage Docker".' % svc_state('docker'), 'warn'))
    return {'title': 'Docker Apps', 'intro': 'Extra apps that run in their own containers. One click to add popular ones.', 'sections': secs, 'missing': docker_missing(),
            'actions': [action('list_admin', 'List apps using the admin password'), action('install', 'Add an app', fields=[field('app', 'App', 'select', options=list(CATALOG))])]}


def act_apps(id, a):
    if id == 'list_admin':
        return admin(['docker', 'ps', '-a', '--format', 'table {{.Names}}\t{{.Image}}\t{{.Status}}'], 'List Docker apps').text()
    if id == 'install':
        spec = CATALOG.get(a.get('app'))
        if not spec: raise Fail('Unknown app.')
        dd = '/srv/cybernas' if core.is_root() else core.path('apps')
        share = docker_path(core.load()['share_root']) if any('{share}' in x for x in spec) else ''
        argv = ['run'] + [x.replace('{data}', dd).replace('{share}', share) for x in spec]
        docker_run(argv, 'Download and start %s' % a['app']); return '%s is starting.' % a['app']
    n = a.get('name', '')
    if not isinstance(n, str) or not CONTAINER_RE.fullmatch(n): raise Fail('Unknown app.')   # never starts with "-", so it can't be read as an option
    if docker_ok() and n not in [c.get('Names') for c in containers()]: raise Fail('Unknown app.')
    if id == 'logs': return docker_run(['logs', '--tail', '150', n], 'Show logs of %s' % n).text()
    if id in ('start', 'stop', 'restart'): docker_run([id, n], '%s %s' % (id, n)); return 'Done.'
    raise Fail('Unknown action')


# ======================= backups =======================
REMOTE_RE = re.compile(r'(?:([A-Za-z0-9_][A-Za-z0-9._-]{0,31})@)?([A-Za-z0-9](?:[A-Za-z0-9.-]{0,252}[A-Za-z0-9])?):([A-Za-z0-9._/~+@=,%-]{0,1024})')


def is_remote(dest):
    return ':' in dest and not dest.startswith('/')


def check_dest(dest, src):
    """Where a backup may go: a data folder on this computer, or user@host:/path. Nothing that rsync or ssh
    could read as an option (a leading "-"), and never into the operating system or into the source."""
    if not isinstance(dest, str) or not dest.strip() or core.has_ctrl(dest): raise Fail('Say where to copy to.')
    dest = dest.strip()
    if is_remote(dest):
        m = REMOTE_RE.fullmatch(dest)
        if not m or m.group(3).startswith('-'):
            raise Fail('A network destination should look like user@192.168.1.20:/backups (letters, numbers, dot, dash, slash).')
        return dest
    dest = os.path.realpath(os.path.expanduser(dest))
    not_system(dest, 'The destination')
    if dest == src or dest.startswith(src.rstrip('/') + '/'): raise Fail('The destination can\'t be inside the source.')
    return dest


def run_backup(job):
    src = safe_path(job.get('src'))
    dest = check_dest(job.get('dest'), src)
    if not os.path.isdir(src): raise Fail('Source folder is missing: ' + src)
    remote = is_remote(dest)
    if not remote: os.makedirs(dest, exist_ok=True)
    if job.get('snapshot'):
        try: make_snapshot(src, 'before backup ' + job['name'])
        except Exception as e: core.log('pre-backup snapshot failed: %s' % e, 'warn')
    args = ['rsync', '-a', '--human-readable', '--stats'] + (['--delete'] if job.get('mirror') else []) + (['-e', 'ssh -o BatchMode=yes'] if remote else []) + ['--', src.rstrip('/') + '/', dest]
    t = time.time(); r = run(args, 86400)
    job['last'] = datetime.now().strftime('%Y-%m-%d %H:%M'); job['last_ok'] = r.ok
    job['last_msg'] = (r.text().splitlines() or [''])[-1][:200] if r.ok else r.text()[-300:]
    c = core.load(); c['backups'] = [job if j['name'] == job['name'] else j for j in c['backups']]; core.save(c)
    core.log('backup %s %s in %.0fs' % (job['name'], 'ok' if r.ok else 'FAILED', time.time() - t), 'info' if r.ok else 'error')
    if not r.ok: raise Fail('Backup failed: ' + r.text()[-400:])
    return 'Backup "%s" finished.\n%s' % (job['name'], '\n'.join(l for l in r.out.splitlines() if l.startswith(('Number of regular files transferred', 'Total transferred file size', 'Total file size'))))


def scheduler_tick():
    now = datetime.now().strftime('%H:%M')
    for j in core.load().get('backups', []):
        if j.get('time') == now and j.get('last', '')[:10] + j.get('time', '') != datetime.now().strftime('%Y-%m-%d') + now:
            try: run_backup(j)
            except Exception as e: core.log('scheduled backup %s: %s' % (j['name'], e), 'error')


def page_backups():
    rows = [{'cells': [j['name'], j['src'], j['dest'], j.get('time') or 'manual', 'mirror' if j.get('mirror') else 'keep deleted files', j.get('last', 'never'), ('OK' if j.get('last_ok') else 'FAILED') if j.get('last') else ''],
             'actions': [ra('run', 'Run now', name=j['name']), ra('remove', 'Remove job', True, name=j['name'])]} for j in core.load().get('backups', [])]
    return {'title': 'Backups & Sync', 'intro': 'Copies folders to another drive, or to another computer over the network (replication), on a schedule.',
            'sections': [table('Backup jobs', ['Job', 'From', 'To', 'Daily at', 'Mode', 'Last run', 'Result'], rows, 'No backup jobs yet.'),
                         note('To copy to another computer, use a destination like user@192.168.1.20:/backups (that computer needs SSH and a key set up).', 'info')],
            'missing': [] if which('rsync') else [missing('rsync', 'rsync', 'Copies only what changed, so backups are fast.')],
            'actions': [action('add', 'Add a backup job', fields=[field('name', 'Job name', placeholder='photos'), field('src', 'Copy from (folder)', default=core.load()['share_root']), field('dest', 'Copy to (folder or user@host:/path)'),
                                                                   field('time', 'Run daily at (HH:MM, empty = only when I click Run)', placeholder='02:00'), field('mirror', 'Mirror (also delete files removed from the source)', 'checkbox', False),
                                                                   field('snapshot', 'Take a snapshot of the source first', 'checkbox', False)])]}


def act_backups(id, a):
    c = core.load()
    if id == 'add':
        n = safe_name(a.get('name'), 'job name'); src = safe_path(a.get('src'))
        dest = check_dest(a.get('dest') or '', src)
        t = (a.get('time') or '').strip() if isinstance(a.get('time') or '', str) else ''
        if t and not re.fullmatch(r'([01]\d|2[0-3]):[0-5]\d', t): raise Fail('Use a time like 02:00.')
        if any(j['name'] == n for j in c['backups']): raise Fail('There is already a job with that name.')
        c['backups'].append({'name': n, 'src': src, 'dest': dest, 'time': t, 'mirror': bool(a.get('mirror')), 'snapshot': bool(a.get('snapshot'))}); core.save(c)
        return 'Job "%s" saved.' % n
    j = [x for x in c['backups'] if x['name'] == a.get('name')]
    if not j: raise Fail('Unknown job.')
    if id == 'run': return run_backup(j[0])
    if id == 'remove':
        c['backups'] = [x for x in c['backups'] if x['name'] != a['name']]; core.save(c); return 'Job removed (the copied files were kept).'
    raise Fail('Unknown action')


# ======================= alerts & logs =======================
HARMLESS_SERVICES = ['pkcs11-eventmgr.service']   # smart-card event helper; fails harmlessly when no card reader is set up


def ignored_services():
    c = core.load()
    return set(HARMLESS_SERVICES) | set(c.get('ignore_services', []))


def failed_services():
    r = run(['systemctl', '--failed', '--no-legend', '--plain'])
    return [l.split()[0] for l in r.out.splitlines() if l.strip()]


def alerts():
    c = core.load(); out = []
    for m in mounts():
        size = int(m.get('size') or 0)
        if size and 100 * int(m.get('used') or 0) / size >= c['disk_alert_pct']:
            out.append({'level': 'warn', 'text': '%s is %.0f%% full' % (m['target'], 100 * int(m['used']) / size)})
    for chip, lab, t in temps():
        if t >= c['temp_alert_c']:
            out.append({'level': 'warn', 'text': '%s %s is hot (%.0f\u00b0C)' % (chip, lab, t)})
    for a in md_arrays():
        if a['health'] != 'healthy': out.append({'level': 'bad', 'text': 'RAID %s is DEGRADED' % a['name']})
    for z in zpools():
        if z['health'] != 'ONLINE': out.append({'level': 'bad', 'text': 'ZFS pool %s is %s' % (z['name'], z['health'])})
    for j in c.get('backups', []):
        if j.get('last') and not j.get('last_ok'): out.append({'level': 'bad', 'text': 'Backup "%s" failed on %s' % (j['name'], j['last'])})
    r = run(['systemctl', '--failed', '--no-legend', '--plain'])
    ign = ignored_services()
    for u in failed_services()[:10]:
        if u not in ign: out.append({'level': 'warn', 'text': 'Service failed: ' + u, 'service': u})
    return out


def page_alerts():
    al = alerts()
    j = run(['journalctl', '-p', 'warning', '-n', '60', '--no-pager', '-o', 'short-iso', '--since', '-1d'], 20)
    return {'title': 'Alerts & Logs', 'intro': 'Problems CyberNAS has noticed, and the latest messages from the system.',
            'sections': [table('Alerts', ['Level', 'What'], [{'cells': [a['level'], a['text']], 'actions': [ra('ignore', 'Ignore this service', name=a['service'])] if a.get('service') else []} for a in al], 'All clear. Nothing needs attention.'),
                         table('Ignored failed services', ['Service', 'Why ignored'], [{'cells': [u, 'known harmless' if u in HARMLESS_SERVICES else 'you chose to ignore it'],
                               'actions': [] if u in HARMLESS_SERVICES else [ra('unignore', 'Stop ignoring', name=u)]} for u in sorted(ignored_services())]),
                         {'kind': 'pre', 'title': 'CyberNAS log', 'text': ''.join(core.log_tail(80)) or '(empty)'},
                         {'kind': 'pre', 'title': 'System warnings (last 24 hours)', 'text': j.out[-12000:] or j.err or '(none)'}],
            'actions': [action('thresholds', 'Alert levels', fields=[field('disk', 'Warn when a disk is this % full', 'number', core.load()['disk_alert_pct']), field('temp', 'Warn above (\u00b0C)', 'number', core.load()['temp_alert_c'])])]}


def act_alerts(id, a):
    if id in ('ignore', 'unignore'):
        n = a.get('name', '')
        if not re.fullmatch(r'[A-Za-z0-9@._:\\-]{1,120}', n): raise Fail('Unknown service.')
        c = core.load(); lst = [x for x in c.get('ignore_services', []) if x != n]
        if id == 'ignore': lst.append(n)
        core.update(ignore_services=lst); return ('Ignoring' if id == 'ignore' else 'No longer ignoring') + ' ' + n + '.'
    if id == 'thresholds':
        core.update(disk_alert_pct=max(50, min(99, int(a.get('disk') or 90))), temp_alert_c=max(40, min(110, int(a.get('temp') or 80)))); return 'Saved.'
    raise Fail('Unknown action')


# ======================= services =======================
SERVICES = [('smbd', 'Samba (SMB shares)'), ('nmbd', 'Samba name service'), ('nfs-server', 'NFS shares'), ('docker', 'Docker apps'), ('libvirtd', 'Virtual machines'),
            ('jellyfin', 'Jellyfin media'), ('ssh', 'Remote login (SSH)'), ('smartmontools', 'Drive health watch'), ('cybernas', 'CyberNAS (Full Admin Mode)'), ('tailscaled', 'Tailscale remote access')]

# Docker containers CyberNAS manages: name -> (label, port or None)
MANAGED_CONTAINERS = [('jellyfin', 'Jellyfin media', 8096), ('homeassistant', 'Home Assistant', 8123), ('syncthing', 'Syncthing', None),
                      ('nextcloud', 'Nextcloud', None), ('kiwix', 'Kiwix', None), ('uptime-kuma', 'Uptime Kuma', None)]


def docker_containers_any():
    """All containers (running or not). Uses Docker directly when this account can, otherwise a read-only admin-free
    check is not possible, so returns None when Docker can't be reached."""
    if not which('docker'):
        return []
    r = run(['docker', 'ps', '-a', '--format', '{{json .}}'], 20)
    if not r.ok:
        return None
    out = []
    for l in r.out.splitlines():
        try: out.append(json.loads(l))
        except ValueError: pass
    return out


def socket_on_demand(unit):
    """True when a service is started on demand by an enabled, listening socket."""
    socks = run(['systemctl', 'show', unit + '.service', '-p', 'TriggeredBy', '--value']).out.split()
    for so in socks:
        if so.endswith('.socket') and run(['systemctl', 'is-enabled', so]).out.strip() == 'enabled' \
                and run(['systemctl', 'is-active', so]).out.strip() == 'active':
            return True
    return False


def full_admin_installed():
    return os.path.exists('/etc/systemd/system/cybernas.service') or os.path.exists('/lib/systemd/system/cybernas.service')


def container_actions(name):
    return [ra('cstart', 'Start', name=name), ra('cstop', 'Stop', True, name=name), ra('crestart', 'Restart', name=name)]


def page_services():
    rows = []
    conts = docker_containers_any()
    by_name = {c.get('Names', '').lstrip('/'): c for c in (conts or [])}
    jelly_sys = svc_enabled('jellyfin.service') not in ('not installed', '', 'not-found')
    for u, label in SERVICES:
        if u == 'jellyfin' and not jelly_sys:
            continue   # shown below as a Docker container
        if u == 'cybernas':
            if core.is_root():
                rows.append({'cells': [label, 'cybernas (system)', 'active', 'enabled'], 'actions': []})
            elif full_admin_installed():
                st = svc_state('cybernas.service')
                rows.append({'cells': [label, 'cybernas (system)', st if st == 'active' else 'Off (optional)', svc_enabled('cybernas.service')],
                             'actions': [] if st == 'active' else [ra('full_admin', 'Turn on')]})
            else:
                rows.append({'cells': [label, 'cybernas (system)', 'Off (optional)', ''], 'actions': [ra('full_admin', 'Turn on')]})
            continue
        en = svc_enabled(u + '.service')
        if en in ('not installed', 'not-found', ''): st = 'not installed'
        else: st = svc_state(u)
        if u == 'libvirtd' and st != 'active' and st != 'not installed' and socket_on_demand('libvirtd'):
            st = 'Starts on demand'
        rows.append({'cells': [label, u, st, en if st != 'not installed' else ''], 'actions': [] if st == 'not installed' else
                     [ra('start', 'Start', name=u), ra('stop', 'Stop', True, name=u), ra('restart', 'Restart', name=u), ra('enable', 'Start at boot', name=u), ra('disable', 'Don\'t start at boot', name=u)]})
    # Docker containers (Jellyfin, Home Assistant and other CyberNAS apps)
    if which('docker'):
        for name, label, port in MANAGED_CONTAINERS:
            c = by_name.get(name)
            if c:
                state = c.get('State', '') or 'unknown'
                st = 'running' if state == 'running' else ('stopped' if state in ('exited', 'created') else state)
                status = c.get('Status', '')
                rows.append({'cells': [label, name + ' (Docker)', st + (' - ' + status if status and not status.lower().startswith(st) else ''), 'unless stopped' ],
                             'actions': container_actions(name)})
            elif conts is None and port and port_open(port):
                rows.append({'cells': [label, name + ' (Docker)', 'running (found on port %d)' % port, ''], 'actions': container_actions(name)})
            elif name in ('jellyfin', 'homeassistant'):
                rows.append({'cells': [label, name + ' (Docker)', 'not installed' if conts is not None else 'unknown (Docker not reachable)', ''], 'actions': []})
    else:
        for name, label, port in MANAGED_CONTAINERS[:2]:
            rows.append({'cells': [label, name + ' (Docker)', 'running (found on port %d)' % port if port_open(port) else 'not installed (Docker missing)', ''], 'actions': []})
    me = svc_state('cybernas-web.service', True)
    rows.append({'cells': ['CyberNAS web interface (your account)', 'cybernas-web (user)', me, run(['systemctl', '--user', 'is-enabled', 'cybernas-web.service']).out.strip()], 'actions': []})
    return {'title': 'Services', 'intro': 'The background programs that make the NAS work. Green means running.', 'sections': [table('Services', ['Service', 'Name', 'Running', 'At boot'], rows)]}


def app_manifest(here):
    """SHA-256 of every file install-system.sh copies to /opt/cybernas, taken when the step is queued, so
    install-system.sh can refuse files that changed between the password prompt and the copy."""
    rows = []
    for top in ('cybernas', 'setup-shares.sh', 'install-system.sh', 'README.txt'):
        base = os.path.join(here, top)
        if os.path.isfile(base) and not os.path.islink(base):
            files = [top]
        elif os.path.isdir(base) and not os.path.islink(base):
            files = []
            for d, dirs, fs in os.walk(base):
                dirs[:] = sorted(x for x in dirs if x != '__pycache__' and not os.path.islink(os.path.join(d, x)))
                files += [os.path.relpath(os.path.join(d, x), here) for x in sorted(fs) if os.path.isfile(os.path.join(d, x)) and not os.path.islink(os.path.join(d, x))]
        else:
            continue
        for rel in files:
            if not re.fullmatch(r'[A-Za-z0-9_][A-Za-z0-9._/-]*', rel) or '/..' in rel: raise Fail('Unexpected file name in the app folder: %s' % rel)
            with open(os.path.join(here, rel), 'rb') as fh:
                rows.append('%s  ./%s' % (hashlib.sha256(fh.read()).hexdigest(), rel))
    return '\n'.join(rows)


def full_admin_mode(here):
    try:
        return core.admin_helper(os.path.join(here, 'install-system.sh'), [core.current_user(), core.data_dir(), app_manifest(here)],
                                 'Turn on Full Admin Mode (system service)', 300).text()
    except core.HelperError as e:
        raise Fail(str(e))


def act_services(id, a):
    if id == 'full_admin':
        here = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
        return full_admin_mode(here)
    if id in ('cstart', 'cstop', 'crestart'):
        n = a.get('name')
        if n not in [c[0] for c in MANAGED_CONTAINERS]: raise Fail('Unknown container.')
        cmd = id[1:]
        if docker_ok():
            r = run(['docker', cmd, n], 120)
            if not r.ok: raise Fail(r.text()[-400:] or 'Docker could not %s %s.' % (cmd, n))
            return '%s: %s done.' % (n, cmd.title())
        return admin(['docker', cmd, n], '%s the %s container' % (cmd.title(), n), 120).text() or 'Done.'
    n = a.get('name')
    if n not in [s for s, _ in SERVICES] or id not in ('start', 'stop', 'restart', 'enable', 'disable'): raise Fail('Unknown service.')
    return admin(['systemctl', id, n], '%s the %s service' % (id.title(), n)).text() or 'Done.'


# ======================= network =======================
def page_network():
    rows = []
    if which('nmcli'):
        r = run(['nmcli', '-t', '-f', 'DEVICE,TYPE,STATE,CONNECTION', 'device'])
        rows = [l.split(':') for l in r.out.splitlines() if l and not l.startswith(('lo:', 'veth', 'br-', 'docker', 'lxcbr', 'virbr'))]
    gw = run(['ip', 'route', 'show', 'default']).out.split()
    dns = [l.split()[1] for l in open('/etc/resolv.conf') if l.startswith('nameserver')] if os.path.exists('/etc/resolv.conf') else []
    c = core.load()
    return {'title': 'Network', 'intro': 'How this NAS is connected, and the address other devices use to reach it.',
            'sections': [kv('Summary', [('Computer name', socket.gethostname()), ('Addresses', ', '.join('%s (%s)' % (ip, n) for n, ip in lan_ips())),
                                        ('Router (gateway)', gw[2] if len(gw) > 2 else 'none'), ('DNS', ', '.join(dns)),
                                        ('CyberNAS web', ', '.join('http://%s:%s' % (ip, c['port']) for _, ip in lan_ips()))]),
                         table('Connections', ['Device', 'Type', 'State', 'Connection'], rows, 'nmcli is not available.')] +
                        ([note('The firewall (ufw) is on, and no other device has reached CyberNAS yet. If phones or other computers can\'t open it, use "Let my network reach CyberNAS" below (it only opens the port to your home network, %s).' % lan_subnet(), 'warn', 'Firewall')]
                         if ufw_on() and not lan_seen() else
                         [note('Other devices can reach CyberNAS: last connection from %s at %s.' % (c.get('lan_seen_ip'), c.get('lan_seen')), 'info')] if c.get('lan_seen') else []),
            'missing': [] if which('nmcli') else [missing('nmcli', 'network-manager', 'Lets CyberNAS show and change network settings.')],
            'actions': [action('hostname', 'Change the computer name', fields=[field('name', 'New name', default=socket.gethostname())], confirm='Other devices will find the NAS under the new name.'),
                        action('static', 'Give this NAS a fixed address', 'A fixed address means the NAS is always at the same place on your network.',
                               [field('conn', 'Connection', 'select', options=[r[3] for r in rows if len(r) > 3 and r[3]]), field('ip', 'Address with size', placeholder='192.168.1.50/24'), field('gw', 'Router', placeholder='192.168.1.1'), field('dns', 'DNS', default='1.1.1.1')],
                               danger=True, confirm='A wrong address can cut this NAS off the network until it is fixed at the keyboard.'),
                        action('dhcp', 'Go back to an automatic address', fields=[field('conn', 'Connection', 'select', options=[r[3] for r in rows if len(r) > 3 and r[3]])], danger=True, confirm='The address may change.'),
                        action('open_port', 'Let my network reach CyberNAS', 'Adds one firewall rule so devices on your home network can open the web interface. Nothing else changes.', [field('subnet', 'Home network', default=lan_subnet())]),
                        action('port', 'Web interface port', fields=[field('port', 'Port', 'number', c['port'])], confirm='CyberNAS restarts on the new port.')]}


def act_network(id, a):
    if id == 'hostname':
        n = safe_name(a.get('name'), 'computer name')
        return admin(['hostnamectl', 'set-hostname', n], 'Rename this computer to %s' % n).text() or 'Renamed.'
    if id in ('static', 'dhcp'):
        conn = a.get('conn', '')
        if not conn or conn not in run(['nmcli', '-t', '-f', 'NAME', 'connection']).out.splitlines(): raise Fail('Unknown connection.')
        if id == 'dhcp':
            return admin(['nmcli', 'connection', 'modify', 'id', conn, 'ipv4.method', 'auto', 'ipv4.addresses', '', 'ipv4.gateway', ''], 'Use an automatic address on %s' % conn).text() or 'Done. Reconnect to apply.'
        ip, gw, dns = str(a.get('ip', '')), str(a.get('gw', '')), str(a.get('dns', ''))
        try:
            ipaddress.IPv4Interface(ip); ipaddress.IPv4Address(gw)
            if '/' not in ip: raise ValueError
            dns_list = [str(ipaddress.ip_address(x)) for x in re.split(r'[\s,]+', dns.strip()) if x]
        except ValueError:
            raise Fail('Address must look like 192.168.1.50/24, router like 192.168.1.1 and DNS like 1.1.1.1.')
        dns = ','.join(dns_list)
        return admin(['nmcli', 'connection', 'modify', 'id', conn, 'ipv4.method', 'manual', 'ipv4.addresses', ip, 'ipv4.gateway', gw, 'ipv4.dns', dns], 'Give %s the fixed address %s' % (conn, ip)).text() or 'Saved. It applies the next time the connection starts.'
    if id == 'open_port':
        return open_port(a.get('subnet'))
    if id == 'port':
        p = int(a.get('port') or 8686)
        if not 1024 <= p <= 65535: raise Fail('Use a port between 1024 and 65535.')
        core.update(port=p); return 'Saved. Restart CyberNAS (Repair > Restart the web interface) to use port %d.' % p
    raise Fail('Unknown action')


def lan_seen():
    return bool(core.load().get('lan_seen'))


def ufw_on():
    return svc_state('ufw') == 'active'


def lan_subnet():
    ips = [ip for _, ip in lan_ips() if not ip.startswith('100.')]
    return (ips[0].rsplit('.', 1)[0] + '.0/24') if ips else '192.168.0.0/16'


def open_port(subnet=None):
    subnet = subnet or lan_subnet()
    try:
        if not isinstance(subnet, str) or '/' not in subnet: raise ValueError
        subnet = str(ipaddress.IPv4Network(subnet, strict=False))
    except ValueError:
        raise Fail('Network must look like 192.168.1.0/24.')
    port = str(int(core.load()['port']))
    return admin(['ufw', 'allow', 'from', subnet, 'to', 'any', 'port', port, 'proto', 'tcp', 'comment', 'CyberNAS web'],
                 'Let devices on %s reach CyberNAS (firewall: allow port %s)' % (subnet, port)).text() or 'Done.'


# ======================= repair =======================
CLAMAV_DROPIN = '/etc/systemd/system/clamav-freshclam-once.service.d/cybernas.conf'


def clamav_fix_applied():
    try:
        return os.path.exists(CLAMAV_DROPIN) and 'SuccessExitStatus=11' in open(CLAMAV_DROPIN).read()
    except OSError:
        return False


def repair_missing_tools():
    return [t for t in installer.missing() if t['package']]


def repair_install_action():
    miss = repair_missing_tools()
    if not miss:
        return []
    names = ', '.join(t['label'] for t in miss)
    return [action('install_missing', 'Install missing tools: ' + names, 'Missing: ' + names + '. Pick one to install.',
                   fields=[field('package', 'Package', 'select', options=[t['package'] for t in miss])])]


def page_repair():
    c = core.load()
    checks = [('Share folder exists', os.path.isdir(c['share_root'])), ('Share folder writable', os.access(c['share_root'], os.W_OK)),
              ('Web interface service', svc_state('cybernas-web.service', True) == 'active' or core.is_root()),
              ('Desktop launcher', bool(glob.glob(os.path.expanduser('~/.local/share/applications/io.github.venuspcs.CyberNAS*.desktop')) or os.path.exists('/usr/share/applications/io.github.venuspcs.CyberNAS.desktop'))),
              ('rsync available', bool(which('rsync'))), ('Docker reachable', bool(docker_ok())), ('Full Admin Mode', core.is_root())]
    return {'title': 'Repair', 'intro': 'One-click fixes for common problems. Each one says what it will do first.',
            'sections': [table('Health checks', ['Check', 'Result'], [[a, 'OK' if b else 'needs a fix'] for a, b in checks])]
                         + ([{'kind': 'note', 'title': 'Tools', 'text': 'All tools installed.'}] if not repair_missing_tools() else
                            [{'kind': 'note', 'title': 'Tools', 'text': 'Missing: ' + ', '.join('%s (%s)' % (t['label'], t['package']) for t in repair_missing_tools()) + '.'}])
                         + ([{'kind': 'note', 'title': 'ClamAV', 'text': 'The ClamAV update fix is already applied (clamav-freshclam-once no longer fails just because the virus database could not be downloaded).'}] if clamav_fix_applied() else []),
            'actions': [action('fix_share', 'Recreate the share folder'), action('restart_web', 'Restart the web interface'),
                        action('open_port', 'Let my network reach CyberNAS (firewall)', 'Use this if phones or other computers can\'t open CyberNAS. Opens only port %s, only to %s.' % (c['port'], lan_subnet())),
                        action('docker_group', 'Let me manage Docker', 'Adds your account to the "docker" group so apps work without the password (log out and in afterwards).'),
                        action('libvirt_group', 'Let me manage VMs', 'Adds your account to the "libvirt" group.'),
                        action('fs_check', 'Check a btrfs pool for errors (read-only)', fields=[field('mount', 'Pool', 'select', options=[p['mount'] for p in btrfs_pools()])]),
                        action('setup_shares', 'Set up sharing for my network', 'One admin prompt: opens the firewall to your home network (%s) for Samba, Jellyfin (8096) and Home Assistant (8123); sets your Samba password (leave it empty to keep the current one); adds the [Backup] and [Data] drive shares if they are missing (smb.conf is backed up first); checks smb.conf and restarts Samba. Safe to run again.' % lan_subnet()),
                        *([] if clamav_fix_applied() else [action('fix_clamav', 'Fix the ClamAV update failure', 'The once-a-day ClamAV virus database update (clamav-freshclam-once) shows as failed when it cannot download the database. This lets that one error stop marking the service as failed, clears the old failure, and runs the update once to show what happens. Nothing else is changed.')]),
                        action('full_admin', 'Turn on Full Admin Mode', 'Runs the CyberNAS web interface as a system service with admin rights, so admin actions work from any browser without a password prompt. Asks for the password once.', confirm='CyberNAS will run with administrator rights.'),
                        *repair_install_action()]}


ALL_PACKAGES = {'smartmontools', 'btrfs-progs', 'mdadm', 'zfsutils-linux', 'samba', 'nfs-kernel-server', 'docker.io', 'libvirt-daemon-system', 'qemu-system-x86', 'virtinst', 'rsync', 'network-manager', 'jellyfin'}


def install_package(pkg):
    if pkg not in ALL_PACKAGES: raise Fail('Unknown package.')
    key = next((t[0] for t in installer.TOOLS if pkg in t[2]), None)
    if not key: raise Fail('Unknown package.')
    return install_admin('Install %s (CyberNAS checks first and stops if anything, especially an NVIDIA driver, would be removed)' % pkg, 3600, tool=key).text()


def install_admin(why, timeout, **kw):
    """Runs installer.py --root (from the bytes read now, hash-checked by root) with one password prompt."""
    try:
        return core.admin_helper(os.path.join(os.path.dirname(os.path.abspath(__file__)), 'installer.py'), install_argv(**kw), why, timeout)
    except core.HelperError as e:
        raise Fail(str(e))


def install_argv(page=None, tool=None, jellyfin=False, homeassistant=False, progress=True):
    """The installer's arguments (after the program name)."""
    argv = ['--root', '--user', core.owner_user()]
    if progress: argv += ['--progress', core.path('install-progress.log')]
    if page: argv += ['--page', page]
    if tool: argv += ['--tool', tool]
    if jellyfin: argv.append('--jellyfin')
    if homeassistant: argv.append('--homeassistant')
    return argv


def install_panel(page=None, dashboard=False):
    miss = installer.missing(page)
    rows = [[t['label'], 'installed' if t['installed'] else 'missing', t['package'] or (t['note'] if not t['installed'] else ''), t['why']] for t in installer.status(page)]
    last = ''
    try:
        last = open(core.path('install-progress.log')).read()[-6000:]
    except OSError:
        pass
    return {'kind': 'install', 'title': 'Install everything missing' if dashboard else 'Install what this page needs',
            'page': page or '', 'dashboard': dashboard, 'missing': [{'label': t['label'], 'package': t['package'], 'note': t['note']} for t in miss],
            'rows': rows, 'docker': bool(which('docker')), 'last': last,
            'cli': '%s install-missing%s' % (os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), 'bin', 'cybernas'), (' --page ' + page) if page else '')}


def act_install_missing(id, a):
    page = a.get('page') or None
    if page and page not in {p for t in installer.TOOLS for p in t[3]}:
        raise Fail('Unknown page.')
    if id == 'simulate':
        import io, contextlib
        buf = io.StringIO()
        with contextlib.redirect_stdout(buf):
            installer.root_install(None, page, progress=installer.Progress(), simulate_only=True)
        return buf.getvalue()
    if id == 'install':
        try: os.remove(core.path('install-progress.log'))
        except OSError: pass
        what = 'what the %s page needs' % page if page else 'every missing tool'
        extra = [x for x, f in (('Jellyfin', a.get('jellyfin')), ('Home Assistant', a.get('homeassistant'))) if f]
        return install_admin('Install %s%s (checks with apt-get -s first; stops if anything would be removed, especially NVIDIA drivers; checks the NVIDIA driver afterwards)'
                             % (what, ' and set up ' + ' and '.join(extra) if extra else ''), 7200,
                             page=page, jellyfin=bool(a.get('jellyfin')), homeassistant=bool(a.get('homeassistant'))).text()
    raise Fail('Unknown action')


def act_repair(id, a):
    if id == 'open_port': return open_port()
    if id == 'fix_share': return 'Share folder ready: %s' % share_root()
    if id == 'restart_web':
        if core.is_root(): run(['systemctl', '--no-block', 'restart', 'cybernas.service'])
        else: run(['systemctl', '--user', '--no-block', 'restart', 'cybernas-web.service'])
        return 'Restarting. Reload this page in a few seconds.'
    if id in ('docker_group', 'libvirt_group'):
        g = 'docker' if id == 'docker_group' else 'libvirt'
        u = core.owner_user()
        return admin(['usermod', '-aG', g, '--', u], 'Add %s to the %s group' % (u, g)).text() or 'Done. Log out and back in.'
    if id == 'fs_check':
        m = a.get('mount')
        if m not in [p['mount'] for p in btrfs_pools()]: raise Fail('Unknown pool.')
        return admin(['btrfs', 'device', 'stats', m], 'Read the error counters of %s' % m).text()
    if id in ('setup_shares', 'setup_shares2'): return act_setup_shares(id, a)
    if id == 'fix_clamav':
        if clamav_fix_applied():
            return 'The ClamAV update fix is already applied. Nothing to do.'
        if not os.path.exists('/lib/systemd/system/clamav-freshclam-once.service') and not os.path.exists('/usr/lib/systemd/system/clamav-freshclam-once.service'):
            return 'The ClamAV once-a-day update is not installed on this computer. Nothing to fix.'
        lines = ['mkdir -p /etc/systemd/system/clamav-freshclam-once.service.d',
                 "printf '%s\\n' '# Added by CyberNAS: freshclam exit 11 means it could not download the virus database' '# (mirror unreachable, rate limited or blocked). Do not leave the service marked as failed for that.' '[Service]' 'SuccessExitStatus=11' > /etc/systemd/system/clamav-freshclam-once.service.d/cybernas.conf",
                 'systemctl daemon-reload',
                 'systemctl reset-failed clamav-freshclam-once.service || true',
                 'systemctl start clamav-freshclam-once.service || true',
                 'if systemctl is-failed --quiet clamav-freshclam-once.service; then echo "The ClamAV update still shows as failed:"; systemctl status clamav-freshclam-once.service --no-pager -n 5 | tail -n 6; exit 1; fi',
                 'echo "Fixed: clamav-freshclam-once is no longer marked as failed ($(systemctl show -p Result --value clamav-freshclam-once.service))."',
                 'echo "Last lines of the ClamAV update log:"; tail -n 4 /var/log/clamav/freshclam.log 2>/dev/null || true']
        return admin_script(lines, 'Fix the ClamAV update failure (clamav-freshclam-once)').text() or 'Done.'
    if id == 'full_admin':
        here = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
        return full_admin_mode(here)
    if id == 'install_missing': return install_package(a.get('package'))
    raise Fail('Unknown action')


# ======================= updates / settings / about =======================
def page_updates():
    return {'title': 'Updates', 'intro': 'Keep CyberNAS and the computer up to date.',
            'sections': [kv('CyberNAS', [('Version', VERSION), ('Channel', 'stable'), ('Installed at', os.path.dirname(os.path.dirname(os.path.abspath(__file__))))]),
                         note('System updates are checked only when you click. CyberNAS refuses any update that would remove packages (this protects drivers like NVIDIA).', 'info')],
            'actions': [action('check', 'Check for system updates'), action('upgrade', 'Install system updates', confirm='Installs updates now. Nothing will be removed.')]}


def act_updates(id, a):
    if id == 'check':
        r = run(['apt', 'list', '--upgradable'], 120)
        lines = [l for l in r.out.splitlines() if '/' in l]
        return '%d updates available.\n' % len(lines) + '\n'.join(lines[:200])
    if id == 'upgrade':
        nv = "dpkg-query -W -f='$" "{db:Status-Abbrev} $" "{Package}\\n' 2>/dev/null | awk '$1 ~ /^ii/ && $2 ~ /^(nvidia|libnvidia|firmware-nvidia)/ {print $2}' | sort"
        return admin_script(['export DEBIAN_FRONTEND=noninteractive', 'apt-get update -q',
                             'NV_BEFORE=$(%s)' % nv,
                             'SIM=$(apt-get -s upgrade) || { echo "apt could not plan the update, so nothing was changed."; exit 1; }',
                             'if printf "%s\\n" "$SIM" | grep -E "^Remv"; then echo "Updating would REMOVE the packages above (NVIDIA drivers are protected), so CyberNAS stopped. Nothing was changed."; exit 1; fi',
                             'apt-get upgrade -y -q --no-remove -o Dpkg::Options::=--force-confold',
                             'NV_AFTER=$(%s)' % nv,
                             'if [ "$NV_BEFORE" != "$NV_AFTER" ]; then echo "WARNING: the list of NVIDIA packages changed:"; echo "before: $NV_BEFORE"; echo "after:  $NV_AFTER"; else echo "NVIDIA packages unchanged ($(printf "%s" "$NV_BEFORE" | grep -c .) installed)."; fi',
                             'command -v nvidia-smi >/dev/null && { nvidia-smi -L || echo "WARNING: NVIDIA driver check failed"; } || true'],
                            'Install system updates (nothing will be removed)', 7200).text()
    raise Fail('Unknown action')


def page_settings():
    c = core.load()
    return {'title': 'Settings', 'intro': 'Your CyberNAS login and preferences.',
            'sections': [kv('Now', [('Login user', 'admin'), ('First password file', core.path('admin-password.txt')), ('Web port', c['port']), ('Listening on', c['bind']),
                                    ('Data folder', core.data_dir()), ('Full Admin Mode', 'on' if core.is_root() else 'off (admin actions ask for the password)'), ('Theme', c['theme'])])],
            'actions': [action('password', 'Change the CyberNAS password', fields=[field('old', 'Current password', 'password'), field('new', 'New password (8+ characters)', 'password'), field('new2', 'New password again', 'password')]),
                        action('theme', 'Theme', fields=[field('theme', 'Look', 'select', c['theme'], ['normal', 'high'])]),
                        action('bind', 'Who can reach the web interface', fields=[field('bind', 'Listen on', 'select', c['bind'], ['0.0.0.0', '127.0.0.1'])], confirm='127.0.0.1 means only this computer. Restart to apply.')]}


def act_settings(id, a):
    if id == 'password':
        if not core.check_password(a.get('old', '')): raise Fail('The current password is not right.')
        new = a.get('new', '')
        if not isinstance(new, str) or len(new) < 8 or len(new) > 1024 or new != a.get('new2') or core.has_ctrl(new): raise Fail('The new passwords must match and be at least 8 characters.')
        core.set_password(new)
        try: os.remove(core.path('admin-password.txt'))
        except OSError: pass
        core.log('admin password changed'); return 'Password changed. The first-password file was deleted. Every device was signed out, so sign in again with the new password.'
    if id == 'theme':
        if a.get('theme') not in ('normal', 'high'): raise Fail('Unknown theme.')
        core.update(theme=a['theme']); return 'Saved. Reload to see it.'
    if id == 'bind':
        if a.get('bind') not in ('0.0.0.0', '127.0.0.1'): raise Fail('Unknown option.')
        core.update(bind=a['bind']); return 'Saved. Restart CyberNAS to apply.'
    raise Fail('Unknown action')


def page_about():
    return {'title': 'About CyberNAS', 'about': True, 'version': VERSION, 'donate': DONATE_URL,
            'intro': 'CyberNAS turns any Linux computer into a home NAS: one place to watch your drives, build storage pools, take snapshots, share folders, stream media, run apps and VMs, and back everything up. It works from this window or from any browser on your network, with no internet needed.',
            'sections': [table('What it does', ['Feature', 'In plain English'], [
                ['Dashboard', 'Live CPU, memory, disk, network and temperature.'], ['Disks & Health', 'Every drive and its SMART health, before it fails.'],
                ['Storage Pools', 'btrfs, RAID (mdadm) and ZFS: create, expand, scrub, repair. Practice safely on loopback files.'],
                ['Snapshots', 'Freeze folders in time and restore files after mistakes or ransomware.'], ['Shares', 'Built-in web/WebDAV share, plus SMB and NFS.'],
                ['Files & Streaming', 'Browse, upload, download and play video, music and photos in any browser.'], ['Users & Groups', 'Accounts, groups, Samba passwords and folder permissions.'],
                ['Jellyfin, Home Assistant, Docker Apps, VMs', 'Install and manage them with one click.'], ['Backups & Sync', 'Scheduled rsync copies to drives or other computers.'],
                ['Alerts, Services, Network, Repair, Updates', 'Spot problems and fix them in plain English.']])]}


PAGE_IDS = {p for p, _ in PAGES}


def page(name):
    f = globals().get('page_' + name) if name in PAGE_IDS else None
    if not f: raise Fail('Unknown page')
    p = f()
    if name == 'dashboard':
        p['install'] = install_panel(None, True)
    elif name in {pg for t in installer.TOOLS for pg in t[3]} and installer.missing(name):
        p['install'] = install_panel(name)
    if name == 'repair':
        p['install'] = install_panel(None, True)
    return p


def act(name, id, args):
    if name == 'install':
        return act_install_missing(id, args or {})
    f = globals().get('act_' + name) if name in PAGE_IDS else None
    if not f or not isinstance(id, str) or not re.fullmatch(r'[a-z0-9_]{1,40}', id): raise Fail('Unknown page')
    return f(id, args if isinstance(args, dict) else {})
