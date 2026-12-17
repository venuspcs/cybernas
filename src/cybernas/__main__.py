import argparse, json, sys


def setup_shares(argv):
    """cybernas setup-shares: firewall for Samba/Jellyfin/HA, Samba password (asked, hidden), [Backup] and [Data] shares."""
    import os, pwd, subprocess
    from . import features
    user = os.environ.get('SUDO_USER') or pwd.getpwuid(os.getuid()).pw_name
    subnet = argv[0] if argv else features.lan_subnet()
    script = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), 'setup-shares.sh')
    if not os.path.exists(script):
        print('setup-shares.sh is missing from the CyberNAS app folder.'); return 1
    if os.geteuid() == 0:
        return subprocess.call(['/bin/sh', script, user, subnet])
    print('CyberNAS setup-shares: opens the firewall to %s for Samba, Jellyfin (8096) and Home Assistant (8123),' % subnet)
    print('sets the Samba password for %s (asked twice, hidden, never logged), adds the [Backup] and [Data] shares' % user)
    print('if missing (smb.conf is backed up first), checks smb.conf and restarts Samba. Safe to run again.')
    return subprocess.call(['sudo', '/bin/sh', script, user, subnet])


def main():
    if len(sys.argv) > 1 and sys.argv[1] == 'install-missing':
        from .installer import cli
        return cli(sys.argv[2:])
    if len(sys.argv) > 1 and sys.argv[1] == 'setup-shares':
        return setup_shares(sys.argv[2:])
    ap = argparse.ArgumentParser(prog='cybernas', description='CyberNAS: free NAS manager by Veteran Prepper')
    ap.add_argument('--version', action='store_true')
    ap.add_argument('--serve', action='store_true', help='run the web interface (what the service runs)')
    ap.add_argument('--port', type=int); ap.add_argument('--bind')
    ap.add_argument('--selftest', action='store_true', help='load every page and print a pass/fail line for each')
    ap.add_argument('--screenshot', metavar='PNG', help='open the window, save a screenshot, quit')
    ap.add_argument('--page', help='page to open in the window')
    ap.add_argument('--tour', metavar='DIR', help='open every page in the window, save a screenshot of each, report script errors, quit')
    ap.add_argument('--set-password', action='store_true', help='set the admin password from stdin')
    ap.add_argument('command', nargs='?', choices=['install-missing', 'setup-shares'], help='install-missing: install every tool the features need (asks for sudo); add --simulate to only preview. setup-shares: firewall, Samba password and drive shares (asks for sudo)')
    a, extra = ap.parse_known_args()
    if extra:
        ap.error('unknown arguments: %s' % ' '.join(extra))
    from . import VERSION, core
    if a.version:
        print('CyberNAS', VERSION); return 0
    if a.serve:
        from . import server
        server.serve(a.port, a.bind); return 0
    if a.set_password:
        pw = sys.stdin.readline().rstrip('\n')
        if len(pw) < 8: print('Use at least 8 characters.'); return 1
        core.set_password(pw); print('Password set.'); return 0
    if a.selftest:
        from . import features
        bad = 0
        for pid, title in features.PAGES:
            if pid == 'files': continue
            try:
                p = features.page(pid); json.dumps(p)
                print('PASS %-14s %d sections, %d actions, missing: %s' % (pid, len(p.get('sections', [])), len(p.get('actions', [])), ', '.join(m['package'] for m in p.get('missing', [])) or '-'))
            except Exception as e:
                bad += 1; print('FAIL %-14s %s' % (pid, e))
        return 1 if bad else 0
    from .gui import main as gmain
    return gmain(a.screenshot, a.page, a.tour)


if __name__ == '__main__':
    sys.exit(main())
