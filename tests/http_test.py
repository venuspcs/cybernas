"""End-to-end test of a running CyberNAS web interface. Usage: http_test.py BASE_URL PASSWORD_FILE [--readonly-checks]"""
import json, sys, urllib.request, http.cookiejar, base64, re, time
base, pwf = sys.argv[1], sys.argv[2]
full = '--readonly-checks' not in sys.argv
pw = re.search(r'Password: (\S+)', open(pwf).read()).group(1)
cj = http.cookiejar.CookieJar(); op = urllib.request.build_opener(urllib.request.HTTPCookieProcessor(cj))
res = []
def req(path, data=None, method=None, headers=None, raw=False):
    h = {'X-CyberNAS': '1'}; h.update(headers or {})
    if isinstance(data, dict): data = json.dumps(data).encode(); h['Content-Type'] = 'application/json'
    r = urllib.request.Request(base + path, data=data, method=method or ('POST' if data is not None else 'GET'), headers=h)
    try:
        with op.open(r, timeout=120) as f: b = f.read(); code = f.status; hd = dict(f.headers)
    except urllib.error.HTTPError as e: b = e.read(); code = e.code; hd = dict(e.headers)
    return code, (b if raw else (json.loads(b) if b[:1] in (b'{', b'[') else b)), hd
def check(name, cond, info=''):
    res.append((name, bool(cond))); print(('PASS ' if cond else 'FAIL ') + name + ('' if cond else '  ' + str(info)[:300]), flush=True)
c, d, _ = req('/api/page/dashboard'); check('pages locked before login', c == 401)
c, d, _ = req('/api/login', {'password': 'wrong-password'}); check('wrong password refused', c == 403)
c, d, _ = req('/api/login', {'password': pw}); check('login works', c == 200, d)
c, d, _ = req('/', raw=True); check('index page', c == 200 and b'CyberNAS' in d)
for f in ('/app.js', '/app.css', '/icon.svg'):
    c, d, _ = req(f, raw=True); check('static ' + f, c == 200 and len(d) > 500)
c, pages, _ = req('/api/pages'); check('page list', c == 200 and len(pages) == 19, pages)
for p in pages:
    if p['id'] == 'files': continue
    t = time.time(); c, d, _ = req('/api/page/' + p['id'])
    check('page %s loads (%.1fs)' % (p['id'], time.time() - t), c == 200 and isinstance(d, dict) and d.get('title'), d)
c, d, _ = req('/api/page/about'); check('about has donate link', d.get('donate') == 'https://github.com/sponsors/venuspcs')
c, d, _ = req('/api/files?path='); check('files list', c == 200 and 'items' in d, d)
c, d, _ = req('/api/files?path=../..'); check('path traversal blocked', c == 400, d)
c, d, _ = req('/api/action/dashboard/x', {}, headers={'X-CyberNAS': ''}); check('POST without header blocked', c == 403)
if full:
    body = b'0123456789' * 1000
    c, d, _ = req('/api/upload?path=&name=cn-selftest.txt', body, headers={'Content-Type': 'application/octet-stream'}); check('upload', c == 200, d)
    c, d, hd = req('/files/cn-selftest.txt', raw=True, headers={'Range': 'bytes=10-19'}); check('streaming range request', c == 206 and d == b'0123456789' and hd.get('Content-Range') == 'bytes 10-19/10000', (c, d[:40], hd.get('Content-Range')))
    c, d, _ = req('/api/mkdir', {'path': 'cn-selftest-dir'}); check('new folder', c == 200, d)
    c, d, _ = req('/api/rename', {'path': 'cn-selftest-dir', 'name': 'cn-selftest-dir2'}); check('rename', c == 200, d)
    auth = {'Authorization': 'Basic ' + base64.b64encode(('admin:' + pw).encode()).decode()}
    o2 = urllib.request.build_opener()
    def dav(path, method, data=None, extra=None):
        h = dict(auth); h.update(extra or {})
        r = urllib.request.Request(base + path, data=data, method=method, headers=h)
        try:
            with o2.open(r, timeout=60) as f: return f.status, f.read()
        except urllib.error.HTTPError as e: return e.code, e.read()
    c, d = dav('/dav/', 'PROPFIND', b'', {'Depth': '1'}); check('WebDAV list', c == 207 and b'cn-selftest.txt' in d, (c, d[:200]))
    c, d = dav('/dav/cn-dav.txt', 'PUT', b'hello from webdav'); check('WebDAV upload', c == 201, c)
    c, d = dav('/dav/cn-dav.txt', 'GET'); check('WebDAV download', c == 200 and d == b'hello from webdav', d)
    c, d = dav('/dav/cn-dav.txt', 'DELETE'); check('WebDAV delete', c == 204, c)
    r = urllib.request.Request(base + '/dav/', method='PROPFIND', headers={'Depth': '0', 'Authorization': 'Basic ' + base64.b64encode(b'admin:nope').decode()})
    try: o2.open(r, timeout=20); code = 200
    except urllib.error.HTTPError as e: code = e.code
    check('WebDAV wrong password refused', code == 401)
    for n in ('cn-selftest.txt', 'cn-selftest-dir2'):
        c, d, _ = req('/api/delete', {'path': n}); check('delete ' + n, c == 200, d)
c, d, _ = req('/api/logout', {}); c2, _, _ = req('/api/pages'); check('logout', c == 200 and c2 == 401)
bad = [n for n, ok in res if not ok]
print('\n%d passed, %d failed' % (len(res) - len(bad), len(bad)))
sys.exit(1 if bad else 0)
