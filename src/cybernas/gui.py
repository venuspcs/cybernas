"""CyberNAS desktop window: the same interface as the web, in its own window, signed in automatically.
Admin steps open the system's own password window (pkexec); CyberNAS never sees the password."""
import http.client, json, os, re, shutil, subprocess, sys, threading, time, urllib.parse, urllib.request
from PyQt6.QtCore import QUrl, QTimer, Qt, pyqtSignal, QObject
from PyQt6.QtGui import QIcon, QDesktopServices, QGuiApplication
from PyQt6.QtWidgets import QApplication, QMainWindow, QMessageBox
from PyQt6.QtWebEngineWidgets import QWebEngineView
from PyQt6.QtWebEngineCore import QWebEnginePage, QWebEngineProfile
from . import core, VERSION

ICON = os.path.join(os.path.dirname(os.path.abspath(__file__)), 'web', 'icon.svg')


def base():
    return 'http://127.0.0.1:%d' % int(core.load()['port'])


def alive():
    try:
        with urllib.request.urlopen(base() + '/api/hello', timeout=2) as r:
            return json.load(r).get('app') == 'CyberNAS'
    except Exception:
        return False


def ensure_server():
    """Uses the running web service; starts it (or an in-window server) if it isn't running."""
    if alive(): return 'service'
    subprocess.run(['systemctl', '--user', 'start', 'cybernas-web.service'], capture_output=True, timeout=20)
    for _ in range(20):
        if alive(): return 'service'
        time.sleep(0.3)
    from . import server
    threading.Thread(target=server.serve, daemon=True).start()
    for _ in range(30):
        if alive(): return 'in-window'
        time.sleep(0.2)
    return ''


def token_login_url(page):
    """The automatic sign-in address, or the normal sign-in page when the server does not take this window's
    token (Full Admin Mode keeps its own token where only root can read it, so the window asks for the password)."""
    page = page if page and re.fullmatch(r'[a-z]{1,20}', page) else ''
    tok = core.desktop_token()
    try:
        c = http.client.HTTPConnection('127.0.0.1', int(core.load()['port']), timeout=5)
        c.request('GET', '/desktop-login?' + urllib.parse.urlencode({'token': tok}))
        ok = c.getresponse().status == 302; c.close()
    except Exception:
        ok = False
    if ok:
        return base() + '/desktop-login?' + urllib.parse.urlencode(dict({'token': tok}, **({'page': page} if page else {})))
    return base() + '/' + ('#' + page if page else '')


class Page(QWebEnginePage):
    def __init__(self, profile, win):
        super().__init__(profile, win); self.win = win

    def acceptNavigationRequest(self, url, nav_type, is_main):
        if url.scheme() == 'cybernas-admin':
            pid = url.host() or url.path().strip('/')
            if re.fullmatch(r'[0-9a-f]{12}', pid): self.win.run_admin(pid)
            return False
        if url.scheme() in ('http', 'https') and url.host() not in ('127.0.0.1', 'localhost'):
            QDesktopServices.openUrl(url); return False
        return super().acceptNavigationRequest(url, nav_type, is_main)

    def javaScriptConsoleMessage(self, level, msg, line, src):
        if level != QWebEnginePage.JavaScriptConsoleMessageLevel.InfoMessageLevel:
            core.log('page script: %s (%s:%s)' % (msg, src, line), 'error'); self.win.js_errors.append(msg)

    def createWindow(self, _type):   # target=_blank links (Donate) open in the real browser
        tmp = QWebEnginePage(self.profile(), self)
        tmp.urlChanged.connect(lambda u: (QDesktopServices.openUrl(u) if u.host() not in ('127.0.0.1', 'localhost') else self.setUrl(u), tmp.deleteLater()))
        return tmp


class Sig(QObject):
    done = pyqtSignal(str)


class Window(QMainWindow):
    def __init__(self, shot=None, page=None, tour=None):
        super().__init__()
        self.js_errors = []
        self.setWindowTitle('CyberNAS %s' % VERSION); self.setWindowIcon(QIcon(ICON))
        scr = QGuiApplication.primaryScreen().availableGeometry()
        self.resize(min(1240, scr.width() - 40), min(820, scr.height() - 40)); self.move(scr.center() - self.rect().center())
        prof = QWebEngineProfile('cybernas', self)
        prof.setHttpUserAgent(prof.httpUserAgent() + ' CyberNAS-Desktop/' + VERSION)
        prof.setPersistentStoragePath(core.path('webengine')); prof.setCachePath(core.path('webengine-cache'))   # keep the window's data with CyberNAS, not in /home
        self.view = QWebEngineView(self); self.view.setPage(Page(prof, self)); self.setCentralWidget(self.view)
        self.sig = Sig(); self.sig.done.connect(lambda m: None)
        self.view.load(QUrl(token_login_url(page)))
        if tour:
            self.tour_dir = tour; os.makedirs(tour, exist_ok=True)
            self.tour_pages = [p for p, _ in __import__('cybernas.features', fromlist=['PAGES']).PAGES]
            self.view.loadFinished.connect(lambda ok: QTimer.singleShot(3000, self.tour_next))
        if shot:
            self.view.loadFinished.connect(lambda ok: QTimer.singleShot(4000, lambda: (self.grab().save(shot), print('saved', shot, flush=True), QApplication.quit())))

    def tour_next(self):
        cur = getattr(self, 'tour_cur', None)
        if cur:
            self.grab().save(os.path.join(self.tour_dir, cur + '.png'))
            self.view.page().runJavaScript("(document.querySelector('.note.bad')||{}).textContent||''", lambda t, c=cur: print('PAGE %-14s %s' % (c, 'ERROR ' + t if t else 'ok'), flush=True))
        if not self.tour_pages:
            QTimer.singleShot(800, lambda: (print('JS_ERRORS %d %s' % (len(self.js_errors), ' | '.join(self.js_errors[:5])), flush=True), QApplication.quit())); return
        self.tour_cur = self.tour_pages.pop(0)
        self.view.page().runJavaScript("location.hash='%s'" % self.tour_cur)
        QTimer.singleShot(3500, self.tour_next)

    def run_admin(self, pid):
        def work():
            tok = core.desktop_token()
            try:
                req = urllib.request.Request(base() + '/api/pending/' + pid, headers={'X-Desktop-Token': tok})
                with urllib.request.urlopen(req, timeout=10) as r:
                    job = json.load(r)
            except Exception as e:
                core.log('desktop admin fetch failed: %s' % e, 'error'); return
            argv = [str(x) for x in job['argv']]
            # the program that runs as root is looked up only in the system folders, never in this account's PATH
            if argv and not argv[0].startswith('/'): argv[0] = shutil.which(argv[0], path=core.SEARCH_PATH) or ''
            try:
                if not argv or not argv[0]: raise RuntimeError('That admin tool is not installed in the system folders.')
                p = subprocess.run(['pkexec'] + argv, capture_output=True, text=True, input=job.get('input'), timeout=7200)
                res = {'rc': p.returncode, 'out': p.stdout, 'err': p.stderr}
            except Exception as e:
                res = {'rc': 1, 'out': '', 'err': str(e)}
            req = urllib.request.Request(base() + '/api/pending/' + pid + '/result', data=json.dumps(res).encode(), method='POST',
                                         headers={'X-Desktop-Token': tok, 'Content-Type': 'application/json'})
            try: urllib.request.urlopen(req, timeout=10).read()
            except Exception as e: core.log('desktop admin result failed: %s' % e, 'error')
        threading.Thread(target=work, daemon=True).start()


def main(shot=None, page=None, tour=None):
    os.environ.setdefault('QTWEBENGINE_CHROMIUM_FLAGS', '--disable-gpu-compositing')
    app = QApplication(sys.argv); app.setApplicationName('CyberNAS'); app.setDesktopFileName('io.github.venuspcs.CyberNAS'); app.setWindowIcon(QIcon(ICON))
    mode = ensure_server()
    if not mode:
        QMessageBox.critical(None, 'CyberNAS', 'CyberNAS could not start its web interface. Port %s may be in use. See the log in %s.' % (core.load()['port'], core.data_dir()))
        return 1
    w = Window(shot, page, tour); w.show()
    return app.exec()
