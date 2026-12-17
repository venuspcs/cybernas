#!/bin/sh
# Runs every CyberNAS automated test against an unpacked release folder. Usage: run-tests.sh APPDIR TESTSDIR
set -u
APP=$(cd "$1" && pwd); T=$(cd "$2" && pwd); W=$(mktemp -d); FAIL=0
export PYTHONDONTWRITEBYTECODE=1
echo "== $(uname -m) python $(python3 -V 2>&1 | cut -d' ' -f2) app $APP"
echo "== syntax"; for f in "$APP"/*.sh; do sh -n "$f" || FAIL=1; done
python3 - "$APP" <<'PY' || FAIL=1
import ast, pathlib, sys
for p in pathlib.Path(sys.argv[1]).rglob('*.py'): ast.parse(p.read_text(), str(p))
print('python syntax ok')
PY
echo "== test_security"; CYBERNAS_SRC="$APP" python3 "$T/test_security.py" > "$W/sec.log" 2>&1 || FAIL=1; tail -4 "$W/sec.log" | head -3
echo "== selftest"; CYBERNAS_DATA="$W/data" PYTHONPATH="$APP" python3 -m cybernas --selftest > "$W/self.log" 2>&1 || FAIL=1
echo "pass $(grep -c ^PASS "$W/self.log") fail $(grep -c ^FAIL "$W/self.log")"; grep ^FAIL "$W/self.log"
echo "== version: $(PYTHONPATH="$APP" python3 -m cybernas --version)"
echo "== http_test"
PORT=$(python3 -c 'import socket; s=socket.socket(); s.bind(("127.0.0.1",0)); print(s.getsockname()[1])')
mkdir -p "$W/share"; printf '{"share_root": "%s"}\n' "$W/share" > "$W/data/config.json.new" 2>/dev/null; mkdir -p "$W/data"
CYBERNAS_DATA="$W/data" PYTHONPATH="$APP" python3 -m cybernas --serve --port "$PORT" --bind 127.0.0.1 > "$W/srv.log" 2>&1 &
SP=$!
for i in $(seq 40); do curl -s -m 1 "http://127.0.0.1:$PORT/api/hello" >/dev/null 2>&1 && break; sleep 0.25; done
python3 "$T/http_test.py" "http://127.0.0.1:$PORT" "$W/data/admin-password.txt" > "$W/http.log" 2>&1 || FAIL=1
echo "pass $(grep -c ^PASS "$W/http.log") fail $(grep -c ^FAIL "$W/http.log")"; grep ^FAIL "$W/http.log"; tail -1 "$W/http.log"
echo "== about/donate in served UI"
curl -s "http://127.0.0.1:$PORT/" | grep -q 'id="donate"' && echo "donate button: ok" || { echo "donate button: MISSING"; FAIL=1; }
kill $SP; wait $SP 2>/dev/null; sleep 0.5
kill -0 $SP 2>/dev/null && { echo "server did not stop"; FAIL=1; } || echo "server stopped cleanly"
ss -ltn 2>/dev/null | grep -q ":$PORT " && { echo "port still open"; FAIL=1; }
QPY=""; for c in "python3 -s" python3; do $c -c 'import PyQt6.QtWebEngineWidgets' 2>/dev/null && { QPY="$c"; break; }; done
if [ "${TOUR:-1}" = 1 ] && [ -n "$QPY" ]; then
  echo "== tour (offscreen)"
  CYBERNAS_DATA="$W/data" PYTHONPATH="$APP" QT_QPA_PLATFORM=offscreen QTWEBENGINE_CHROMIUM_FLAGS='--no-sandbox --disable-gpu' timeout 300 $QPY -m cybernas --tour "$W/tour" > "$W/tour.log" 2>&1
  echo "pages ok $(grep -c '^PAGE .* ok$' "$W/tour.log") errors $(grep -c '^PAGE .*ERROR' "$W/tour.log")"; grep 'JS_ERRORS' "$W/tour.log"
  grep -q 'JS_ERRORS 0' "$W/tour.log" || FAIL=1; grep -q '^PAGE .*ERROR' "$W/tour.log" && FAIL=1
  [ -f "$W/tour/about.png" ] && echo "about screenshot: ok"
else echo "== tour skipped (no PyQt6 WebEngine)"; fi
cp -r "$W" "$W.keep" 2>/dev/null; rm -rf "$W"
echo "logs kept in $W.keep"
[ $FAIL = 0 ] && echo "ALL PASS" || echo "SOMETHING FAILED"
exit $FAIL
