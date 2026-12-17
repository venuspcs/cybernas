#!/bin/sh
# CyberNAS 1.0.0 Full Admin Mode (optional, run as root): CyberNAS's web interface runs as a system service with
# admin rights, so admin actions work from any browser. Usage: install-system.sh USER DATA_DIR [MANIFEST]
#
# Security: the root service never runs or trusts anything an ordinary account can change.
#   - the app is copied to /opt/cybernas, owned by root, not writable by anyone else, with links and other
#     special files dropped (so nothing in it points back into the user's folders)
#   - settings, the password hash, tokens and the log live in /var/lib/cybernas (root only, mode 700); the
#     user's settings are copied there once, the first time. The service refuses any other data folder.
#   - the desktop window of the user signs in with the CyberNAS password in Full Admin Mode (its automatic
#     sign-in token stays with root)
set -eu
PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin; export PATH
umask 022
[ "$(id -u)" = 0 ] || { echo "Run this with the administrator password (sudo or pkexec)."; exit 1; }
U="${1:-}"; DATA="${2:-}"; HERE=$(cd "$(dirname "$0")" && pwd)
NL='
'
case "$U" in ''|*[!a-z0-9_.-]*|[!a-z_]*) echo "usage: install-system.sh USER DATA_DIR (bad user name)"; exit 2;; esac
id -u -- "$U" >/dev/null 2>&1 || { echo "There is no user called $U."; exit 2; }
case "$DATA" in /*) ;; *) echo "usage: install-system.sh USER DATA_DIR (DATA_DIR must start with /)"; exit 2;; esac
case "$DATA" in *"$NL"*|*[!A-Za-z0-9._/@+-]*) echo "The data folder name has spaces or special characters; Full Admin Mode needs a plain path."; exit 2;; esac
[ -d "$DATA" ] && [ ! -L "$DATA" ] || { echo "usage: install-system.sh USER DATA_DIR (no such folder: $DATA)"; exit 2; }
for f in setup-shares.sh install-system.sh; do [ -f "$HERE/$f" ] || { echo "$f is missing next to install-system.sh"; exit 1; }; done
[ -d "$HERE/cybernas" ] || { echo "The cybernas folder is missing next to install-system.sh"; exit 1; }

# 1. the app, owned by root
NEW=$(mktemp -d /opt/.cybernas-new.XXXXXX)
cp -R --no-dereference "$HERE/cybernas" "$NEW/"
cp "$HERE/setup-shares.sh" "$HERE/install-system.sh" "$NEW/"
[ -f "$HERE/README.txt" ] && cp "$HERE/README.txt" "$NEW/"
find "$NEW" -name __pycache__ -prune -exec rm -rf {} +
find "$NEW" ! -type f ! -type d -exec rm -f {} +
# From the app: MANIFEST lists the SHA-256 of every file, taken when the step was queued. Anything that
# changed since then (or any extra file) stops the install before root uses it.
MANIFEST="${3:-}"
if [ -n "$MANIFEST" ]; then
  bad() { rm -rf "$NEW"; echo "The CyberNAS files changed after the step was approved; nothing was installed. Try again."; exit 1; }
  printf '%s\n' "$MANIFEST" | grep -Eqv '^[0-9a-f]{64}  \./[A-Za-z0-9_][A-Za-z0-9._/-]*$' && bad
  printf '%s\n' "$MANIFEST" | grep -q '/\.\.' && bad
  ( cd "$NEW" && printf '%s\n' "$MANIFEST" | sha256sum -c --quiet --strict - >/dev/null 2>&1 ) || bad
  [ "$(cd "$NEW" && find . -type f | LC_ALL=C sort)" = "$(printf '%s\n' "$MANIFEST" | sed 's/^[0-9a-f]*  //' | LC_ALL=C sort)" ] || bad
fi
chown -R root:root "$NEW"; chmod -R u=rwX,go=rX "$NEW"; chmod 755 "$NEW/setup-shares.sh" "$NEW/install-system.sh"
rm -rf /opt/cybernas; mv "$NEW" /opt/cybernas

# 2. root-only data folder (settings copied from the user's data folder the first time only)
SYS=/var/lib/cybernas
[ -L "$SYS" ] && { echo "$SYS is a link; refusing."; exit 1; }
mkdir -p "$SYS"; chown root:root "$SYS"; chmod 700 "$SYS"
/usr/bin/python3 -I - "$DATA" "$SYS" "$U" <<'PY'
import json, os, sys
data, sysd, user = sys.argv[1:4]
cfg = os.path.join(sysd, 'config.json')
c = {}
if os.path.exists(cfg):
    with open(cfg) as f: c = json.load(f)
else:
    try:
        fd = os.open(os.path.join(data, 'config.json'), os.O_RDONLY | os.O_NOFOLLOW)
        with os.fdopen(fd) as f: c = json.load(f)
        if not isinstance(c, dict): c = {}
    except (OSError, ValueError):
        c = {}
    if not c.get('share_root'):
        c['share_root'] = os.path.join(data, 'share')
c['owner_user'] = user
tmp = cfg + '.tmp'
if os.path.lexists(tmp): os.unlink(tmp)
fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
with os.fdopen(fd, 'w') as f: json.dump(c, f, indent=1)
os.replace(tmp, cfg)
print('Settings in %s (works for %s, share folder %s).' % (sysd, user, c.get('share_root')))
PY

# 3. the service
PYFLAGS="-s"; /usr/bin/python3 -P -c '' 2>/dev/null && PYFLAGS="-s -P"
cat > /etc/systemd/system/cybernas.service <<EOF
[Unit]
Description=CyberNAS web interface (Full Admin Mode)
After=network-online.target local-fs.target
RequiresMountsFor=$DATA

[Service]
Environment=CYBERNAS_DATA=$SYS
Environment=PYTHONPATH=/opt/cybernas
WorkingDirectory=/opt/cybernas
ExecStart=/usr/bin/python3 $PYFLAGS -m cybernas --serve
Restart=on-failure
RestartSec=10

[Install]
WantedBy=multi-user.target
EOF
chmod 644 /etc/systemd/system/cybernas.service
# marker in the user's data folder: the user's own web service stays off while Full Admin Mode is on
rm -f "$DATA/full-admin-mode"; : > "$DATA/full-admin-mode"
UID_=$(id -u -- "$U")
runuser -u "$U" -- env XDG_RUNTIME_DIR=/run/user/$UID_ systemctl --user stop cybernas-web.service 2>/dev/null || true
systemctl daemon-reload; systemctl enable cybernas.service; systemctl restart cybernas.service
command -v nvidia-smi >/dev/null && { nvidia-smi -L >/dev/null && echo "NVIDIA driver OK" || echo "WARNING: nvidia-smi failed"; } || true
echo "Full Admin Mode is on. Sign in with your CyberNAS password (the desktop window asks for it too)."
echo "Turn it off with: sudo systemctl disable --now cybernas.service; sudo rm $DATA/full-admin-mode; systemctl --user start cybernas-web.service"
