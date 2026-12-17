#!/bin/sh
# CyberNAS 1.0.0 installer for Linux (x86-64, ARM64, Raspberry Pi 5). Needs no admin password.
#   ./install.sh                      install the app, menu + desktop launcher, and the web service (starts at boot)
#   ./install.sh --root DIR           keep the app, its data and the share folder under DIR (default ~/.local/share/cybernas-app)
#   ./install.sh --no-service         don't install the background web service
#   ./install.sh --web-launcher URL   only add a launcher that opens a CyberNAS on another computer in the browser
set -e
HERE=$(cd "$(dirname "$0")" && pwd)
ROOT="$HOME/.local/share/cybernas-app"; SERVICE=1; WEB=""
while [ $# -gt 0 ]; do
  case "$1" in
    --root) ROOT="$2"; shift 2;;
    --no-service) SERVICE=0; shift;;
    --web-launcher) WEB="$2"; shift 2;;
    *) echo "Unknown option $1"; exit 2;;
  esac
done
# paths and addresses end up inside generated scripts and launchers, so they must be plain
case "$ROOT" in /*) ;; *) ROOT="$(pwd)/$ROOT";; esac
case "$ROOT" in *[!A-Za-z0-9._/@+\ -]*) echo "The --root folder can only use letters, numbers, spaces and . _ / @ + -"; exit 2;; esac
ID=io.github.venuspcs.CyberNAS
APPS="$HOME/.local/share/applications"; ICONS="$HOME/.local/share/icons/hicolor/scalable/apps"
DESK=$(xdg-user-dir DESKTOP 2>/dev/null || echo "$HOME/Desktop")
mkdir -p "$APPS" "$ICONS"
cp "$HERE/cybernas/web/icon.svg" "$ICONS/$ID.svg"

trust() { chmod +x "$1"; command -v gio >/dev/null && gio set "$1" metadata::trusted true 2>/dev/null || true; }
refresh_menu() {
  command -v update-desktop-database >/dev/null && update-desktop-database "$APPS" 2>/dev/null || true
  for k in kbuildsycoca6 kbuildsycoca5; do command -v $k >/dev/null && { $k >/dev/null 2>&1 || true; break; }; done
}

if [ -n "$WEB" ]; then
  case "$WEB" in http://*|https://*) ;; *) echo "The address must start with http:// or https://"; exit 2;; esac
  WEBHOST=$(printf '%s' "$WEB" | sed -E 's#^https?://([^/]+).*#\1#')
  case "$WEBHOST" in ''|*[!A-Za-z0-9.:-]*|-*) echo "The address must be a plain computer name or IP address (like http://nas.local:8686)."; exit 2;; esac
  L="$HOME/.local/share/cybernas-launcher"; mkdir -p "$L"
  cp "$HERE/cybernas-find.sh" "$L/"; chmod 755 "$L/cybernas-find.sh"
  printf '%s\n' "$WEBHOST" > "$L/address"
  F="$APPS/$ID.Remote.desktop"
  cat > "$F" <<EOF
[Desktop Entry]
Type=Application
Name=CyberNAS (network)
GenericName=NAS manager (web)
Comment=Open the CyberNAS web interface on your NAS (finds it on your network if its address changes)
Exec="$L/cybernas-find.sh"
Icon=$ID
Terminal=false
Categories=System;Network;FileManager;
Keywords=NAS;storage;share;backup;
EOF
  trust "$F"; [ -d "$DESK" ] && { cp "$F" "$DESK/CyberNAS-Network.desktop"; trust "$DESK/CyberNAS-Network.desktop"; }
  refresh_menu; echo "Web launcher installed: $F -> $WEB"; exit 0
fi

PY=$(command -v python3) || { echo "python3 is missing (package: python3)."; exit 1; }
APP="$ROOT/app"; DATA="$ROOT/data"; SHARE="$ROOT/share"
mkdir -p "$APP/bin" "$DATA"; chmod 700 "$DATA"
rm -rf "$APP/cybernas"; cp -R --no-dereference "$HERE/cybernas" "$APP/"; find "$APP/cybernas" -name __pycache__ -prune -exec rm -rf {} +
chmod -R go-w "$APP"
for f in install-system.sh setup-shares.sh uninstall.sh install.sh cybernas-find.sh README.txt CHANGELOG.md LICENSE; do [ -f "$HERE/$f" ] && cp "$HERE/$f" "$APP/"; done
chmod -R go-w "$APP"
cat > "$APP/bin/cybernas" <<EOF
#!/bin/sh
export CYBERNAS_DATA="$DATA"
export PYTHONPATH="$APP\${PYTHONPATH:+:\$PYTHONPATH}"
exec $PY -m cybernas "\$@"
EOF
chmod +x "$APP/bin/cybernas"
[ -f "$DATA/config.json" ] || (umask 077; "$PY" -c 'import json,sys; print(json.dumps({"share_root": sys.argv[1]}))' "$SHARE" > "$DATA/config.json")
chmod 600 "$DATA/config.json"

MISSING=""
$PY -c "import PyQt6.QtWebEngineWidgets" 2>/dev/null || MISSING="python3-pyqt6 python3-pyqt6.qtwebengine"

cat > "$APPS/$ID.desktop" <<EOF
[Desktop Entry]
Type=Application
Name=CyberNAS
GenericName=NAS manager
Comment=Manage disks, pools, snapshots, shares, media, apps and backups
Exec="$APP/bin/cybernas"
Icon=$ID
Terminal=false
Categories=System;Network;FileManager;
Keywords=NAS;storage;RAID;share;backup;jellyfin;
StartupWMClass=CyberNAS
EOF
trust "$APPS/$ID.desktop"
[ -d "$DESK" ] && { cp "$APPS/$ID.desktop" "$DESK/CyberNAS.desktop"; trust "$DESK/CyberNAS.desktop"; }
refresh_menu

if [ "$SERVICE" = 1 ]; then
  U="$HOME/.config/systemd/user"; mkdir -p "$U"
  cat > "$U/cybernas-web.service" <<EOF
[Unit]
Description=CyberNAS web interface
After=network-online.target

[Service]
# waits up to 2 minutes for the drive that holds CyberNAS (it may be mounted after boot)
ExecStartPre=/bin/sh -c 'for i in \$(seq 60); do [ -x "$APP/bin/cybernas" ] && exit 0; sleep 2; done; exit 1'
ExecCondition=/bin/sh -c '[ ! -e "$DATA/full-admin-mode" ]'
ExecStart="$APP/bin/cybernas" --serve
Restart=on-failure
RestartSec=10

[Install]
WantedBy=default.target
EOF
  systemctl --user daemon-reload
  systemctl --user enable cybernas-web.service >/dev/null 2>&1
  systemctl --user restart cybernas-web.service
  LINGER=$(loginctl show-user "$USER" -p Linger --value 2>/dev/null || echo no)
  [ "$LINGER" = yes ] && echo "Web service starts at boot (lingering is on)." || echo "Web service starts when you log in. To start it at boot: sudo loginctl enable-linger $USER"
fi
echo "CyberNAS installed in $APP (data: $DATA, share: $SHARE)."
[ -n "$MISSING" ] && echo "The desktop window needs: $MISSING (the web interface works without them)."
exit 0
