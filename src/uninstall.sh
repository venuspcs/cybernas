#!/bin/sh
# Removes CyberNAS (app, launchers, service). Your data and share folder are kept unless you add --purge.
HERE=$(cd "$(dirname "$0")" && pwd); ROOT=$(dirname "$HERE"); ID=io.github.venuspcs.CyberNAS
systemctl --user disable --now cybernas-web.service 2>/dev/null; rm -f "$HOME/.config/systemd/user/cybernas-web.service"; systemctl --user daemon-reload 2>/dev/null
DESK=$(xdg-user-dir DESKTOP 2>/dev/null || echo "$HOME/Desktop")
rm -f "$HOME/.local/share/applications/$ID.desktop" "$HOME/.local/share/applications/$ID.Remote.desktop" "$DESK/CyberNAS.desktop" "$DESK/CyberNAS-Network.desktop" "$HOME/.local/share/icons/hicolor/scalable/apps/$ID.svg"; rm -rf "$HOME/.local/share/cybernas-launcher"
[ "$1" = --purge ] && rm -rf "$ROOT/data"
[ -f "$HERE/bin/cybernas" ] && rm -rf "$HERE"
echo "CyberNAS removed.$( [ "$1" = --purge ] || echo " Data and share folder kept in $ROOT.")"
