#!/bin/sh
# CyberNAS 1.0.0: opens the CyberNAS web interface of a NAS on your network in the browser.
# Usage: cybernas-find.sh [ADDRESS...]      (names or IP addresses, optionally with :PORT)
# Tries, in order: the addresses you give, the address saved by "install.sh --web-launcher", this computer,
# cybernas.local and nas.local (mDNS), computers this one already talked to (ARP/neighbor table), then every
# address on this computer's own local networks (only private IPv4 ranges, /24 or smaller blocks are scanned).
# It only opens an address that answers as CyberNAS (GET /api/hello returns "app": "CyberNAS").
PORT="${CYBERNAS_PORT:-8686}"
case "$PORT" in ''|*[!0-9]*) PORT=8686;; esac
SAVED="${HOME}/.local/share/cybernas-launcher/address"
command -v curl >/dev/null 2>&1 || { echo "cybernas-find.sh needs curl (package: curl)."; exit 1; }

ok_host() { case "$1" in ''|-*|*[!A-Za-z0-9.:-]*) return 1;; esac; return 0; }
url_for() { case "$1" in *:*) echo "http://$1";; *) echo "http://$1:$PORT";; esac; }
is_nas() {
  body=$(curl -s -m "${2:-3}" --max-filesize 4096 "$1/api/hello" 2>/dev/null) || return 1
  case "$body" in *'"app"'*'"CyberNAS"'*) return 0;; esac
  return 1
}
open_it() { echo "CyberNAS found at $1"; if command -v xdg-open >/dev/null 2>&1; then exec xdg-open "$1/"; fi; exit 0; }
try_host() { ok_host "$1" || return 1; u=$(url_for "$1"); is_nas "$u" "$2" && open_it "$u"; return 1; }

# 1) addresses given, 2) the saved launcher address, 3) this computer, 4) common mDNS names
for h in "$@"; do try_host "$h" 3; done
[ -f "$SAVED" ] && { read -r h < "$SAVED" || true; try_host "$h" 3; }
for h in 127.0.0.1 cybernas.local nas.local "$(hostname 2>/dev/null).local"; do try_host "$h" 2; done

# 5) neighbors this computer already knows (no scan needed)
if command -v ip >/dev/null 2>&1; then
  for h in $(ip -4 neigh show 2>/dev/null | awk '$1 ~ /^[0-9.]+$/ && $0 !~ /FAILED|INCOMPLETE/ {print $1}' | sort -u); do try_host "$h" 1; done
fi

# 6) scan this computer's own private networks (in parallel, 1 second per address)
private() { case "$1" in 10.*|192.168.*|172.1[6-9].*|172.2[0-9].*|172.3[01].*) return 0;; esac; return 1; }
TMP=$(mktemp -d) || exit 1
trap 'rm -rf "$TMP"' EXIT INT TERM
if command -v ip >/dev/null 2>&1; then
  for cidr in $(ip -4 -o addr show scope global 2>/dev/null | awk '{print $4}'); do
    addr=${cidr%/*}; private "$addr" || continue
    base=${addr%.*}
    for i in $(seq 1 254); do
      ( u="http://$base.$i:$PORT"; is_nas "$u" 1 && echo "$u" > "$TMP/$i" ) &
      [ $((i % 64)) = 0 ] && wait
    done
    wait
    for f in "$TMP"/*; do [ -f "$f" ] && { read -r u < "$f"; rm -rf "$TMP"; open_it "$u"; }; done
  done
fi
MSG="No CyberNAS answered on port $PORT. Check that the NAS is on and CyberNAS is running, then try: cybernas-find.sh NAS-NAME-OR-IP"
echo "$MSG"
command -v kdialog >/dev/null 2>&1 && kdialog --title CyberNAS --sorry "$MSG"
command -v zenity >/dev/null 2>&1 && zenity --error --title CyberNAS --text "$MSG" 2>/dev/null
exit 1
