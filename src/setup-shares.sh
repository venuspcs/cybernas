#!/bin/sh
# CyberNAS 1.0.0: set up sharing for your home network. Run as administrator (pkexec or sudo).
#   setup-shares.sh USER SUBNET [--password-stdin]
# Does, and is safe to run again:
#   1. opens the firewall (ufw, only if it is on) to SUBNET for Samba, Jellyfin (8096) and Home Assistant (8123)
#   2. sets the Samba password for USER (asked twice, hidden; or read from stdin with --password-stdin).
#      With --password-stdin an empty password means "keep the current one".
#   3. adds the [Backup] and [Data] drive shares to smb.conf if they are missing, after backing up smb.conf
#   4. checks smb.conf with testparm and restarts smbd
# The Samba password is never printed or logged.
set -u
PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin; export PATH
USER_NAME="${1:-}"; SUBNET="${2:-}"; PWMODE="${3:-}"
[ -n "$USER_NAME" ] && [ -n "$SUBNET" ] || { echo "Usage: setup-shares.sh USER SUBNET [--password-stdin]"; exit 2; }
# whole-value checks (a value with a line break can't slip through, unlike a line-by-line grep)
case "$USER_NAME" in *[!a-z0-9_.-]*|[!a-z_]*) echo "Bad user name."; exit 2;; esac
[ ${#USER_NAME} -le 32 ] || { echo "Bad user name."; exit 2; }
case "$SUBNET" in *[!0-9./]*) echo "Bad network (should look like 192.168.1.0/24)."; exit 2;; esac
echo "$SUBNET" | awk -F'[./]' 'NF==5 && $1<=255 && $2<=255 && $3<=255 && $4<=255 && $5<=32 && $5>=8 {ok=1} END {exit !ok}' || { echo "Bad network (should look like 192.168.1.0/24)."; exit 2; }
case "$PWMODE" in ''|--password-stdin) ;; *) echo "Usage: setup-shares.sh USER SUBNET [--password-stdin]"; exit 2;; esac
[ "$(id -u)" = 0 ] || { echo "This step needs the administrator password (sudo or pkexec)."; exit 1; }
id -u -- "$USER_NAME" >/dev/null 2>&1 || { echo "There is no user called $USER_NAME."; exit 2; }
FAILED=0
ok()   { echo "OK      $*"; }
bad()  { echo "FAILED  $*"; FAILED=1; }
note() { echo "NOTE    $*"; }

echo "CyberNAS setup: sharing for $USER_NAME on $SUBNET"

# 1. firewall
if command -v ufw >/dev/null 2>&1; then
  if ufw status 2>/dev/null | grep -q "Status: active"; then
    ufw allow from "$SUBNET" to any app Samba >/dev/null 2>&1 || ufw allow from "$SUBNET" to any port 445 proto tcp >/dev/null 2>&1 || bad "could not open Samba in the firewall"
    ufw allow from "$SUBNET" to any port 8096 proto tcp comment 'Jellyfin' >/dev/null 2>&1 || bad "could not open port 8096 (Jellyfin) in the firewall"
    ufw allow from "$SUBNET" to any port 8123 proto tcp comment 'Home Assistant' >/dev/null 2>&1 || bad "could not open port 8123 (Home Assistant) in the firewall"
    [ "$FAILED" = 0 ] && ok "firewall: Samba, Jellyfin (8096) and Home Assistant (8123) are open to $SUBNET"
  else
    note "the firewall (ufw) is off, so nothing needed opening"
  fi
else
  note "ufw is not installed, so the firewall was not changed"
fi

# 2. Samba password
if command -v smbpasswd >/dev/null 2>&1; then
  HAVE=no
  pdbedit -L 2>/dev/null | cut -d: -f1 | grep -qx "$USER_NAME" && HAVE=yes
  P1=""; P2=""; ASK=yes
  if [ "$PWMODE" = "--password-stdin" ]; then
    IFS= read -r P1 || P1=""
    P2="$P1"
    if [ -z "$P1" ] && [ "$HAVE" = yes ]; then ASK=no; ok "Samba password for $USER_NAME is already set (kept)"; fi
  elif [ ! -t 0 ]; then
    if [ "$HAVE" = yes ]; then ASK=no; ok "Samba password for $USER_NAME is already set (kept)"; else ASK=no; note "no terminal to ask for the Samba password; run this again in a terminal (ssh -t)"; fi
  fi
  if [ "$ASK" = yes ]; then
    if [ "$PWMODE" != "--password-stdin" ]; then
      printf "New Samba password for %s: " "$USER_NAME" > /dev/tty; stty -echo < /dev/tty; IFS= read -r P1 < /dev/tty; stty echo < /dev/tty; echo > /dev/tty
      printf "Repeat the Samba password: " > /dev/tty; stty -echo < /dev/tty; IFS= read -r P2 < /dev/tty; stty echo < /dev/tty; echo > /dev/tty
    fi
    if [ -z "$P1" ]; then bad "the Samba password was empty; it was not changed"
    elif [ "$P1" != "$P2" ]; then bad "the two Samba passwords did not match; it was not changed"
    else
      if printf '%s\n%s\n' "$P1" "$P2" | smbpasswd -s -a "$USER_NAME" >/dev/null 2>&1; then
        smbpasswd -e "$USER_NAME" >/dev/null 2>&1 || true
        ok "Samba password set for $USER_NAME"
      else bad "could not set the Samba password for $USER_NAME"; fi
    fi
    P1=""; P2=""
  fi
else
  note "Samba is not installed, so no Samba password or drive shares were set up"
fi

# 3. drive shares
if [ -f /etc/samba/smb.conf ]; then
  CHANGED=0; BAK=""
  for d in Backup Data; do
    M="/media/$USER_NAME/$d"
    if [ -L "$M" ]; then note "$M is a link, so share [$d] was not added (share the real folder)"; continue; fi
    if grep -Eq "^[[:space:]]*\[$d\][[:space:]]*$" /etc/samba/smb.conf; then
      ok "share [$d] already exists"
    elif [ -d "$M" ]; then
      if [ "$CHANGED" = 0 ]; then
        BAK="/etc/samba/smb.conf.cybernas-bak-$(date +%Y%m%d-%H%M%S)"
        cp -p /etc/samba/smb.conf "$BAK" && ok "backed up smb.conf to $BAK" || { bad "could not back up smb.conf; shares not changed"; break; }
      fi
      printf '\n[%s]\n   path = %s\n   read only = No\n   valid users = %s\n' "$d" "$M" "$USER_NAME" >> /etc/samba/smb.conf
      CHANGED=1; ok "added share [$d] for $M"
    else
      note "$M is not there, so share [$d] was not added"
    fi
  done
  # 4. check and restart
  if command -v testparm >/dev/null 2>&1; then
    if testparm -s >/dev/null 2>&1; then ok "testparm: smb.conf is valid"
    else
      bad "testparm found a problem in smb.conf"
      if [ "$CHANGED" = 1 ] && [ -n "$BAK" ]; then cp -p "$BAK" /etc/samba/smb.conf; echo "        restored the previous smb.conf"; fi
      CHANGED=0
    fi
  fi
  if systemctl restart smbd >/dev/null 2>&1; then ok "smbd restarted"; else bad "could not restart smbd"; fi
fi

echo "Symlinks: Samba does not follow links that point outside a share, so link the real folder into the share instead."
if [ "$FAILED" = 0 ]; then echo "RESULT: success"; exit 0; else echo "RESULT: some things failed"; exit 1; fi
