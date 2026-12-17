CyberNAS 1.0.0 - free NAS manager by Veteran Prepper
Linux: x86-64, ARM64 and Raspberry Pi 5. GPL-3.0-or-later. Donate: https://github.com/sponsors/venuspcs

Which download?
  Intel/AMD PC or laptop (x86_64)            CyberNAS-1.0.0-linux-x86_64.tar.gz
  ARM64 computer (aarch64)                   CyberNAS-1.0.0-linux-arm64.tar.gz
  Raspberry Pi 5 (64-bit Raspberry Pi OS)    CyberNAS-1.0.0-raspberry-pi-5.tar.gz
  Not sure? Run: uname -m   (x86_64 = first one, aarch64 = second or third)

Install:   tar xzf CyberNAS-1.0.0-*.tar.gz && cd CyberNAS-1.0.0-* && ./install.sh   (no admin password needed)
           ./install.sh --root DIR      keep the app, data and share folder under DIR
           ./install.sh --no-service    don't add the background web service
Open:      CyberNAS in the app menu or on the desktop, or http://THIS-COMPUTER:8686 from any device on your network
Login:     user "admin", first password in DATA/admin-password.txt (change it in Settings)
Find it:   cybernas-find.sh [NAME-OR-IP]  opens a CyberNAS on your network in the browser, even if its address changed
           (./install.sh --web-launcher http://NAS-NAME:8686 adds a menu launcher for it on another computer)
Remove:    APP/uninstall.sh  (add --purge to also delete settings)
Full Admin Mode (optional): Repair page > Turn on Full Admin Mode, or sudo sh APP/install-system.sh USER DATA
Needs:     python3 (3.11 or newer). The desktop window also needs python3-pyqt6 and python3-pyqt6.qtwebengine.
           Optional tools (Samba, NFS, smartmontools, btrfs, Docker...) are installed from the app with one click;
           CyberNAS stops before any install that would remove a package (this protects NVIDIA drivers).

Raspberry Pi 5: use 64-bit Raspberry Pi OS (Bookworm or newer) or Debian ARM64. Check with: uname -m (aarch64).
Temperatures, the Pi's network and USB/NVMe drives show on the Dashboard and Disks pages.
