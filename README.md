# CyberNAS

> **[💖 Help me keep this free - Sponsor Now →](https://github.com/sponsors/venuspcs)**

**Turn any Linux computer into your own home NAS. Free, private, and it works with no internet.**

CyberNAS gives you one simple place to watch your drives, build storage pools, take snapshots, share folders, stream your media, run apps and virtual machines, and back everything up. Use it from its own desktop window, or from any browser, phone or tablet on your home network.

It brings the best ideas of TrueNAS and HexOS to the computer you already own, at no cost, in the same simple design as [AIME](https://github.com/venuspcs/aime), the offline AI super-agent.

**[Download CyberNAS 1.1.0](https://github.com/venuspcs/cybernas/releases/tag/v1.1.0)**

## Watch: Cyberdeck OS 2 - Your Private Digital Fortress

[![Watch Cyberdeck OS 2: Your Private Digital Fortress on YouTube](https://img.youtube.com/vi/j5BixHKhTME/hqdefault.jpg)](https://youtu.be/j5BixHKhTME)

**[Watch the full Cyberdeck OS 2 walkthrough on YouTube](https://youtu.be/j5BixHKhTME)**: see CyberNAS 1.0.0, the home NAS and media server, in action starting at [06:53](https://youtu.be/j5BixHKhTME?t=413), alongside AIME (the offline AI super-agent) and CyberShield.

## What it does

| Feature | In plain English |
|---|---|
| Dashboard | Live CPU, memory, disk, network and temperature at a glance. |
| Disks & Health | Every drive and its SMART health, so you hear about a failing drive before it fails. |
| Storage Pools | btrfs, RAID (mdadm) and ZFS: create, expand, scrub and repair. Practice safely on test files first. |
| Snapshots | Freeze folders in time and get files back after a mistake or ransomware. |
| Shares | A built-in web/WebDAV share, plus SMB (Windows, Mac, Linux, phones) and NFS. |
| Files & Streaming | Browse, upload, download and play video, music and photos in any browser. |
| Users & Groups | Accounts, groups, Samba passwords and folder permissions. |
| Jellyfin, Home Assistant, Docker apps, VMs | Install and manage them with one click. |
| Backups & Sync | Scheduled copies to another drive or another computer. |
| Alerts, Services, Network, Repair, Updates | Spot problems and fix them in plain English. |

CyberNAS opens to its About page, with a Donate section and an always-visible Donate button in the bottom right corner.

## Download

| Your computer | Download |
|---|---|
| Intel or AMD PC or laptop (x86_64) | [CyberNAS-1.1.0-linux-x86_64.tar.gz](https://github.com/venuspcs/cybernas/releases/download/v1.1.0/CyberNAS-1.1.0-linux-x86_64.tar.gz) |
| ARM64 computer (aarch64) | [CyberNAS-1.1.0-linux-arm64.tar.gz](https://github.com/venuspcs/cybernas/releases/download/v1.1.0/CyberNAS-1.1.0-linux-arm64.tar.gz) |
| Raspberry Pi 5 (64-bit Raspberry Pi OS or Debian) | [CyberNAS-1.1.0-raspberry-pi-5.tar.gz](https://github.com/venuspcs/cybernas/releases/download/v1.1.0/CyberNAS-1.1.0-raspberry-pi-5.tar.gz) |

Not sure which one? Run `uname -m`. `x86_64` means the first one; `aarch64` means ARM64 (or the Raspberry Pi 5 package on a Pi 5). Check your download with [SHA256SUMS.txt](https://github.com/venuspcs/cybernas/releases/download/v1.1.0/SHA256SUMS.txt): `sha256sum -c SHA256SUMS.txt --ignore-missing`.

## Install

```sh
tar xzf CyberNAS-1.1.0-*.tar.gz
cd CyberNAS-1.1.0-*/
./install.sh
```

No admin password is needed to install. Then open **CyberNAS** from your app menu or desktop, or go to `http://THIS-COMPUTER:8686` from any device on your network. Sign in as `admin` with the first password saved in your CyberNAS data folder (`admin-password.txt`), then change it in Settings.

- Needs Python 3.11 or newer. The desktop window also needs `python3-pyqt6` and `python3-pyqt6.qtwebengine`; the web interface works without them.
- Extra tools (Samba, NFS, smartmontools, btrfs, Docker and more) install from inside the app with one click. CyberNAS checks every install first and stops if anything would be removed, which protects things like your NVIDIA driver.
- On another computer, `./install.sh --web-launcher http://NAS-NAME:8686` adds a menu launcher that finds your NAS on the network even if its address changes.
- Optional **Full Admin Mode** runs CyberNAS as a system service so admin actions work from any browser.
- Remove it any time with `uninstall.sh` in the app folder (add `--purge` to delete settings too).

## Security

CyberNAS 1.0.0 passed a full security audit before release, with every finding fixed: see [docs/security-audit-1.0.0.md](docs/security-audit-1.0.0.md). The automated security suite is in [tests/](tests/).

## Part of the Cyberdeck OS family

CyberNAS is Linux software for x86-64, ARM64 and Raspberry Pi 5. It joins [Cyberdeck OS](https://github.com/venuspcs/cyberdeck-os) (built on Debian), [AIME](https://github.com/venuspcs/aime) and [CyberShield](https://github.com/venuspcs/cybershield). On Windows, CyberNAS will come inside the Cyberdeck OS WSL package.

## Support the work

CyberNAS is free and open source. If it keeps your files safe, please sponsor the project at **[github.com/sponsors/venuspcs](https://github.com/sponsors/venuspcs)**.

By [Richard Colbert](https://x.com/VeteranPrepper), a disabled Navy veteran, at [veteranprepper.org](https://www.veteranprepper.org).

## License

GNU General Public License v3.0 or later. See [LICENSE](LICENSE).

## Screenshots (Design Playbook v1.1.0)

| Light Mode | Dark Mode |
| --- | --- |
| ![CyberNAS Light Mode](docs/screenshots/design-playbook-gate/main-light-1280.png) | ![CyberNAS Dark Mode](docs/screenshots/design-playbook-gate/main-dark-1280.png) |
