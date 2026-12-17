# CyberNAS 1.0.0 security audit

Date: December 17, 2026 (CT). Scope: every file that ships in the 1.0.0 release (cybernas/*.py, the web front end, install.sh, install-system.sh, setup-shares.sh, uninstall.sh, cybernas-find.sh, README.txt, CHANGELOG.md) plus the test suite. This audit starts from the 0.5.0 audit (3 Critical, 10 High, 13 Medium, 11 Low, all fixed except two accepted Low items) and re-checks the whole code base for a public release.

## Result

**11 findings in this audit (0 Critical, 0 High, 0 Medium, 6 Low, 5 Info). All 11 are fixed and verified by tests. Open findings: 0.**

The two items the 0.5.0 audit had left open (L10 and L11) are both fixed below (F1 and F2).

## Findings and fixes

**F1 (Low, was 0.5.0 L10). Admin helpers ran as root from a path the user's account can change.**
In ordinary mode the desktop window ran `pkexec /usr/bin/python3 -I .../installer.py` and `pkexec /bin/sh .../install-system.sh` (and setup-shares.sh) straight from the app folder. Between the moment a step was queued and the moment root opened the file, another process of the same account could swap or edit the file, or replace it with a link.
- Fix: core.read_helper() reads the helper once, when the step is queued: regular file only, O_NOFOLLOW, exactly one link, owned by root or the user, not group/world-writable, plain ASCII, at most 256 KB. core.helper_argv() then builds `/usr/bin/python3 -I -c HELPER_BOOT KIND SIZE SHA256 NAME ARGS...`. Root never opens a user path: the fixed bootstrap reads exactly SIZE bytes from stdin, checks the SHA-256 (which is also shown in the system password window), and only then runs them (sh scripts by exec of /bin/sh -c, Python in-process). Anything else on stdin (the Samba password) is passed on untouched. The "type this with sudo" text still shows the plain command.
- Tests: T03.test_root_helpers_run_from_hashed_bytes_not_paths (all three helpers; bootstrap runs only matching bytes, refuses changed bytes and wrong kind; links, hard links, writable and non-ASCII helpers refused).

**F2 (Low, was 0.5.0 L11). cybernas-find.sh contained a private LAN address, a Tailscale address and a personal host name.**
- Fix: rewritten from scratch with no built-in addresses. It tries, in order: addresses given on the command line, the address saved by `install.sh --web-launcher`, this computer, cybernas.local / nas.local / HOSTNAME.local (mDNS), the ARP/neighbor table, then a parallel scan of this computer's own private IPv4 /24 networks only (10/8, 172.16/12, 192.168/16).
- Test: T03.test_find_script_is_generic_and_finds_a_local_nas (no IPv4 literals except 127.0.0.1; finds a live test server).

**F3 (Low). cybernas-find.sh opened any address that returned HTTP 200.**
Any web server on the LAN answering /api/hello could be opened as "CyberNAS", and host names were not validated.
- Fix: it opens an address only if /api/hello answers with `"app": "CyberNAS"` (max 4 KB read, short timeouts). Host arguments are checked against [A-Za-z0-9.:-] and may not start with "-" (no curl option injection).
- Test: same as F2 (a bad host name is skipped and the real server is still found).

**F4 (Low). Full Admin Mode copied the app from the user's folder with no check between approval and copy.**
install-system.sh copies the app into /opt/cybernas as root. A same-account process could change files after the user approved the password prompt.
- Fix: when started from the app, CyberNAS passes a manifest (SHA-256 of every file that is copied, taken when the step was queued) as a third argument. install-system.sh validates the manifest format (no "..", only plain relative names), checks every hash with sha256sum --strict after copying into a root-owned temporary folder, and refuses any missing or extra file before the folder replaces /opt/cybernas. Run by hand with sudo (no manifest) it behaves as before.
- Test: T03.test_install_system_manifest_blocks_changed_files (good list passes; changed hash, extra file and path traversal entries are refused).

**F5 (Low). App files could be group-writable on systems with umask 002.**
install.sh made the cybernas folder go-w, but the helper scripts copied next to it kept the user's umask.
- Fix: install.sh runs chmod -R go-w on the whole app folder after copying, and read_helper() refuses group/world-writable helpers anyway.

**F6 (Low). Personal network details in shipped files.**
install.sh and uninstall.sh named a personal computer in the launcher name, comment, example address and desktop file name; setup-shares.sh used a personal subnet as its example.
- Fix: generic names ("CyberNAS (network)", CyberNAS-Network.desktop, http://nas.local:8686, 192.168.1.0/24).
- Test: T03.test_no_personal_info_in_source scans every shipped file for private home-network addresses, Tailscale (100.64.0.0/10) addresses, personal host and user names and home/media paths.

**F7 (Info).** The installer docstring named a person. Replaced with a neutral "Safety:" note.

**F8 (Info).** The Updates page called 1.0.0 a "private test build". It now says "stable".

**F9 (Info).** The 0.5.0 audit notes (with machine-specific upgrade notes) are not shipped; only README.txt and CHANGELOG.md are.

**F10 (Info).** install.sh now also copies cybernas-find.sh and CHANGELOG.md into the app folder so the launcher and history are available after install; uninstall.sh removes the new launcher name.

**F11 (Info).** Queued admin steps now carry a separate human-readable command for the sudo / ssh fallback text, so the long bootstrap is never shown to people who type the command by hand, and the Samba password is still never part of a command line.

## Full re-check (no new issues)

- Command injection: no shell=True, os.system, os.popen or eval in the app; every admin step is an argv list; free text going into scripts is validated by allowlist (0.5.0 C3/H1 fixes re-checked).
- Path traversal and links: share access is by directory file descriptors with O_NOFOLLOW; uploads go through exclusive random temp names; T06 (8 tests) passes.
- Auth, sessions, CSRF, DNS rebinding: HttpOnly SameSite=Strict cookie, X-CyberNAS header plus Origin check, Host allowlist (421 otherwise), login lockout, capped session table, sessions end on password change; T05/T07 pass.
- Download/upload headers and CSP: page CSP with default-src 'self', object-src 'none', base-uri 'none', form-action 'self'; files served with a sandbox CSP, nosniff, X-Frame-Options DENY and attachment disposition for active types.
- Privilege: root service uses only root-owned /opt/cybernas and /var/lib/cybernas (mode 700), fixed PATH, python -s -P; helpers as in F1/F4.
- systemd: the root unit runs CyberNAS's own code from /opt/cybernas with a root-only data folder; it is not sandboxed further on purpose, because it is a system manager (it edits smb.conf/exports, mounts pools and installs packages). The user unit has no privileges.
- Installer safety / NVIDIA guard: apt-get -s first, stop if any package would be removed (named if NVIDIA), apt --no-remove, driver checked afterwards; T02 passes.
- Pi 5 / ARM64: no architecture-specific code; temperatures, USB/NVMe drives and all network interfaces were detected live on a Raspberry Pi 5.
- Secrets and personal data: no keys, tokens, passwords, private IPs, Tailscale IPs, personal host or user names in any shipped file (automated test plus manual grep).

## Design notes (not vulnerabilities)

- The web interface uses plain HTTP on the local network, like most home NAS consoles. For use away from home, use a VPN such as Tailscale or WireGuard; Settings can bind CyberNAS to 127.0.0.1 only.
- Commands typed by hand with sudo (cybernas install-missing, cybernas setup-shares) run the user's own copy of the helper after sudo authenticates the user at the terminal, like any other sudo command.

## Tests (release tarballs, unpacked)

| Suite | x86_64 (box, Debian 13, Python 3.13) | Raspberry Pi 5 (Debian 13 aarch64, Python 3.13) |
|---|---|---|
| Shell and Python syntax | pass | pass (both ARM64 tarballs) |
| tests/test_security.py | 54/54 | 54/54 (linux-arm64 and raspberry-pi-5 tarballs) |
| --selftest | 18/18 pages | 18/18 (both) |
| http_test (live server) | 42/42 | 42/42 (both) |
| About + bottom-right Donate in served UI | pass | pass |
| Clean stop (process gone, port closed) | pass | pass |
| Offscreen GUI tour | 19/19 pages, 0 JS errors, opens to About with Donate | skipped (no PyQt6 WebEngine on the Pi; web UI tested instead) |
