# CyberNAS Roadmap

CyberNAS is planned and in progress. This page says what it will be and what comes when. Nothing here is released yet. (A tiny placeholder package named cyberdeck-nas exists in the [Cyberdeck OS repo](https://github.com/venuspcs/cyberdeck-os/tree/main/packages/cyberdeck-nas). CyberNAS replaces it.)

## The goal

Turn any spare computer into a home server you can manage from any device on your network, with the features of TrueNAS and HexOS, at no cost and in the same simple design as AIME.

## Version 1.0 (planned)

- **About page first,** with AIME's Donate section and an always-visible Donate button in the bottom right corner.
- **Storage and sharing** in the style of TrueNAS and HexOS: disks and pools, shares you can reach from Windows, Mac, Linux and phones, and clear health checks.
- **Home Assistant** for your smart home.
- **Jellyfin** for your own movies, shows and music.
- **A virtual machine manager** to run other operating systems on the server.
- **A client you can use two ways:** as a desktop app (GUI), and as a web page you can open from any device on your LAN.
- **A server that is a stripped-down Cyberdeck OS** (built on Debian), so it uses little and does one job well.

## How you will get it

| Target | Format |
|---|---|
| Windows x86-64 and ARM64 | Installer, a .paf portable version, and a WSL version |
| Linux x86-64 and ARM64 | Installer and an AppImage |
| The server | A bootable USB install ISO, based on Cyberdeck OS 2.0 Lite with CyberNAS built in |

## Timeline

| When | What |
|---|---|
| Thursday 17 December 2026 | Tests |
| Friday 18 December 2026 | First public release (Version 1.0), if the tests go well |
| With Cyberdeck OS 2.0 | CyberNAS Version 1 or higher is built into the Cyberdeck OS 2.0 Live images, pre-installed on Full and offered in Install Extras on Lite |
| January 2027 onward | Windows and Linux releases go out together, on both x86-64 and ARM64 |

These dates are plans, not promises. If testing finds a problem, the release waits.

## Testing on real hardware

- The client on the Cyberdeck and the Cyberdeck-Mini.
- A clean server install on The-Rig.

## After 1.0

- More from the NAS plan: game servers, backups to a second drive or another machine, and snapshots you can roll back to.
- A simple setup wizard that gets a new server running in a few clicks.
- Raspberry Pi and other ARM64 servers.

## How you can help

Open an issue to tell us what you would want from a home server. Pull requests are welcome once the first source is up. CyberNAS is free and stays free. If you want to support it, visit [github.com/sponsors/venuspcs](https://github.com/sponsors/venuspcs).
