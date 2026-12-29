# Work Order: CyberNAS Design Playbook Redesign

## 1. Objective & Scope
Redesign CyberNAS (`venuspcs/cybernas`, Python + local Web UI) to comply with the VeteranPrepper Design Playbook (Apple HIG, Material 3, Fluent 2, Carbon, Atlassian, Ant Design).
- **Leading system:** Carbon & Atlassian for dashboards, tables, and admin screens; Material 3 responsive breakpoints.
- **Preserved functionality:** Every existing feature stays intact — login, Dashboard, Drives, Pools, Snapshots, Shares, Media, Apps/VMs, Files browser/uploader/player, Backups, Settings, and About/Donate.
- **Free app CTA:** Keep the prominent `"Help me keep this free - Sponsor Now"` CTA linking to `https://github.com/sponsors/venuspcs` in `README.md` and About.
- **Delivery:** Commit to branch `design-playbook-redesign` and open a Pull Request. Do not merge, tag, or publish.

## 2. Design System & Requirements
- **Light & Dark Themes (Playbook §7):**
  - Add a full Light Mode alongside refined Dark Mode and preserved High Contrast mode using semantic CSS variables (`--bg`, `--panel`, `--panel2`, `--line`, `--line-strong`, `--text`, `--dim`, `--accent`, `--accent-dk`, `--on-accent`, `--warn`, `--bad`, `--info`, `--focus`).
  - Default to system `prefers-color-scheme` when no manual override is saved; verify >= 4.5:1 body text contrast and >= 3:1 icon/border/focus contrast in both themes.
- **Theme Toggle:**
  - Add a header Theme Toggle button (`#theme-toggle`) showing the mode the user switches TO (`"Dark Mode"` while in Light, `"Light Mode"` while in Dark/High Contrast).
- **Browse Button on Every Path Field:**
  - Automatically attach a `Browse…` button beside every path/folder/directory input in `fieldEl()` opening an accessible folder picker modal backed by `/api/files`.
- **Spacing, Type, Targets, Focus, Motion (Playbook §3–13):**
  - 4/8 px spacing scale, 40–44 px comfortable touch targets, tabular numbers in tables, distinct `:focus-visible` ring (`2px solid var(--focus)`), no flashing animations, `prefers-reduced-motion` respected.
  - Zero horizontal page scrolling at 320 px (400% zoom), 375 px, 768 px, 1280 px, 1440 px, and 200% text scaling.
- **Copy Rules:** Present tense only; never use "off-grid", Payhip, or veteran hashtags.

## 3. Implementation Plan
1. Update `src/cybernas/web/index.html` to add the Theme Toggle button in the header and login screen.
2. Rewrite `src/cybernas/web/app.css` with semantic Light/Dark/High-Contrast tokens, Design Playbook spacing/typography/table/button/focus/reduced-motion rules, and responsive 320–1440 px styles.
3. Update `src/cybernas/web/app.js` to wire the Theme Toggle (with `localStorage` + `prefers-color-scheme`), add the `Browse…` button + folder picker modal on every path field in `fieldEl()`, and update the About Sponsor CTA without flashing animations.

## 4. Verification & 14-Point Design Playbook Gate
- Run CyberNAS locally against an isolated temp data dir and pass `tests/http_test.py --readonly-checks`.
- Capture Light & Dark screenshots via headless Chrome at 320 px (400% zoom), 375 px, 768 px, 1280 px, 1440 px, 200% text scaling, and keyboard focus check, verifying `scrollWidth <= clientWidth`.
- Visually inspect screenshots like a human and save them in `docs/screenshots/design-playbook-gate/`.
- Run secrets scan & static security audit.

## 5. Rollback & Release Gate
- Changes live only on branch `design-playbook-redesign` in `venuspcs/cybernas`.
- Open a PR for Richard's review; do not merge or release.
