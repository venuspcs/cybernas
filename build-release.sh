#!/bin/sh
# Builds the CyberNAS release tarballs from src/ into releases/VERSION/
set -eu
cd "$(dirname "$0")"
V=$(python3 -B -c 'import sys; sys.path.insert(0,"src"); from cybernas import VERSION; print(VERSION)')
OUT=releases/$V; rm -rf "$OUT"; mkdir -p "$OUT"
STAGE=$(mktemp -d)
for label in linux-x86_64 linux-arm64 raspberry-pi-5; do
  D="$STAGE/CyberNAS-$V-$label"; mkdir -p "$D"
  cp -R --no-dereference src/cybernas "$D/"
  for f in install.sh install-system.sh setup-shares.sh uninstall.sh cybernas-find.sh README.txt CHANGELOG.md LICENSE; do cp src/$f "$D/" 2>/dev/null || cp $f "$D/"; done
  find "$D" -name __pycache__ -prune -exec rm -rf {} +
  find "$D" -type d -exec chmod 755 {} +; find "$D" -type f -exec chmod 644 {} +; chmod 755 "$D"/*.sh
  tar --sort=name --owner=0 --group=0 --numeric-owner --mtime='2026-12-17 12:00Z' -C "$STAGE" -cf - "CyberNAS-$V-$label" | gzip -n -9 > "$OUT/CyberNAS-$V-$label.tar.gz"
done
rm -rf "$STAGE"
(cd "$OUT" && sha256sum CyberNAS-$V-*.tar.gz > SHA256SUMS.txt && cat SHA256SUMS.txt)
