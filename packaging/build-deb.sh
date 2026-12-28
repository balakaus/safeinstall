#!/bin/bash
# Cria dist/safe-install_VERSAO_all.deb. Uso: packaging/build-deb.sh
set -euo pipefail
umask 022

cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.."
version=$(sed -n 's/^VERSION = "\(.*\)"$/\1/p' safe_install.py)
[[ -n $version ]]
root=$(mktemp -d)
trap 'rm -rf -- "$root"' EXIT
chmod 755 "$root"

install -D -m 755 safe_install.py "$root/usr/bin/safe-install"
install -D -m 644 README.md "$root/usr/share/doc/safe-install/README.md"
if [[ -f LICENSE ]]; then
    install -m 644 LICENSE "$root/usr/share/doc/safe-install/copyright"
fi
install -d -m 755 "$root/etc/safeinstall/trusted-keys" "$root/DEBIAN"
cat > "$root/DEBIAN/control" <<CONTROL
Package: safe-install
Version: $version
Architecture: all
Maintainer: OpenSourceIT SafeInstall <noreply@localhost>
Section: admin
Priority: optional
Depends: python3 (>= 3.8), python3-requests
Recommends: clamav, gpg, less
Description: quarantine and analyse install scripts before running them
 Replaces "curl ... | sudo bash": downloads the script, checks it with
 VirusTotal, ClamAV and GPG or Cosign signatures, and only runs it after
 a person approves it at a terminal.
CONTROL

mkdir -p dist
dpkg-deb --root-owner-group --build "$root" "dist/safe-install_${version}_all.deb"
