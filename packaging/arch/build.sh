#!/bin/sh
# Builds the Arch package from a local .deb and writes the package plus a PKGBUILD with real
# checksums to <out dir>. Runs as root in an archlinux:base-devel container (CI), building as a
# throwaway user because makepkg refuses root.
#   packaging/arch/build.sh <the .deb> <out dir>
set -eu
deb=$(realpath "$1") out=$(realpath -m "$2") here=$(dirname "$(realpath "$0")") root=$(realpath "$here/../..")
ver=$(sed -n 's/^version = "\(.*\)"/\1/p' "$root/Cargo.toml" | head -n 1)
work=$(mktemp -d)
cp "$here/PKGBUILD" "$work/"
cp "$deb" "$work/simple-vault-$ver-x86_64.deb"
cp "$root/LICENSE-MIT" "$work/LICENSE-MIT-$ver"
sed -i "s/^pkgver=.*/pkgver=$ver/" "$work/PKGBUILD"
sums=$(cd "$work" && sha256sum "simple-vault-$ver-x86_64.deb" "LICENSE-MIT-$ver" | awk '{printf "\x27%s\x27 ", $1}')
sed -i "/^sha256sums=/,/)/c\\sha256sums=($sums)" "$work/PKGBUILD"
id builder > /dev/null 2>&1 || useradd -m builder
chown -R builder "$work"
su builder -c "cd '$work' && makepkg --nodeps --force --noconfirm"
mkdir -p "$out"
cp "$work"/*.pkg.tar.zst "$work/PKGBUILD" "$out/"
