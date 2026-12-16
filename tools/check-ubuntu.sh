#!/bin/bash
# Run from a native arm64 Linux checkout after make. The optional argument
# is a local copy of the same official Ubuntu Base archive used in CI.
set -euo pipefail
cd "$(dirname "$0")/.."
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
archive=${1:-"$work/base.tar.gz"}
if [ "$#" = 0 ]; then
    curl -fsSL --retry 3 -o "$archive" \
        https://cdimage.ubuntu.com/ubuntu-base/releases/26.04/release/ubuntu-base-26.04.1-base-arm64.tar.gz
fi
echo "5a1906794ced63a71a8119c3f211ef5f0bbe0a243001b4bbd41fdf80c5b219fd  $archive" | sha256sum -c -
mkdir "$work/root"
tar -xzf "$archive" --exclude='./dev/*' -C "$work/root"
cc -Wall -Wextra -Werror -O2 tests/no-links.c -o "$work/no-links"
cp burrow "$work/libburrow.so"
run=("$work/no-links" "$work/libburrow.so" -r "$work/root" -b /dev -b /proc -b /sys -w /root --)
"${run[@]}" /bin/sh -eu <<'GUEST'
export PATH=/usr/sbin:/usr/bin:/sbin:/bin LC_ALL=C HOME=/root
test "$(dpkg --print-architecture)" = arm64
dpkg-query -W coreutils-from-uutils rust-coreutils
test "$(id -u)" = 0
test "$(env /bin/echo pass)" = pass
test "$(uname -m)" = aarch64
ls -d /usr/bin
cat /etc/os-release | grep -q '^VERSION_ID="26.04"'
sha256sum /etc/passwd
test "$(stat -c %s /etc/passwd)" -gt 0
apt-get check
test -z "$(dpkg --audit)"

# As after dpkg unpacks rust-coreutils on a filesystem that denies linkat.
cd /tmp
mkdir applets
cp /usr/bin/coreutils applets/coreutils
ln applets/coreutils applets/id
ln applets/coreutils applets/readlink
ln -s applets/id id
test "$(./id -u)" = 0
test "$(applets/readlink /proc/self/exe)" = /tmp/applets/readlink
test "$(stat -c %h applets/id)" = 3
test "$(stat -c %i applets/id)" = "$(stat -c %i applets/readlink)"
mv applets/id applets/id.dpkg-tmp
ln applets/coreutils applets/id
rm applets/id.dpkg-tmp
test "$(./id -u)" = 0
test "$(stat -c %h applets/id)" = 3
GUEST
test -L "$work/root/tmp/applets/id" # prove this exercised emulation
echo "Ubuntu 26.04 uutils and emulated hard links passed"
