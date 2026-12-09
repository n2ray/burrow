#!/bin/bash
set -euo pipefail
src=$(cd "$(dirname "$0")/.." && pwd)
lab=${BURROW_LAB:-/Volumes/T2/Projects/burrow-lab}
limactl shell burrow bash -s -- "$src" "$lab" <<'VM'
set -euo pipefail
src=$1 lab=$2
work=$(mktemp -d /tmp/burrow-dri.XXXXXX)
trap 'rm -rf "$work"' EXIT
make -C "$src" OUT="$work/burrow" CC=clang
for unit in dri-unit kcmp-unit; do
    clang -O2 -Wall -Wextra -Werror "$src/tests/$unit.c" -o "$work/$unit"
    "$work/$unit"
done
clang -O2 -Wall -Wextra -o "$work/android-sim" "$lab/android-sim.c"
cp -a /srv/rootfs.pristine "$work/root"
sh "$src/tools/prepare-dri.sh" "$work/tree" 5143 0001
binds=(-b /dev -b /proc -b /sys -b "$src/tests:/tmp/burrow-tests"
       -b /dev/null:/dev/kgsl-3d0 -b "$work/tree/dev/dri:/dev/dri"
       -b /dev/null:/dev/dri/renderD128)
# The device's own names hold ':' (/sys/dev/char/226:128), which a -b HOST:GUEST spec splits at, so only the
# colon-free roots are bound and the tree's absolute links join them up inside the guest.
for path in /sys/bus/pci /sys/dev/char /sys/class/drm; do
    binds+=(-B "$work/tree$path:$path")
done
# Stock libdrm is what the tests ask; the pristine rootfs has none, so the VM's own copy goes into this copy only.
cp -a /usr/lib/aarch64-linux-gnu/libdrm.so.2* "$work/root/usr/lib/aarch64-linux-gnu/"
before=$(stat -c '%t:%T' /dev/null)
for mode in android linux robust; do
    pre=() flags=()
    [ "$mode" = linux ] || pre=("$work/android-sim")
    [ "$mode" != robust ] || flags=(--robust)
    echo "== DRI $mode"
    "${pre[@]}" "$work/burrow" "${flags[@]}" -r "$work/root" "${binds[@]}" -- \
        /usr/bin/env -i PATH=/usr/bin:/bin DRI_VENDOR=5143 DRI_DEVICE=0001 DRI_REQUIRE_LIBDRM=1 \
        /bin/sh /tmp/burrow-tests/run.sh dri.py kcmp.py dri-libdrm.py
done
test "$before" = "$(stat -c '%t:%T' /dev/null)"
echo 'ok   host device identity unchanged'
VM
