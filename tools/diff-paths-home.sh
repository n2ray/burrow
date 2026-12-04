#!/bin/bash
# Differential test of path resolution in a -B bound home with a Wine-like prefix (dosdevices/c: -> ../drive_c,
# z: -> /, nested relative links, a chain inside drive_c): two Burrow trees resolve every path of it (and
# variants) under android-sim --robust; any difference in stat / lstat / open / readlink is printed.
#   diff-paths-home.sh OLD_SRC_DIR NEW_SRC_DIR       exit 0 = identical
set -euo pipefail
old=$(cd "$1" && pwd) new=$(cd "$2" && pwd) here=$(cd "$(dirname "$0")" && pwd) lab=/Volumes/T2/Projects/burrow-lab
limactl shell burrow bash -s -- "$old" "$new" "$lab" "$here" <<'EOF'
set -eu
old=$1 new=$2 lab=$3 here=$4 out=/tmp/burrow-lab R=/srv/rootfs-diffh H=/srv/home-diffh
trap 'rm -rf $R $H' EXIT
mkdir -p $out
clang -O2 -o $out/android-sim.$$ "$lab/android-sim.c" && mv -f $out/android-sim.$$ $out/android-sim
rm -rf $R $H && cp -a /srv/rootfs.pristine $R && mkdir -p $R/home/xdesk && cp "$here/diff-paths-home.py" $R/
P=$H/pfx
mkdir -p $P/drive_c/users/steamuser/AppData/Saves $P/drive_c/windows/system32 $P/dosdevices $H/a/b
echo x > $P/drive_c/users/steamuser/AppData/Saves/Options.ESN; echo y > $P/drive_c/windows/system32/f.dll
ln -s ../drive_c $P/dosdevices/c:; ln -s / $P/dosdevices/z:; ln -s ../nodrive $P/dosdevices/d:; ln -s loop $P/dosdevices/loop
ln -s ../../windows $P/drive_c/users/steamuser/win; ln -s system32 $P/drive_c/windows/sys; ln -s ../dosdevices/c:/windows $P/drive_c/users/viaC
ln -s ../pfx/dosdevices/c: $H/a/b/up; ln -s /home/xdesk/pfx/drive_c $H/abs; ln -s ../../../../../../.. $H/a/b/above
for side in old new; do src=${!side}; make -s -C "$src" OUT=$out/diffh-$side CC=clang >/dev/null 2>&1; done
run() { $out/android-sim $out/diffh-$1 --robust -r $R -b /dev -b /proc -b /sys -B $H:/home/xdesk -w /root -- "${@:2}"; }
# l2s chains (hard links refused, as on a phone), made once by the new build.
run new /bin/sh -c 'cd /home/xdesk/pfx/drive_c/windows/system32 && ln f.dll g.dll && ln g.dll h.dll && ln f.dll ../sys32link'
for side in old new; do run $side /usr/bin/python3 /diff-paths-home.py > $out/diffh-$side.txt; done
echo "$(wc -l < $out/diffh-old.txt) lines compared"
if diff $out/diffh-old.txt $out/diffh-new.txt > $out/diffh.txt; then echo "IDENTICAL"; else head -40 $out/diffh.txt; echo "DIFFERENT: $(grep -c '^<' $out/diffh.txt) lines"; exit 1; fi
EOF
