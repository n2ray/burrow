#!/bin/bash
# Wine prefix loop: a -B bound home holding a Wine-like prefix (dosdevices/c: -> ../drive_c, z: -> /),
# a guest loop of stat / getxattr / open of one file through c:. Prints Burrow's own us per call.
#   wine-loop.sh BURROW_SRC_DIR [N=20000] [strace]       (run on the host; builds in the VM "burrow")
# With "strace": the host syscalls of one stat of that path, instead of the loop.
set -euo pipefail
src=$(cd "$1" && pwd) n=${2:-20000} st=${3:-}
lab=$(cd "$(dirname "$0")/../../../burrow-lab" 2>/dev/null && pwd || echo /Volumes/T2/Projects/burrow-lab)
limactl shell burrow bash -s -- "$src" "$lab" "$n" "$st" <<'EOF2'
set -eu
src=$1 lab=$2 n=$3 st=$4 out=/tmp/burrow-lab t=$(basename $1)
tag=$t-wine R=/srv/rootfs-$t-wine H=/srv/home-$t-wine
mkdir -p $out
clang -O2 -o $out/android-sim.$$ "$lab/android-sim.c" && mv -f $out/android-sim.$$ $out/android-sim
make -s -C "$src" OUT=$out/$tag CC=clang >/dev/null 2>&1
trap 'rm -rf $R $H' EXIT
rm -rf $R $H && cp -a /srv/rootfs.pristine $R && mkdir -p $R/home/xdesk
P=$H/.local/share/Steam/steamapps/compatdata/3167020/pfx
D=users/steamuser/AppData/LocalLow/TeamSoda/Duckov/Saves
mkdir -p $P/drive_c/$D $P/dosdevices && ln -s ../drive_c $P/dosdevices/c: && ln -s / $P/dosdevices/z:
echo x > $P/drive_c/$D/Options.ESN
setfattr -n user.DOSATTRIB -v 0x20 $P/drive_c/$D/Options.ESN 2>/dev/null || true
cat > $R/loop.py <<'PY'
import os, sys, time
n = int(sys.argv[1])
p = "/home/xdesk/.local/share/Steam/steamapps/compatdata/3167020/pfx/dosdevices/c:/users/steamuser/AppData/LocalLow/TeamSoda/Duckov/Saves/Options.ESN"
dd = p.rsplit("/", 1)[0] + "/.."
q = p.split("/dosdevices/c:")[0] + "/dosdevices/c:"
comps = []
for part in p.split("/dosdevices/c:/")[1].split("/"):
    q += "/" + part
    comps.append(q)
def rl():
    for c in comps:
        try: os.readlink(c)
        except OSError: pass
for name, f in (("stat", lambda: os.stat(p)), ("stat-dd", lambda: os.stat(dd)), ("readlink", rl),
                ("getxattr", lambda: os.getxattr(p, "user.DOSATTRIB")),
                ("getxattr-dir", lambda: os.getxattr(p.rsplit("/", 1)[0], "user.DOSATTRIB")),
                ("open", lambda: os.close(os.open(p, os.O_RDONLY)))):
    t = time.perf_counter()
    for _ in range(n):
        try: f()
        except OSError: pass
    print("%-8s %.1f us/call (wall, incl. python)" % (name, (time.perf_counter() - t) / n * 1e6 / (len(comps) if name == "readlink" else 1)))
PY
sleep 5 # the prefix's directories older than a few seconds, as a game's (path.c's memo_name())
run="$out/android-sim $out/$tag --robust -r $R -b /dev -b /proc -b /sys -B $H:/home/xdesk -w /root"
if [ -n "$st" ]; then
  strace -f -o $out/$tag.strace $run -- /usr/bin/python3 /loop.py 3 >/dev/null 2>&1 || true
  grep -n 'drive_c\|dosdevices' $out/$tag.strace | grep -v 'getxattr\|execve' | tail -${n:-40}
else
  rm -f $out/$tag.stats
  $run -s $out/$tag.stats -- /usr/bin/python3 /loop.py $n
  python3 $src/tools/stats.py $out/$tag.stats 12 | head -30
fi
EOF2
