#!/bin/bash
# The path memo against changes: a -B bound Wine-like prefix, older than a few seconds, its paths looked at
# until remembered, then changed by another guest process (a name swapped for a symlink, c: repointed, its
# target renamed away, a directory swapped for a symlink); every look printed. Two trees, outputs diffed.
#   memo-mutate.sh OLD_SRC_DIR NEW_SRC_DIR       exit 0 = identical
set -euo pipefail
old=$(cd "$1" && pwd) new=$(cd "$2" && pwd) lab=/Volumes/T2/Projects/burrow-lab
limactl shell burrow bash -s -- "$old" "$new" "$lab" <<'EOF'
set -eu
old=$1 new=$2 lab=$3 out=/tmp/burrow-lab R=/srv/rootfs-memo H=/srv/home-memo
trap 'rm -rf $R $H' EXIT
mkdir -p $out
clang -O2 -o $out/android-sim.$$ "$lab/android-sim.c" && mv -f $out/android-sim.$$ $out/android-sim
for t in old new; do make -s -C "${!t}" OUT=$out/memo-$t CC=clang >/dev/null 2>&1; done
cat > /tmp/memo-mutate.py <<'PY'
import os, sys
P = "/home/xdesk/pfx"; C = P + "/dosdevices/c:"
def look(tag):
    for p in (C + "/d/f", C + "/d", C, C + "/d/g", C + "/d/nope", C + "/d/f/x", C + "/d/f/"):
        r = []
        for name, f in (("stat", lambda: oct(os.stat(p).st_mode)), ("lstat", lambda: oct(os.lstat(p).st_mode)),
                        ("readlink", lambda: os.readlink(p)), ("xattr", lambda: os.getxattr(p, "user.a")),
                        ("lxattr", lambda: os.getxattr(p, "user.a", follow_symlinks=False)),
                        ("access", lambda: os.access(p, os.R_OK)), ("read", lambda: open(p).read().strip())):
            for _ in range(3):  # remembered, then served
                try: v = f()
                except OSError as e: v = "E" + str(e.errno)
            r.append("%s=%s" % (name, v))
        print(tag, p[len(P):], " ".join(r))
def sh(c): os.system(c)
look("fresh")
sh("ln -s g %s/drive_c/d/f.new && mv -T %s/drive_c/d/f.new %s/drive_c/d/f" % (P, P, P)); look("f->g")
sh("ln -sfn ../drive_d %s/dosdevices/c:" % P); look("c:->d")
sh("mv %s/drive_d %s/drive_e" % (P, P)); look("drive_d gone")
sh("ln -sfn ../drive_c %s/dosdevices/c:" % P); look("c:->c")
sh("mv %s/drive_c/d %s/drive_c/d2 && ln -s d2 %s/drive_c/d" % (P, P, P)); look("d->d2")
sh("rm %s/drive_c/d && mkdir %s/drive_c/d && echo new > %s/drive_c/d/f" % (P, P, P)); look("d new")
PY
for t in old new; do
  rm -rf $R $H && cp -a /srv/rootfs.pristine $R && mkdir -p $R/home/xdesk && cp /tmp/memo-mutate.py $R/
  P=$H/pfx; mkdir -p $P/dosdevices $P/drive_c/d $P/drive_d/d && ln -s ../drive_c $P/dosdevices/c:
  echo f > $P/drive_c/d/f; echo g > $P/drive_c/d/g; echo df > $P/drive_d/d/f
  python3 -c 'import os,sys; [os.setxattr(f, "user.a", f.encode()[-12:]) for f in sys.argv[1:]]' \
    $P/drive_c/d/f $P/drive_c/d/g $P/drive_d/d/f $P/drive_c/d
  sleep 5
  $out/android-sim $out/memo-$t --robust -r $R -b /dev -b /proc -b /sys -B $H:/home/xdesk -w /root -- \
    /usr/bin/python3 /memo-mutate.py > $out/memo-$t.txt 2>&1 || true
done
wc -l < $out/memo-new.txt
if diff $out/memo-old.txt $out/memo-new.txt; then echo IDENTICAL; else exit 1; fi
EOF
