#!/usr/bin/env python3
# Runs in the guest: like diff-paths.py, for a -B bound home (/home/xdesk) holding a Wine-like prefix. Besides
# every path under it, the paths of drive_c through dosdevices/c: and z:, and variants of each.
import os, sys

H = "/home/xdesk"
P = H + "/pfx"
paths = []
for d, dirs, files in os.walk(H):
    for n in dirs + files:
        paths.append(os.path.join(d, n))
for d, dirs, files in os.walk(P + "/drive_c"):
    for n in dirs + files:
        p = os.path.join(d, n)
        paths += [P + "/dosdevices/c:" + p[len(P + "/drive_c"):], P + "/dosdevices/z:" + p,
                  P + "/dosdevices/d:" + p[len(P + "/drive_c"):]]  # d: dangling
paths += [P + "/dosdevices/c:", P + "/dosdevices/z:", P + "/dosdevices/c:/..", P + "/dosdevices/c:/../drive_c/x",
          P + "/dosdevices/c:/../../../../../../../etc/passwd", P + "/dosdevices/z:/../../etc/passwd",
          P + "/dosdevices/loop/x", P + "/dosdevices/c:/users/nope/x", P + "/dosdevices/c:/new", P + "/dosdevices/c:/users/new/x"]

def res(f, p):
    try:
        return f(p)
    except OSError as e:
        return "E%d" % e.errno

def st(p, follow):
    s = os.stat(p, follow_symlinks=follow)
    return "%o:%d:%d" % (s.st_mode, s.st_ino, s.st_size)

def op(p):
    fd = os.open(p, os.O_RDONLY | os.O_NONBLOCK)
    try:
        s = os.fstat(fd)
        return "%o:%d" % (s.st_mode, s.st_ino)
    finally:
        os.close(fd)

for p in paths:
    for v in (p, p + "/", p + "/.", p + "/..", p + "/../" + os.path.basename(p), p + "/x", "/../.." + p, p.replace("/", "//"),
              p + "/../..", p + "/../../", p + "/../../..", p + "/../../" + os.path.basename(os.path.dirname(p)) + "/x",
              p + "/./../.", p + "/..//", p + "/../" + os.path.basename(p) + "/..", p + "/../nope", p + "/../../nope/..",
              os.path.dirname(p) + "/../" + os.path.basename(os.path.dirname(p)) + "/" + os.path.basename(p)):
        print(v, res(lambda q: st(q, True), v), res(lambda q: st(q, False), v), res(op, v), res(os.readlink, v))
