# The path cache: a path resolved once is answered again, and never once a change
# made it another. Every change here is made by another process -- a guest of its
# own, as a shell or an editor would -- between the calls that see it. A cache that
# served a stale answer would show it as the *host's* meaning of a path: a symlink
# made in the guest (an absolute one) names no such path on the host.
#
# stat(), lstat(), access(), the xattr calls and open() are the ones Burrow
# resolves a path for alone (the guest's own name of it is asked for a socket's,
# and for an open() only where the session mounts of its own): the checks below
# are those calls.
import ctypes
import errno
import os
import stat
import sys
import tempfile

from lib import harness

fails = 0


def ok(cond, what):
    global fails
    print(("ok   " if cond else "FAIL ") + what)
    fails += not cond


def error_of(f):
    try:
        f()
    except OSError as e:
        return e.errno
    return 0


def ino(path):
    """stat()'s inode -- a call the cache answers -- or E<errno>."""
    try:
        return os.stat(path).st_ino
    except OSError as e:
        return "E" + str(e.errno)


def lino(path):
    try:
        return os.lstat(path).st_ino
    except OSError as e:
        return "E" + str(e.errno)


def read(path):
    try:
        with open(path) as f:
            return f.read()
    except OSError as e:
        return "E" + str(e.errno)


def in_child(f, *args):
    """f(*args) in a guest process of its own (a mutation from outside this one)."""
    pid = harness.fork()
    if pid == 0:
        try:
            f(*args)
        finally:
            os._exit(0)
    os.waitpid(pid, 0)


harness.expire(60)
libc = ctypes.CDLL(None, use_errno=True)
MS_BIND = 4096

d = os.path.realpath(tempfile.mkdtemp(prefix="burrow-pathcache."))
os.makedirs(d + "/a/b")
for name, text in (("f", "one"), ("g", "gee")):
    with open("%s/a/b/%s" % (d, name), "w") as out:
        out.write(text)
os.makedirs(d + "/other")
for name, text in (("f", "two"), ("g", "other-gee")):
    with open("%s/other/%s" % (d, name), "w") as out:
        out.write(text)

# Warm: the same path, again and again, as a walk does.
f_ino, g_ino = ino(d + "/a/b/f"), ino(d + "/a/b/g")
other_f, other_g = ino(d + "/other/f"), ino(d + "/other/g")
for i in range(4):
    ok(ino(d + "/a/b/f") == f_ino, "path stat'ed again (%d)" % i)
    ok(os.access(d + "/a/b/g", os.R_OK), "path access()ed again (%d)" % i)

# Another process replaces a *directory* on the way with a symlink to another one.
in_child(lambda: (os.rename(d + "/a/b", d + "/b"), os.symlink(d + "/other", d + "/a/b")))
ok(ino(d + "/a/b/f") == other_f, "a directory replaced by a symlink: stat follows it")
ok(ino(d + "/a/b/g") == other_g, "...for its other names too")
ok(read(d + "/a/b/f") == "two", "...and the file read is the target's")
ok(os.listxattr(d + "/a/b/g") == os.listxattr(d + "/other/g"), "...the xattr calls as well")
in_child(lambda: (os.unlink(d + "/a/b"), os.rename(d + "/b", d + "/a/b")))
ok(ino(d + "/a/b/g") == g_ino, "the directory is back: its names are its own again")

# Another process replaces a *file* that is a path's last component with a symlink
# to a guest path: a call that follows it must follow the guest's path, not the
# host's reading of the same text.
in_child(lambda: (os.rename(d + "/a/b/f", d + "/saved"), os.symlink(d + "/other/f", d + "/a/b/f")))
ok(ino(d + "/a/b/f") == other_f, "a file replaced by a symlink: stat sees the target")
ok(stat.S_ISLNK(os.lstat(d + "/a/b/f").st_mode), "...lstat sees the symlink")
ok(read(d + "/a/b/f") == "two", "...and it is followed as a guest path")
in_child(os.replace, d + "/saved", d + "/a/b/f")
ok(ino(d + "/a/b/f") == f_ino, "...and back to a file of its own")

# A symlink repointed, and one made to dangle and back.
os.symlink(d + "/a/b/g", d + "/l1")
ok(ino(d + "/l1") == g_ino, "symlink stat")
in_child(lambda: (os.unlink(d + "/l1"), os.symlink(d + "/a/b/f", d + "/l1")))
ok(ino(d + "/l1") == f_ino, "a symlink repointed by another process")
in_child(lambda: (os.unlink(d + "/l1"), os.symlink(d + "/nope", d + "/l1")))
ok(ino(d + "/l1") == "E2", "a symlink made to dangle")
os.unlink(d + "/l1")

# A final component on its own, first cold, then after a no-follow lookup
# recorded its directory. A walk must read the current link text in both cases.
leaf = d + "/a/leaf"
os.symlink("../other/f", leaf)
ok(read(leaf) == "two", "open through a relative leaf symlink")
leaf_ino = lino(leaf)
ok(ino(leaf) == other_f and read(leaf) == "two", "stat and open after lstat of the leaf")
ok(error_of(lambda: os.open(leaf, os.O_RDONLY | os.O_NOFOLLOW)) == errno.ELOOP,
   "O_NOFOLLOW refuses the leaf")
fd = os.open(leaf, os.O_PATH | os.O_NOFOLLOW)
ok(os.fstat(fd).st_ino == leaf_ino, "O_PATH | O_NOFOLLOW opens the leaf itself")
os.close(fd)
os.symlink(d + "/a/b/g", d + "/next")
os.symlink("../next", leaf + ".new")
in_child(os.replace, leaf + ".new", leaf)
ok(read(leaf) == "gee" and ino(leaf) == g_ino, "atomic replacement with a two-link chain")
os.symlink("../other", leaf + ".new")
in_child(os.replace, leaf + ".new", leaf)
ok(ino(leaf + "/") == ino(d + "/other"), "a trailing slash follows a directory symlink")
ok(read(leaf + "/f") == "two", "the former leaf is now a parent component")
os.unlink(leaf)
os.unlink(d + "/next")
os.symlink("../other/new", leaf)
ok(error_of(lambda: os.open(leaf, os.O_CREAT | os.O_EXCL | os.O_WRONLY)) == errno.EEXIST,
   "O_EXCL refuses even a dangling symlink")
ok(ino(d + "/other/new") == "E2", "O_EXCL did not create its target")
fd = os.open(leaf, os.O_CREAT | os.O_WRONLY, 0o644)
os.write(fd, b"created")
os.close(fd)
ok(read(d + "/other/new") == "created", "O_CREAT follows the dangling symlink")
os.unlink(leaf)
os.unlink(d + "/other/new")
os.symlink("leaf", leaf)
ok(error_of(lambda: os.stat(leaf)) == errno.ELOOP, "a leaf symlink loop reaches the walk limit")
os.unlink(leaf)

# Many filesystems give a burst of mutations the same ctime, and can even
# reuse a symlink inode. Never assume that they will, or that they won't.
rapid = d + "/rapid"
leaf_ok = prefix_ok = True
for _ in range(32):
    with open(rapid, "w") as f:
        f.write("old")
    os.symlink(d + "/other/f", rapid + ".next")
    leaf_ok &= read(rapid) == "old"
    os.replace(rapid + ".next", rapid)
    leaf_ok &= read(rapid) == "two"
    os.unlink(rapid)
    for subdir, value in (("a/b", "one"), ("other", "two")):
        os.symlink(d + "/" + subdir, rapid)
        prefix_ok &= read(rapid + "/f") == value
        os.unlink(rapid)
ok(leaf_ok, "a rapid file-to-symlink replacement invalidates the final component")
ok(prefix_ok, "a rapid directory symlink replacement invalidates its cached target")

# A directory removed and made again under the same name: another inode, another
# content, and names that were not there before.
in_child(lambda: (os.unlink(d + "/a/b/g"), os.rename(d + "/a/b", d + "/b"), os.mkdir(d + "/a/b"),
                  open(d + "/a/b/g", "w").write("brand-new-content")))
ok(os.stat(d + "/a/b/g").st_size == len("brand-new-content"), "a directory replaced: its name is a new file")
ok(ino(d + "/a/b/f") == "E2", "...and what was there is gone")

# open() is served by the cache as well: a directory renamed away and another put
# in its place by another process answers through the name that is there now, and
# O_CREAT makes its file in that one.
os.makedirs(d + "/o/p")
with open(d + "/o/p/f", "w") as out:
    out.write("old")
ok(read(d + "/o/p/f") == "old", "open of a file")
in_child(lambda: (os.rename(d + "/o/p", d + "/o/q"), os.symlink(d + "/other", d + "/o/p")))
ok(read(d + "/o/p/f") == "two", "a directory renamed away and replaced by a symlink: open follows it")
ok(read(d + "/o/q/f") == "old", "...and its old name opens the old file")
fd = os.open(d + "/o/p/created", os.O_CREAT | os.O_WRONLY, 0o644)
os.write(fd, b"made")
os.close(fd)
ok(read(d + "/o/q/created") == "E2", "O_CREAT through the new name makes no file in the old directory")
ok(read(d + "/other/created") == "made", "...the file is the directory's the name names now")
os.unlink(d + "/o/p")
os.unlink(d + "/other/created")

# /proc: the magic links are never the cache's (a path through /proc/<pid>/root or
# /proc/self/fd/<n> is resolved from the descriptor), also after a rename.
ok(ino("/proc/self/root/etc/hostname") == ino("/etc/hostname"), "/proc/self/root names this root")
os.makedirs(d + "/p/q")
with open(d + "/p/q/x", "w") as out:
    out.write("x")
x_ino = ino(d + "/p/q/x")
fd = os.open(d + "/p/q", os.O_RDONLY | os.O_DIRECTORY)
ok(ino("/proc/self/fd/%d/x" % fd) == x_ino, "/proc/self/fd/<dir>/<name>")
in_child(lambda: os.rename(d + "/p/q", d + "/p/r"))
ok(ino("/proc/self/fd/%d/x" % fd) == x_ino, "...still, after the directory is renamed")
ok(ino(d + "/p/r/x") == x_ino, "...and by its new name")
os.close(fd)

# chroot: the same guest path names another file in another root, and what was
# remembered of the first root must not answer in it.
os.makedirs(d + "/root/etc")
with open(d + "/root/etc/hostname", "w") as out:
    out.write("in-the-sandbox\n")
in_the_sandbox = ino(d + "/root/etc/hostname")
warm = ino("/etc/hostname")
ok(warm == ino("/etc/hostname"), "a rootfs path stat'ed twice")
pid = harness.fork()
if pid == 0:
    try:
        os.chroot(d + "/root")
        os.chdir("/")
        good = ino("/etc/hostname") == in_the_sandbox
        os._exit(0 if good else 1)
    except Exception as e:
        print("     " + repr(e))
        os._exit(1)
ok(os.waitpid(pid, 0)[1] == 0, "a path after chroot: the new root's file")
ok(ino("/etc/hostname") == warm, "...and this process still has the old root")

# A binding: the mounted directory's files are the guest's there, at once, also
# where something else was looked at before.
os.makedirs(d + "/mp")
os.makedirs(d + "/pt")
with open(d + "/mp/x", "w") as out:
    out.write("mount")
with open(d + "/pt/y", "w") as out:
    out.write("placed")
mp_x, pt_y = ino(d + "/mp/x"), ino(d + "/pt/y")
for i in range(3):
    ok(ino(d + "/pt/y") == pt_y, "the directory before the binding (%d)" % i)
ok(libc.mount(d.encode() + b"/mp", d.encode() + b"/pt", None, MS_BIND, None) == 0, "mount --bind")
ok(ino(d + "/pt/x") == mp_x, "the bound file, through the binding")
ok(ino(d + "/pt/x") == mp_x, "...and again")
ok(ino(d + "/pt/y") == "E2", "...and what the binding covers is gone")
os.symlink(d + "/other/f", d + "/mp/leaf")
ok(read(d + "/pt/leaf") == "two", "a bound leaf symlink may point outside the binding")
in_child(lambda: (os.unlink(d + "/mp/x"), open(d + "/mp/x", "w").write("after-after-after")))
ok(os.stat(d + "/pt/x").st_size == len("after-after-after"), "a change made in the bound directory is seen")
ok(libc.umount2(d.encode() + b"/pt", 0) == 0, "umount")
ok(ino(d + "/pt/y") == pt_y, "the directory is back")

# /dev is a binding the kernel resolves: the camera nodes, the null device, again
# and again (a path there is never the cache's).
for i in range(3):
    ok(stat.S_ISCHR(os.stat("/dev/null").st_mode), "/dev/null is a character device (%d)" % i)
    ok(stat.S_ISCHR(os.stat("/dev/zero").st_mode), "/dev/zero is a character device (%d)" % i)
    ok(error_of(lambda: os.stat("/dev/video0")) in (0, errno.EACCES, errno.ENOENT, errno.ENODEV),
       "a camera node answers for the session's cameras (%d)" % i)

sys.exit(1 if fails else 0)
