# The path cache: a path resolved once is answered again, and never once a change
# made it another. Every change here is made by another process -- a guest of its
# own, as a shell or an editor would -- between the calls that see it. A cache that
# served a stale answer would show it as the *host's* meaning of a path: a symlink
# made in the guest (an absolute one) names no such path on the host.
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
with open(d + "/a/b/f", "w") as out:
    out.write("one")
with open(d + "/a/b/g", "w") as out:
    out.write("gee")
os.makedirs(d + "/other")
with open(d + "/other/f", "w") as out:
    out.write("two")

# Warm: the same path, again and again, as a walk does.
for i in range(4):
    ok(read(d + "/a/b/f") == "one", "path read again (%d)" % i)
    ok(os.stat(d + "/a/b/f").st_size == 3, "path stat'ed again (%d)" % i)

# Another process replaces a *directory* on the way with a symlink to another one.
in_child(lambda: (os.rename(d + "/a/b", d + "/b"), os.symlink(d + "/other", d + "/a/b")))
ok(read(d + "/a/b/f") == "two", "a directory replaced by a symlink: the new target's file")
ok(error_of(lambda: os.stat(d + "/a/b/g")) == errno.ENOENT, "...and its name is gone")
ok(os.path.realpath(d + "/a/b/f") == d + "/other/f", "...readlink/realpath follow it")
in_child(lambda: (os.unlink(d + "/a/b"), os.rename(d + "/b", d + "/a/b")))

# Another process replaces a *file* that is a path's last component with a symlink
# to a guest path: a call that follows it must follow the guest's path, not the
# host's reading of the same text.
in_child(lambda: (os.unlink(d + "/a/b/f"), os.symlink(d + "/other/f", d + "/a/b/f")))
ok(read(d + "/a/b/f") == "two", "a file replaced by a symlink: followed as a guest path")
ok(stat.S_ISLNK(os.lstat(d + "/a/b/f").st_mode), "...lstat sees the symlink")
ok(stat.S_ISREG(os.stat(d + "/a/b/f").st_mode), "...stat sees its target")
in_child(lambda: (os.unlink(d + "/a/b/f"), open(d + "/a/b/f", "w").write("one")))

# A symlink repointed, and one made to dangle and back.
os.symlink(d + "/a/b/g", d + "/l1")
ok(read(d + "/l1") == "gee", "symlink read")
in_child(lambda: (os.unlink(d + "/l1"), os.symlink(d + "/a/b/f", d + "/l1")))
ok(read(d + "/l1") == "one", "a symlink repointed by another process")
in_child(lambda: (os.unlink(d + "/l1"), os.symlink(d + "/nope", d + "/l1")))
ok(error_of(lambda: os.stat(d + "/l1")) == errno.ENOENT, "a symlink made to dangle")
os.unlink(d + "/l1")

# A directory removed and made again under the same name: another inode, another
# content, and a name inside it that did not exist before.
in_child(lambda: (os.path.exists(d + "/a/b/g") and os.unlink(d + "/a/b/g"),
                  os.rename(d + "/a/b", d + "/b"), os.mkdir(d + "/a/b"),
                  open(d + "/a/b/g", "w").write("new")))
ok(read(d + "/a/b/g") == "new", "a directory replaced: its names are the new ones")

# /proc: the magic links are never the cache's (a path through /proc/<pid>/root or
# /proc/self/fd/<n> is resolved from the descriptor), also after a rename.
ok(read("/proc/self/root/etc/hostname") == read("/etc/hostname"), "/proc/self/root names this root")
fd = os.open(d + "/a/b", os.O_RDONLY | os.O_DIRECTORY)
ok(read("/proc/self/fd/%d/f" % fd) == "one", "/proc/self/fd/<dir>/<name>")
in_child(lambda: os.rename(d + "/a/b", d + "/a/c"))
ok(read("/proc/self/fd/%d/f" % fd) == "one", "...still, after the directory is renamed")
os.close(fd)
in_child(lambda: os.rename(d + "/a/c", d + "/a/b"))

# chroot: the same guest path names another file in another root, and what was
# remembered of the first root must not answer in it.
os.makedirs(d + "/root/etc")
with open(d + "/root/etc/hostname", "w") as out:
    out.write("in-the-sandbox\n")
warm = read("/etc/hostname")
ok(warm == read("/etc/hostname"), "a rootfs path read twice")
pid = harness.fork()
if pid == 0:
    try:
        os.chroot(d + "/root")
        os.chdir("/")
        got = read("/etc/hostname")
        os._exit(0 if got == "in-the-sandbox\n" else 1)
    except Exception as e:
        print("     " + repr(e))
        os._exit(1)
ok(os.waitpid(pid, 0)[1] == 0, "a path after chroot: the new root's file")
ok(read("/etc/hostname") == warm, "...and this process still has the old root")

# A binding: the mounted directory's files are the guest's there, at once, also
# where something else was looked at before.
os.makedirs(d + "/mnt")
with open(d + "/mnt/x", "w") as out:
    out.write("mount")
ok(error_of(lambda: os.stat(d + "/a/x")) == errno.ENOENT, "no /a/x before the binding")
ok(libc.mount(d.encode() + b"/mnt", d.encode() + b"/a", None, MS_BIND, None) == 0, "mount --bind")
ok(read(d + "/a/x") == "mount", "the bound file, through the binding")
ok(read(d + "/a/x") == "mount", "...and again")
ok(read(d + "/a/b/f") == "one", "the directory under it is unchanged")
in_child(lambda: (os.unlink(d + "/mnt/x"), open(d + "/mnt/x", "w").write("after")))
ok(read(d + "/a/x") == "after", "a change made in the bound directory is seen")
ok(libc.umount2(d.encode() + b"/a", 0) == 0, "umount")
ok(read(d + "/a/b/f") == "one", "the directory is back")

# /dev is a binding the kernel resolves: the camera nodes, the null device, again
# and again (a path there is never the cache's).
for i in range(3):
    ok(stat.S_ISCHR(os.stat("/dev/null").st_mode), "/dev/null is a character device (%d)" % i)
    ok(stat.S_ISCHR(os.stat("/dev/zero").st_mode), "/dev/zero is a character device (%d)" % i)
    ok(error_of(lambda: os.stat("/dev/video0")) in (0, errno.EACCES, errno.ENOENT, errno.ENODEV),
       "a camera node answers for the session's cameras (%d)" % i)

sys.exit(1 if fails else 0)
